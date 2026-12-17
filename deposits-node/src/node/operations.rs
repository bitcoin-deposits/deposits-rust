use super::*;

/// Total obligation backed by reserves: the sum of every deposit's `balance`.
///
/// `locked_balance` is a SUBSET of `balance` (funds earmarked for an in-flight
/// op), not a separate bucket, so it must NOT be added — doing so double-counts
/// every locked sat and can falsely trip the reserves/collateral caps the
/// moment in-flight locks accumulate. See `Deposit::balance` / `locked_balance`.
pub(crate) fn ledger_obligation_msats(state: &deposits_core::LedgerState) -> u64 {
    state.deposits.values().map(|d| d.balance).sum()
}

tokio::task_local! {
    /// Set while this task is crediting what our offers were paid: the commits it makes are the
    /// credits [`Node::offer_sign_limit`] waits for.
    pub(crate) static CREDITING: ();
}

impl Node {
    /// Check if crediting `additional_msats` to `deposit_id` on `ledger_id` would
    /// exceed the per-deposit balance limit (MAX_DEPOSIT_BALANCE_MSATS).
    /// Returns an error string if the limit would be exceeded, None if ok.
    pub(crate) fn check_deposit_balance_limit(
        &self,
        ledger_id: &str,
        deposit_id: &[u8; 16],
        additional_msats: u64,
    ) -> Option<String> {
        let limit = self.max_deposit_balance_msats;
        if limit == 0 {
            return None; // Unlimited
        }

        let ledgers = self.handler.ledgers.lock().unwrap();
        let ledger_arc = {
            let l = ledgers.get(ledger_id)?;
            l.clone()
        };
        let ledger = ledger_arc.read().unwrap();

        let current_balance = ledger
            .state
            .deposits
            .get(deposit_id)
            .map(|d| d.balance + d.locked_balance)
            .unwrap_or(0);
        let new_balance = current_balance.saturating_add(additional_msats);

        if new_balance > limit {
            return Some(format!(
                "Would exceed deposit balance limit: {} + {} = {} msats > {} msats",
                current_balance, additional_msats, new_balance, limit
            ));
        }

        None
    }

    /// Sign an update with co-signature from a quorum member, then broadcast.
    ///
    /// This implements the "Porcupine Dance" signing order:
    /// 1. Partner (quorum member) signs (update content || their_ledger_hash) with ECDSA
    /// 2. Operator signs (content + cosign_signature) with Schnorr
    ///
    /// Co-signature behavior:
    /// - Before reserves rotation: Falls back to operator-only if no quorum members
    /// - After reserves rotation: Co-signatures are REQUIRED (fails if none available)
    ///
    /// # Arguments
    /// * `ledger_id` - The ledger_id (hash or reserves address) identifying our ledger
    ///
    /// # Returns
    /// The Nostr event ID of the broadcast update
    /// Acquire the per-ledger staging lock. Only one update can be in-flight at a time.
    pub(crate) async fn acquire_staging_lock(
        &self,
        ledger_id: &str,
    ) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self.staging_locks.lock().unwrap();
            locks
                .entry(ledger_id.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        lock.lock_owned().await
    }

    /// DEP-17 §duplicate delivery: when `op` is a depositor-signed operation this ledger has
    /// already accepted (same deposit, a live nonce, the same sighash), the accepted original and
    /// the sequence of the update carrying it. The caller answers with the original result and
    /// commits nothing; anything else goes through `commit_operation`, whose conformance check
    /// rejects a replay or an expired operation.
    pub(crate) fn duplicate_of(
        &self,
        ledger_id: &str,
        op: &deposits_core::messages::LedgerOperation,
    ) -> Option<(deposits_core::messages::LedgerOperation, u64)> {
        let height = self.wallet.get_block_height().unwrap_or(0);
        let ledger_arc = self
            .handler
            .ledgers
            .lock()
            .unwrap()
            .get(ledger_id)
            .cloned()?;
        let ledger = ledger_arc.read().unwrap();
        match ledger.nonce_check(op, height) {
            (deposits_core::types::NonceVerdict::Duplicate, original) => original,
            _ => None,
        }
    }

    /// The single correct way to create a new ledger update as an
    /// operator. The per-ledger actor drives the full commit flow
    /// (stage, cosig, sign, apply, persist, broadcast); this shim
    /// just acquires the staging lock, snapshots wallet block
    /// context, dispatches the `Commit` event, awaits the reply,
    /// and persists `<id>.jsonl` for crash safety.
    #[tracing::instrument(name = "commit_operation", skip(self, operation), fields(ledger = &ledger_id[..16.min(ledger_id.len())]))]
    #[tracing::instrument(
        name = "commit_operation",
        skip_all,
        fields(ledger = %ledger_id, op = operation.discriminant())
    )]
    pub async fn commit_operation(
        &self,
        ledger_id: &str,
        operation: deposits_core::messages::LedgerOperation,
    ) -> Result<String, Error> {
        self.commit_operation_with(ledger_id, |_| Ok(operation))
            .await
    }

    /// As [`Self::commit_operation`], the operation built by `build` from the chain hash of the
    /// tip it will extend, under the staging lock: a rotation's rungs carry that hash as their
    /// anchor (DEP-03 §On-Chain State Anchor), so no other update may land in between.
    pub async fn commit_operation_with(
        &self,
        ledger_id: &str,
        build: impl FnOnce([u8; 32]) -> Result<deposits_core::messages::LedgerOperation, Error>,
    ) -> Result<String, Error> {
        self.commit_operation_floored(ledger_id, None, build).await
    }

    /// The greatest block_height we may sign on `ledger_id`, `None` when our offers set none. An
    /// update dated `credit_terms` after a payment confirmed, by a ledger that has not credited it,
    /// is the whole proof that it was left out (DEP-06 §The payment), whatever we were doing at
    /// the time: blocks may come faster than our passes, and the first thing signed after them be
    /// a wallet's transfer. So the earliest payment that may be uncredited sets the limit: one the
    /// watch read and could not credit, or one in the first block it has not read that an offer
    /// still open at it may have been paid in. `height` is the one about to be signed at: below
    /// the least limit any terms give, the ledger's own are not looked up. Mirrors cl-deposits'
    /// `offer-sign-limit`.
    pub(crate) fn offer_sign_limit(&self, ledger_id: &str, height: u32) -> Option<u32> {
        use bitcoin::hashes::Hash;
        let offers: Vec<_> = self
            .list_deposit_offers()
            .into_iter()
            .map(|(o, _)| o)
            .filter(|o| o.ledger_id == ledger_id)
            .collect();
        if offers.is_empty()
            || !self.wallet.chain_backend().reads_blocks()
            || !self.is_operator_of_ledger(ledger_id)
        {
            return None;
        }
        let st = self.load_offer_watch();
        let unread = offers
            .iter()
            .filter(|o| {
                height <= o.deadline_block.saturating_add(Self::OFFER_WATCH_PAST_DEADLINE)
                    || st.scanned.is_none_or(|s| s < o.deadline_block)
            })
            .filter_map(|o| {
                let from = st
                    .scanned
                    .map_or(o.created_at_block, |s| o.created_at_block.max(s + 1));
                (from <= o.deadline_block).then_some((from, o))
            });
        let credited = |p: &super::auto_tasks::OwedPayment| {
            let Ok(txid) = p.txid.parse::<bitcoin::Txid>() else {
                return false;
            };
            let ledger = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned();
            ledger.is_some_and(|l| {
                l.read()
                    .unwrap()
                    .onchain_credit_seq(&txid.to_byte_array(), p.vout)
                    .is_some()
            })
        };
        let owed = st.owed.iter().filter_map(|p| {
            let o = offers
                .iter()
                .find(|o| hex::encode(o.offer_id) == p.offer_id)?;
            (!credited(p)).then_some((p.height, o))
        });
        // Only what would convict us: an offer we did not sign is no evidence (DEP-10), and one from
        // before operators signed theirs, paid and never creditable, would stop us for nothing. Nor
        // is one for a descriptor no ledger may open (DEP-06 §The payment).
        let mut at: Vec<_> = unread.chain(owed).collect();
        at.sort_by_key(|(h, _)| *h);
        let (first, _) = at.into_iter().find(|(_, o)| {
            deposits_core::signature_utils::schnorr_verifies(
                &o.operator_id,
                &o.digest(),
                &o.operator_signature,
            ) && deposits_core::dep16::validity::descriptor_violation(&o.descriptor).is_none()
        })?;
        // What was paid before we took custody is the residue's, whose own credits come first.
        if self.older_than_custody(ledger_id, first) {
            return None;
        }
        let limit =
            |terms| (first + deposits_core::fraud::credit_terms(terms, self.deposit_depth())) - 1;
        if height <= limit(0) {
            return Some(limit(0));
        }
        let history = self.complete_ledger_history(ledger_id);
        Some(limit(
            deposits_core::fraud::governing_service_response_blocks(&history, u64::MAX),
        ))
    }

    /// `ledger_id`'s whole history, as we hold it.
    pub(crate) fn complete_ledger_history(
        &self,
        ledger_id: &str,
    ) -> Vec<deposits_core::SignedLedgerUpdate> {
        let held = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .get(ledger_id)
                .map(|l| l.read().unwrap().history.clone())
        };
        held.map(|h| self.handler.complete_history(ledger_id, h))
            .unwrap_or_default()
    }

    /// Credit what `ledger_id`'s offers were paid, when an update dated at our tip would leave a
    /// payment out. Boxed: a credit is itself a commit.
    fn credit_before_signing<'a>(
        &'a self,
        ledger_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if CREDITING.try_with(|_| ()).is_ok() {
                return;
            }
            let late = || {
                let tip = self.wallet.get_block_height().unwrap_or(0);
                self.offer_sign_limit(ledger_id, tip)
                    .is_some_and(|limit| tip > limit)
            };
            for _ in 0..200 {
                if !late() {
                    return;
                }
                // Our caller may hold the credit lock itself (an invoice's credit, the residue's):
                // a pass would wait on it for ever. It is told "not yet", and the main loop's
                // own pass credits the payment.
                if self.credit_lock(ledger_id).try_lock().is_err() {
                    return;
                }
                let before = self.load_offer_watch().scanned;
                self.watch_offers(true).await;
                if self.load_offer_watch().scanned == before {
                    return;
                }
            }
        })
    }

    /// As [`Self::commit_operation_with`], with a DEP-06 answer floor `(keys, need)`: the update
    /// must also carry `need` valid cosignatures by `keys`, or nothing is committed (a rotating
    /// QuorumBegin, whose rungs it answers).
    pub async fn commit_operation_floored(
        &self,
        ledger_id: &str,
        tier_floor: Option<(Vec<bitcoin::secp256k1::XOnlyPublicKey>, usize)>,
        build: impl FnOnce([u8; 32]) -> Result<deposits_core::messages::LedgerOperation, Error>,
    ) -> Result<String, Error> {
        // Before the lock: each credit takes it.
        self.credit_before_signing(ledger_id).await;
        let _lock = self.acquire_staging_lock(ledger_id).await;
        let tip = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .get(ledger_id)
                .map(|l| l.read().unwrap().state.chain_tip_hash)
                .unwrap_or([0; 32])
        };
        let operation = build(tip)?;
        // The offers we signed outlive the quorum that would have opened their deposits: no member
        // is seated that takes less than we promise credits under.
        if let deposits_core::messages::LedgerOperation::QuorumAddMember {
            max_descriptor_bytes: Some(max),
            ..
        } = &operation
        {
            if (*max as usize) < Self::MAX_PROMISED_DESCRIPTOR_BYTES {
                return Err(Error::Protocol(format!(
                    "a member that takes descriptors of {max} bytes at most: we promise credits under {}",
                    Self::MAX_PROMISED_DESCRIPTOR_BYTES
                )));
            }
        }

        let block_height = self.wallet.get_block_height().unwrap_or(0);
        let block_hash = self.wallet.get_block_hash().unwrap_or([0u8; 32]);
        // The quorum's own operations go through: past quorum_expiry no credit can be cosigned
        // until a QuorumBegin is, so nothing else could ever be signed again. So do the credits.
        use deposits_core::messages::LedgerOperation as Op;
        let exempt = CREDITING.try_with(|_| ()).is_ok()
            || matches!(
                operation,
                Op::QuorumAddMember { .. }
                    | Op::QuorumRemoveMember { .. }
                    | Op::QuorumBegin { .. }
                    | Op::OnchainCredit { .. }
                    | Op::MigrationCredit { .. }
            );
        let not_after = if exempt {
            None
        } else {
            self.offer_sign_limit(ledger_id, block_height)
        };

        // Lazy-spawn the actor if it doesn't exist yet. Several
        // request-handler paths (`QuorumJoin`, etc.) commit on a
        // ledger that was just imported but hasn't yet had its
        // ensure_actor_for called by the surrounding flow. Spawning
        // here is idempotent and cheap.
        self.ensure_actor_for(ledger_id);
        let inbox = {
            let map = self.ledger_actors.lock().unwrap();
            map.get(ledger_id)
                .ok_or_else(|| {
                    Error::Protocol(format!("No actor for ledger {} — cannot commit", ledger_id))
                })?
                .inbox
                .clone()
        };

        let (tx, rx) = tokio::sync::oneshot::channel();
        inbox
            .send(super::ledger_actor::LedgerEvent::Commit {
                operation,
                block_height,
                block_hash,
                tier_floor,
                not_after,
                reply: tx,
            })
            .await
            .map_err(|e| Error::Protocol(format!("Actor inbox send failed: {}", e)))?;

        let result = rx
            .await
            .map_err(|_| Error::Protocol("Actor dropped Commit reply".to_string()))?
            .map_err(Error::Protocol)?;

        // Persistence happens inside the actor's `handle_commit` —
        // no second write here.

        tracing::info!(
            "Committed seq={} for ledger {}... (event={})",
            result.update.sequence_number,
            &ledger_id[..16.min(ledger_id.len())],
            if result.event_id.len() > 16 {
                &result.event_id[..16]
            } else {
                &result.event_id
            },
        );

        Ok(result.event_id)
    }

    #[tracing::instrument(name = "sign_and_broadcast", skip(self), fields(ledger = &ledger_id[..16.min(ledger_id.len())]))]
    pub async fn sign_and_broadcast(&self, ledger_id: &str) -> Result<String, Error> {
        let sab_start = std::time::Instant::now();

        // Check if reserves have been rotated to quorum (co-signatures become required)
        let quorum_active = self.is_quorum_active(ledger_id);

        // Get the ledger info we need
        let (has_quorum_members, update_clone) = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let ledger_arc = ledgers
                .get(ledger_id)
                .ok_or_else(|| Error::Protocol("Ledger not found".to_string()))?;
            let ledger = ledger_arc.read().unwrap();

            let has_quorum_members = !ledger.state.quorum_members.is_empty();

            // Clone the last update for co-signing
            let update_clone = ledger
                .history
                .last()
                .ok_or_else(|| Error::Protocol("No update to sign".to_string()))?
                .clone();

            (has_quorum_members, update_clone)
        };

        // If no quorum members and no rotation yet, fall back to operator-only signature
        if !has_quorum_members {
            if quorum_active {
                metrics::record_sign_and_broadcast("error_no_quorum", sab_start.elapsed());
                return Err(Error::Protocol(
                    "Reserves have been rotated but no quorum members available - cannot sign"
                        .to_string(),
                ));
            }
            tracing::debug!("No quorum members yet, using operator-only signature");
            let result = self.operator_sign_persist_broadcast(ledger_id).await;
            metrics::record_sign_and_broadcast("success_no_cosign", sab_start.elapsed());
            return result;
        }

        // Before reserves rotation, co-signatures are optional — skip the cosign
        // round-trip entirely to avoid blocking the event loop (each attempt holds
        // the run loop for 500ms, causing cascading timeouts under load).
        if !quorum_active {
            tracing::debug!(
                "Pre-rotation: skipping optional co-sign, using operator-only signature"
            );
            let result = self.operator_sign_persist_broadcast(ledger_id).await;
            metrics::record_sign_and_broadcast("success_skip_cosign", sab_start.elapsed());
            return result;
        }

        // Send multicast co-sign request - first responder wins
        // Retry up to 5 times since responses can be missed during polling gaps
        let max_attempts = 5;
        let mut last_error = None;
        let cosign_start = std::time::Instant::now();

        for attempt in 1..=max_attempts {
            let attempt_start = std::time::Instant::now();
            // This path's draft is ALREADY in the ledger's history (appended unsigned before this
            // call), so it cannot be re-dated here: `write_ahead::check_restampable` refuses a
            // sequence the ledger records. A draft that has fallen behind the cosigners' window
            // is therefore not resent (every member would refuse it the same way, regtest
            // 1121-101522); the error says to commit it through the ledger actor
            // (`commit_operation`), which re-stages. NOTE: nothing in the tree calls this today.
            let cur = self.wallet.get_block_height().unwrap_or(0);
            if super::cosign_restage::draft_is_stale(cur, update_clone.block_height, false) {
                last_error = Some(Error::Protocol(format!(
                    "seq {} drafted at block_height {} is more than {} blocks behind our tip {}; \
                     not resending it (re-stage it through commit_operation)",
                    update_clone.sequence_number,
                    update_clone.block_height,
                    super::cosign_restage::RESTAMP_LAG,
                    cur
                )));
                break;
            }
            match self.request_cosign_typed(ledger_id, &update_clone).await.map_err(|e| {
                if matches!(e, super::cosign_restage::CosignFailure::StaleRefused(_)) {
                    (true, Error::Protocol(e.to_string()))
                } else {
                    (false, Error::Protocol(e.to_string()))
                }
            }) {
                Ok(entries) => {
                    let label = format!("success_attempt_{}", attempt);
                    metrics::record_cosign_attempt(&label, attempt_start.elapsed());
                    let ledgers = self.handler.ledgers.lock().unwrap();
                    let ledger_arc = ledgers
                        .get(ledger_id)
                        .ok_or_else(|| Error::Protocol("Ledger not found".to_string()))?;
                    let mut ledger = ledger_arc.write().unwrap();

                    // Apply majority cosignatures, recompute content_hash
                    ledger.apply_cosignatures(entries);

                    tracing::debug!(
                        "Applied {} cosigs (new chain_hash: {}...)",
                        ledger
                            .history
                            .last()
                            .map(|u| u.cosignatures.len())
                            .unwrap_or(0),
                        &hex::encode(&ledger.state.chain_tip_hash[..4])
                    );
                    last_error = None;
                    break;
                }
                Err((stale, e)) => {
                    let label = format!("timeout_attempt_{}", attempt);
                    metrics::record_cosign_attempt(&label, attempt_start.elapsed());
                    tracing::warn!("Co-sign attempt {}/{} failed: {}", attempt, max_attempts, e);
                    last_error = Some(e);
                    if stale {
                        // Refused for its height: the identical bytes would be refused again.
                        break;
                    }
                    if attempt < max_attempts {
                        // Brief delay before retry — keep short since success latency
                        // is 5-9ms; if the update hasn't arrived by now, a longer wait
                        // just blocks the run loop (which prevents processing OTHER
                        // operators' cosign requests, causing cascading timeouts).
                        tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;
                    }
                }
            }
        }

        metrics::record_cosign_duration(cosign_start.elapsed());

        if let Some(e) = last_error {
            if quorum_active {
                // After rotation, co-signatures are required - fail instead of falling back
                metrics::record_sign_and_broadcast("timeout", sab_start.elapsed());
                return Err(Error::Protocol(format!(
                    "Co-signature required after reserves rotation, but all {} attempts failed: {}",
                    max_attempts, e
                )));
            }
            // Before rotation, allow fallback to operator-only
            tracing::warn!(
                "Co-sign multicast failed after {} attempts, using operator-only signature",
                max_attempts
            );
        }

        // Sign as operator
        let t_sign_op = std::time::Instant::now();
        self.sign_last_update(ledger_id)?;
        let sign_op_elapsed = t_sign_op.elapsed();

        // Validate chain consistency before persisting
        let t_validate = std::time::Instant::now();
        self.validate_chain_before_persist(ledger_id)?;
        let validate_elapsed = t_validate.elapsed();

        // Persist, then broadcast (write-ahead): a failed persist is an error and the update is
        // never published.
        let t_persist2 = std::time::Instant::now();
        let result = self
            .persist_then_broadcast_last(ledger_id, super::write_ahead::fsync_operator_updates())
            .await;
        let persist2_elapsed = t_persist2.elapsed();
        let t_broadcast = std::time::Instant::now();
        let broadcast_elapsed = t_broadcast.elapsed();

        tracing::debug!("[PROFILE] sign_and_broadcast inner: cosign_wait=included_above, sign_op={:?}, validate={:?}, persist={:?}, broadcast={:?}",
            sign_op_elapsed, validate_elapsed, persist2_elapsed, broadcast_elapsed);

        metrics::record_sign_and_broadcast("success", sab_start.elapsed());
        result
    }

    /// Add a quorum member with co-signing and broadcast.
    ///
    /// This is the async version that handles the full co-signing flow:
    /// 1. Appends the QuorumAddMember operation (unsigned)
    /// 2. Requests co-signature from existing quorum member (if any)
    /// 3. Signs as operator
    /// 4. Broadcasts to Nostr
    ///
    /// If there are no existing quorum members, falls back to operator-only signature.
    pub async fn add_quorum_member(
        &self,
        ledger_id: &str,
        quorum_member: PublicKey,
        member_ledger_id: &str,
        signature: [u8; 64],
        min_fee_bps: Option<u16>,
        min_fee_fixed: Option<u64>,
        max_fee_period: Option<u32>,
        membership_until: Option<u32>,
        member_response: Option<Vec<u8>>,
        member_signature: Option<[u8; 64]>,
        (dormancy_blocks, dormancy_notice_blocks): (Option<u32>, Option<u32>),
    ) -> Result<String, Error> {
        // Pre-validate. QuorumAddMember is a *stage* — it appends to (or
        // updates an entry in) `next_quorum_members`, never touches the
        // active set. Re-adding an active member is therefore legitimate:
        // it's how `auto_quorum_refresh` extends an existing member's
        // `membership_until` for the next `QuorumBegin`.
        {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let ledger_arc = ledgers
                .get(ledger_id)
                .ok_or_else(|| Error::Protocol("Ledger not found".to_string()))?;
            let ledger = ledger_arc.read().unwrap();

            // Bound the projected staged set. If this op would introduce a
            // new pubkey, ensure next_quorum_members + 1 stays within the
            // cap; re-stages of an existing pubkey are size-neutral.
            let is_restage = ledger
                .state
                .next_quorum_members
                .iter()
                .any(|m| m.pubkey == quorum_member);
            if !is_restage && ledger.state.next_quorum_members.len() >= MAX_QUORUM_MEMBERS {
                return Err(Error::Protocol(format!(
                    "Maximum quorum size reached ({} members)",
                    MAX_QUORUM_MEMBERS
                )));
            }
        }

        let operation = deposits_core::messages::LedgerOperation::QuorumAddMember {
            min_collateral_bps: None,
            dormancy_blocks,
            dormancy_notice_blocks,
            quorum_member,
            quorum_member_signature: signature,
            member_ledger_id: member_ledger_id.to_string(),
            min_fee_bps,
            min_fee_fixed,
            max_fee_period,
            membership_until,
            dispute_response_blocks: None,
            dispute_arm_blocks: None,
            service_response_blocks: None,
            max_transfer_timeout_blocks: None,
            max_descriptor_bytes: None,
            compensation_bps: None,
            compensation_deposit_id: None,
            compensation_frequency_blocks: None,
            member_response,
            member_signature,
        };

        self.commit_operation(ledger_id, operation).await
    }

    /// Record a quorum join with co-signing and broadcast.
    ///
    /// This is the async version that handles the full co-signing flow.
    pub async fn record_quorum_join(
        &self,
        our_ledger_id: &str,
        target_operator: PublicKey,
        target_ledger_id: &str,
        membership_expires: u32,
    ) -> Result<String, Error> {
        {
            let ledgers = self.handler.ledgers.lock().unwrap();
            if !ledgers.contains_key(our_ledger_id) {
                return Err(Error::Protocol(format!(
                    "Ledger not found: {}",
                    our_ledger_id
                )));
            }
        }

        let operation = deposits_core::messages::LedgerOperation::QuorumJoin {
            operator_id: target_operator,
            ledger_id: target_ledger_id.to_string(),
            membership_expires,
        };

        let result = self.commit_operation(our_ledger_id, operation).await;

        // Subscribe to the target ledger's requests so we can receive co-sign requests
        // This is important for quorum members to respond to update co-signing
        if let Err(e) = self.subscribe_to_ledger(target_ledger_id).await {
            tracing::warn!(
                "Failed to subscribe to target ledger {}: {}",
                &target_ledger_id[..16.min(target_ledger_id.len())],
                e
            );
        }

        result
    }

    /// Open a deposit with co-signing and broadcast.
    ///
    /// Takes a descriptor string (e.g., "pk(02abc...)" for single-key deposits).
    pub async fn open_deposit(
        &self,
        ledger_id: &str,
        descriptor: &str,
        fees: Option<FeeStructure>,
        transfer_fees: Option<deposits_core::TransferFeeSchedule>,
        receive_requires_sig: bool,
    ) -> Result<Deposit, Error> {
        let deposit_id = compute_deposit_id(descriptor);

        // Pre-validate: check deposit doesn't already exist
        {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let arc = ledgers
                .get(ledger_id)
                .ok_or_else(|| Error::Protocol(format!("Ledger not found: {}", ledger_id)))?;
            let ledger = arc.read().unwrap();
            if ledger.state.deposits.contains_key(&deposit_id) {
                return Err(Error::Protocol(format!(
                    "Deposit already exists for descriptor {}",
                    descriptor
                )));
            }
        }

        let operation = LedgerOperation::DepositOpen {
            deposit_id,
            descriptor: descriptor.to_string(),
            fees: fees.clone(),
            transfer_fees: transfer_fees.clone(),
            payment_hash: None,
            invoice: None,
            cosigner_guarantee_signature: None,
            receive_requires_sig,
            fee_change_after_blocks: None,
            fee_change_notice_blocks: None,
            fee_change_limit_bps: None,
            commitment: None,
        };

        self.commit_operation(ledger_id, operation).await?;

        // Read the deposit from the now-committed state
        let deposit = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let arc = ledgers.get(ledger_id).unwrap();
            let ledger = arc.read().unwrap();
            ledger
                .state
                .deposits
                .get(&deposit_id)
                .cloned()
                .ok_or_else(|| Error::Protocol("Deposit not found after commit".to_string()))?
        };

        tracing::info!(
            "Opened deposit {} in ledger {}",
            hex::encode(deposit_id),
            ledger_id
        );
        Ok(deposit)
    }

    /// Credit a deposit with on-chain funds, with co-signing and broadcast.
    pub async fn credit_deposit_onchain(
        &self,
        ledger_id: &str,
        descriptor: &str,
        amount_msats: u64,
        txid: [u8; 32],
        vout: u32,
        funding_address: String,
    ) -> Result<u64, Error> {
        let deposit_id = compute_deposit_id(descriptor);

        // Pre-validate
        {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let ledger_arc = ledgers
                .get(ledger_id)
                .ok_or_else(|| Error::Protocol(format!("Ledger not found: {}", ledger_id)))?;
            let ledger = ledger_arc.read().unwrap();

            if !ledger.state.deposits.contains_key(&deposit_id) {
                return Err(Error::Protocol(format!(
                    "Deposit not found for descriptor {}",
                    descriptor
                )));
            }
        }

        let operation = LedgerOperation::OnchainCredit {
            txid,
            vout,
            deposit_id,
            amount: amount_msats,
            funding_address,
            commitment: None,
        };

        self.commit_operation(ledger_id, operation).await?;

        let new_balance = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let arc = ledgers.get(ledger_id).unwrap();
            let ledger = arc.read().unwrap();
            ledger
                .state
                .deposits
                .get(&deposit_id)
                .map(|d| d.balance)
                .unwrap_or(0)
        };

        tracing::info!(
            "Credited deposit {} with {} msats (on-chain), new balance: {} msats",
            hex::encode(deposit_id),
            amount_msats,
            new_balance
        );
        Ok(new_balance)
    }

    /// Credit a deposit with Lightning invoice payment, with co-signing and broadcast.
    pub async fn credit_deposit(
        &self,
        ledger_id: &str,
        deposit_id: DepositId,
        amount_msats: u64,
        payment_hash: [u8; 32],
        invoice_id: String,
    ) -> Result<u64, Error> {
        let sequence_number = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let arc = ledgers
                .get(ledger_id)
                .ok_or_else(|| Error::Protocol(format!("Ledger not found: {}", ledger_id)))?;
            let ledger = arc.read().unwrap();
            if !ledger.state.deposits.contains_key(&deposit_id) {
                return Err(Error::Protocol(format!(
                    "Deposit not found for id {}",
                    hex::encode(deposit_id)
                )));
            }
            ledger.sequence() + 1
        };

        let operation = LedgerOperation::InvoiceCredit {
            payment_hash,
            deposit_id,
            amount: amount_msats,
            invoice_id,
            sequence_number,
            // Deterrence-only until the wallet-cosign flow lands (#177).
            wallet_authorization: None,
            commitment: None,
        };

        self.commit_operation(ledger_id, operation).await?;

        let new_balance = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let arc = ledgers.get(ledger_id).unwrap();
            let ledger = arc.read().unwrap();
            ledger
                .state
                .deposits
                .get(&deposit_id)
                .map(|d| d.balance)
                .unwrap_or(0)
        };

        tracing::info!(
            "Credited deposit {} with {} msats (invoice), new balance: {} msats",
            hex::encode(deposit_id),
            amount_msats,
            new_balance
        );
        Ok(new_balance)
    }

    /// Lock funds for an outgoing Lightning invoice payment, with co-signing and broadcast.
    ///
    /// `op_nonce` / `op_expiry` are the dep-17 replay-protection fields the caller
    /// has already signed over via `sign_op`. Callers must produce the witness over
    /// the operation preimage that includes the same nonce/expiry.
    pub async fn lock_invoice_payment(
        &self,
        ledger_id: &str,
        deposit_id: DepositId,
        amount_msats: u64,
        payment_id: [u8; 32],
        op_nonce: u64,
        op_expiry: u32,
        witness: DescriptorWitness,
    ) -> Result<u64, Error> {
        let sequence_number = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let ledger_arc = ledgers
                .get(ledger_id)
                .ok_or_else(|| Error::Protocol(format!("Ledger not found: {}", ledger_id)))?;
            let ledger = ledger_arc.read().unwrap();

            let deposit = ledger.state.deposits.get(&deposit_id).ok_or_else(|| {
                Error::Protocol(format!(
                    "Deposit not found for id {}",
                    hex::encode(deposit_id)
                ))
            })?;

            if deposit.available_balance() < amount_msats {
                return Err(Error::Protocol(format!(
                    "Insufficient available balance: {} msats available, {} msats needed",
                    deposit.available_balance(),
                    amount_msats
                )));
            }

            ledger.sequence() + 1
        };

        let operation = LedgerOperation::InvoiceLock {
            deposit_id,
            amount: amount_msats,
            payment_id,
            sequence_number,
            nonce: op_nonce,
            expiry: op_expiry,
            timeout_height: None,
            // Legacy helper (not the depositor pay path); amount-only lock.
            fee: None,
            witness,
            commitment: None,
        };

        self.commit_operation(ledger_id, operation).await?;

        let new_locked = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let arc = ledgers.get(ledger_id).unwrap();
            let ledger = arc.read().unwrap();
            ledger
                .state
                .deposits
                .get(&deposit_id)
                .map(|d| d.locked_balance)
                .unwrap_or(0)
        };

        tracing::info!(
            "Locked {} msats for invoice payment {} on deposit {}",
            amount_msats,
            hex::encode(&payment_id[..8]),
            hex::encode(deposit_id)
        );
        Ok(new_locked)
    }

    /// Fail an outgoing Lightning invoice payment, with co-signing and broadcast.
    pub async fn fail_invoice_payment(
        &self,
        ledger_id: &str,
        deposit_id: DepositId,
        amount_msats: u64,
        payment_id: [u8; 32],
    ) -> Result<u64, Error> {
        // Pre-validate and read sequence number
        let sequence_number = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let ledger_arc = ledgers
                .get(ledger_id)
                .ok_or_else(|| Error::Protocol(format!("Ledger not found: {}", ledger_id)))?;
            let ledger = ledger_arc.read().unwrap();

            let deposit = ledger.state.deposits.get(&deposit_id).ok_or_else(|| {
                Error::Protocol(format!(
                    "Deposit not found for id {}",
                    hex::encode(deposit_id)
                ))
            })?;

            if deposit.locked_balance < amount_msats {
                return Err(Error::Protocol(format!(
                    "Insufficient locked balance: {} msats locked, {} msats to fail",
                    deposit.locked_balance, amount_msats
                )));
            }

            ledger.sequence() + 1
        };

        let operation = LedgerOperation::InvoiceFail {
            deposit_id,
            payment_id,
            sequence_number,
            commitment: None,
        };

        self.commit_operation(ledger_id, operation).await?;

        let new_balance = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let arc = ledgers.get(ledger_id).unwrap();
            let ledger = arc.read().unwrap();
            ledger
                .state
                .deposits
                .get(&deposit_id)
                .map(|d| d.balance)
                .unwrap_or(0)
        };

        tracing::info!(
            "Failed invoice payment {} for {} msats on deposit {}, new balance: {} msats",
            hex::encode(&payment_id[..8]),
            amount_msats,
            hex::encode(deposit_id),
            new_balance
        );
        Ok(new_balance)
    }

    /// Fulfill an outgoing Lightning invoice payment, with co-signing and broadcast.
    pub async fn fulfill_invoice_payment(
        &self,
        ledger_id: &str,
        deposit_id: DepositId,
        amount_msats: u64,
        payment_id: [u8; 32],
        preimage: [u8; 32],
        witness: DescriptorWitness,
    ) -> Result<u64, Error> {
        // Pre-validate and read sequence number
        let sequence_number = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let ledger_arc = ledgers
                .get(ledger_id)
                .ok_or_else(|| Error::Protocol(format!("Ledger not found: {}", ledger_id)))?;
            let ledger = ledger_arc.read().unwrap();

            let deposit = ledger.state.deposits.get(&deposit_id).ok_or_else(|| {
                Error::Protocol(format!(
                    "Deposit not found for id {}",
                    hex::encode(deposit_id)
                ))
            })?;

            if deposit.locked_balance < amount_msats {
                return Err(Error::Protocol(format!(
                    "Insufficient locked balance: {} msats locked, {} msats to fulfill",
                    deposit.locked_balance, amount_msats
                )));
            }

            ledger.sequence() + 1
        };

        let operation = LedgerOperation::InvoiceFulfill {
            deposit_id,
            amount: amount_msats,
            payment_id,
            preimage,
            sequence_number,
            witness,
            commitment: None,
        };

        self.commit_operation(ledger_id, operation).await?;

        let new_balance = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let arc = ledgers.get(ledger_id).unwrap();
            let ledger = arc.read().unwrap();
            ledger
                .state
                .deposits
                .get(&deposit_id)
                .map(|d| d.balance)
                .unwrap_or(0)
        };

        tracing::info!(
            "Fulfilled invoice payment {} for {} msats on deposit {}, new balance: {} msats",
            hex::encode(&payment_id[..8]),
            amount_msats,
            hex::encode(deposit_id),
            new_balance
        );
        Ok(new_balance)
    }

    /// Lock a withdrawal with co-signing and broadcast.
    pub async fn lock_withdrawal(
        &self,
        ledger_id: &str,
        deposit_id: DepositId,
        destination_address: String,
        amount_sats: u64,
        fee_sats: u64,
        withdrawal_id: [u8; 32],
        op_nonce: u64,
        op_expiry: u32,
        depositor_witness: DescriptorWitness,
        memo: Option<String>,
    ) -> Result<WithdrawalLockResult, Error> {
        let current_block = self.wallet.get_block_height()?;

        // Phase 5d: withdrawal_id and op_nonce / op_expiry come from the wallet's
        // signed request. The dep-17 operation preimage binds all three, so the
        // operator uses what the wallet picked rather than deriving its own.

        // The pre-Phase-5d `nonce` field on OnChainWithdrawal carried the wallet's
        // 32-byte random nonce; under the new flow the wallet picks withdrawal_id
        // directly, so we record the withdrawal_id there too for now (the field is
        // not authoritative — withdrawal_id is the canonical identifier).
        let witness_for_lock = depositor_witness.clone();
        let withdrawal = OnChainWithdrawal {
            withdrawal_id,
            nonce: withdrawal_id,
            deposit_id,
            destination_address: destination_address.clone(),
            amount_sats,
            fee_sats,
            requested_at_block: current_block,
            memo,
            depositor_witness,
        };

        // Pre-validate balance.
        let previous_balance = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let ledger_arc = ledgers
                .get(ledger_id)
                .ok_or_else(|| Error::Protocol(format!("Ledger not found: {}", ledger_id)))?;
            let ledger = ledger_arc.read().unwrap();

            let deposit = ledger.state.deposits.get(&deposit_id).ok_or_else(|| {
                Error::Protocol(format!(
                    "Deposit not found for id {}",
                    hex::encode(deposit_id)
                ))
            })?;

            let total_debit_msats = (amount_sats + fee_sats) * 1000;
            if deposit.balance < total_debit_msats {
                return Err(Error::Protocol(format!(
                    "Insufficient balance: {} msats available, {} msats needed",
                    deposit.balance, total_debit_msats
                )));
            }

            deposit.balance
        };

        let operation = LedgerOperation::OnchainLock {
            deposit_id,
            amount: amount_sats * 1000, // Convert to msats
            fee_sats,
            destination_address: destination_address.clone(),
            withdrawal_id,
            nonce: op_nonce,
            expiry: op_expiry,
            witness: witness_for_lock,
            commitment: None,
        };

        self.commit_operation(ledger_id, operation).await?;

        let new_balance = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let arc = ledgers.get(ledger_id).unwrap();
            let ledger = arc.read().unwrap();
            ledger
                .state
                .deposits
                .get(&deposit_id)
                .map(|d| d.balance)
                .unwrap_or(0)
        };

        // Store the withdrawal as locked
        let status = OnChainWithdrawalStatus::Locked {
            locked_at_block: current_block,
        };

        {
            let mut withdrawals = self.withdrawals.lock().unwrap();
            withdrawals.insert(withdrawal_id, (withdrawal.clone(), status));
        }

        self.save_withdrawals()?;

        let total_debit_msats = withdrawal.total_debit() * 1000;

        tracing::info!(
            "Locked withdrawal {} for {} sats + {} fee to {}, balance {} -> {} msats",
            hex::encode(&withdrawal_id[..8]),
            amount_sats,
            fee_sats,
            withdrawal.destination_address,
            previous_balance,
            new_balance
        );

        Ok(WithdrawalLockResult {
            withdrawal: withdrawal.clone(),
            previous_balance_msats: previous_balance,
            new_balance_msats: new_balance,
            locked_amount_msats: total_debit_msats,
        })
    }

    /// Complete a withdrawal with co-signing and broadcast.
    pub async fn complete_withdrawal(
        &self,
        ledger_id: &str,
        withdrawal_id: &[u8; 32],
    ) -> Result<WithdrawalCompleteResult, Error> {
        let current_block = self.wallet.get_block_height()?;

        // Get the withdrawal
        let withdrawal = {
            let withdrawals = self.withdrawals.lock().unwrap();
            match withdrawals.get(withdrawal_id) {
                Some((w, OnChainWithdrawalStatus::Locked { .. })) => w.clone(),
                Some((_, status)) => {
                    return Err(Error::Protocol(format!(
                        "Withdrawal not in Locked state: {:?}",
                        status
                    )));
                }
                None => return Err(Error::OfferNotFound),
            }
        };

        // Build and broadcast the transaction
        let txid = self
            .wallet
            .send_withdrawal(&*self.handler.signer, &withdrawal)?;

        // Convert txid string to bytes for the ledger operation
        let txid_bytes: [u8; 32] = hex::decode(&txid)
            .ok()
            .and_then(|v| {
                let mut arr = [0u8; 32];
                if v.len() == 32 {
                    arr.copy_from_slice(&v);
                    Some(arr)
                } else {
                    None
                }
            })
            .unwrap_or([0u8; 32]);

        let operation = LedgerOperation::OnchainFulfill {
            deposit_id: withdrawal.deposit_id,
            withdrawal_id: *withdrawal_id,
            amount: withdrawal.amount_sats * 1000,
            txid: txid_bytes,
            destination_address: withdrawal.destination_address.clone(),
            commitment: None,
        };

        self.commit_operation(ledger_id, operation).await?;

        let final_balance = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let arc = ledgers.get(ledger_id).unwrap();
            let ledger = arc.read().unwrap();
            ledger
                .state
                .deposits
                .get(&withdrawal.deposit_id)
                .map(|d| d.balance)
                .unwrap_or(0)
        };

        // Update status
        let new_status = OnChainWithdrawalStatus::Broadcast {
            txid: txid.clone(),
            broadcast_at_block: current_block,
        };

        {
            let mut withdrawals = self.withdrawals.lock().unwrap();
            if let Some((_, status)) = withdrawals.get_mut(withdrawal_id) {
                *status = new_status;
            }
        }

        self.save_withdrawals()?;

        tracing::info!(
            "Completed withdrawal {}: txid={}, final balance={} msats",
            hex::encode(&withdrawal_id[..8]),
            txid,
            final_balance
        );

        Ok(WithdrawalCompleteResult {
            withdrawal_id: *withdrawal_id,
            txid,
            amount_sats: withdrawal.amount_sats,
            fee_sats: withdrawal.fee_sats,
            final_balance_msats: final_balance,
        })
    }
}

#[cfg(test)]
mod obligation_tests {
    use super::ledger_obligation_msats;
    use deposits_core::types::Deposit;
    use deposits_core::LedgerState;

    fn pk() -> bitcoin::secp256k1::PublicKey {
        use std::str::FromStr;
        bitcoin::secp256k1::PublicKey::from_str(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap()
    }

    fn state_with(deposits: &[(u64, u64)]) -> LedgerState {
        let mut state = LedgerState::new(pk(), "bcrt1qtest".into(), 0);
        for (i, (balance, locked)) in deposits.iter().enumerate() {
            let mut d = Deposit::new(format!("pk(deposit-{i})"), None);
            d.balance = *balance;
            d.locked_balance = *locked;
            state.deposits.insert(d.deposit_id, d);
        }
        state.rebuild_balance_cache();
        state
    }

    /// Regression: the reserves/collateral gate must count `balance` only.
    /// Locking is an in-flight earmark (a subset of balance), so heavily-locked
    /// deposits must NOT read as extra obligation — that double-count once
    /// wedged make_invoice when stuck InvoiceLocks held ~half of each balance.
    #[test]
    fn locked_balance_does_not_inflate_obligation() {
        // 8,075 sat of balance, almost all of it locked in-flight.
        let state = state_with(&[(7_417_000, 7_351_000), (658_000, 654_000)]);
        let obligation = ledger_obligation_msats(&state);
        assert_eq!(obligation, 7_417_000 + 658_000, "obligation = Σ balance");

        // The buggy formula (balance + locked) would have read far higher and
        // tripped a 15,600,000-msat reserves cap that the truth clears easily.
        let buggy: u64 = state
            .deposits
            .values()
            .map(|d| d.balance + d.locked_balance)
            .sum();
        let reserves_cap = 15_600_000u64;
        assert!(obligation <= reserves_cap, "true obligation fits reserves");
        assert!(
            buggy > reserves_cap,
            "buggy formula falsely exceeds reserves"
        );
    }

    #[test]
    fn obligation_matches_cached_total_deposit_balance() {
        let state = state_with(&[(1_000_000, 250_000), (3_000_000, 0)]);
        assert_eq!(
            ledger_obligation_msats(&state),
            state.total_deposit_balance(),
            "helper must agree with the cached Σ balance"
        );
    }
}
