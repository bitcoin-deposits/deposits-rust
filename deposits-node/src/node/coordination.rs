use super::*;

/// Terms the operator proposes to a candidate member as part of `quorum_add`.
/// The member echoes any accepted terms back inside its signed
/// `QuorumMemberResponse` blob (see `process_consent_request`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct ConsentProposedTerms<'a> {
    pub chosen_ruleset: &'a str,
    pub min_fee_bps: Option<u16>,
    pub min_fee_fixed: Option<u64>,
    pub max_fee_period: Option<u32>,
    pub membership_until: Option<u32>,
}

impl Node {
    /// Find the ledger_id for a specific deposit offer
    pub(crate) fn find_ledger_for_offer(&self, offer_id: &[u8; 32]) -> Option<String> {
        // Get the offer to find its ledger_id
        let (offer, _) = self.get_deposit_offer(offer_id)?;

        // The offer already contains the ledger_id, just verify it exists
        let ledgers = self.handler.ledgers.lock().unwrap();
        if ledgers.contains_key(&offer.ledger_id) {
            return Some(offer.ledger_id.clone());
        }
        None
    }

    /// Handle co-sign responses only (sync, to avoid recursion in request_cosign polling)
    ///
    /// This is a simplified version of handle_ledger_response that only processes
    /// co-sign responses. Used inside request_cosign to avoid the recursive call:
    /// request_cosign -> handle_ledger_response -> sign_and_broadcast -> request_cosign
    pub(crate) fn handle_cosign_response_only(&self, response: crate::nostr::LedgerResponse) {
        use std::str::FromStr;
        // For error responses, don't remove the pending request - keep waiting for success.
        // This is important because co-sign requests are multicast and non-quorum-members
        // will respond with errors before the actual quorum member responds.
        if !response.success {
            self.note_cosign_refusal(&response);
            return;
        }

        // Accumulate in collector (don't remove — more responses may come)
        let collector = self.cosign_collector_for(&response.request_id);

        if let Some(collector) = collector {
            // This is a successful co-sign response

            if let Some(result) = &response.result {
                let result_obj = if result.is_object() {
                    result.clone()
                } else if let Some(s) = result.as_str() {
                    serde_json::from_str(s).unwrap_or_default()
                } else {
                    tracing::warn!("Co-sign response result is not an object or string");
                    return;
                };

                let sig_hex = result_obj
                    .get("cosign_signature_hex")
                    .and_then(|v| v.as_str());
                let hash_hex = result_obj
                    .get("member_ledger_hash_hex")
                    .and_then(|v| v.as_str());
                let cosigner_str = result_obj.get("cosigner_pubkey").and_then(|v| v.as_str());

                if let (Some(sig_hex), Some(hash_hex)) = (sig_hex, hash_hex) {
                    if let (Ok(sig_vec), Ok(hash_vec)) =
                        (hex::decode(sig_hex), hex::decode(hash_hex))
                    {
                        if sig_vec.len() == 64 && hash_vec.len() == 32 {
                            let mut sig = [0u8; 64];
                            sig.copy_from_slice(&sig_vec);
                            let mut hash = [0u8; 32];
                            hash.copy_from_slice(&hash_vec);

                            let cosigner_pubkey = cosigner_str
                                .and_then(|s| PublicKey::from_str(s).ok())
                                .unwrap_or(self.node_id); // fallback for old responders

                            let cosign_result = CoSignResult {
                                cosign_signature: sig,
                                cosigner_pubkey,
                                member_ledger_hash: hash,
                                t1_recv_us: result_obj.get("t1_recv_us").and_then(|v| v.as_u64()),
                                t2_send_us: result_obj.get("t2_send_us").and_then(|v| v.as_u64()),
                            };
                            collector.add(cosign_result);
                        } else {
                            tracing::warn!("Co-sign response has wrong signature/hash lengths");
                        }
                    } else {
                        tracing::warn!("Co-sign response has invalid hex encoding");
                    }
                } else {
                    tracing::warn!(
                        "Co-sign response missing cosign_signature_hex or member_ledger_hash_hex"
                    );
                }
            } else {
                tracing::warn!("Co-sign response has no result");
            }
            // Failed to parse — collector stays, awaiting other responses
        }
        // Non-cosign responses are not handled here - they'll be processed later by handle_ledger_response
    }

    /// A refused cosign request: log WHO refused and WHY (a stale-height refusal used to sit at
    /// debug level, so an operator whose draft every member refused saw only "Cosign timeout"),
    /// and count a stale-height refusal on the round.
    fn note_cosign_refusal(&self, response: &crate::nostr::LedgerResponse) {
        let Some(collector) = self.cosign_collector_for(&response.request_id) else {
            return;
        };
        let reason = response.error.as_deref().unwrap_or("unknown error");
        let who = response
            .responder_pubkey
            .map(|p| p.to_hex()[..16].to_string())
            .unwrap_or_else(|| "?".to_string());
        let draft = collector.draft_height();
        if super::cosign_restage::is_stale_refusal(reason) {
            let ours = self.wallet.get_block_height().unwrap_or(0);
            tracing::warn!(
                "Cosign refused by {} for request {} (draft block_height {:?}, our tip {}): {}",
                who,
                &response.request_id[..16.min(response.request_id.len())],
                draft,
                ours,
                reason
            );
            collector.note_stale_refusal(reason, ours);
            // Our tip is the periodic pass's, up to a minute old, and the draft is dated by it: a
            // cosigner that says the chain is past the draft is most likely right. So the tip is
            // read, off the run loop and once a round; the round waited out its 30 s otherwise,
            // and the client's request with it (blocks every 4 s, 2027-01-01).
            if draft.is_some_and(|d| ours <= d)
                && !collector
                    .tip_read
                    .swap(true, std::sync::atomic::Ordering::AcqRel)
            {
                let (wallet, collector) = (self.wallet.clone(), collector.clone());
                tokio::task::spawn_blocking(move || match wallet.sync_block_height() {
                    Ok(()) => {
                        collector.wake_if_passed(wallet.get_block_height().unwrap_or(0));
                    }
                    Err(e) => tracing::warn!("Our tip, which a cosigner says is old, was not read: {e}"),
                });
            }
        } else {
            tracing::info!(
                "Cosign refused by {} for request {} (draft block_height {:?}): {}",
                who,
                &response.request_id[..16.min(response.request_id.len())],
                draft,
                reason
            );
        }
    }

    /// A member that refuses a cosign as BEHIND ("expected seq N" from cl, "Stale: have seq N"
    /// from us) while we hold N has missed our updates N..: a publish is fire-and-forget, so a
    /// lost one is never sent again and every later draft is refused the same way (signet ledger
    /// F froze at committed seq 722066, 2026-12-12). Republish them, at most
    /// [`REPUBLISH_FOR_REFUSAL_MAX`] from N, at most once a minute per (ledger, N). Mirrors
    /// cl-deposits' REPUBLISH-MISSED.
    async fn republish_for_behind_member(&self, response: &crate::nostr::LedgerResponse) {
        let Some(n) = response
            .error
            .as_deref()
            .and_then(missing_seq_from_refusal)
        else {
            return;
        };
        let Some(ledger_id) = self
            .cosign_collector_for(&response.request_id)
            .and_then(|c| c.cosign_data.as_ref().and_then(|d| d.get(8..40).map(hex::encode)))
        else {
            return;
        };
        {
            let mut seen = self.handler.republished_for_refusal.lock().unwrap();
            let key = (ledger_id.clone(), n);
            if seen
                .get(&key)
                .is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(60))
            {
                return;
            }
            seen.retain(|_, t| t.elapsed() < std::time::Duration::from_secs(3600));
            seen.insert(key, std::time::Instant::now());
        }
        let updates: Vec<deposits_core::types::SignedLedgerUpdate> = {
            let history = {
                let ledgers = self.handler.ledgers.lock().unwrap();
                let Some(arc) = ledgers.get(&ledger_id) else {
                    return;
                };
                let l = arc.read().unwrap();
                if !self.is_me(&l.operator_key()) {
                    return;
                }
                l.history.clone()
            };
            let history = if history.first().is_some_and(|u| u.sequence_number > n) {
                self.handler.complete_history(&ledger_id, history)
            } else {
                history
            };
            history
                .into_iter()
                .filter(|u| u.sequence_number >= n && u.sequence_number < n + REPUBLISH_FOR_REFUSAL_MAX)
                .filter(|u| u.verify_authentic().is_ok())
                .collect()
        };
        if updates.is_empty() {
            return;
        }
        // On the run loop, under handle_ledger_response's 5 s budget: what does not go out in 3 s
        // goes out on the member's next refusal (it names the new first missing sequence).
        let mut sent = 0usize;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            for u in &updates {
                if self.nostr.broadcast_ledger_update_at(u, None).await.is_ok() {
                    sent += 1;
                }
            }
        })
        .await;
        tracing::info!(
            "republished {} update(s) of {}... from seq {}: a member expected seq {}",
            sent,
            &ledger_id[..16.min(ledger_id.len())],
            n,
            n
        );
    }

    /// Handle a ledger response (for auto-recording attestations and co-sign responses)
    pub(crate) async fn handle_ledger_response(&self, response: crate::nostr::LedgerResponse) {
        // DEP-03 §Rotation ordering: an answer to a `rotation_sign` request we sent, kept for the
        // signing pass to verify however late it arrives (rung_signatures.rs).
        if response.success {
            if let Some(result) = response.result.as_ref() {
                let result = if let Some(s) = result.as_str() {
                    serde_json::from_str(s).unwrap_or(serde_json::Value::Null)
                } else {
                    result.clone()
                };
                let answered = {
                    let mut all = self.handler.rung_signatures.lock().unwrap();
                    all.iter_mut()
                        .find(|(_, a)| a.owns_request(&response.request_id))
                        .map(|(id, acc)| {
                            if acc.inbox.len() < 256 {
                                acc.inbox.push(result);
                            }
                            id.clone()
                        })
                };
                if let Some(id) = answered {
                    // It may be the last one needed: the next pass counts it, not the one after a
                    // backoff of up to an hour (signet H: all signed in 2 minutes, broadcast at 12).
                    self.handler.rotation_backoff.lock().unwrap().remove(&id);
                    return;
                }
            }
        }
        if !response.success
            && self
                .handler
                .rung_signatures
                .lock()
                .unwrap()
                .values()
                .any(|a| a.owns_request(&response.request_id))
        {
            tracing::debug!(
                "rotation_sign refused: {}",
                response.error.clone().unwrap_or_default()
            );
            return;
        }
        // First, check if this is a response to a pending co-sign request
        // For error responses, don't remove - keep waiting for success from actual quorum member
        let is_cosign_request = self.cosign_collector_for(&response.request_id).is_some();

        if is_cosign_request {
            if !response.success {
                // A refusal does not end the round (non-members answer with errors too, and
                // another member may still sign), but its reason is logged and a stale-height
                // refusal is counted, so the draft is re-staged instead of resent.
                self.note_cosign_refusal(&response);
                self.republish_for_behind_member(&response).await;
                return;
            }

            // Accumulate in collector (don't remove from map — more responses may come)
            let collector = self.cosign_collector_for(&response.request_id);

            if let Some(collector) = collector {
                // This is a successful co-sign response
                if let Some(result) = &response.result {
                    let result_obj = if result.is_object() {
                        result.clone()
                    } else if let Some(s) = result.as_str() {
                        serde_json::from_str(s).unwrap_or_default()
                    } else {
                        serde_json::Value::Null
                    };

                    // Extract cosign_signature_hex
                    let sig_hex = result_obj
                        .get("cosign_signature_hex")
                        .and_then(|v| v.as_str());
                    // Extract member_ledger_hash_hex
                    let hash_hex = result_obj
                        .get("member_ledger_hash_hex")
                        .and_then(|v| v.as_str());
                    // Extract cosigner_pubkey
                    let cosigner_str = result_obj.get("cosigner_pubkey").and_then(|v| v.as_str());

                    if let (Some(sig_hex), Some(hash_hex)) = (sig_hex, hash_hex) {
                        let sig_bytes = hex::decode(sig_hex);
                        let hash_bytes = hex::decode(hash_hex);

                        if let (Ok(sig_vec), Ok(hash_vec)) = (sig_bytes, hash_bytes) {
                            if sig_vec.len() == 64 && hash_vec.len() == 32 {
                                let mut sig = [0u8; 64];
                                sig.copy_from_slice(&sig_vec);
                                let mut hash = [0u8; 32];
                                hash.copy_from_slice(&hash_vec);

                                let cosigner_pubkey = cosigner_str
                                    .and_then(|s| {
                                        use std::str::FromStr;
                                        PublicKey::from_str(s).ok()
                                    })
                                    .unwrap_or(self.node_id); // fallback for old responders

                                let cosign_result = CoSignResult {
                                    cosign_signature: sig,
                                    cosigner_pubkey,
                                    member_ledger_hash: hash,
                                    t1_recv_us: None,
                                    t2_send_us: None,
                                };
                                collector.add(cosign_result);
                                tracing::debug!(
                                    "Co-sign response received: sig + member_hash {}...",
                                    &hash_hex[..8.min(hash_hex.len())]
                                );
                                return;
                            }
                        }
                    }
                    tracing::warn!("Co-sign response missing valid cosign_signature_hex or member_ledger_hash_hex");
                }
            }
            // tx is dropped here if we didn't send, receiver will get an error
            return;
        }

        // Check if this is a response to a pending consent request
        let is_consent_request = {
            let pending = self.pending_consent_requests.lock().unwrap();
            pending.contains_key(&response.request_id)
        };

        if is_consent_request {
            if !response.success {
                // A no counts when the member said it: then the asker need not wait it out.
                let no = {
                    let mut pending = self.pending_consent_requests.lock().unwrap();
                    match pending.get(&response.request_id) {
                        Some(w) if w.said(&response) => pending.remove(&response.request_id),
                        _ => None,
                    }
                };
                let error = response.error.clone().unwrap_or_default();
                match no {
                    Some(w) => {
                        let _ = w.tx.send(Err(error));
                    }
                    None => tracing::debug!(
                        "Ignoring error consent response for {}, not the member's word: {}",
                        &response.request_id[..16.min(response.request_id.len())],
                        error
                    ),
                }
                return;
            }

            if let Some(result) = &response.result {
                let result_obj = if result.is_object() {
                    result.clone()
                } else if let Some(s) = result.as_str() {
                    serde_json::from_str(s).unwrap_or_default()
                } else {
                    serde_json::Value::Null
                };

                let sig_hex = result_obj.get("consent_signature").and_then(|v| v.as_str());
                let expires = result_obj
                    .get("membership_expires")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u32;

                // Q1 fields: optional, present when member runs the new wire.
                use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
                let member_response = result_obj
                    .get("member_response")
                    .and_then(|v| v.as_str())
                    .and_then(|s| BASE64.decode(s).ok());
                let member_signature = result_obj
                    .get("member_signature")
                    .and_then(|v| v.as_str())
                    .and_then(|s| hex::decode(s).ok())
                    .filter(|v| v.len() == 64)
                    .map(|v| {
                        let mut a = [0u8; 64];
                        a.copy_from_slice(&v);
                        a
                    });

                if let Some(sig_hex) = sig_hex {
                    if let Ok(sig_vec) = hex::decode(sig_hex) {
                        if sig_vec.len() == 64 {
                            let mut sig = [0u8; 64];
                            sig.copy_from_slice(&sig_vec);
                            let member_ledger_id = member_response.as_deref().and_then(|b| {
                                use deposits_core::TlvDecode;
                                deposits_core::types::QuorumMemberResponse::tlv_decode(b)
                                    .ok()
                                    .map(|r| r.member_ledger_id)
                            });
                            let consent_result = ConsentResult {
                                member_ledger_id,
                                consent_signature: sig,
                                membership_expires: expires,
                                member_response,
                                member_signature,
                            };
                            // Only the member's own signature ends the wait: anyone can
                            // send a success that carries another.
                            // the consent names the operator as the request did: the key our
                            // ledger names us by (`key_on`)
                            let asked_on = {
                                let pending = self.pending_consent_requests.lock().unwrap();
                                pending.get(&response.request_id).map(|w| w.ledger_id.clone())
                            };
                            let as_operator = asked_on.map_or(self.node_id, |l| self.key_on(&l));
                            let wait = {
                                let mut pending = self.pending_consent_requests.lock().unwrap();
                                match pending.get(&response.request_id) {
                                    Some(w) if w.consented(&as_operator, &sig) => {
                                        pending.remove(&response.request_id)
                                    }
                                    _ => None,
                                }
                            };
                            let Some(wait) = wait else {
                                tracing::debug!(
                                    "Ignoring a consent response that the member did not sign"
                                );
                                return;
                            };
                            let _ = wait.tx.send(Ok(consent_result));
                            tracing::info!(
                                "Consent response received: signature ok, expires block {}",
                                expires
                            );
                            return;
                        }
                    }
                }
                tracing::warn!("Consent response missing valid consent_signature");
            }
        }
    }

    /// Request a co-signature from a quorum member for an update.
    ///
    /// This sends a cosign_update request via Nostr and waits for the response.
    /// The quorum member will validate the update and return their ECDSA signature
    /// over (cosign_data || member_ledger_hash).
    ///
    /// This is a multicast request - it goes to all quorum members subscribed to the
    /// ledger, and the first valid response is used. Each responder auto-detects which
    /// of their ledgers is bound to this one via QuorumJoin.
    ///
    /// # Arguments
    /// * `ledger_id` - The 64-char hex ledger_id hash of the ledger being updated
    /// * `update` - The SignedLedgerUpdate that needs co-signing
    ///
    /// # Returns
    /// A CoSignResult containing the co-signer's signature and the member's ledger hash
    #[tracing::instrument(name = "request_cosign", skip(self, update), fields(ledger = &ledger_id[..16.min(ledger_id.len())], seq = update.sequence_number))]
    #[tracing::instrument(
        name = "request_cosign",
        skip_all,
        fields(
            ledger = %ledger_id,
            seq = update.sequence_number,
            content_hash = %hex::encode(update.content_hash),
        )
    )]
    pub async fn request_cosign(
        &self,
        ledger_id: &str,
        update: &deposits_core::SignedLedgerUpdate,
    ) -> Result<Vec<deposits_core::CosignEntry>, Error> {
        self.request_cosign_typed(ledger_id, update)
            .await
            .map_err(|e| Error::Protocol(e.to_string()))
    }

    /// One cosign attempt for one draft: [`Self::request_cosign`], its failure kept typed so a
    /// round refused for its height ([`CosignFailure::StaleRefused`]) can be told from any other.
    pub(crate) async fn request_cosign_typed(
        &self,
        ledger_id: &str,
        update: &deposits_core::SignedLedgerUpdate,
    ) -> Result<Vec<deposits_core::CosignEntry>, super::cosign_restage::CosignFailure> {
        use super::cosign_restage::CosignFailure;
        use tokio::time::Duration;

        // Acquire semaphore to serialize cosign requests. Multiple concurrent
        // mini loops compete for shared channels and cause distributed deadlocks
        // when all operators are in batch-await simultaneously. Time spent
        // blocked here is back-pressure — split it out so a slow cosign can be
        // attributed to queueing vs. the actual round-trip.
        let queue_start = std::time::Instant::now();
        let _permit = self
            .cosign_semaphore
            .acquire()
            .await
            .map_err(|_| CosignFailure::Failed("Cosign semaphore closed".to_string()))?;
        let queued = queue_start.elapsed();
        metrics::record_cosign_phase("queue", queued);
        if queued.as_millis() > 50 {
            tracing::debug!(
                queued_ms = queued.as_millis() as u64,
                "cosign permit acquired after queue wait"
            );
        }

        // Compute cosign data
        let cosign_data = update.cosign_data();

        // Create request parameters - responders auto-detect their bound ledger
        let t0_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);
        let mut params = serde_json::json!({
            "sequence_number": update.sequence_number,
            "cosign_data_hex": hex::encode(&cosign_data),
            "content_hash_hex": hex::encode(update.content_hash),
            "message_type": update.message_type,
            "t0_us": t0_us,
        });

        // Piggyback previous updates so quorum members can apply them inline
        // before the freshness check — eliminates "stale by N" failures under
        // load where Nostr latency causes members to fall behind.  Each update
        // is ~200-500 bytes base64, so 100 × 400 ≈ 40 KB — well within the
        // relay's 131 KB max websocket payload.
        {
            use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
            use deposits_core::TlvEncode;

            const MAX_PIGGYBACK: usize = 20;

            let ledgers = self.handler.ledgers.lock().unwrap();
            if let Some(arc) = ledgers.get(ledger_id) {
                let ledger = arc.read().unwrap();
                let prev = cosign_piggyback(&ledger.history, update.sequence_number, MAX_PIGGYBACK);
                if !prev.is_empty() {
                    let prev_updates: Vec<String> =
                        prev.iter().map(|u| BASE64.encode(u.tlv_encode())).collect();
                    params["previous_updates"] = serde_json::json!(prev_updates);
                }
            }
        }

        // DEP-03 §"Rotation ordering": a rotating QuorumBegin carries the unsigned rungs it
        // names, which cosigners rebuild byte for byte in place of an on-chain outpoint.
        {
            use deposits_core::messages::LedgerOperation;
            use deposits_core::TlvDecode;
            if matches!(
                LedgerOperation::tlv_decode(&update.message),
                Ok(LedgerOperation::QuorumBegin { .. })
            ) {
                if let Some(plan) = self
                    .handler
                    .pending_rotation_plans
                    .lock()
                    .unwrap()
                    .get(ledger_id)
                {
                    if !plan.rungs.is_empty() {
                        params["rotation_rungs_tx"] = serde_json::json!(plan
                            .rungs
                            .iter()
                            .map(bitcoin::consensus::encode::serialize_hex)
                            .collect::<Vec<_>>());
                        // DEP-20 §4: with them, our witness for input 1 of every rung
                        if !plan.splice_witnesses.is_empty() {
                            params["splice_witnesses"] =
                                super::one_vault::splice_witnesses_param(&plan.splice_witnesses);
                        }
                    }
                }
                // a one-vault ledger's rotation (vault_rotation.rs)
                if let Some(rungs) =
                    super::vault_rotation::rungs_being_recorded(&self.data_dir, ledger_id)
                {
                    params["rotation_rungs_tx"] = serde_json::json!(rungs);
                    // DEP-20 §4: with them, our witness for input 1 of every rung
                    if let Some(w) = super::vault_rotation::splice_witnesses_being_recorded(
                        &self.data_dir,
                        ledger_id,
                    ) {
                        params["splice_witnesses"] = w;
                    }
                }
            }
        }

        // DEP-20 §8.3: a DormancyAccept's cosigners check the manifest it names.
        {
            use deposits_core::messages::LedgerOperation;
            use deposits_core::TlvDecode;
            if matches!(
                LedgerOperation::tlv_decode(&update.message),
                Ok(LedgerOperation::DormancyAccept { .. })
            ) {
                if let Some(m) = self
                    .handler
                    .pending_migration_manifests
                    .lock()
                    .unwrap()
                    .get(ledger_id)
                {
                    params["migration_manifest"] = serde_json::json!(hex::encode(m));
                }
            }
        }

        // Determine cosig threshold per DEP-05 §Lifecycle.
        //
        // Tier-0 active period resolves to strict majority of the
        // active quorum_members (or next_quorum_members for the *first*
        // QuorumBegin, where state is PreQuorum + no active list yet).
        // Past quorum_expiry the helper cascades through minority →
        // single-cosigner → operator-alone for establishment ops, and
        // refuses value-moving ops outright. We translate operator-alone
        // (Tier 3) into `threshold = 0` so the wait loop returns
        // immediately without soliciting any cosignatures.
        // DEP-23 §4: under one vault the requirement names its signers, and the recorder's own
        // signature counts when its key is a vault key (a drawn operator's first rotation,
        // §8.5, and the update that completes its staging, §8.4): ours is made here and the
        // others are asked for one fewer.
        let (vault_set, own) = self.vault_cosign_set(ledger_id, update)
            .map_err(CosignFailure::Failed)?;
        let threshold = {
            use deposits_core::cosign_threshold::cosign_requirement;
            use deposits_core::tlv::TlvDecode;
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .get(ledger_id)
                .map(|arc| {
                    let l = arc.read().unwrap();
                    let op = match deposits_core::LedgerOperation::tlv_decode(&update.message) {
                        Ok(o) => o,
                        // Decode failure — fall back to old default rather
                        // than blow up the request path. Validators will
                        // catch the malformed op separately.
                        Err(_) => return 1,
                    };
                    let req = cosign_requirement(&l.state, &op, update.block_height);
                    // Our own acquisition's QuorumBegin (no quorum in force): however far past
                    // the inherited expiry, a majority of the members it seats attest its vault
                    // (operator policy; cl-deposits' :staged-floor).
                    if l.state.custody_fork_sequence.is_some() && l.state.quorum_members.is_empty() {
                        l.state.next_quorum_members.len() / 2 + 1
                    } else if req.operator_alone {
                        0
                    } else if own.is_some() {
                        req.required_sigs.saturating_sub(1)
                    } else if req.required_sigs == 0 {
                        // Pre-quorum non-QuorumBegin or other early-state
                        // updates: ask for one cosig as a sanity check,
                        // matching pre-change behaviour for that branch.
                        1
                    } else {
                        req.required_sigs
                    }
                })
                .unwrap_or(1)
        };

        // Tier 3 (operator-alone, post quorum_expiry + 8064): the
        // helper says zero cosignatures are required. Short-circuit
        // the multicast + wait — no point soliciting signatures we
        // won't honor anyway. The operator's solo signature on the
        // update is what carries the rotation.
        if threshold == 0 {
            tracing::info!(
                "[COSIGN] seq={} no cosignatures solicited (operator alone, or ours is enough)",
                update.sequence_number,
            );
            return Ok(own.into_iter().collect());
        }

        // DEP-05 §Cosign rounds: a retry of the same update (same cosign_data)
        // starts from the cosignatures that arrived for the earlier attempt,
        // late ones included.
        let collector = self.cosign_rounds.lock().unwrap().begin(
            &cosign_data,
            threshold,
            std::time::Instant::now(),
        );
        // The set the update's cosignatures are judged against (`validate_signed_update`).
        {
            use deposits_core::TlvDecode;
            let arc = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned();
            if let Some(arc) = arc {
                let l = arc.read().unwrap();
                let who = if !l.state.quorum_members.is_empty() {
                    &l.state.quorum_members
                } else {
                    &l.state.next_quorum_members
                };
                let judged = !l.state.quorum_members.is_empty()
                    || matches!(
                        deposits_core::LedgerOperation::tlv_decode(&update.message),
                        Ok(deposits_core::LedgerOperation::QuorumBegin { .. })
                    );
                if let Some(set) = &vault_set {
                    // DEP-23 §4: the keys the requirement names, standbys included for a
                    // record and for the update that completes a drawn operator's staging
                    let _ = collector.eligible.set(set.clone());
                } else if judged {
                    let _ = collector
                        .eligible
                        .set(who.iter().map(|m| m.pubkey).collect());
                }
            }
        }
        if collector.count() >= threshold {
            tracing::info!(
                "[COSIGN] seq={} {}/{} cosigs already held from an earlier attempt",
                update.sequence_number,
                collector.count(),
                threshold
            );
            self.cosign_rounds.lock().unwrap().finish(&cosign_data);
            return Ok(Self::cosign_entries_with(collector.results(), threshold, own));
        }

        // Send the multicast request to the ledger
        let attested = self
            .operator_attestation()
            .map_err(|e| CosignFailure::Failed(e.to_string()))?;
        let request_id = self
            .nostr
            .send_ledger_request_ext(
                ledger_id,
                "cosign_update",
                params,
                Some((&attested.0, &attested.1)),
            )
            .await
            .map_err(|e| {
                CosignFailure::Failed(format!("Failed to send co_sign request: {:?}", e))
            })?;
        self.track_sent_event(&request_id);
        self.cosign_rounds
            .lock()
            .unwrap()
            .attach(&cosign_data, &request_id);

        // Store collector in pending requests — handle_ledger_response() accumulates responses.
        {
            let mut pending = self.pending_cosign_requests.lock().unwrap();
            pending.insert(
                request_id.clone(),
                (ledger_id.to_string(), Arc::clone(&collector)),
            );
            metrics::set_pending_cosign_requests(pending.len());
        }

        let cosign_send_time = std::time::Instant::now();
        tracing::debug!(
            "Sent multicast co_sign request {} for seq={} (need {}/{} cosigs)",
            &request_id[..16.min(request_id.len())],
            update.sequence_number,
            threshold,
            threshold, // will show quorum size once we have it
        );

        // Wait until threshold cosignatures collected or timeout.
        //
        // Target: sub-1s in steady state. The deadline is DEP-05's advisory
        // `cosign_response_seconds` (30): a member behind a burst of relay
        // traffic answers late, and calling the round short sooner only makes
        // the operator retry. Answers after it still land in the round (kept
        // in `cosign_rounds`) for the next attempt. `COSIGN_TIMEOUT_MS`
        // overrides it when benchmarking the steady-state path.
        let deadline_ms: u64 = std::env::var("COSIGN_TIMEOUT_MS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(super::cosign_rounds::COSIGN_RESPONSE_SECONDS * 1000);
        let deadline = Duration::from_millis(deadline_ms);

        tokio::select! {
            _ = collector.notify.notified() => {
                // Threshold reached
            }
            _ = tokio::time::sleep(deadline) => {
                // Timeout — check if we got enough anyway
            }
        }

        // Clean up pending map
        {
            let mut pending = self.pending_cosign_requests.lock().unwrap();
            pending.remove(&request_id);
            metrics::set_pending_cosign_requests(pending.len());
        }

        let results = collector.results();
        let cosign_rtt = cosign_send_time.elapsed();
        metrics::record_cosign_phase("rtt", cosign_rtt);

        if results.len() < threshold {
            let (stale, reason) = collector.stale_refusals();
            if stale > 0 {
                return Err(CosignFailure::StaleRefused(format!(
                    "got {}/{} cosigs in {}ms; {} refused the draft's block_height {} as too old: {}",
                    results.len(),
                    threshold,
                    cosign_rtt.as_millis(),
                    stale,
                    update.block_height,
                    reason
                )));
            }
            return Err(CosignFailure::Failed(format!(
                "Cosign timeout: got {}/{} cosigs in {}ms",
                results.len(),
                threshold,
                cosign_rtt.as_millis()
            )));
        }

        tracing::info!(
            "[COSIGN] seq={} collected {}/{} cosigs in {:.0}ms",
            update.sequence_number,
            results.len(),
            threshold,
            cosign_rtt.as_secs_f64() * 1000.0
        );
        self.cosign_rounds.lock().unwrap().finish(&cosign_data);

        Ok(Self::cosign_entries_with(results, threshold, own))
    }

    /// The cosignatures of a round with our own (DEP-23 §4) beside them: where ours counts,
    /// the others are the number asked for and no more.
    fn cosign_entries_with(
        results: Vec<CoSignResult>,
        threshold: usize,
        own: Option<deposits_core::CosignEntry>,
    ) -> Vec<deposits_core::CosignEntry> {
        let mut entries = Self::cosign_entries(results);
        if let Some(mine) = own {
            entries.truncate(threshold);
            entries.push(mine);
        }
        entries
    }

    /// DEP-23 §4 for `update`, a draft of ours on the one-vault ledger `ledger_id`: the keys
    /// whose cosignatures count other than ours, and our own cosignature when our key is one
    /// of the vault's and the update is one the vault's keys sign. `(None, None)` on any
    /// other ledger.
    fn vault_cosign_set(
        &self,
        ledger_id: &str,
        update: &deposits_core::SignedLedgerUpdate,
    ) -> Result<(Option<Vec<PublicKey>>, Option<deposits_core::CosignEntry>), String> {
        use deposits_core::acceptance::same_party;
        use deposits_core::TlvDecode;
        use deposits_signer_api::{SigPurpose, SignContext};
        let Some(arc) = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned() else {
            return Ok((None, None));
        };
        let (need, vault_signed, operator) = {
            let l = arc.read().unwrap();
            if !l.state.is_one_vault() || l.state.vault_keys().is_empty() {
                return Ok((None, None));
            }
            let Ok(op) = deposits_core::LedgerOperation::tlv_decode(&update.message) else {
                return Ok((None, None));
            };
            (
                l.state.cosign_requirement(&op, update.block_height),
                deposits_core::types::is_record(&op) || l.state.staging_completes(&op),
                l.state.operator_key,
            )
        };
        if need.required == 0 {
            return Ok((None, None));
        }
        let me = need.signers.iter().copied().find(|k| self.is_me(k));
        let others: Vec<PublicKey> =
            (need.signers.iter().copied()).filter(|k| !self.is_me(k)).collect();
        let Some(me) = me.filter(|_| vault_signed) else {
            return Ok((Some(others), None));
        };
        let declared = self.declared_tip(ledger_id, &operator)?;
        debug_assert!(same_party(&me, &self.node_id));
        let digest = deposits_core::SignedLedgerUpdate::cosign_digest_for_data(
            &update.cosign_data(),
            &declared,
        );
        let signature = self
            .handler
            .signer
            .bip340_sign(&SignContext::no_ledger(SigPurpose::Bip340Untagged), &digest)
            .map_err(|e| format!("our own cosignature: {e}"))?;
        Ok((
            Some(others),
            Some(deposits_core::CosignEntry {
                cosigner_pubkey: me,
                cosign_signature: signature,
                member_ledger_hash: declared,
            }),
        ))
    }

    fn cosign_entries(results: Vec<CoSignResult>) -> Vec<deposits_core::CosignEntry> {
        results
            .into_iter()
            .map(|r| deposits_core::CosignEntry {
                cosigner_pubkey: r.cosigner_pubkey,
                cosign_signature: r.cosign_signature,
                member_ledger_hash: r.member_ledger_hash,
            })
            .collect()
    }

    /// The collector an answer to REQUEST_ID feeds: an open round's, or one kept
    /// past its deadline (DEP-05 §Cosign rounds).
    fn cosign_collector_for(&self, request_id: &str) -> Option<Arc<CosignCollector>> {
        let open = self
            .pending_cosign_requests
            .lock()
            .unwrap()
            .get(request_id)
            .map(|(_, c)| c.clone());
        open.or_else(|| self.cosign_rounds.lock().unwrap().collector_for(request_id))
    }

    /// Request consent from a quorum member to join our quorum.
    ///
    /// Sends a `consent_request` to the member's ledger, waits for them to sign
    /// and respond with their consent signature. The member also records a
    /// QuorumJoin on their own ledger as part of handling the request.
    pub(crate) async fn request_consent(
        &self,
        member: &PublicKey,
        member_ledger_id: &str,
        our_ledger_id: &str,
        proposed_terms: ConsentProposedTerms<'_>,
    ) -> Result<ConsentResult, Error> {
        // Piggyback our ledger history so the member can validate the chain
        // from LedgerOpen and import the ledger before attesting. Without this
        // the member would have to scrape the relay — which races against the
        // operator's own publish path and silently produces "consenting blind"
        // memberships when the import doesn't land in time.
        //
        // Bounded: the whole history of a busy ledger does not fit in one
        // event (108k updates ≈ 100 MB; relays cap messages at a few MB). A
        // relay that drops the oversized event also drops our connection, so
        // every rotation attempt cost us our subscriptions and the rotation
        // never happened (cl-deposits docs/REDTEAM.md finding #2). And a
        // relay that carries it is not enough: nostr-sdk drops any received
        // event over 70 kB (RelayLimits MAX_EVENT_SIZE), so a member on this
        // client never sees it. Past CONSENT_HISTORY_MAX updates, or
        // CONSENT_HISTORY_CHARS of base64 (a count alone is no bound: the
        // updates of a vault of nine keys average 1.8 kB), we send the
        // LedgerOpen-rooted prefix plus `ledger_sequence`; the member's import
        // keeps any longer replica it already holds and gap-fills the rest
        // like any other update gap. cl-deposits has the same two bounds.
        const CONSENT_HISTORY_MAX: usize = 40;
        let (history_b64, tip_seq): (Vec<String>, u64) = {
            use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
            use deposits_core::TlvEncode;

            let ledgers = self.handler.ledgers.lock().unwrap();
            let arc = ledgers.get(our_ledger_id).ok_or_else(|| {
                Error::Protocol(format!("Our ledger not found: {}", our_ledger_id))
            })?;
            let arc = arc.clone();
            drop(ledgers);
            let (tip, in_memory) = {
                let ledger = arc.read().unwrap();
                let tip = ledger
                    .history
                    .last()
                    .map(|u| u.sequence_number)
                    .unwrap_or(0);
                // In-memory history is capped to the most recent entries
                // (handler::history_retain); only when it still starts at the
                // LedgerOpen can the prefix come from it.
                let rooted = ledger.history.first().map(|u| u.sequence_number) == Some(0);
                let prefix: Option<Vec<_>> = rooted.then(|| {
                    ledger
                        .history
                        .iter()
                        .take(CONSENT_HISTORY_MAX)
                        .cloned()
                        .collect()
                });
                (tip, prefix)
            };
            let prefix = match in_memory {
                Some(p) => p,
                None => self
                    .handler
                    .read_persisted_history_prefix(our_ledger_id, CONSENT_HISTORY_MAX as u64)
                    .unwrap_or_default(),
            };
            let sent = prefix.iter().map(|u| BASE64.encode(u.tlv_encode()));
            (within_consent_history_chars(sent), tip)
        };

        let mut params = serde_json::json!({
            "operator_pubkey": hex::encode(self.key_on(our_ledger_id).serialize()),
            "operator_ledger_id": our_ledger_id,
            "ledger_history": history_b64,
            "ledger_sequence": tip_seq,
            "chosen_ruleset": proposed_terms.chosen_ruleset,
        });
        if let Some(v) = proposed_terms.min_fee_bps {
            params["min_fee_bps"] = v.into();
        }
        if let Some(v) = proposed_terms.min_fee_fixed {
            params["min_fee_fixed"] = v.into();
        }
        if let Some(v) = proposed_terms.max_fee_period {
            params["max_fee_period"] = v.into();
        }
        if let Some(v) = proposed_terms.membership_until {
            params["membership_until"] = v.into();
        }

        let (tx, rx) = tokio::sync::oneshot::channel();

        // The response is tagged with member_ledger_id: that ledger joins our interest set
        // once the wait is on record below, and stays in it until the wait ends. Added here
        // alone, it was dropped by the next reload of the set (every 5 s, our own ledgers),
        // and a consent that came after one was thrown away unread: the member had joined
        // and the operator timed out.
        // The request names the member (`p` tag) as well: one that does not operate the ledger it
        // is asked at then says so, where an unnamed one is silent.
        let wait = ConsentWait {
            member: *member,
            asked_at: member_ledger_id.to_string(),
            ledger_id: our_ledger_id.to_string(),
            tx,
        };
        let attested = self.operator_attestation()?;
        let request_id = self
            .nostr
            .send_agent_request_noted(
                &member.x_only_public_key().0.to_string(),
                member_ledger_id,
                "consent_request",
                params,
                Some((&attested.0, &attested.1)),
                |id| {
                    let mut pending = self.pending_consent_requests.lock().unwrap();
                    // what a failed publish, or an asker that gave up, left behind
                    pending.retain(|_, w| !w.tx.is_closed());
                    pending.insert(id.to_string(), wait);
                    drop(pending);
                    self.nostr
                        .add_interested_ledger(member_ledger_id.to_string());
                },
            )
            .await
            .map_err(|e| Error::Protocol(format!("Failed to send consent request: {:?}", e)))?;
        self.track_sent_event(&request_id);

        tracing::info!(
            "Sent consent request {} to member ledger {}... (waiting for signature)",
            &request_id[..16.min(request_id.len())],
            &member_ledger_id[..16],
        );

        // Not the cosign budget: granting consent includes the member's own
        // QuorumJoin cosign round (10s on its own) plus importing and
        // validating our ledger, behind whatever its loop is already doing.
        // At 10s a busy member's grant arrived after we had given up, every
        // cycle (a devnet ref↔ref rotation answered at 16s). Per-ledger
        // refresh runs detached (auto_quorum_refresh), so no outer budget
        // cuts this short. cl-deposits waits 60s.
        const CONSENT_TIMEOUT_SECS: u64 = 60;
        let deadline = std::time::Duration::from_secs(CONSENT_TIMEOUT_SECS);

        let result = tokio::select! {
            result = rx => {
                match result {
                    Ok(Ok(consent_result)) => {
                        tracing::info!("Received consent signature from member");
                        Ok(consent_result)
                    }
                    Ok(Err(no)) => Err(Error::Protocol(format!("the member answered: {no}"))),
                    Err(_) => {
                        Err(Error::Protocol("Consent response channel dropped".to_string()))
                    }
                }
            }
            _ = tokio::time::sleep(deadline) => {
                let mut pending = self.pending_consent_requests.lock().unwrap();
                pending.remove(&request_id);
                Err(Error::Protocol(format!("Consent request timed out after {}s", CONSENT_TIMEOUT_SECS)))
            }
        };

        // Remove member ledger from interest set (we only needed it for the response)
        self.nostr.remove_interested_ledger(member_ledger_id);

        result
    }

    /// Request a co-signature on a deposit offer from quorum members.
    ///
    /// This sends a cosign_offer request via Nostr and waits for the first valid response.
    /// The co-signature proves the operator has valid quorum backing, preventing rogue
    /// former operators from creating valid offers after custody recovery.
    ///
    /// # Arguments
    /// * `ledger_id` - The 64-char hex ledger_id hash
    /// * `offer` - The deposit offer that needs co-signing
    ///
    /// # Returns
    /// An OfferCoSignResult containing the signature, co-signer pubkey, and their ledger hash
    pub async fn request_offer_cosign(
        &self,
        ledger_id: &str,
        offer: &DepositOffer,
    ) -> Result<OfferCoSignResult, Error> {
        use std::str::FromStr;
        use tokio::time::Duration;

        // Create request parameters
        let params = serde_json::json!({
            "offer_id": hex::encode(offer.offer_id),
            // DEP-10: the cosignature binds the deposit the offer funds.
            "deposit_id": hex::encode(offer.deposit_id),
            "operator_id": offer.operator_id.to_string(),
            "funding_address": offer.funding_address,
            "deadline_block": offer.deadline_block,
            // and the operator's own signature (with its terms): nobody cosigns an offer that its
            // operator did not make.
            "min_sats": offer.min_amount_sats,
            "max_sats": offer.max_amount_sats,
            "operator_signature": hex::encode(offer.operator_signature),
        });

        let members: Vec<PublicKey> = {
            let ledger = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned();
            let of = |l: &deposits_core::ledger::Ledger| {
                l.state.quorum_members.iter().map(|m| m.pubkey).collect()
            };
            ledger.map_or(Vec::new(), |l| of(&l.read().unwrap()))
        };

        // Create notification receiver BEFORE sending the request so we don't miss
        // any early responses. Each call to create_notification_receiver() creates a
        // new broadcast::Receiver that only sees events from that point forward.
        let mut notification_rx = self.nostr.create_notification_receiver();

        // Send the multicast request to quorum members
        let attested = self.operator_attestation()?;
        let request_id = self
            .nostr
            .send_ledger_request_ext(
                ledger_id,
                "cosign_offer",
                params,
                Some((&attested.0, &attested.1)),
            )
            .await
            .map_err(|e| {
                Error::Protocol(format!("Failed to send cosign_offer request: {:?}", e))
            })?;
        self.track_sent_event(&request_id);

        tracing::info!(
            "Sent cosign_offer request {} for offer {}... (waiting for first responder)",
            &request_id[..16.min(request_id.len())],
            &hex::encode(&offer.offer_id[..4]),
        );

        // Our answer is filed under the request's id, whoever reads it off the relay. The queue
        // the main loop drains lost it one time in seven when that loop got there first, and this
        // wait threw away what it took of others' answers.
        let cosigned = std::sync::Mutex::new(None);
        let answered = self.nostr.wait_for_valid_response(&request_id, 3000, |r| {
            if !r.success {
                let error = r.error.as_deref().unwrap_or("Unknown error");
                tracing::warn!("Cosign_offer request failed: {}", error);
                return false;
            }
            match r.result.as_ref().map(|v| offer_cosignature(offer, &members, v)) {
                Some(Ok(c)) => *cosigned.lock().unwrap() = Some(c),
                Some(Err(e)) => tracing::warn!("offer cosignature: {e}; waiting for another"),
                None => {}
            }
            cosigned.lock().unwrap().is_some()
        });
        tokio::pin!(answered);
        // Meanwhile others' cosign_offer requests are served here: two operators asking each other
        // at once must not both wait.
        let our_x_only = hex::encode(&self.node_id.serialize()[1..]);
        loop {
            tokio::select! {
                _ = &mut answered => break,
                notif = notification_rx.recv() => {
                    let mut inline_offer_requests: Vec<crate::nostr::LedgerRequest> = Vec::new();
                    use tokio::sync::broadcast::error::RecvError;
                    match notif {
                        Ok(n) => inline_offer_requests
                            .extend(self.nostr.dispatch_or_extract_request(n, "cosign_offer")),
                        Err(RecvError::Lagged(n)) => {
                            tracing::warn!("Offer cosign mini loop notification receiver lagged by {} events", n);
                        }
                        Err(RecvError::Closed) => {
                            return Err(Error::Protocol("Notification channel closed during offer cosign".to_string()));
                        }
                    }

                    // Process cosign_offer requests extracted inline from notifications.
                    for request in inline_offer_requests {
                        if request.sender != our_x_only
                            && self.is_quorum_member_of_ledger(&request.ledger_id)
                            && self.authorize_request(&request).is_ok() {
                                // Mark as processed to prevent polling fallback from re-processing
                                self.processed_requests.lock().unwrap().insert(request.event_id.clone());
                                let (success, result, error) = self.process_cosign_offer_request(&request).await;
                                let result_json = result.map(serde_json::Value::String);
                                if let Err(e) = self.nostr.send_ledger_response(
                                    &request.event_id,
                                    &request.ledger_id,
                                    &request.action,
                                    success,
                                    result_json,
                                    error,
                                    request.gift_wrap_sender.as_deref(),
                                ).await {
                                    tracing::debug!("Failed to send cosign_offer response: {}", e);
                                }
                            }
                    }
                }
            }
        }
        let cosigned = cosigned.lock().unwrap().take();
        let c = cosigned.ok_or_else(|| {
            Error::Protocol("Co-signature required but failed: timeout after 3 seconds".to_string())
        })?;
        tracing::info!("Received offer co-signature from {}", c.cosigner_pubkey);
        Ok(c)
    }

    /// Track a Nostr event sent by this daemon process so we can filter it
    /// when it comes back via the relay broadcast.
    pub(crate) fn track_sent_event(&self, event_id: &str) {
        self.sent_events
            .lock()
            .unwrap()
            .insert(event_id.to_string());
    }

    /// Check if this ledger has an active quorum (set by QuorumBegin).
    ///
    /// After QuorumBegin, co-signatures are required for all updates.
    /// This is derived state — set deterministically by apply_state_changes
    /// and persisted in LedgerState, so it survives history truncation.
    pub(crate) fn is_quorum_active(&self, ledger_id: &str) -> bool {
        let ledgers = self.handler.ledgers.lock().unwrap();
        if let Some(ledger_arc) = ledgers.get(ledger_id) {
            ledger_arc.read().unwrap().state.quorum_state == deposits_core::QuorumState::Active
        } else {
            false
        }
    }
}

/// The updates a cosign request for the update at sequence `seq` piggybacks: the newest `max` of
/// `history` below `seq`, ending at its parent (`seq - 1`), oldest first. The cosigner checks
/// freshness by `next_sequence() >= seq`, i.e. that it holds the parent, so the parent is the one
/// update it cannot do without.
///
/// Chosen by SEQUENCE, not by position: the ledger actor's draft is not in the history while its
/// cosignatures are collected (it commits after), so the tip IS the parent; on the legacy
/// `sign_and_broadcast` path the draft was appended first and the tip is the draft itself. The
/// old `history[len-21..len-1]` assumed the second and dropped the parent on the live path.
pub(crate) fn cosign_piggyback(
    history: &[deposits_core::SignedLedgerUpdate],
    seq: u64,
    max: usize,
) -> &[deposits_core::SignedLedgerUpdate] {
    let end = history.partition_point(|u| u.sequence_number < seq);
    &history[end.saturating_sub(max)..end]
}

/// How much base64 the history in a consent request may come to: the event's
/// other fields and its JSON fit beside it under nostr-sdk's 70 kB.
const CONSENT_HISTORY_CHARS: usize = 48_000;

/// The updates a consent request carries: as many of `encoded`, from the
/// first, as fit in `CONSENT_HISTORY_CHARS`; the first (LedgerOpen) always.
fn within_consent_history_chars(encoded: impl Iterator<Item = String>) -> Vec<String> {
    let mut sum = 0;
    encoded
        .enumerate()
        .take_while(|(i, u)| {
            sum += u.len();
            *i == 0 || sum <= CONSENT_HISTORY_CHARS
        })
        .map(|(_, u)| u)
        .collect()
}

#[cfg(test)]
mod consent_history_tests {
    use super::*;

    #[test]
    fn a_consent_request_is_bounded_by_size_not_by_count_alone() {
        let of = |size: usize, n: usize| {
            within_consent_history_chars(std::iter::repeat("A".repeat(size)).take(n)).len()
        };
        assert_eq!(of(1_000, 40), 40);
        assert_eq!(of(2_000, 40), 24);
        // LedgerOpen is what the member validates the ledger from
        assert_eq!(of(CONSENT_HISTORY_CHARS + 1, 2), 1);
        assert_eq!(of(1, 0), 0);
    }
}

#[cfg(test)]
mod piggyback_tests {
    use super::cosign_piggyback;
    use deposits_core::SignedLedgerUpdate;

    fn upd(seq: u64) -> SignedLedgerUpdate {
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        SignedLedgerUpdate {
            message: vec![seq as u8],
            message_type: 1,
            operator_id: PublicKey::from_secret_key(
                &Secp256k1::new(),
                &SecretKey::from_slice(&[1u8; 32]).unwrap(),
            ),
            ledger_id: [0; 32],
            sequence_number: seq,
            previous_hash: [0; 32],
            content_hash: [seq as u8; 32],
            block_height: 0,
            block_hash: [0; 32],
            operator_signature: [0; 64],
            cosignatures: Vec::new(),
        }
    }

    /// A cosigner holding `have` (seqs 0..have) that applies the piggyback in order, as its
    /// ledger actor does (an update applies only at its next sequence), and then runs the
    /// freshness check for a request at `seq`: `next_sequence() >= seq`.
    fn fresh_after(have: u64, piggyback: &[SignedLedgerUpdate], seq: u64) -> bool {
        let mut next = have;
        for u in piggyback {
            if u.sequence_number == next {
                next += 1;
            }
        }
        next >= seq
    }

    /// The request for draft seq 30 from an operator whose tip is 29, to a member 15 behind.
    /// On the actor path the draft is NOT in the history (it commits after its cosignatures), so
    /// the tip is the parent; the piggyback must end at it. The old positional slice
    /// (`history[len-21..len-1]`, the negative control here) dropped the tip and left the member
    /// one short: stale.
    #[test]
    fn the_piggyback_ends_at_the_requests_parent() {
        let actor_path: Vec<SignedLedgerUpdate> = (0..30).map(upd).collect();
        let p = cosign_piggyback(&actor_path, 30, 20);
        let seqs: Vec<u64> = p.iter().map(|u| u.sequence_number).collect();
        assert_eq!(seqs, (10..30).collect::<Vec<_>>());
        assert!(
            fresh_after(15, p, 30),
            "the member catches up to the parent, seq 29"
        );

        // The legacy path appends the draft before asking: same window, the draft not in it.
        let legacy: Vec<SignedLedgerUpdate> = (0..31).map(upd).collect();
        assert_eq!(cosign_piggyback(&legacy, 30, 20), p);

        // Negative control: the old slice on the actor path.
        let len = actor_path.len();
        let old = &actor_path[len - 1 - 20..len - 1];
        assert_eq!(
            old.last().unwrap().sequence_number,
            28,
            "the parent is missing"
        );
        assert!(!fresh_after(15, old, 30), "one short of the parent: stale");

        // A short history sends what there is; a genesis-only one sends the genesis.
        assert_eq!(cosign_piggyback(&actor_path[..3], 3, 20).len(), 3);
        assert_eq!(cosign_piggyback(&actor_path[..1], 1, 20).len(), 1);
        assert!(cosign_piggyback(&[], 0, 20).is_empty());
        // A trimmed history (front gone) still ends at the parent.
        assert_eq!(
            cosign_piggyback(&actor_path[25..], 30, 20)
                .iter()
                .map(|u| u.sequence_number)
                .collect::<Vec<_>>(),
            (25..30).collect::<Vec<_>>()
        );
    }
}

/// Most updates republished for one "expected seq N" refusal (cl-deposits: 64).
pub(crate) const REPUBLISH_FOR_REFUSAL_MAX: u64 = 64;

/// The sequence a member refusing a cosign as behind says it is missing: cl-deposits'
/// "expected seq N", or ours "Stale: have seq N, need M" (N is its next sequence).
pub(crate) fn missing_seq_from_refusal(reason: &str) -> Option<u64> {
    let num_after = |key: &str| -> Option<u64> {
        let at = reason.find(key)? + key.len();
        let digits: String = reason[at..]
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        digits.parse().ok()
    };
    if reason.contains("expected seq ") {
        return num_after("expected seq ");
    }
    if reason.contains(super::request_handlers::cosign::COSIGN_STALE_PREFIX) {
        return num_after("have seq ");
    }
    None
}

#[cfg(test)]
mod refusal_tests {
    use super::missing_seq_from_refusal;

    #[test]
    fn the_missing_sequence_is_read_from_both_implementations() {
        // signet ledger F, 2026-12-12, refused by cl members
        assert_eq!(
            missing_seq_from_refusal("node: expected seq 722066"),
            Some(722066)
        );
        assert_eq!(
            missing_seq_from_refusal("Stale: have seq 722066, need 722067"),
            Some(722066)
        );
        assert_eq!(missing_seq_from_refusal("block_height 5 is more than 6 below our tip 20"), None);
        assert_eq!(missing_seq_from_refusal("not a member"), None);
    }
}

/// The member's signature a `cosign_offer` answer carries, if it verifies for `offer` and is one of
/// `members`'. Whoever holds a copy of the ledger may answer: a member it had before, whose copy is
/// behind, still thinks it sits, and a wallet refuses an offer that one cosigned.
pub(super) fn offer_cosignature(
    offer: &DepositOffer,
    members: &[PublicKey],
    result: &serde_json::Value,
) -> Result<OfferCoSignResult, Error> {
    let field = |k: &str| {
        result
            .get(k)
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::Protocol(format!("Missing {k}")))
    };
    fn bytes<const N: usize>(k: &str, s: &str) -> Result<[u8; N], Error> {
        hex::decode(s)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Protocol(format!("{k} is not {N} bytes of hex")))
    }
    let signature = bytes::<64>("signature_hex", field("signature_hex")?)?;
    let member_ledger_hash =
        bytes::<32>("member_ledger_hash_hex", field("member_ledger_hash_hex")?)?;
    let cosigner_pubkey: PublicKey = field("cosigner_pubkey")?
        .parse()
        .map_err(|e| Error::Protocol(format!("Invalid cosigner_pubkey: {}", e)))?;
    if !members.contains(&cosigner_pubkey) {
        return Err(Error::Protocol(format!(
            "{cosigner_pubkey} is not in the ledger's quorum"
        )));
    }
    let digest = offer.cosign_digest(&member_ledger_hash);
    if !deposits_core::signature_utils::schnorr_verifies(&cosigner_pubkey, &digest, &signature) {
        return Err(Error::Protocol(format!(
            "{cosigner_pubkey}'s signature does not verify"
        )));
    }
    Ok(OfferCoSignResult {
        signature,
        cosigner_pubkey,
        member_ledger_hash,
    })
}
