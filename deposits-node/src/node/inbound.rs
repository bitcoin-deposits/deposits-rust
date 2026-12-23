use super::request_auth::About;
use super::*;

impl Node {
    /// Handle a ledger request from Nostr
    pub(crate) async fn handle_ledger_request(&self, mut request: crate::nostr::LedgerRequest) {
        // Resolve truncated ledger IDs (16-char Nostr tags) to full 64-char IDs
        request.ledger_id = self.resolve_ledger_id(&request.ledger_id);

        // Skip requests that THIS daemon process sent (Nostr broadcasts to all subscribers).
        // We track sent event IDs rather than filtering by pubkey, because CLI commands
        // use the same operator key and we want the daemon to process those.
        let is_own_event = {
            let sent = self.sent_events.lock().unwrap();
            if sent.contains(&request.event_id) {
                true
            } else {
                self.sent_events_prev
                    .lock()
                    .unwrap()
                    .contains(&request.event_id)
            }
        };
        if is_own_event {
            tracing::debug!(
                "DROP own_event: action={}, ledger={}...",
                request.action,
                &request.ledger_id[..16.min(request.ledger_id.len())]
            );
            return;
        }

        // Requests carrying a `#p` addressee target a specific agent —
        // bridges and couriers ride the same Kind 20101 + `#l` pipeline
        // (DEP-04 §"Bridge request envelopes"), so we see their requests
        // on ledgers we subscribe to. If it isn't us, stay silent: the
        // addressee responds, and an eager "Unknown action" error from a
        // bystander would race (and beat) the real reply.
        if let Some(addressee) = &request.addressee {
            if !self.nostr.is_self_addressed(addressee) {
                tracing::debug!(
                    "DROP not_addressee: action={}, p={}...",
                    request.action,
                    &addressee[..16.min(addressee.len())]
                );
                return;
            }
        }

        // Who may ask, and about which ledgers: `request_auth::REQUESTS`.
        let is_our_ledger = self.has_ledger(&request.ledger_id)
            || self.has_ledger_by_reserves_key(&request.ledger_id);
        let about = super::request_auth::request_rule(&request.action).map(|(_, about)| about);
        let is_cosign_request = about == Some(About::Cosigned);
        let ours_to_answer = match about {
            // Broadcast, and only the operator answers.
            Some(About::Operated) => {
                self.is_operator_of_ledger(&request.ledger_id)
                    // a consent request that names us (above) at a ledger we do not operate is
                    // told so, and the asker tries another (DEP-05 §Consent)
                    || (request.action == "consent_request" && request.addressee.is_some())
            }
            Some(About::Held) | None => is_our_ledger,
            // We may know a ledger we cosign only by our QuorumJoin record: asked below.
            Some(About::Cosigned) | Some(About::Any) | Some(About::Node) => true,
        };
        if !ours_to_answer {
            tracing::debug!(
                "DROP not_ours: action={}, ledger={}...",
                request.action,
                &request.ledger_id[..16.min(request.ledger_id.len())]
            );
            return;
        }

        // Record request age (now - created_at) for all incoming requests.
        // A cosign request is dropped only once it is older than the time its requester waits
        // for an answer (see `cosign_request_expired`).
        let request_age_secs = {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            now.saturating_sub(request.timestamp) as f64
        };
        metrics::record_request_age(&request.action, request_age_secs);

        if is_cosign_request && cosign_request_expired(request_age_secs) {
            metrics::record_cosign_stale_discarded();
            tracing::info!(
                "DROP stale_cosign: action={}, ledger={}..., age={:.0}s",
                request.action,
                &request.ledger_id[..16.min(request.ledger_id.len())],
                request_age_secs,
            );
            return;
        }

        // Discard stale transfer requests. The simulator retries on timeout,
        // so processing old requests wastes cycles and creates state conflicts.
        // 15s is well within the client's 30s lock_timeout.
        let is_transfer =
            request.action == "transfer_lock" || request.action == "transfer_complete";
        if is_transfer && request_age_secs >= 15.0 {
            tracing::debug!(
                "Discarding stale {} request: age={:.0}s, event={}...",
                request.action,
                request_age_secs,
                &request.event_id[..16.min(request.event_id.len())]
            );
            return;
        }

        // A cosign request is broadcast, and only quorum members answer.
        if is_cosign_request && !self.is_quorum_member_of_ledger(&request.ledger_id) {
            tracing::info!(
                "DROP not_quorum_member: action={}, ledger={}...",
                request.action,
                &request.ledger_id[..16.min(request.ledger_id.len())]
            );
            return;
        }
        let refused = self.authorize_request(&request).err();

        // For cosign requests: drain any buffered ledger updates and
        // forward them to the relevant ledger's actor BEFORE checking
        // freshness. Updates arrive through the same Nostr
        // subscription but are queued in a separate channel; they
        // may already be buffered but not yet processed because the
        // run loop drains requests before updates. Forwarding here
        // closes the race where a cosign request arrives microseconds
        // before its prerequisite updates are processed.
        if is_cosign_request {
            let mut drained = 0usize;
            // Cap the drain to prevent unbounded sync work — this
            // loop has no .await points, so tokio task cancellation
            // (from JoinSet::abort_all) cannot take effect until the
            // loop exits.
            const MAX_PRE_COSIGN_DRAIN: usize = 50;
            while drained < MAX_PRE_COSIGN_DRAIN {
                let update = match self.nostr.try_recv_ledger_update() {
                    Some(u) => u,
                    None => break,
                };
                // The actor drops what is not the next sequence.
                if self.gap_before(&update.ledger_id, &update.update) == Some(true) {
                    self.hold_early_update(&update);
                }
                self.deliver_update(&update.ledger_id, update.update);
                drained += 1;
            }
            if drained > 0 {
                self.catch_up_ledger_from_event_store(&request.ledger_id);
                tracing::debug!("Pre-cosign drain: forwarded {} buffered updates", drained,);
            }
            metrics::record_pre_cosign_drain(drained, true);
        }

        tracing::debug!(
            "Ledger request: action={}, ledger={}..., event={}..., age={:.1}ms",
            request.action,
            &request.ledger_id[..16.min(request.ledger_id.len())],
            &request.event_id[..16.min(request.event_id.len())],
            request_age_secs * 1000.0,
        );

        // Record request received metric
        crate::metrics::record_request_received(&request.action);

        // Start timing request processing
        let start_time = std::time::Instant::now();

        // Process the request based on action
        let (success, result, error) = match request.action.as_str() {
            _ if refused.is_some() => {
                let why = refused.unwrap_or_default();
                tracing::warn!("Refusing a request: {}", why);
                (false, None, Some(why))
            }
            "deposit_open" => self.process_deposit_open_request(&request).await,
            "make_offer" => self.process_make_offer_request(&request).await,
            "withdraw" => self.process_withdraw_request(&request).await,
            "transfer_lock" => self.process_transfer_lock_request(&request).await,
            "exit_request" => self.process_exit_request(&request, false).await,
            "exit_cancel" => self.process_exit_request(&request, true).await,
            "transfer_complete" => self.process_transfer_complete_request(&request).await,
            "confiscation_sign" => self.process_confiscation_sign_request(&request).await,
            "forfeit_sweep_sign" => self.process_forfeit_sweep_sign_request(&request).await,
            "lottery_subset_attest" => self.process_lottery_subset_attest_request(&request).await,
            "lottery_rearm_sign" => self.process_lottery_rearm_sign_request(&request).await,
            "rotation_sign" => self.process_rotation_sign_request(&request).await,
            "acquisition_sign" => self.process_acquisition_sign_request(&request).await,
            "cooperative_refund_sign" => {
                self.process_cooperative_refund_sign_request(&request).await
            }
            "custodian_query" => self.process_custodian_query_request(&request).await,
            "lottery_reveal" => {
                // Keep the preimage: the request is ephemeral, so the relay
                // will not hand it back when the claim task looks for it.
                if let Some(p) = super::lottery_recovery::reveal_request_preimage(&request.params) {
                    let mut seen = self.seen_lottery_reveals.lock().unwrap();
                    let list = seen.entry(request.ledger_id.clone()).or_default();
                    if !list.contains(&p) {
                        // Anyone may send one; a genuine one is also a durable Kind 9106 event.
                        const KEPT: usize = 256;
                        if list.len() >= KEPT {
                            list.remove(0);
                        }
                        list.push(p);
                    }
                }
                // Ours follows only what DEP-06 Phase 3 waits for, a confirmed confiscation
                // (`auto_reveal_on_confiscation`), never a request: a preimage out before that
                // lets whoever arms or proposes next choose who wins.
                (true, None, None) // No response needed
            }
            "cosign_update" => {
                // Wait-for-data: when inbound dispatch sees a cosign_update
                // before the SignedLedgerUpdate it references (a real race
                // under Nostr's non-ordered delivery), the cosigner would
                // otherwise validate against stale state and refuse with
                // `quorum_member_unstaged` (or similar). Subscribe to the
                // per-ledger actor's `apply_wakeup` Notify and re-check the
                // local seq after each apply, up to a 500ms deadline.
                // Event-driven — wakes the moment a prior Inbound lands,
                // no busy-polling. If the data never arrives the wait
                // expires and `process_cosign_request` produces the
                // canonical stale-state refusal verdict.
                if let Some(req_seq) = request
                    .params
                    .get("sequence_number")
                    .and_then(|v| v.as_u64())
                {
                    let apply_wakeup = {
                        let map = self.ledger_actors.lock().unwrap();
                        map.get(&request.ledger_id)
                            .map(|h| std::sync::Arc::clone(&h.apply_wakeup))
                    };
                    if let Some(wakeup) = apply_wakeup {
                        let deadline =
                            tokio::time::Instant::now() + std::time::Duration::from_millis(500);
                        loop {
                            let local_next = {
                                let ledgers = self.handler.ledgers.lock().unwrap();
                                ledgers
                                    .get(&request.ledger_id)
                                    .map(|arc| arc.read().unwrap().next_sequence())
                                    .unwrap_or(0)
                            };
                            if local_next >= req_seq {
                                break;
                            }
                            if tokio::time::Instant::now() >= deadline {
                                break;
                            }
                            // Wait for the next state advance OR the deadline.
                            // tokio::select! short-circuits to whichever fires first.
                            tokio::select! {
                                _ = wakeup.notified() => {}
                                _ = tokio::time::sleep_until(deadline) => break,
                            }
                        }
                    }
                }

                let result = self.process_cosign_request(&request).await;
                if !result.0 && !cosign_refusal_is_sent(result.2.as_deref()) {
                    tracing::info!(
                        "DROP cosign_failed: action=cosign_update, ledger={}..., error={}",
                        &request.ledger_id[..16.min(request.ledger_id.len())],
                        result.2.as_deref().unwrap_or("(silent)")
                    );
                    return;
                }
                result
            }
            "cosign_offer" | "cosign_invoice" => {
                if let Some(why) = self.handler.unvouched(&request.ledger_id, u64::MAX) {
                    tracing::info!("DROP {}: {}", request.action, why);
                    return;
                }

                let result = if request.action == "cosign_offer" {
                    self.process_cosign_offer_request(&request).await
                } else {
                    self.process_cosign_invoice_request(&request).await
                };
                if !result.0 {
                    tracing::info!(
                        "DROP cosign_failed: action={}, ledger={}..., error={}",
                        request.action,
                        &request.ledger_id[..16.min(request.ledger_id.len())],
                        result.2.as_deref().unwrap_or("(silent)")
                    );
                    return;
                }
                result
            }
            "offer_status" => self.process_offer_status_request(&request).await,
            "balance_query" => self.process_balance_query_request(&request).await,
            "delivery_embed" => {
                // delivery_embed extends the member's own ledger — only
                // the ledger's operator can sign that extension. The
                // wallet broadcasts the request, and every daemon that
                // subscribes to the ledger's kind picks it up; the
                // non-operator daemons would otherwise commit-and-fail
                // with `bad_operator_signature` (they sign with their
                // own key but the update's operator_id is fixed at the
                // ledger's original operator). The wallet sees
                // whichever response arrives first, so a cosigner's
                // doomed failure typically wins over the operator's
                // success. Drop silently here so only the actual
                // operator responds. Mirrors the "DROP cosign_failed"
                // pattern just above.
                let is_operator = self
                    .handler
                    .ledgers
                    .lock()
                    .unwrap()
                    .get(&request.ledger_id)
                    .map(|arc| arc.read().unwrap().state.operator_key == self.node_id)
                    .unwrap_or(false);
                if !is_operator {
                    tracing::info!(
                        "DROP delivery_embed: not operator of ledger {}... — \
                         the actual operator will respond",
                        &request.ledger_id[..16.min(request.ledger_id.len())]
                    );
                    return;
                }
                self.process_delivery_embed_request(&request).await
            }
            "make_invoice" => self.process_make_invoice_request(&request).await,
            "pay_invoice" => self.process_pay_invoice_request(&request).await,
            "quote_invoice" => self.process_quote_invoice_request(&request).await,
            "ledger_open" => self.process_ledger_open_request(&request).await,
            "admin_buffer_open" => self.process_admin_buffer_open_request(&request).await,
            "admin_buffer_fill" => self.process_admin_buffer_fill_request(&request).await,
            "admin_buffer_drain" => self.process_admin_buffer_drain_request(&request).await,
            "admin_buffer_list" => self.process_admin_buffer_list_request(&request).await,
            "admin_status" => self.process_admin_status_request(&request).await,
            "admin_resync_owned" => self.process_admin_resync_owned_request(&request).await,
            "ledger_drop" => self.process_ledger_drop_request(&request).await,
            "advertise_status" => self.process_advertise_status_request(&request).await,
            "advertise_set" => self.process_advertise_set_request(&request).await,
            "advertise_retract" => self.process_advertise_retract_request(&request).await,
            "advertise_refresh" => self.process_advertise_refresh_request(&request).await,
            "liquidity_list" => self.process_liquidity_list_request(&request).await,
            "liquidity_create" => self.process_liquidity_create_request(&request).await,
            "liquidity_pause" => {
                self.process_liquidity_set_paused_request(&request, true)
                    .await
            }
            "liquidity_resume" => {
                self.process_liquidity_set_paused_request(&request, false)
                    .await
            }
            "liquidity_remove" => self.process_liquidity_remove_request(&request).await,
            "bump" => {
                tracing::info!("Bump requested - syncing wallet and checking deposits...");
                if let Err(e) = self.sync_wallet() {
                    (false, None, Some(format!("Wallet sync failed: {}", e)))
                } else {
                    self.auto_complete_deposits().await;
                    (
                        true,
                        Some(
                            serde_json::json!({"message": "Wallet synced and deposits checked"})
                                .to_string(),
                        ),
                        None,
                    )
                }
            }
            "complete_offer" => self.process_complete_offer_request(&request).await,
            "deposit_credit" => self.process_deposit_credit_request(&request).await,
            "quorum_add" => self.process_quorum_add_request(&request).await,
            "quorum_remove" => self.process_quorum_remove_request(&request).await,
            "quorum_join" => self.process_quorum_join_request(&request).await,
            "consent_request" => self.process_consent_request(&request).await,
            "quorum_begin" => self.process_quorum_begin_request(&request).await,
            "quorum_upgrade" => self.process_quorum_upgrade_request(&request).await,
            "dormancy_offer" | "dormancy_accept" | "dormancy_notice" | "dormancy_credit" => {
                self.process_dormancy_request(&request).await
            }
            "resync" => self.process_resync_request(&request).await,
            "health_status" => self.process_health_status_request(&request).await,
            "health_ping" => self.process_health_ping_request(&request).await,
            _ => {
                tracing::warn!("Unknown request action: {}", request.action);
                (
                    false,
                    None,
                    Some(format!("Unknown action: {}", request.action)),
                )
            }
        };

        // Record request processing time
        let processing_time = start_time.elapsed();
        if !success || processing_time.as_millis() > 10 {
            tracing::debug!(
                "[PROFILE] handle_ledger_request action={} took {:.1}ms, age={:.1}ms (success={})",
                request.action,
                processing_time.as_secs_f64() * 1000.0,
                request_age_secs * 1000.0,
                success
            );
        }
        crate::metrics::record_request_processing(
            &request.action,
            &request.ledger_id,
            success,
            processing_time,
        );
        crate::metrics::record_response_sent_for_ledger(
            &request.action,
            &request.ledger_id,
            success,
        );
        // Note: record_response_sent is called inside send_ledger_response (nostr.rs)

        // Send response - parse result String as JSON Value
        let result_json = result.and_then(|s| serde_json::from_str(&s).ok());
        if let Err(e) = self
            .nostr
            .send_ledger_response(
                &request.event_id,
                &request.ledger_id,
                &request.action,
                success,
                result_json,
                error.clone(),
                request.gift_wrap_sender.as_deref(),
            )
            .await
        {
            tracing::error!("Failed to send response: {}", e);
        } else if success {
            tracing::debug!(
                "SEND response: action={}, ledger={}..., success=true, {:.0}ms",
                request.action,
                &request.ledger_id[..16.min(request.ledger_id.len())],
                processing_time.as_secs_f64() * 1000.0
            );
        } else {
            tracing::info!(
                "SEND response: action={}, ledger={}..., success=false, error={}",
                request.action,
                &request.ledger_id[..16.min(request.ledger_id.len())],
                error.unwrap_or_default()
            );
        }
    }

    /// Drive the confiscation lifecycle for a detected equivocation by arming a
    /// dispute on the accused ledger — the same fork-branch `DisputeEnter` +
    /// auto-arm path the expiry case uses (`auto_arm_for_dispute_with_anchor`).
    /// The evidence is self-contained and already on the relay (the operator's
    /// two conflicting `(seq, content)` updates), so cosigners ground the
    /// confiscation via `fetch_equivocation_inline_evidence` — no kind:9101
    /// embedding/causal-chain needed (a cosigner can't embed on a ledger it
    /// doesn't operate). The fork starts where [`Self::equivocation_last_valid_seq`] says. No grace period — equivocation is provable misbehavior, unlike a
    /// deadline miss where the operator gets a self-rescue window.
    pub(crate) async fn emit_equivocation_proof(
        &self,
        update_a: deposits_core::types::SignedLedgerUpdate,
        _update_b: deposits_core::types::SignedLedgerUpdate,
    ) {
        let accused_ledger = update_a.ledger_id_hex();
        let equiv_seq = update_a.sequence_number;
        let last_valid = {
            let tip = self
                .handler
                .ledgers
                .lock()
                .unwrap()
                .get(&accused_ledger)
                .map_or(0, |l| l.read().unwrap().next_sequence().saturating_sub(1));
            self.equivocation_last_valid_seq(&accused_ledger, equiv_seq, tip)
        };

        // DEP-03 §Grounded arms: the DisputeEnter carries the equivocation proof as its grounds.
        let proof = {
            use deposits_core::TlvEncode;
            deposits_core::fraud::FraudBroadcast {
                proof: deposits_core::fraud::FraudProof {
                    proof_type: deposits_core::fraud::FraudProofType::Equivocation,
                    accused: hex::encode(update_a.operator_id.serialize()),
                    ledger_id: accused_ledger.clone(),
                    evidence: deposits_core::fraud::FraudEvidence::Equivocation {
                        sequence: equiv_seq,
                        update_a_hex: hex::encode(update_a.tlv_encode()),
                        update_b_hex: hex::encode(_update_b.tlv_encode()),
                    },
                },
                embedding: None,
                causal_chain: Vec::new(),
            }
        };
        remember_broadcast(&proof);
        match self
            .auto_arm_for_dispute_on_proof(
                &accused_ledger,
                last_valid,
                proof.proof.proof_hash(),
                "equivocation",
            )
            .await
        {
            Ok(false) => {}
            Ok(true) => tracing::warn!(
                "Equivocation on {}... seq {}: armed dispute fork (last_valid={}) — confiscation cascade should follow",
                &accused_ledger[..16.min(accused_ledger.len())],
                equiv_seq,
                last_valid
            ),
            Err(e) => tracing::error!(
                "Equivocation on {}... seq {}: failed to arm dispute: {}",
                &accused_ledger[..16.min(accused_ledger.len())],
                equiv_seq,
                e
            ),
        }
    }

    /// DEP-06 §"Where it forks": the last valid sequence for an equivocation at `seq`. A member
    /// whose own chain has an update there, and every one to its `tip`, cosigned at the threshold
    /// forks from the tip: the sibling nobody cosigned is the operator's lie, and the deposits its
    /// quorum cosigned are the ledger's. Otherwise the update before it.
    pub(crate) fn equivocation_last_valid_seq(&self, ledger_id: &str, seq: u64, tip: u64) -> u64 {
        equivocation_fork_point(seq, tip, self.handler.unvouched(ledger_id, tip).is_none())
    }

    /// Ledger ids `operator` operates: its Kind 39100 advertisements (tag
    /// `o`, the `d` tag of each) and the ledgers we hold whose operator
    /// (`parent_pubkey`) it is. De-duplicated.
    pub(crate) async fn ledgers_operated_by(
        &self,
        operator: &bitcoin::secp256k1::PublicKey,
    ) -> Vec<String> {
        self.ledgers_operated_by_checked(operator).await.0
    }

    /// As `ledgers_operated_by`, and whether the advertisement query succeeded (false: the
    /// list may be incomplete, so a caller that must reach every ledger retries later).
    pub(crate) async fn ledgers_operated_by_checked(
        &self,
        operator: &bitcoin::secp256k1::PublicKey,
    ) -> (Vec<String>, bool) {
        let mut ok = true;
        let advertised = self
            .nostr
            .fetch_ledger_ids_operated_by(&hex::encode(operator.serialize()))
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(
                    "Contagion: advertisement query for {}... failed: {}",
                    &hex::encode(&operator.serialize()[..8]),
                    e
                );
                ok = false;
                Vec::new()
            });
        let held: Vec<String> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter(|(_, arc)| arc.read().unwrap().state.parent_pubkey == *operator)
                .map(|(id, _)| id.clone())
                .collect()
        };
        (merge_ledger_ids(advertised, held), ok)
    }

    /// Rebuild a replica's state by replaying its history from genesis, when the
    /// history we hold is complete; otherwise queue it for a relay catch-up. Used when
    /// the replica's verdict on an update disagrees with a replay of the history.
    pub(crate) fn repair_replica(&self, ledger_id: &str) {
        let arc = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned();
        let Some(arc) = arc else { return };
        let mut l = arc.write().unwrap();
        match l.repair_from_checkpoint() {
            Ok(n) => {
                tracing::warn!(
                    "replica {}... rebuilt from its verified checkpoint (+{} updates)",
                    &ledger_id[..16.min(ledger_id.len())],
                    n
                );
                return;
            }
            Err(e) => tracing::debug!(
                "replica {}...: no checkpoint repair ({}); trying a replay",
                &ledger_id[..16.min(ledger_id.len())],
                e
            ),
        }
        if l.history.first().is_some_and(|u| u.sequence_number == 0) {
            match l.recompute_state() {
                Ok(()) => tracing::warn!(
                    "replica {}... rebuilt from its history ({} updates)",
                    &ledger_id[..16.min(ledger_id.len())],
                    l.history.len()
                ),
                Err(e) => tracing::error!(
                    "replica {}... rebuild failed: {}",
                    &ledger_id[..16.min(ledger_id.len())],
                    e
                ),
            }
        } else {
            drop(l);
            self.stale_joined_ledgers
                .lock()
                .unwrap()
                .insert(ledger_id.to_string());
        }
    }

    /// DEP-06 "Verify before publishing": publish a proof only once it passes the same
    /// verification any receiver applies (from the history, never from the replica state
    /// that refused the update). A proof its own author can't verify is a false
    /// accusation, or a judgment made without the data, and is not published; a caller
    /// that tracks delivery treats the refusal as "not yet" and retries later.
    pub(crate) async fn publish_fraud_proof(
        &self,
        broadcast: &deposits_core::fraud::FraudBroadcast,
    ) -> Result<String, String> {
        if let Err(e) = self.verify_fraud_broadcast_locally(broadcast).await {
            tracing::warn!(
                "not publishing {:?} against {}... on {}...: our own proof does not verify: {}",
                broadcast.proof.proof_type,
                &broadcast.proof.accused[..16.min(broadcast.proof.accused.len())],
                &broadcast.proof.ledger_id[..16.min(broadcast.proof.ledger_id.len())],
                e
            );
            return Err(format!("own proof does not verify: {}", e));
        }
        self.nostr
            .broadcast_fraud_proof(broadcast)
            .await
            .map_err(|e| e.to_string())
    }

    /// Contagion (DEP-19 §5–6): everyone who signed the non-conforming
    /// `fault` (its operator and each cosigner), against every other ledger
    /// it operates. One self-evident kind:9101 `NonConformingCosignature` per
    /// (signer, ledger); that ledger's own quorum verifies it against the
    /// fault ledger's history and disputes. The fault ledger is not a
    /// target: its own dispute, armed before the fault, judges it. Without
    /// this a colluding cosigner lost nothing for signing a theft, and the
    /// operator lost only the ledger it cheated (cld1 forged on M and kept
    /// A on the devnet). Mirrors cl-deposits' `broadcast-cosigner-contagion`.
    pub(crate) async fn broadcast_contagion(
        &self,
        fault: &deposits_core::types::SignedLedgerUpdate,
        governing_qb: u64,
    ) {
        let mut targets: std::collections::HashMap<bitcoin::secp256k1::PublicKey, Vec<String>> =
            std::collections::HashMap::new();
        let signers = std::iter::once(fault.operator_id)
            .chain(fault.cosignatures.iter().map(|e| e.cosigner_pubkey));
        for pk in signers {
            if pk == self.node_id || targets.contains_key(&pk) {
                continue;
            }
            let ids = self.ledgers_operated_by(&pk).await;
            targets.insert(pk, ids);
        }
        let proofs = deposits_core::fraud::contagion_proofs(
            fault,
            governing_qb,
            &|pk| targets.get(pk).cloned().unwrap_or_default(),
            Some(&self.node_id),
        );
        let fault_ledger = hex::encode(fault.ledger_id);
        for b in &proofs {
            tracing::warn!(
                "Contagion: {}... signed the fault on {}... seq {}; proof against its ledger {}...",
                &b.proof.accused[..16.min(b.proof.accused.len())],
                &fault_ledger[..16],
                fault.sequence_number,
                &b.proof.ledger_id[..16.min(b.proof.ledger_id.len())],
            );
            if let Err(e) = self.publish_fraud_proof(b).await {
                tracing::error!("Contagion: fraud broadcast failed: {}", e);
            }
        }
    }

    /// [`authentic_for`], and not a copy of an update with a seated key's parity byte flipped
    /// (`deposits_core::acceptance::parity_copy_among`), judged by the keys our replica of the
    /// ledger and its dispute forks seat. Such a copy is dropped at the door: it shares the
    /// update's hashes, and what is kept by hash (the event store, the early updates) would
    /// keep it in the update's place.
    pub(crate) fn genuine_for(
        &self,
        ledger_id: &str,
        update: &deposits_core::SignedLedgerUpdate,
    ) -> Result<(), String> {
        authentic_for(ledger_id, update)?;
        let known: Vec<_> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter(|(key, _)| key.starts_with(ledger_id))
                .flat_map(|(_, l)| deposits_core::acceptance::seated_keys(&l.read().unwrap().state))
                .collect()
        };
        if deposits_core::acceptance::parity_copy_among(&known, update) {
            return Err(format!(
                "seq {}: a copy with a seated key's parity byte altered",
                update.sequence_number
            ));
        }
        Ok(())
    }

    /// `update` with each header key in the form our replica of `ledger_id` and its dispute forks
    /// seat that party in (`restored_update`; cl-deposits' `restored-in`), as a relay read is restored
    /// (`one_per_update_from`): what every update that enters singly goes through, before
    /// [`Self::genuine_for`]. A parity copy is the update it copies (DEP-02 "Keys are compared by
    /// x"). Dropped at the door, as it was, a relay that delivered only the copy left the replica
    /// one behind until some whole read of the relay (review 2026-12-23, the twin bus; cl-deposits
    /// lost a member's arm and stopped cosigning so). A cosigner's copy whose restoring would change
    /// the signed order stays as it came, and `genuine_for` still refuses it. Left as it came when
    /// we hold no record of the ledger: it names nobody here.
    pub(crate) fn restored_at_the_door(
        &self,
        ledger_id: &str,
        update: deposits_core::SignedLedgerUpdate,
    ) -> deposits_core::SignedLedgerUpdate {
        self.handler.restored(ledger_id, update)
    }

    /// The dispute acts the relays hold of `ledger_id` (`fetch_dispute_acts`: by name for
    /// `members`, the rest as far as they come), each restored as an update that enters singly
    /// ([`Self::restored_at_the_door`]) and then once: a narrow read holds no `LedgerOpen` to name
    /// the forms from, and a member whose act the relay held only as its copy read as one that
    /// had not acted (review 2026-12-23).
    pub(crate) async fn dispute_acts(
        &self,
        ledger_id: &str,
        members: &[[u8; 32]],
    ) -> Result<Vec<deposits_core::SignedLedgerUpdate>, deposits_nostr::Error> {
        use deposits_core::TlvEncode;
        let acts = self.nostr.fetch_dispute_acts(ledger_id, members).await?;
        let mut seen = std::collections::HashSet::new();
        Ok(acts
            .into_iter()
            .map(|u| self.restored_at_the_door(ledger_id, u))
            .filter(|u| seen.insert(u.tlv_encode()))
            .collect())
    }

    /// Hand an update read off the relay or out of a request to the ledger's event store and
    /// actor, if it is authentic. Whether it was delivered; a ledger whose actor could not take it
    /// is marked stale, so the relay fills what that leaves missing.
    pub(crate) fn deliver_update(
        &self,
        ledger_id: &str,
        update: deposits_core::SignedLedgerUpdate,
    ) -> bool {
        let update = self.restored_at_the_door(ledger_id, update);
        if let Err(why) = self.genuine_for(ledger_id, &update) {
            tracing::debug!(
                "Ledger {}...: not delivering an update ({})",
                &ledger_id[..16.min(ledger_id.len())],
                why
            );
            return false;
        }
        self.handler.insert_event(&update);
        self.ensure_actor_for(ledger_id);
        let delivered = self
            .ledger_actors
            .lock()
            .unwrap()
            .get(ledger_id)
            .map(|handle| {
                handle.try_send(super::ledger_actor::LedgerEvent::Inbound(Box::new(update)))
            });
        if delivered == Some(false) {
            self.stale_joined_ledgers
                .lock()
                .unwrap()
                .insert(ledger_id.to_string());
        }
        delivered == Some(true)
    }

    /// The update we hold, applied or not, that `update` conflicts with, if the two prove the operator signed one
    /// sequence twice (both bear its BIP-340 signature) on a ledger we may dispute. We never
    /// accuse ourselves: operator-side guards (catch-up and the cosign gate) handle
    /// self-correction. Nor do we accuse on a row we keep without vouching for it.
    pub(crate) fn conflict_with(
        &self,
        ledger_id: &str,
        update: &deposits_core::SignedLedgerUpdate,
    ) -> Option<deposits_core::SignedLedgerUpdate> {
        if update.operator_id == self.node_id {
            return None;
        }
        let ledger = self
            .handler
            .ledgers
            .lock()
            .unwrap()
            .get(ledger_id)
            .cloned()?;
        let committed = {
            let l = ledger.read().unwrap();
            if update.operator_id != l.state.parent_pubkey {
                return None;
            }
            let binds = |u: &deposits_core::SignedLedgerUpdate| {
                inbound_binds_to_ledger(u, &l.state.ledger_id, &l.history)
            };
            if !binds(update) {
                return None;
            }
            let held = deposits_core::ledger::updates_at_seq(&l.history, update.sequence_number);
            let held = held.iter().rev().find(|u| inbound_equivocates(u, update));
            held.cloned().or_else(|| {
                // not applied yet, or refused
                let rivals = self.handler.event_store.lock().unwrap().rivals(update);
                let mut rivals = rivals.into_iter();
                rivals.find(|u| binds(u) && inbound_equivocates(u, update))
            })
        }?;
        self.handler
            .unvouched(ledger_id, update.sequence_number)
            .is_none()
            .then_some(committed)
    }

    /// Dispute `ledger_id` if `update` conflicts with one we hold. The emit (arming, which waits
    /// on the chain) is spawned so it never blocks ingest; one pair met twice, here and by the
    /// actor, starts one.
    pub(crate) fn report_conflict(
        self: &std::sync::Arc<Self>,
        ledger_id: &str,
        update: &deposits_core::SignedLedgerUpdate,
    ) {
        let Some(committed) = self.conflict_with(ledger_id, update) else {
            return;
        };
        let key = (ledger_id.to_string(), update.sequence_number);
        if !self.conflicts_in_hand.lock().unwrap().insert(key.clone()) {
            return;
        }
        tracing::warn!(
            "EQUIVOCATION detected on {}... seq {}: operator double-signed ({} vs {}) — emitting fraud proof",
            &ledger_id[..16.min(ledger_id.len())],
            update.sequence_number,
            &hex::encode(committed.content_hash)[..8],
            &hex::encode(update.content_hash)[..8],
        );
        let node = std::sync::Arc::clone(self);
        let incoming = update.clone();
        tokio::spawn(async move {
            node.emit_equivocation_proof(committed, incoming).await;
            node.conflicts_in_hand.lock().unwrap().remove(&key);
        });
    }

    /// Handle an incoming ledger update - validate and auto-dispute if invalid
    #[tracing::instrument(
        name = "handle_ledger_update",
        skip(self, inbound),
        fields(
            ledger = &inbound.ledger_id[..16.min(inbound.ledger_id.len())],
            seq = inbound.update.sequence_number,
            content = hex::encode(&inbound.update.content_hash[..8]),
        ),
    )]
    pub(crate) async fn handle_ledger_update(
        self: &std::sync::Arc<Self>,
        inbound: crate::nostr::InboundLedgerUpdate,
    ) {
        // Check if we care about this ledger (we're a quorum member)
        if !self.is_quorum_member_of_ledger(&inbound.ledger_id) {
            return; // Not our concern
        }
        // a parity copy is the update it copies: taken as that update
        let mut inbound = inbound;
        inbound.update = self.restored_at_the_door(&inbound.ledger_id, inbound.update);
        // Anyone can publish under this ledger's tag: nothing below (what we store, apply,
        // accuse or dispute over) reads an update its author did not sign.
        if let Err(why) = self.genuine_for(&inbound.ledger_id, &inbound.update) {
            tracing::debug!(
                "Ledger {}...: ignoring a published update ({})",
                &inbound.ledger_id[..16.min(inbound.ledger_id.len())],
                why
            );
            return;
        }

        // Index in event store (content-addressed, handles dedup + validation)
        let is_new = self.handler.insert_event(&inbound.update);
        // Record the Nostr `created_at` we observed so any future
        // resync re-broadcasts pin to the same timestamp and the
        // relay can dedupe by event id. Idempotent at the event-store
        // level — the first recorded value wins, so a same-content
        // echo can't overwrite the outbound path's bookkeeping.
        self.handler
            .event_store
            .lock()
            .unwrap()
            .record_created_at(&inbound.update.content_hash, inbound.timestamp);
        if is_new {
            // Check validity after insert
            let validity_str = {
                let store = self.handler.event_store.lock().unwrap();
                match store.get(&inbound.update.content_hash) {
                    Some(stored) => match stored.validity {
                        deposits_core::event_store::Validity::Valid => "valid",
                        deposits_core::event_store::Validity::Invalid => "invalid",
                        deposits_core::event_store::Validity::Unknown => "unknown",
                    },
                    None => "missing",
                }
            };
            metrics::record_event_store_insert(validity_str);
            metrics::record_ledger_update_received(validity_str);
            tracing::trace!(
                "Event store: indexed seq {} on ledger {}... ({})",
                inbound.update.sequence_number,
                &inbound.ledger_id[..16.min(inbound.ledger_id.len())],
                validity_str,
            );
        } else {
            metrics::record_ledger_update_received("duplicate");
        }

        // Find the ledger by ledger_id
        let ledger_arc = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers.get(&inbound.ledger_id).cloned()
        };

        let Some(ledger_arc) = ledger_arc else {
            return; // Ledger not found locally
        };

        // Forward the inbound update to the ledger's actor for chain-
        // continuity check + apply + persist. The actor's `Inbound`
        // handler is the authoritative read path — `handler.ledgers`
        // (which the rest of the daemon still queries synchronously)
        // sees the actor's writes through the shared `Arc<RwLock<Ledger>>`.
        self.ensure_actor_for(&inbound.ledger_id);
        let delivered = self
            .ledger_actors
            .lock()
            .unwrap()
            .get(&inbound.ledger_id)
            .map(|handle| {
                handle.try_send(super::ledger_actor::LedgerEvent::Inbound(Box::new(
                    inbound.update.clone(),
                )))
            });
        if delivered == Some(false) {
            self.stale_joined_ledgers
                .lock()
                .unwrap()
                .insert(inbound.ledger_id.clone());
        }

        // ── Equivocation detection ──────────────────────────────────────
        // Against what we hold now, including what the actor has not applied yet. What comes in
        // another way, or binds to the ledger only once a gap closes, the actor reports when it
        // meets it (`LedgerOutbound::Conflict`).
        self.report_conflict(&inbound.ledger_id, &inbound.update);

        // A cosigned non-conforming update is disputed where the replica applies it, however it
        // came (`DepositsHandler::found_cosigned_fault`), not here: the actor may have applied it
        // before this reads the ledger.

        // Previously: skip if it's our own ledger ("stale in-memory state
        // causes the daemon to dispute itself"). Auditing the post-skip
        // flow shows the worry is already covered by other guards:
        //   - validate_incoming_update_hash_chain returns Ok for any
        //     update with seq < next_seq, so echoes of our own commits
        //     pass validation.
        //   - The apply branch only fires when seq == next_seq AND
        //     prev_hash == tip_hash; echoes (seq < next_seq) are skipped.
        //   - The auto-arm branch has its own `is_operator_of_ledger`
        //     guard (lines below) preventing self-dispute even if
        //     validation fails.
        // Dropping the skip lets the daemon ingest its own broadcasts
        // back from the relay as a normal idempotent path — eliminates
        // the `append_update_to_local_jsonl` workaround that the
        // dangerous-testing CLIs needed to keep their disk in sync.

        // Decide what kind of sender this update came from. Three categories:
        //   1. Current operator — legitimate chain extension. Validate; if it
        //      doesn't extend our chain, that's evidence of operator fraud
        //      (members react), or our own local view is stale (we resync).
        //   2. Active quorum member publishing DisputeEnter — a fork branch
        //      start. Don't apply to main; the dispute lives on the fork and
        //      resolves via the lottery, not by mirroring on this chain.
        //   3. Anyone else — random junk. Anyone can sign anything and tag
        //      it with a ledger_id; that doesn't make it our problem.
        //
        // After DisputeAcquire, the operator key changes. If we see a
        // non-operator update on a disputed ledger, re-import via Nostr to
        // pick up the custody transfer before discarding.
        let sender_role = {
            let ledger = ledger_arc.read().unwrap();
            let is_from_operator = inbound.update.operator_id == ledger.state.parent_pubkey;
            let is_from_active_member = ledger
                .state
                .disputing_quorum()
                .iter()
                .any(|m| m.pubkey == inbound.update.operator_id);
            let is_dispute_enter = {
                use deposits_core::tlv::TlvDecode;
                deposits_core::messages::LedgerOperation::tlv_decode(&inbound.update.message)
                    .map(|op| {
                        matches!(
                            op,
                            deposits_core::messages::LedgerOperation::DisputeEnter { .. }
                        )
                    })
                    .unwrap_or(false)
            };
            let in_dispute =
                ledger.state.dispute_state != deposits_core::types::DisputeState::Normal;
            (
                is_from_operator,
                is_from_active_member,
                is_dispute_enter,
                in_dispute,
            )
        };

        let (is_from_operator, is_from_active_member, is_dispute_enter, in_dispute) = sender_role;

        if !is_from_operator {
            if is_from_active_member && is_dispute_enter {
                // Member starting a fork branch. Don't apply to the
                // main chain. But — if the DisputeEnter carries
                // QuorumExpired anchor evidence and we're a quorum
                // member of this ledger, verify the evidence and
                // (if valid) auto-arm on our own fork.
                use deposits_core::tlv::TlvDecode;
                if let Ok(deposits_core::messages::LedgerOperation::DisputeEnter {
                    last_valid_sequence,
                    anchor_block_hash: Some(anchor_hash),
                    anchor_block_height: Some(anchor_height),
                    ..
                }) =
                    deposits_core::messages::LedgerOperation::tlv_decode(&inbound.update.message)
                {
                    self.handle_fork_dispute_enter(
                        &inbound.ledger_id,
                        last_valid_sequence,
                        anchor_hash,
                        anchor_height,
                        inbound.update.operator_id,
                    )
                    .await;
                } else {
                    tracing::info!(
                        "Fork DisputeEnter (no anchor evidence) on ledger {}... from {}... — not applying",
                        &inbound.ledger_id[..16.min(inbound.ledger_id.len())],
                        hex::encode(&inbound.update.operator_id.serialize()[..8]),
                    );
                }
                return;
            }

            if in_dispute {
                // A deposed operator's backlog arrives one update at a time; a full
                // reimport per update starved the main loop (minutes per batch).
                {
                    let mut times = self.last_relay_fetch_times.lock().unwrap();
                    let now = std::time::Instant::now();
                    if times
                        .get(&inbound.ledger_id)
                        .is_some_and(|t| now.duration_since(*t) < Self::RELAY_FETCH_COOLDOWN)
                    {
                        tracing::debug!(
                            "Non-operator update seq {} on disputed ledger {}... — reimported recently; dropping",
                            inbound.update.sequence_number,
                            &inbound.ledger_id[..16.min(inbound.ledger_id.len())],
                        );
                        return;
                    }
                    times.insert(inbound.ledger_id.clone(), now);
                }
                // Custody may have transferred via DisputeAcquire. Re-import
                // to pick up the new operator key, then re-check.
                tracing::info!(
                    "Non-operator update on disputed ledger {}... — re-importing to check for custody transfer",
                    &inbound.ledger_id[..16.min(inbound.ledger_id.len())],
                );
                let _ = self.reimport_joined_ledger(&inbound.ledger_id).await;

                let ledgers = self.handler.ledgers.lock().unwrap();
                let Some(fresh_arc) = ledgers.get(&inbound.ledger_id) else {
                    return;
                };
                let fresh_ledger = fresh_arc.read().unwrap();
                let now_from_operator =
                    inbound.update.operator_id == fresh_ledger.state.parent_pubkey;
                drop(fresh_ledger);
                drop(ledgers);
                if !now_from_operator {
                    tracing::debug!(
                        "Still non-operator after reimport — dropping update seq {} on ledger {}...",
                        inbound.update.sequence_number,
                        &inbound.ledger_id[..16.min(inbound.ledger_id.len())],
                    );
                    return;
                }
                // Operator changed — fall through.
            } else {
                tracing::debug!(
                    "Dropping update seq {} on ledger {}... from non-operator non-member {}...",
                    inbound.update.sequence_number,
                    &inbound.ledger_id[..16.min(inbound.ledger_id.len())],
                    hex::encode(&inbound.update.operator_id.serialize()[..8]),
                );
                return;
            }
        }

        // If the incoming update is ahead of our local copy, try to catch up
        // from the event store first (pure in-memory, no relay I/O).  Only mark
        // as stale for background gap-fill if event store can't bridge the gap.
        {
            let ledger = ledger_arc.read().unwrap();
            let local_seq = ledger.next_sequence();
            let position = ledger.classify_incoming_update(&inbound.update);
            if position == deposits_core::IncomingUpdate::Unlinked {
                // Follows nothing we hold. Not proof (the NonConformingUpdate
                // verifier fails closed on it), so no dispute; the actor
                // refuses to apply it.
                tracing::warn!(
                    "Ledger {}...: update at seq {} does not follow our tip — ignored, not disputable",
                    &inbound.ledger_id[..16.min(inbound.ledger_id.len())],
                    inbound.update.sequence_number,
                );
                return;
            }
            // A skip follows our tip: nothing is missing, it is the fault
            // validation below reports. Only a true gap is backfilled.
            if position == deposits_core::IncomingUpdate::Gap {
                drop(ledger); // release read lock before catch-up
                if !self.hold_early_update(&inbound) {
                    tracing::debug!(
                        "Ledger {}...: ignoring an update at seq {} its operator did not sign",
                        &inbound.ledger_id[..16.min(inbound.ledger_id.len())],
                        inbound.update.sequence_number,
                    );
                    return;
                }
                tracing::info!(
                    "Ledger {}... has gap: local={}, incoming seq={}. Attempting event store catch-up.",
                    &inbound.ledger_id[..16.min(inbound.ledger_id.len())],
                    local_seq,
                    inbound.update.sequence_number,
                );

                // Try to catch up from event store (no relay I/O)
                let caught_up = self.catch_up_ledger_from_event_store(&inbound.ledger_id);

                // Re-check if still behind after catch-up
                let still_behind = {
                    let ledgers = self.handler.ledgers.lock().unwrap();
                    ledgers
                        .get(&inbound.ledger_id)
                        .map(|arc| {
                            let l = arc.read().unwrap();
                            l.next_sequence() < inbound.update.sequence_number
                        })
                        .unwrap_or(true)
                };

                if still_behind {
                    // Mark as stale for background gap-fill (non-blocking)
                    self.stale_joined_ledgers
                        .lock()
                        .unwrap()
                        .insert(inbound.ledger_id.clone());
                    let stale_count = self.stale_joined_ledgers.lock().unwrap().len();
                    metrics::set_stale_joined_ledgers(stale_count);
                    if caught_up > 0 {
                        tracing::info!(
                            "Event store catch-up added {} events but still behind — queued for background fill",
                            caught_up,
                        );
                    } else {
                        tracing::debug!(
                            "Event store has no bridging events — queued for background fill",
                        );
                    }
                } else if caught_up > 0 {
                    tracing::info!(
                        "Event store catch-up bridged the gap (+{} events)",
                        caught_up,
                    );
                }
            }
        }

        // Validate the update (hash chain only — signature format is not yet
        // standardised across the codebase, so signature failures are dropped
        // rather than treated as disputes)
        let validation_result = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let Some(ledger_arc) = ledgers.get(&inbound.ledger_id).cloned() else {
                return;
            };
            drop(ledgers);

            let ledger = ledger_arc.read().unwrap();

            // Skip if already in dispute state
            if ledger.state.dispute_state != deposits_core::types::DisputeState::Normal {
                return;
            }

            ledger.validate_incoming_update_hash_chain(&inbound.update)
        };

        if let Err(e) = validation_result {
            tracing::warn!(
                "!!! INVALID UPDATE DETECTED on ledger {}...: {:?}",
                &inbound.ledger_id[..16.min(inbound.ledger_id.len())],
                e
            );
            tracing::warn!(
                "  From operator: {}...",
                hex::encode(inbound.update.operator_id.serialize())[..16].to_string()
            );
            tracing::warn!("  Sequence: {}", inbound.update.sequence_number);

            // The operator must not auto-arm its OWN ledger. Members fork
            // when they detect invalid history; the operator only initiates
            // recovery from the legitimate side. If the operator forks
            // itself in response to a member's fork update (which validates
            // as "invalid" against the operator's main chain), we end up
            // with a self-fork whose reconstructed Taproot voter set
            // disagrees with the on-chain UTXO — every confiscation attempt
            // then fails with "Witness program hash mismatch".
            if self.is_operator_of_ledger(&inbound.ledger_id) {
                tracing::debug!(
                    "Operator does not auto-arm own ledger — fork updates are normal during dispute"
                );
                return;
            }

            // The last valid update is our tip: the faulty update follows it.
            let last_valid_seq = {
                let ledgers = self.handler.ledgers.lock().unwrap();
                ledgers
                    .get(&inbound.ledger_id)
                    .map(|arc| arc.read().unwrap().next_sequence().saturating_sub(1))
                    .unwrap_or_else(|| inbound.update.sequence_number.saturating_sub(1))
            };

            // Auto-arm for the dispute
            tracing::info!("Auto-arming for dispute...");
            match self
                .auto_arm_for_dispute(&inbound.ledger_id, last_valid_seq)
                .await
            {
                Ok(false) => {}
                Ok(true) => {
                    tracing::info!("Successfully auto-armed for dispute on invalid update");
                }
                Err(e) => {
                    tracing::error!("Failed to auto-arm for dispute: {}", e);
                }
            }
        }
        // Validated update apply + persist happens in the LedgerActor
        // (forwarded via `try_send(LedgerEvent::Inbound)` earlier in
        // this function). The previous duplicate apply here raced
        // against the actor on the write lock; consolidating to the
        // actor keeps the apply path single-writer.
    }

    /// Handle a fork-branch `DisputeEnter` carrying QuorumExpired
    /// anchor evidence (received via kind:9100). Runs the verifier in
    /// `deposits-core/src/operation_validation.rs` against our own
    /// block oracle + ledger state; only auto-arms if all three checks
    /// pass (oracle confirms hash at asserted height, height exceeds
    /// our recorded `quorum_expiry`, fork point equals our main-chain
    /// tip).
    ///
    /// Refusal logs the structured reason. The peer's DisputeEnter
    /// still exists on the relay — they just won't have our arm
    /// participating, which (alongside other honest members' refusals)
    /// means their fork can't reach majority for confiscation.
    pub(crate) async fn handle_fork_dispute_enter(
        &self,
        ledger_id: &str,
        last_valid_sequence: u64,
        anchor_block_hash: [u8; 32],
        anchor_block_height: u32,
        disputer_pubkey: bitcoin::secp256k1::PublicKey,
    ) {
        let ledger_prefix = &ledger_id[..16.min(ledger_id.len())];

        // Snapshot ledger state (operator, quorum_expiry, tip sequence,
        // is-this-our-ledger, are-we-a-member) under the lock. Drop
        // the guard before any await.
        let snapshot = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let arc = match ledgers.get(ledger_id) {
                Some(a) => a.clone(),
                None => {
                    tracing::debug!(
                        "fork DisputeEnter for unknown ledger {}; ignoring",
                        ledger_prefix
                    );
                    return;
                }
            };
            drop(ledgers);
            let l = arc.read().unwrap();
            let we_are_operator = l.operator_key() == self.node_id;
            let we_are_member = l
                .state
                .disputing_quorum()
                .iter()
                .any(|m| m.pubkey == self.node_id);
            // A custodian that has begun no quorum: the expiry is the ended quorum's, and no
            // ground against it (DEP-06 §Phase 4). We do not join a peer's dispute on it.
            let quorum_expiry = if l.state.awaits_custodian_begin() {
                None
            } else {
                l.state.quorum_expiry
            };
            let tip_seq = l.state.sequence;
            (we_are_operator, we_are_member, quorum_expiry, tip_seq)
        };
        let (we_are_operator, we_are_member, quorum_expiry, tip_seq) = snapshot;

        // Operator of own ledger doesn't auto-arm (we can't dispute
        // our own ledger). Non-members don't auto-arm (we have no
        // standing).
        if we_are_operator {
            tracing::debug!(
                "fork DisputeEnter on our own ledger {} from {}... — skipping (operator doesn't auto-arm)",
                ledger_prefix,
                hex::encode(&disputer_pubkey.serialize()[..8])
            );
            return;
        }
        if !we_are_member {
            tracing::debug!(
                "fork DisputeEnter on {} from {}... — we're not a quorum member; skipping",
                ledger_prefix,
                hex::encode(&disputer_pubkey.serialize()[..8])
            );
            return;
        }

        let quorum_expiry = match quorum_expiry {
            Some(e) => e,
            None => {
                tracing::warn!(
                    "fork DisputeEnter on {} but ledger has no quorum_expiry; cannot verify",
                    ledger_prefix
                );
                return;
            }
        };

        // Verify the cited anchor evidence. The oracle uses our wallet's
        // esplora client (same one `verify_fraud_broadcast` uses).
        let oracle = &*self.wallet;
        if let Err(reason) =
            deposits_core::operation_validation::validate_dispute_enter_quorum_expired(
                &anchor_block_hash,
                anchor_block_height,
                last_valid_sequence,
                quorum_expiry,
                tip_seq,
                oracle,
            )
        {
            tracing::warn!(
                "Refusing to arm on fork DisputeEnter for {} (from {}...): {}",
                ledger_prefix,
                hex::encode(&disputer_pubkey.serialize()[..8]),
                reason
            );
            return;
        }

        // DEP-05 §"The wait before an expiry dispute": one member's early entry does not shorten the
        // operator's time. Ours follows from our own sweep.
        if self.expiry_dispute_is_early(ledger_id) {
            tracing::info!("Fork DisputeEnter for {ledger_prefix}: its operator still has time; not entering yet");
            return;
        }

        tracing::info!(
            "Fork DisputeEnter for {} verified (anchor height {} > quorum_expiry {}, fork at tip seq {}); auto-arming with our own anchor",
            ledger_prefix, anchor_block_height, quorum_expiry, tip_seq,
        );

        // Auto-arm with FRESH anchor evidence from our own block oracle
        // — don't echo the disputer's; commit to what we observe. Use
        // `fetch_block_info()` (live chain query) rather than
        // `get_block_height()` (returns the wallet's cached value),
        // because BDK's background sync lags far behind the live tip
        // during burst-mining: the daemon's chain_backend may already
        // confirm the disputer's anchor (live) while the wallet cache is
        // still hundreds of blocks behind. Recording the stale cached
        // height as our own anchor produces an anchor < quorum_expiry —
        // the very predicate we just verified the disputer's anchor
        // satisfies — and peers refuse to arm against our fork.
        // An entry anchored at no block has no grounds, and would keep us out of the lottery.
        let (our_height, our_hash) = match self.wallet.fetch_block_info() {
            Ok(tip) => tip,
            Err(e) => {
                tracing::warn!("not entering {ledger_prefix}'s dispute yet: no tip read ({e})");
                return;
            }
        };
        match self
            .auto_arm_for_dispute_with_anchor(
                ledger_id,
                last_valid_sequence,
                Some((our_hash, our_height)),
            )
            .await
        {
            Ok(false) => {}
            Ok(true) => tracing::info!("Armed on verified fork DisputeEnter for {}", ledger_prefix),
            Err(e) => tracing::warn!(
                "Failed to auto-arm after verifying fork DisputeEnter for {}: {}",
                ledger_prefix,
                e
            ),
        }
    }

    /// Whether a Kind 9103 notice is signed by a member of the quorum that may dispute the ledger.
    fn notice_is_a_members(&self, d: &crate::nostr::LedgerDispute) -> Result<(), String> {
        use bitcoin::secp256k1::{schnorr::Signature, Message, Secp256k1};
        use std::str::FromStr;
        let by = PublicKey::from_str(&d.disputer_pubkey).map_err(|e| e.to_string())?;
        let seated = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers.get(&d.ledger_id).is_some_and(|arc| {
                let l = arc.read().unwrap();
                l.state.disputing_quorum().iter().any(|m| m.pubkey == by)
            })
        };
        if !seated {
            return Err(format!("{by} is not a member of that ledger's quorum"));
        }
        let sig = Signature::from_str(&d.signature).map_err(|e| e.to_string())?;
        Secp256k1::verification_only()
            .verify_schnorr(
                &sig,
                &Message::from_digest(d.signing_digest()?),
                &by.x_only_public_key().0,
            )
            .map_err(|_| "its signature does not verify".to_string())
    }

    /// Handle a dispute notification from Nostr
    #[tracing::instrument(name = "handle_dispute", skip(self, dispute), fields(ledger = &dispute.ledger_id[..16.min(dispute.ledger_id.len())]))]
    pub(crate) async fn handle_dispute(&self, dispute: crate::nostr::LedgerDispute) {
        tracing::warn!(
            "!!! DISPUTE RECEIVED for ledger {}...: {} (by {}...)",
            &dispute.ledger_id[..16.min(dispute.ledger_id.len())],
            dispute.reason,
            &dispute.disputer_pubkey[..16.min(dispute.disputer_pubkey.len())]
        );

        tracing::warn!("  Last valid seq: {}", dispute.last_valid_sequence);
        if let Some(vs) = dispute.violation_sequence {
            tracing::warn!("  Violation seq: {}", vs);
        }

        // Check if we're a quorum member of this ledger
        let is_member = self.is_quorum_member_of_ledger(&dispute.ledger_id);
        if !is_member {
            tracing::info!("Not a quorum member of this ledger, skipping auto-arm");
            return;
        }

        // A notice is a lead, never a ground: anyone can publish one, and acting on it forks the
        // ledger where it says. Only a member's counts, and where arms need grounds (DEP-03
        // §Grounded arms) only once we hold a proof to cite; without one we would not enter.
        if let Err(why) = self.notice_is_a_members(&dispute) {
            tracing::warn!("Ignoring the dispute notice: {why}");
            return;
        }
        // A lapsed quorum is no lead against a custodian that has begun none (DEP-06 §Phase 4).
        if super::expiry_watch::is_expiry_reason(&dispute.reason)
            && self.awaits_custodian_begin(&dispute.ledger_id)
        {
            tracing::info!(
                "Ignoring the dispute notice: its custodian has begun no quorum to lapse"
            );
            return;
        }
        if super::expiry_watch::is_expiry_reason(&dispute.reason)
            && self.expiry_dispute_is_early(&dispute.ledger_id)
        {
            tracing::info!("Dispute notice on a lapsed quorum: its operator still has time");
            return;
        }
        if self.ledger_grounds_arms(&dispute.ledger_id)
            && self.cited_grounds(&dispute.ledger_id).await.is_none()
        {
            tracing::info!("Ignoring the dispute notice: no proof we can cite");
            return;
        }

        tracing::info!("We are a quorum member - auto-participating in dispute");

        // Auto-arm for the dispute
        match self
            .auto_arm_for_dispute(&dispute.ledger_id, dispute.last_valid_sequence)
            .await
        {
            Ok(false) => {}
            Ok(true) => {
                tracing::info!("Successfully auto-armed for dispute");
            }
            Err(e) => {
                tracing::error!("Failed to auto-arm for dispute: {}", e);
                tracing::warn!(
                    "Manual intervention required: Run 'recovery arm {}'",
                    dispute.ledger_id
                );
            }
        }
    }

    /// Fully verify a fraud broadcast against our own view of the world.
    ///
    /// A fraud notice (kind:9101, or one re-fetched off the relay during a
    /// confiscation decision) is a SIGNAL to verify, never authoritative on its
    /// own — anyone can publish a well-formed-looking `FraudBroadcast` carrying
    /// any `proof_type`. This gap-fills the referenced ledgers from the relay,
    /// then runs the protocol-layer `verify_fraud_broadcast` (per-type
    /// evidence, plus structural + embedding + causal chain for
    /// embedding-required types) plus the
    /// `WinnerCollateralDeviation` on-chain step. `Ok(())` means the fault is
    /// real. Shared by the inbound receive path (`handle_fraud_proof`) and the
    /// confiscation proof-type resolver so both ground on identical checks.
    /// [`Self::verify_fraud_broadcast_inner`], remembering every broadcast that verifies by its
    /// proof hash, so a `DisputeEnter` acting on it can carry it as its grounds (DEP-02 TLV 345,
    /// DEP-03 §Grounded arms).
    pub(crate) async fn verify_fraud_broadcast_locally(
        &self,
        broadcast: &deposits_core::fraud::FraudBroadcast,
    ) -> Result<(), String> {
        let r = self
            .verify_fraud_broadcast_inner(broadcast, None)
            .await;
        if r.is_ok() {
            remember_broadcast(broadcast);
        }
        r
    }

    /// DEP-03 §Grounded arms: a carried proof's evidence verifies (DEP-06 §Verification, the
    /// per-type check). Its embedding is not asked for: the `DisputeEnter` that carries it is a
    /// signed, dated update on a fork of the accused ledger, which is what an embedding gives.
    /// It is judged on the chain that fork left, at `last_valid_sequence`.
    pub(crate) async fn verify_fraud_grounds(
        &self,
        broadcast: &deposits_core::fraud::FraudBroadcast,
        last_valid_sequence: u64,
    ) -> Result<(), String> {
        self.verify_fraud_broadcast_inner(broadcast, Some(last_valid_sequence))
            .await
    }

    async fn verify_fraud_broadcast_inner(
        &self,
        broadcast: &deposits_core::fraud::FraudBroadcast,
        grounds_at: Option<u64>,
    ) -> Result<(), String> {
        let evidence_only = grounds_at.is_some();
        let mut lapse_stands = false;
        if let Some(f) = self.chain_fault() {
            return Err(format!("{}{}", deposits_core::fraud::NO_VERDICT, f.why));
        }
        // A log we keep but do not vouch for proves nothing.
        let id = &broadcast.proof.ledger_id;
        let before = fraud_proof_last_valid_seq(&broadcast.proof.evidence, id, u64::MAX);
        if let Some(why) = self.handler.unvouched(id, before) {
            return Err(why);
        }
        // DEP-06 "Verify before publishing": a NonConformingUpdate on a ledger we hold is judged
        // from our newest verified checkpoint (made by replay, never copied from the live state)
        // and the updates after it, so a long ledger whose early history we no longer hold can
        // still be judged. When the checkpoint cannot judge it (the fault is older, or does not
        // chain onto what we hold), fall through to the full-history verification below.
        if let deposits_core::fraud::FraudEvidence::NonConformingUpdate { .. } =
            &broadcast.proof.evidence
        {
            let arc = self
                .handler
                .ledgers
                .lock()
                .unwrap()
                .get(&broadcast.proof.ledger_id)
                .cloned();
            if let Some(arc) = arc {
                let l = arc.read().unwrap();
                if let Some(cp) = &l.verified_checkpoint {
                    let first = l.history.first().map_or(0, |u| u.sequence_number);
                    let start = cp.seq.checked_sub(first).map(|i| i as usize);
                    if let Some(seg) = start.and_then(|i| l.history.get(i..)) {
                        if seg.first().is_some_and(|u| u.sequence_number == cp.seq) {
                            let authorizer = deposits_core::dep16::Dep16Authorizer::new();
                            match deposits_core::fraud::verify_non_conforming_update_from(
                                &broadcast.proof,
                                &cp.state,
                                seg,
                                &authorizer,
                            ) {
                                Ok(verdict) => return verdict,
                                Err(why) => tracing::debug!(
                                    "checkpoint cannot judge the proof on {}… ({}); full history",
                                    &broadcast.proof.ledger_id
                                        [..16.min(broadcast.proof.ledger_id.len())],
                                    why
                                ),
                            }
                        }
                    }
                }
            }
        }
        // 0. Gap-fill any referenced ledgers we don't already have.
        //    `verify_fraud_broadcast` queries the LedgerProvider for the
        //    accused ledger, the embedding ledger AND every causal-chain
        //    link's ledger (the latter two only for embedding-required
        //    types); missing → reject. Cosigners only hold replicas of
        //    ledgers they joined, so pre-fetch from the durable relay before
        //    verifying. A self-evident proof may carry no embedding, so the
        //    accused ledger is named explicitly.
        let mut needed: std::collections::HashSet<String> =
            std::iter::once(broadcast.proof.ledger_id.clone()).collect();
        if broadcast.proof.requires_embedding() {
            if let Some(embedding) = &broadcast.embedding {
                needed.insert(embedding.ledger_id.clone());
            }
            for link in &broadcast.causal_chain {
                needed.insert(link.ledger_id.clone());
            }
        }
        // Evidence can name further ledgers whose history its verifier
        // replays: NonConformingCosignature's fault ledger, and the member
        // ledger of StaleCosign / DisputeDereliction.
        match &broadcast.proof.evidence {
            deposits_core::fraud::FraudEvidence::NonConformingCosignature {
                fault_ledger_id,
                ..
            } => {
                needed.insert(fault_ledger_id.clone());
            }
            deposits_core::fraud::FraudEvidence::UnauthorizedVaultSpend {
                spent_ledger_id, ..
            } => {
                needed.insert(spent_ledger_id.clone());
            }
            deposits_core::fraud::FraudEvidence::StaleCosign {
                member_ledger_id, ..
            } => {
                needed.insert(member_ledger_id.clone());
            }
            deposits_core::fraud::FraudEvidence::DisputeDereliction {
                member_ledger_id,
                original_proof,
                ..
            } => {
                needed.insert(member_ledger_id.clone());
                needed.insert(original_proof.ledger_id.clone());
            }
            _ => {}
        }
        for lid in needed.iter().filter(|l| **l != broadcast.proof.ledger_id) {
            if let Some(why) = self.handler.unvouched(lid, u64::MAX) {
                return Err(why);
            }
        }
        for lid in &needed {
            // Only a ledger id can be fetched; anything else (e.g. a fork tracking key a faulty
            // producer named) would cost a full relay walk per copy of the proof and still fail.
            if lid.len() != 64 || !lid.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let have = {
                let ledgers = self.handler.ledgers.lock().unwrap();
                ledgers.contains_key(lid)
            };
            if have {
                continue;
            }
            if let Err(e) = self.reimport_joined_ledger(lid).await {
                tracing::warn!(
                    "Fraud-proof gap-fill failed for ledger {}: {} \
                     (verification will refuse if this ledger is referenced)",
                    &lid[..16.min(lid.len())],
                    e
                );
            }
        }

        // DEP-06 §Spend challenge: what answers the spend, gathered before the (sync) verdict. The
        // confiscation the rules rebuild from public state (whoever we are and whatever we saw),
        // or the QuorumBegin that is the child of the spend's anchor and names it, found among
        // our replica, the relay's copies and the answers published to challenges. Finding
        // nothing proves nothing here: the proof itself must be unanchored or lapsed.
        let mut confiscation_answer = false;
        let mut spend_read: Option<([u8; 32], [u8; 32], deposits_core::fraud::ChainOutput)> = None;
        let mut answers_readable = true;
        let mut answer_pool: Vec<deposits_core::types::SignedLedgerUpdate> = Vec::new();
        if let deposits_core::fraud::FraudEvidence::UnauthorizedVaultSpend {
            spent_ledger_id,
            spend_tx_hex,
            spend_block_hash,
            challenge_update,
            ..
        } = &broadcast.proof.evidence
        {
            if let Some(tx) = hex::decode(spend_tx_hex)
                .ok()
                .and_then(|b| bitcoin::consensus::deserialize::<bitcoin::Transaction>(&b).ok())
            {
                if deposits_core::tapscript_reserves::anchor_of(&tx).is_some() {
                    let relay = self
                        .fetch_ledger_updates_paginated_filtered(spent_ledger_id, &[])
                        .await;
                    let parties = self.parties_known(spent_ledger_id, &relay);
                    // DEP-06: a lapse is judged over every answer published (re-read now, not only
                    // what our subscription delivered), and only where answers can be read.
                    if challenge_update.is_some() {
                        match self
                            .nostr
                            .fetch_challenge_answers(
                                spent_ledger_id,
                                &parties,
                                Some(&hex::encode(tx.compute_txid().to_byte_array())),
                            )
                            .await
                        {
                            Ok(answers) => {
                                self.keep_challenge_answers(spent_ledger_id, &answers, &parties)
                            }
                            Err(_) => answers_readable = false,
                        }
                    }
                    // A confiscation is the rebuild as of the spend's block: the height is the
                    // one our own chain holds the spend at, read once and judged on below, never
                    // the height of whatever block the proof names.
                    let txid = tx.compute_txid().to_byte_array();
                    let read = deposits_core::fraud::BlockOracle::output_in_block(
                        &*self.wallet,
                        &txid,
                        0,
                        spend_block_hash,
                    );
                    if let deposits_core::fraud::ChainOutput::Paid { height, .. } = &read {
                        let verdict = self
                            .confiscation_verdict(
                                spent_ledger_id,
                                &tx,
                                Some(*height),
                                super::confiscation_rebuild::Asker::Proof,
                            )
                            .await;
                        confiscation_answer = verdict == Some(true);
                        // it may be the answer: no lapse is judged until we can say
                        answers_readable &= verdict.is_some();
                    }
                    spend_read = Some((txid, *spend_block_hash, read));
                    answer_pool = self.whole_replica(spent_ledger_id).await;
                    if relay.is_empty() {
                        answers_readable = false;
                    }
                    if relay.is_empty() && answer_pool.is_empty() {
                        return Err(format!(
                            "UnauthorizedVaultSpend: {}spent ledger {} is held neither here nor on a relay",
                            deposits_core::fraud::NO_VERDICT,
                            spent_ledger_id
                        ));
                    }
                    answer_pool.extend(relay);
                    answer_pool.extend(self.handler.spend_answers_for(spent_ledger_id));
                }
            }
        }

        // DEP-06 proof 11: the accused's history is the chain ending at its proof_update, the
        // base up to the fork point and then the winner's fork. A member that lost the lottery
        // does not follow that fork, so rebuild the chain from our updates and the relay's.
        let mut overrides: std::collections::HashMap<
            String,
            Vec<deposits_core::types::SignedLedgerUpdate>,
        > = std::collections::HashMap::new();
        let mut fork_pool: Vec<deposits_core::types::SignedLedgerUpdate> = Vec::new();
        if let deposits_core::fraud::FraudEvidence::UnhonouredObligation {
            proof_update,
            uncredited_proof,
            ..
        } = &broadcast.proof.evidence
        {
            use deposits_core::TlvDecode;
            let lid = broadcast.proof.ledger_id.clone();
            if let Some(tip) = hex::decode(proof_update)
                .ok()
                .and_then(|b| deposits_core::types::SignedLedgerUpdate::decode_authentic(&b).ok())
            {
                let mut pool: Vec<deposits_core::types::SignedLedgerUpdate> = {
                    let ledgers = self.handler.ledgers.lock().unwrap();
                    ledgers
                        .iter()
                        .filter(|(k, _)| k.starts_with(&lid))
                        .flat_map(|(_, a)| a.read().unwrap().history.clone())
                        .collect()
                };
                // A payment is judged by what is on record (DEP-06 §Residue), perhaps on the fork
                // of a participant we do not hold.
                if !uncredited_proof.is_empty()
                    || deposits_core::fraud::chain_through(&pool, &tip).is_none()
                {
                    pool.extend(self.whole_replica(&lid).await);
                    pool.extend(self.fetch_all_ledger_updates_paginated(&lid).await);
                }
                let through = deposits_core::fraud::chain_through(&pool, &tip);
                // Whatever the chain is: of two forks a member signed, we may hold only one.
                fork_pool = pool;
                match through {
                    Some(chain) => {
                        overrides.insert(lid, chain);
                    }
                    None => tracing::warn!(
                        "UnhonouredObligation on {}: the chain through its proof update is not \
                         complete on the relay; judging against our replica",
                        &lid[..16.min(lid.len())]
                    ),
                }
            }
        }

        // What rests on a ledger's chain from its start is judged on all of it: memory holds the
        // newest updates only. An uncredited payment: who sat in the accused's quorums. A vault
        // spend: its QuorumBegin and the rotation that answers it. A dereliction: the dispute the
        // accused was in, or not.
        let rests_on = {
            use deposits_core::fraud::FraudEvidence::*;
            match &broadcast.proof.evidence {
                UncreditedOnchain { .. } | UncreditedMigration { .. } | UncreditedLightning { .. } => {
                    Some(&broadcast.proof.ledger_id)
                }
                UnauthorizedVaultSpend { spent_ledger_id, .. } => Some(spent_ledger_id),
                DisputeDereliction { original_proof, .. } => Some(&original_proof.ledger_id),
                _ => None,
            }
        };
        if let Some(lid) = rests_on {
            if self.handler.ledgers.lock().unwrap().contains_key(lid) {
                overrides.insert(lid.clone(), self.whole_replica(lid).await);
            }
        }

        // A migration proof rests on its source's ledger too: our replica's, what the relays prove,
        // and what the proof brought of it.
        let mut sources: Vec<Vec<deposits_core::types::SignedLedgerUpdate>> = Vec::new();
        let migration = match &broadcast.proof.evidence {
            deposits_core::fraud::FraudEvidence::DisputeDereliction { original_proof, .. } => {
                &original_proof.evidence
            }
            e => e,
        };
        if let deposits_core::fraud::FraudEvidence::UncreditedMigration {
            source_qb_update,
            source_chain,
            ..
        } = migration
        {
            use deposits_core::TlvDecode;
            let dec = |h: &String| {
                deposits_core::types::SignedLedgerUpdate::tlv_decode(&hex::decode(h).ok()?).ok()
            };
            if let Some(qb) = dec(source_qb_update) {
                let carried = if source_chain.len() <= deposits_core::fraud::MAX_SOURCE_CHAIN {
                    source_chain.iter().filter_map(dec).collect()
                } else {
                    Vec::new()
                };
                sources = self
                    .source_chains(&hex::encode(qb.ledger_id), carried)
                    .await;
            }
        }

        // Structural + embedding + causal chain + per-type evidence — all in
        // the protocol-layer verifier so unit tests exercise the same path.
        struct DaemonLedgers<'a> {
            answers_through: u64,
            node: &'a Node,
            fork_pool: &'a [deposits_core::types::SignedLedgerUpdate],
            sources: &'a [Vec<deposits_core::types::SignedLedgerUpdate>],
            handler: &'a Arc<crate::handler::DepositsHandler>,
            overrides: &'a std::collections::HashMap<
                String,
                Vec<deposits_core::types::SignedLedgerUpdate>,
            >,
        }
        impl<'a> deposits_core::fraud::LedgerProvider for DaemonLedgers<'a> {
            fn answers_through(&self) -> u64 {
                self.answers_through
            }
            fn claimed_members(
                &self,
                acquire: &deposits_core::types::SignedLedgerUpdate,
            ) -> Result<Vec<(bitcoin::XOnlyPublicKey, [u8; 20])>, String> {
                self.node.claimed_members(acquire)
            }
            fn source_chains(
                &self,
                _: &[u8; 32],
                _: &[deposits_core::types::SignedLedgerUpdate],
            ) -> Vec<Vec<deposits_core::types::SignedLedgerUpdate>> {
                self.sources.to_vec()
            }
            fn vault_script(
                &self,
                qb: &deposits_core::types::SignedLedgerUpdate,
            ) -> Result<Vec<u8>, deposits_core::fraud::Unproven> {
                deposits_core::vault_spend::vault_script(qb)
            }
            fn ledger_history(
                &self,
                ledger_id: &str,
            ) -> Option<Vec<deposits_core::types::SignedLedgerUpdate>> {
                if let Some(chain) = self.overrides.get(ledger_id) {
                    return Some(chain.clone());
                }
                let ledgers = self.handler.ledgers.lock().unwrap();
                ledgers
                    .get(ledger_id)
                    .map(|arc| arc.read().unwrap().history.clone())
            }
            fn ledger_forks(
                &self,
                ledger_id: &str,
            ) -> Vec<deposits_core::types::SignedLedgerUpdate> {
                if !self.fork_pool.is_empty() {
                    return self.fork_pool.to_vec();
                }
                let ledgers = self.handler.ledgers.lock().unwrap();
                ledgers
                    .iter()
                    .filter(|(k, _)| k.as_str() != ledger_id && k.starts_with(ledger_id))
                    .flat_map(|(k, arc)| {
                        // Our old fork logs hold their base's last update signed again with our
                        // key (see `sign_last_update_held`): that one is no evidence.
                        let from = super::fork_publish::fork_key_last_valid_seq(k).unwrap_or(0);
                        let mut history = arc.read().unwrap().history.clone();
                        history.retain(|u| {
                            u.sequence_number < from || u.verify_operator_signature().is_ok()
                        });
                        history
                    })
                    .collect()
            }
            // Our replayed checkpoint, so a binding verifier still binds once the in-memory
            // history is trimmed to HISTORY_RETAIN (signet 2026-11-20: ref7 refused its own
            // Equivocation on 5effb9e8 at seq 432510 for want of the genesis).
            fn ledger_checkpoint(
                &self,
                ledger_id: &str,
            ) -> Option<deposits_core::types::LedgerState> {
                let ledgers = self.handler.ledgers.lock().unwrap();
                let l = ledgers.get(ledger_id)?.read().unwrap();
                let cp = l.verified_checkpoint.as_ref()?;
                (cp.state.sequence == cp.seq && cp.state.chain_tip_hash == cp.chain_hash)
                    .then(|| cp.state.clone())
            }
        }
        // Synchronous structural + embedding + causal + per-type evidence
        // check. provider/oracle are created and used entirely within these
        // sync calls (no await follows), so no non-Send guard is held across
        // an await — keeps this helper usable from spawned (Send) tasks like
        // the confiscation driver.
        let provider = DaemonLedgers {
            answers_through: grounds_at.unwrap_or(u64::MAX),
            node: self,
            fork_pool: &fork_pool,
            sources: &sources,
            handler: &self.handler,
            overrides: &overrides,
        };
        // The wallet's chain lookups fail closed (no answer is no confirmation, and no verdict on
        // a payment), so the verifier's chain checks can't be spoofed.
        let oracle = &*self.wallet;
        // Witnesses are judged with the dep-16 descriptor verifier, the one
        // the replica's apply_and_check uses: a proof of a forged spend
        // verifies here whether or not we watched the update land.
        let authorizer = deposits_core::dep16::Dep16Authorizer::new();
        // A chain that stops short of the QuorumBegin a vault-spend proof names says nothing of it: not
        // "no such QuorumBegin", which refused a true proof for good wherever a relay cut the ledger short.
        if let deposits_core::fraud::FraudEvidence::UnauthorizedVaultSpend {
            spent_ledger_id,
            governing_quorumbegin_seq: governing,
            ..
        } = &broadcast.proof.evidence
        {
            use deposits_core::fraud::LedgerProvider;
            let held = provider.ledger_history(spent_ledger_id).unwrap_or_default();
            if !held.iter().any(|u| u.sequence_number >= *governing) {
                return Err(format!(
                    "UnauthorizedVaultSpend: {}the spent ledger is not held as far as seq {governing}",
                    deposits_core::fraud::NO_VERDICT
                ));
            }
        }
        if evidence_only {
            deposits_core::fraud::verify_fraud_evidence(
                &broadcast.proof,
                &provider,
                oracle,
                &authorizer,
            )?;
        } else {
            deposits_core::fraud::verify_fraud_broadcast(
                broadcast,
                &provider,
                oracle,
                &authorizer,
            )?;
        }

        // It stands on what we heard. The accused may have entered or armed while we were away: the
        // relays are asked, to the end, before it is convicted of sitting the dispute out.
        if let deposits_core::fraud::FraudEvidence::DisputeDereliction { original_proof, .. } =
            &broadcast.proof.evidence
        {
            use deposits_core::fraud::LedgerProvider;
            let mut pool = provider.ledger_forks(&original_proof.ledger_id);
            let accused = (broadcast.proof.accused.parse::<PublicKey>())
                .map_err(|e| format!("DisputeDereliction: the accused's key: {e}"))?;
            let accused = [accused.x_only_public_key().0.serialize()];
            let acts = self.dispute_acts(&original_proof.ledger_id, &accused).await;
            pool.extend(acts.map_err(|e| {
                format!("DisputeDereliction: {}who acted: {e}", deposits_core::fraud::NO_VERDICT)
            })?);
            let provider = DaemonLedgers {
                answers_through: grounds_at.unwrap_or(u64::MAX),
                node: self,
                fork_pool: &pool,
                sources: &sources,
                handler: &self.handler,
                overrides: &overrides,
            };
            deposits_core::fraud::verify_fraud_evidence(
                &broadcast.proof,
                &provider,
                oracle,
                &authorizer,
            )?;
            self.nobody_unheard(broadcast).await?;
        }

        // WinnerCollateralDeviation's evidence is the on-chain claim TX,
        // which the pure verifier can't fetch. The type is self-evident, so
        // no embedding check stands in for it: both the receive path and the
        // confiscation resolver must run this step.
        // UnauthorizedVaultSpend's witness check needs the reserves tapscript
        // tree, which lives in deposits-core: run it here against the spent
        // ledger's replica. Excused: the recorded rotations, and a confiscation
        // we built ourselves (no QuorumBegin records it).
        if let deposits_core::fraud::FraudEvidence::UnauthorizedVaultSpend {
            spent_ledger_id, ..
        } = &broadcast.proof.evidence
        {
            use deposits_core::fraud::LedgerProvider;
            let history = provider
                .ledger_history(spent_ledger_id)
                .ok_or("UnauthorizedVaultSpend: spent ledger not available")?;
            let governing = match &broadcast.proof.evidence {
                deposits_core::fraud::FraudEvidence::UnauthorizedVaultSpend {
                    governing_quorumbegin_seq,
                    ..
                } => *governing_quorumbegin_seq,
                _ => 0,
            };
            // The spend as it was read when its answer was looked for (above), so the verdict
            // and the answer rest on one reading of the chain.
            let chain = SpendRead {
                chain: &*self.wallet,
                read: spend_read.as_ref(),
            };
            let answered = |txid: &[u8; 32], anchor: &[u8; 32], tier: usize| {
                confiscation_answer
                    || deposits_core::vault_spend::rotation_answer(
                        &answer_pool,
                        &history,
                        governing,
                        anchor,
                        txid,
                        tier,
                    )
                    .is_some()
            };
            deposits_core::vault_spend::verify_unauthorized_vault_spend_read(
                &broadcast.proof,
                &history,
                &chain,
                &answered,
                answers_readable,
            )
            .map_err(|e| format!("UnauthorizedVaultSpend: {}", e))?;
            lapse_stands = matches!(
                &broadcast.proof.evidence,
                deposits_core::fraud::FraudEvidence::UnauthorizedVaultSpend { challenge_update: Some(_), .. }
            );
        }
        if lapse_stands {
            self.nobody_unheard(broadcast).await?;
        }

        if matches!(
            broadcast.proof.proof_type,
            deposits_core::fraud::FraudProofType::WinnerCollateralDeviation
        ) {
            self.verify_winner_collateral_deviation_onchain(broadcast, oracle)
                .map_err(|e| format!("WinnerCollateralDeviation: {}", e))?;
        }
        Ok(())
    }

    /// `broadcast` verifies, and rests on somebody's silence: no verdict while a relay that may hold
    /// its answer is gone.
    async fn nobody_unheard(&self, broadcast: &deposits_core::fraud::FraudBroadcast) -> Result<(), String> {
        let hash = broadcast.proof.same_fault();
        let what = super::parked_proofs::parked_name(&broadcast.proof.ledger_id, &hash);
        match self.unheard(&what).await {
            Some(why) => Err(format!("{}{why}", deposits_core::fraud::NO_VERDICT)),
            None => Ok(()),
        }
    }

    /// [`Self::judge_fraud_proof`], of one that came.
    pub(crate) async fn handle_fraud_proof(&self, fp: crate::nostr::FraudProofEvent) {
        self.judge_fraud_proof(fp).await;
    }

    /// Handle an incoming fraud proof broadcast.
    ///
    /// Verifies the proof (its evidence, plus the embedding and causal chain
    /// for embedding-required types), then checks if we're a quorum member.
    /// If so, initiates a custody dispute.
    #[tracing::instrument(name = "handle_fraud_proof", skip(self, fp), fields(ledger = &fp.broadcast.proof.ledger_id[..16.min(fp.broadcast.proof.ledger_id.len())]))]
    pub(crate) async fn judge_fraud_proof(&self, fp: crate::nostr::FraudProofEvent) -> Judged {
        let broadcast = &fp.broadcast;
        let ledger_id = &broadcast.proof.ledger_id;

        tracing::warn!(
            "Processing fraud proof: {:?} against {} on ledger {}...",
            broadcast.proof.proof_type,
            &broadcast.proof.accused[..16.min(broadcast.proof.accused.len())],
            &ledger_id[..16.min(ledger_id.len())]
        );

        // Only a quorum member of the accused ledger acts on a proof (step 4),
        // so a non-member stops here. Verifying first gap-filled every ledger
        // the proof names from the relay: contagion proofs name each of the
        // accused's operated ledgers, and the re-imports held the main loop
        // for up to 60 s apiece, timing out consents on healthy ledgers.
        if !self.is_quorum_member_of_ledger(ledger_id) {
            tracing::info!(
                "Not a quorum member of accused ledger {}, not verifying",
                &ledger_id[..16.min(ledger_id.len())]
            );
            return Judged::Done;
        }

        // DEP-06 §Enter: the accused operator never disputes its own ledger.
        // `is_quorum_member_of_ledger` answers yes for the operator, so without
        // this the accused itself armed: ref4, operator of 5effb9e8 (signet,
        // 2026-11-19T21:46:18Z), forked its own ledger at 432509 on a
        // QuorumExpired proof against it and signed a DisputeEnter at 432510,
        // then signed the main chain's 432510 at 22:17. Two signatures by the
        // operator at one sequence: a valid Equivocation proof against itself,
        // published by its members the moment a restart republished the fork.
        {
            let current_operator = {
                let ledgers = self.handler.ledgers.lock().unwrap();
                ledgers
                    .get(ledger_id)
                    .map(|arc| arc.read().unwrap().state.parent_pubkey)
            };
            if let Some(why) = self_dispute_refusal(
                &self.node_id,
                &broadcast.proof.accused,
                current_operator.as_ref(),
            ) {
                tracing::warn!(
                    "Not acting on {:?} proof on {}: {}; an operator never disputes its own ledger",
                    broadcast.proof.proof_type,
                    &ledger_id[..16.min(ledger_id.len())],
                    why
                );
                if deposits_core::fraud::is_migration_proof(&broadcast.proof)
                    && current_operator == Some(self.node_id)
                    && self.verify_fraud_broadcast_locally(broadcast).await.is_ok()
                {
                    self.answer_accusation(broadcast).await;
                }
                return Judged::Done;
            }
        }

        // A fraud notice is a SIGNAL, not authoritative: fully verify it
        // (gap-fill + structural/embedding/causal/per-type evidence + the
        // on-chain WinnerCollateralDeviation step) before acting on it.
        let proof_hash_hex = hex::encode(broadcast.proof.proof_hash());
        let recent_key = RecentVerified::key(broadcast);
        // One that can still be answered is judged afresh each time.
        let answerable = deposits_core::fraud::is_migration_proof(&broadcast.proof);
        let recently_verified = !answerable && recent_key.is_some_and(|k| {
            self.recent_verified_proofs
                .lock()
                .unwrap()
                .hit(&k, std::time::Instant::now())
        });
        let verified = if recently_verified {
            tracing::debug!(
                "Fraud proof {}... verified here in the last {} s; not verifying this copy again",
                &proof_hash_hex[..16],
                RECENT_VERIFIED_TTL.as_secs()
            );
            // As a verification would (the known-broadcast map is bounded and may have cleared).
            remember_broadcast(broadcast);
            Ok(())
        } else {
            let r = self.verify_fraud_broadcast_locally(broadcast).await;
            if let (Ok(()), Some(k)) = (&r, recent_key) {
                self.recent_verified_proofs
                    .lock()
                    .unwrap()
                    .insert(k, std::time::Instant::now());
            }
            r
        };
        if let Err(e) = verified {
            // Cannot judge yet, or invalid? A proof whose evidence rests on a
            // sequence our replica has not reached fails for want of history,
            // not for want of fraud: regtest 1120-075609, ref7 3 s behind
            // 7341c3d1 at seq 4, refused four seq-9 proofs for good and never
            // armed. Park it, fetch the history, judge it again on arrival.
            let needs = broadcast.history_needs();
            let unmet = super::parked_proofs::unmet_needs(&needs, |l| self.replica_tip(l));
            // DEP-06 §Judging a proof (vector: proof_history_needs.json).
            if deposits_core::fraud::proof_verdict(&needs, |l| self.replica_tip(l), false)
                == deposits_core::fraud::ProofVerdict::Park
            {
                let outcome = self.parked_fraud_proofs.lock().unwrap().park(
                    ledger_id,
                    super::parked_proofs::ProofId::of(broadcast),
                    needs,
                    fp.clone(),
                    std::time::Instant::now(),
                    &|l: &str| self.replica_tip(l),
                );
                {
                    let mut stale = self.stale_joined_ledgers.lock().unwrap();
                    for (l, _) in &unmet {
                        if l.len() == 64 {
                            stale.insert(l.clone());
                        }
                    }
                }
                let (l, s) = &unmet[0];
                tracing::warn!(
                    "Fraud proof not judgeable yet ({}...): it needs seq {} of {}... and our \
                     replica is at {:?}; {:?}, catching up ({})",
                    &proof_hash_hex[..16],
                    s,
                    &l[..16.min(l.len())],
                    self.replica_tip(l),
                    outcome,
                    e
                );
                return Judged::NotYet;
            }
            // DEP-06 §The payment: our chain did not answer, or is not there yet. Not a verdict.
            if deposits_core::fraud::is_no_verdict(&e) {
                self.await_verdict(
                    &super::parked_proofs::parked_name(ledger_id, &broadcast.proof.same_fault()),
                    &e,
                );
                let outcome = self.parked_fraud_proofs.lock().unwrap().park_for_chain(
                    ledger_id,
                    super::parked_proofs::ProofId::of(broadcast),
                    fp.clone(),
                    std::time::Instant::now(),
                );
                tracing::warn!(
                    "Fraud proof not judgeable yet ({}...): {}; {:?}",
                    &proof_hash_hex[..16],
                    e,
                    outcome
                );
                return Judged::NotYet;
            }
            self.settle_parked_proof(broadcast);
            tracing::warn!("Fraud proof rejected ({}...): {}", &proof_hash_hex[..16], e);
            return Judged::Refused;
        }
        self.settle_parked_proof(broadcast);
        if self.awaits_answer(broadcast).await {
            return Judged::Done;
        }

        match &broadcast.embedding {
            Some(embedding) if broadcast.proof.requires_embedding() => {
                tracing::warn!(
                    "Fraud proof VERIFIED: {} at seq {} on {}, evidence type {:?}",
                    &proof_hash_hex[..16],
                    embedding.sequence,
                    &embedding.ledger_id[..16.min(embedding.ledger_id.len())],
                    broadcast.proof.proof_type,
                );
            }
            _ => {
                tracing::warn!(
                    "Fraud proof VERIFIED: {} (self-evident, no embedding), evidence type {:?}",
                    &proof_hash_hex[..16],
                    broadcast.proof.proof_type,
                );
            }
        }

        // A verified proof disputes the ledger only while the accused still
        // operates it. After a confiscation and DisputeAcquire the ledger
        // continues under the new custodian (`parent_pubkey`); anyone can
        // re-broadcast the old, already-punished proof, and it still
        // verifies (the accused did operate the ledger at the fault's
        // sequence), but acting on it would freeze the honest successor.
        // Verification is unchanged: this only decides whether to act.
        // DEP-06 proof 11 accuses the winner that took custody. A member that lost the lottery
        // still holds the old operator's chain; adopt the resolved one (the reimport follows a
        // DisputeAcquire to its new custodian) so the dispute forks from the winner's chain.
        if matches!(
            broadcast.proof.evidence,
            deposits_core::fraud::FraudEvidence::UnhonouredObligation { .. }
        ) {
            let held = {
                let ledgers = self.handler.ledgers.lock().unwrap();
                ledgers
                    .get(ledger_id)
                    .map(|arc| arc.read().unwrap().state.parent_pubkey)
            };
            if !fraud_proof_accuses_current_operator(&broadcast.proof.accused, held.as_ref()) {
                if let Err(e) = self.reimport_joined_ledger(ledger_id).await {
                    tracing::warn!(
                        "UnhonouredObligation on {}: could not adopt the new custodian's chain: {}",
                        &ledger_id[..16.min(ledger_id.len())],
                        e
                    );
                }
            }
        }
        let current_operator = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .get(ledger_id)
                .map(|arc| arc.read().unwrap().state.parent_pubkey)
        };
        if !fraud_proof_accuses_current_operator(
            &broadcast.proof.accused,
            current_operator.as_ref(),
        ) {
            tracing::info!(
                "Not disputing {}: proof against a former operator; custody already moved \
                 (accused {}, current operator {})",
                &ledger_id[..16.min(ledger_id.len())],
                &broadcast.proof.accused[..16.min(broadcast.proof.accused.len())],
                current_operator
                    .map(|k| hex::encode(&k.serialize()[..8]))
                    .unwrap_or_else(|| "unknown: ledger not held".into()),
            );
            return Judged::Done;
        }

        // Contagion targets the accused's *other* ledgers. A
        // NonConformingCosignature against its own fault ledger (the
        // operator accused, as cl's receiver and ours both exclude but
        // anyone may broadcast) is not a second dispute there: that ledger
        // is judged by its own NonConformingUpdate dispute, from before the
        // fault, armed when the fault arrived.
        if contagion_proof_on_its_fault_ledger(&broadcast.proof.evidence, ledger_id) {
            tracing::info!(
                "Not disputing {} on a contagion proof: it is the fault ledger, \
                 judged by its own dispute from before the fault",
                &ledger_id[..16.min(ledger_id.len())],
            );
            return Judged::Done;
        }

        // Determine last valid sequence from the proof: the fault's
        //    predecessor wherever the proof names a fault on this ledger,
        //    never the replica's tip past it (auto_arm also clamps to the
        //    first update the replica flagged).
        let replica_tip = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .get(ledger_id)
                .map(|arc| arc.read().unwrap().next_sequence().saturating_sub(1))
                .unwrap_or(0)
        };
        let last_valid_seq = match &broadcast.proof.evidence {
            deposits_core::fraud::FraudEvidence::Equivocation { sequence, .. } => {
                self.equivocation_last_valid_seq(ledger_id, *sequence, replica_tip)
            }
            e => fraud_proof_last_valid_seq(e, ledger_id, replica_tip),
        };

        // Our own entry on the expiry stands at that very sequence, not armed yet: a second one there
        // would be ours at one sequence twice. It arms when we have a coin for it. Found out only
        // after a read of the dispute, for every copy of the proof anyone sent: regtest, December
        // 2026, ref7 every two to three minutes.
        if !broadcast.proof.proof_type.is_respectful() {
            let exact =
                crate::handler::DepositsHandler::fork_tracking_key(ledger_id, last_valid_seq, &self.node_id);
            let ours = self.our_fork_kinds(ledger_id);
            if let super::dispute::ForkChoice::Refuse(why) =
                super::dispute::fork_for_dispute(&exact, true, &ours)
            {
                tracing::info!("Not entering on proof {}: {}", &proof_hash_hex[..16], why);
                return Judged::Done;
            }
        }

        // DEP-03 §When the set is final: no dispute of a vault already confiscated, and no second
        // DisputeEnter on a proof a fork of ours already entered and armed on. A re-sent contagion
        // proof made us enter 12bc96d2 at 34763, 10 767 blocks after its confiscation, and that
        // DisputeEnter's grounds convicted the only armer of its round 2 (regtest 2026-11-21).
        {
            let armed_on_it = self.armed_on_proof(ledger_id, &broadcast.proof);
            let confiscated = !armed_on_it
                && !matches!(
                    broadcast.proof.evidence,
                    deposits_core::fraud::FraudEvidence::UnauthorizedVaultSpend { .. }
                )
                && {
                    let updates = self.fetch_lottery_updates(ledger_id).await;
                    super::lottery_recovery::confiscation_height(
                        &*self.wallet.chain_backend(),
                        &updates,
                        self.acquisition_confs().max(1),
                    )
                    .is_some()
                };
            if let Some(why) =
                proof_dispute_refusal(&broadcast.proof.evidence, confiscated, armed_on_it)
            {
                tracing::info!(
                    "Not disputing {} on proof {}: {}",
                    &ledger_id[..16.min(ledger_id.len())],
                    &proof_hash_hex[..16],
                    why
                );
                return Judged::Done;
            }
        }

        // 4. Check if we're a quorum member of the accused ledger
        if !self.is_quorum_member_of_ledger(ledger_id) {
            tracing::info!(
                "Not a quorum member of accused ledger {}, skipping",
                &ledger_id[..16]
            );
            return Judged::Done;
        }

        // Cross-ledger propagation policy. The whitepaper describes
        // proof-of-non-conformance on one of an operator's ledgers being
        // presentable to the operator's *other* quorums to trigger
        // slashing there too. This propagation is the protocol's
        // mechanism for ensuring multi-ledger operators can't insulate
        // one ledger from misbehaviour on another.
        //
        // The policy is classification-gated:
        //   - Punitive proofs (everything except QuorumExpired): MAY
        //     propagate. Operators today do this manually via
        //     `recovery publish-fraud-broadcast` against the operator's
        //     other ledger IDs. Future automation will dispatch on
        //     `proof_type.is_respectful() == false`.
        //   - Respectful proofs (QuorumExpired): MUST NOT propagate.
        //     The operator's bond on this ledger is preserved (returned
        //     via the bifurcated confiscation tx); the deadline-miss
        //     fault is local to this ledger only and should not affect
        //     the operator's other quorums.
        //
        // No automated propagation runs in this handler today, so the
        // gate is forward-looking. When automation lands, it'll check
        // `proof.proof_type.is_respectful()` here and skip the cascade
        // for the respectful case.

        // Our own sweep enters on the expiry, once the wait is over.
        if broadcast.proof.proof_type.is_respectful() && self.expiry_dispute_is_early(ledger_id) {
            tracing::info!(
                "QuorumExpired proof on {}: its operator still has time; not entering yet",
                &ledger_id[..16.min(ledger_id.len())]
            );
            return Judged::Done;
        }

        tracing::warn!(
            "INITIATING DISPUTE based on fraud proof: ledger={}, last_valid_seq={}, type={:?}",
            &ledger_id[..16],
            last_valid_seq,
            broadcast.proof.proof_type
        );

        // 6. Auto-arm for dispute
        let reason = format!("fraud_proof:{:?}", broadcast.proof.proof_type);
        // DEP-05 §Deposed operator: a dispute on a QuorumExpired proof is a `quorum_expired`
        // dispute (anchored at the live tip, as our own expiry sweep's are), which does not
        // freeze co-signing: the operator's re-establishing QuorumBegin is what its members
        // must still sign. Entered as "auto_dispute" it froze every reference member, and an
        // expired cl ledger could never rotate again (signet soak, 2026-10-23).
        let armed = if broadcast.proof.proof_type.is_respectful() {
            match self.wallet.fetch_block_info() {
                Ok((h, hash)) => {
                    self.auto_arm_for_dispute_with_anchor(
                        ledger_id,
                        last_valid_seq,
                        Some((hash, h)),
                    )
                    .await
                }
                Err(e) => Err(e),
            }
        } else {
            self.auto_arm_for_dispute_on_proof(
                ledger_id,
                last_valid_seq,
                broadcast.proof.proof_hash(),
                broadcast.proof.proof_type.dispute_reason(),
            )
            .await
        };
        match armed {
            // Nothing entered: no notice that we did, and no watch for members that did not.
            Ok(false) => tracing::info!(
                "Not disputing {}... on proof {}...",
                &ledger_id[..16],
                &proof_hash_hex[..16]
            ),
            Ok(true) => {
                tracing::warn!("In dispute based on fraud proof");

                // DEP-19 §6: having disputed on a *punitive* proof, start a
                // dereliction watch on the faulted ledger. A periodic task
                // scans the ledger's OTHER quorum members once their response
                // window elapses and accuses any that stayed active without
                // acting. Respectful (QuorumExpired) faults don't cascade, and
                // a DisputeDereliction isn't itself watched (no second-order
                // cascade).
                if !broadcast.proof.proof_type.is_respectful()
                    && !matches!(
                        broadcast.proof.proof_type,
                        deposits_core::fraud::FraudProofType::DisputeDereliction
                    )
                {
                    self.register_dereliction_watch(ledger_id, broadcast.proof.clone());
                }

                // Also broadcast a dispute event referencing the fraud proof.
                // Routes the operator-key BIP-340 sig through the Signer
                // so the daemon doesn't need a local keypair.
                if let Err(e) = self
                    .nostr
                    .publish_dispute(
                        ledger_id,
                        &reason,
                        &format!("Fraud proof verified: {}", &fp.event_id[..16.min(fp.event_id.len())]),
                        broadcast.proof.proof_hash(),
                        last_valid_seq,
                        None,
                        &*self.handler.signer,
                    )
                    .await
                {
                    tracing::error!("Failed to broadcast dispute: {:?}", e);
                }
            }
            Err(e) => {
                tracing::error!("Failed to arm for fraud-proof dispute: {}", e);
            }
        }
        Judged::Done
    }

    /// Daemon-side wrapper for `verify_winner_collateral_deviation`. The
    /// pure verifier in deposits-protocol can't do I/O — it needs the
    /// already-fetched claim TX and the lottery output's value. This
    /// helper bridges that gap by fetching both via Esplora before
    /// invoking the verifier.
    ///
    /// Returns `Ok(())` only when the on-chain TX provably deviates from
    /// the disputant's declared replacement collateral. Any other outcome
    /// (no deviation, missing tx, etc.) becomes `Err(reason)` so the
    /// caller can reject the fraud proof.
    fn verify_winner_collateral_deviation_onchain(
        &self,
        broadcast: &deposits_core::fraud::FraudBroadcast,
        oracle: &dyn deposits_core::fraud::BlockOracle,
    ) -> Result<(), String> {
        let claim_txid_str = match &broadcast.proof.evidence {
            deposits_core::fraud::FraudEvidence::WinnerCollateralDeviation {
                claim_txid, ..
            } => claim_txid.clone(),
            _ => return Err("evidence type mismatch".into()),
        };
        let claim_txid_bytes_vec =
            hex::decode(&claim_txid_str).map_err(|e| format!("claim_txid hex: {}", e))?;
        let claim_txid_bytes: [u8; 32] = claim_txid_bytes_vec
            .try_into()
            .map_err(|_| "claim_txid: expected 32 bytes".to_string())?;
        let claim_txid =
            bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array(claim_txid_bytes));
        let claim_tx = self
            .wallet
            .get_transaction(claim_txid)
            .map_err(|e| format!("fetch claim TX: {}", e))?
            .ok_or_else(|| format!("claim TX {} not on-chain", claim_txid))?;
        // Lottery output value: read it off input 0's prevout. The claim
        // TX must have at least one input. By RC4 convention input 0 is
        // the lottery output. We can't use `get_outpoint_value_and_confs`
        // here because it filters out spent outpoints (and this one is
        // necessarily spent — the claim TX is what spent it). Fetch the
        // prevout's TX directly and read `output[vout].value`.
        let lottery_prevout = claim_tx
            .input
            .first()
            .ok_or_else(|| "claim TX has no inputs".to_string())?
            .previous_output;
        let prevout_tx = self
            .wallet
            .get_transaction(lottery_prevout.txid)
            .map_err(|e| format!("fetch lottery prevout TX: {}", e))?
            .ok_or_else(|| format!("prevout TX {} not on-chain", lottery_prevout.txid))?;
        let lottery_amount_sats = prevout_tx
            .output
            .get(lottery_prevout.vout as usize)
            .ok_or_else(|| format!("prevout vout {} out of range", lottery_prevout.vout))?
            .value
            .to_sat();
        // Run the pure verifier.
        deposits_core::fraud::verify_winner_collateral_deviation(
            &broadcast.proof,
            &claim_tx,
            deposits_core::tapscript_reserves::claim_claimant_commitment(
                &claim_tx.input[0].witness,
            ),
            lottery_amount_sats,
            oracle,
        )
    }

    /// Check if we're a quorum member of a ledger (by ledger_id hash)
    /// Whether we are the current operator (`parent_pubkey`) of our copy of
    /// `ledger_id`. A ledger we operate is never one we dispute (DEP-06 §Enter).
    pub(crate) fn operates_ledger(&self, ledger_id: &str) -> bool {
        let ledgers = self.handler.ledgers.lock().unwrap();
        ledgers
            .get(ledger_id)
            .is_some_and(|arc| arc.read().unwrap().state.parent_pubkey == self.node_id)
    }

    /// [`armed_on_proof_in`] over the forks of `ledger_id` we hold.
    pub(crate) fn armed_on_proof(
        &self,
        ledger_id: &str,
        proof: &deposits_core::fraud::FraudProof,
    ) -> bool {
        let histories: Vec<Vec<deposits_core::SignedLedgerUpdate>> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter(|(k, _)| k.len() > 64 && k.starts_with(ledger_id))
                .map(|(_, arc)| arc.read().unwrap().history.clone())
                .collect()
        };
        armed_on_proof_in(
            histories.iter().map(|h| h.as_slice()),
            &self.node_id,
            &proof.proof_hash(),
            Some(proof.same_fault()),
        )
    }

    pub(crate) fn is_quorum_member_of_ledger(&self, ledger_id: &str) -> bool {
        let t0 = std::time::Instant::now();
        // Check if we have this ledger and are the operator
        let ledgers = self.handler.ledgers.lock().unwrap();
        if let Some(ledger_arc) = ledgers.get(ledger_id) {
            let ledger = ledger_arc.read().unwrap();
            if ledger.operator_key() == self.node_id {
                return true;
            }
        }

        // Also check for dispute forks where we're the parent (dispute opener)
        for (key, arc) in ledgers.iter() {
            if key.starts_with(ledger_id) && key.len() > ledger_id.len() {
                let ledger = arc.read().unwrap();
                if ledger.state.parent_pubkey == self.node_id {
                    return true;
                }
            }
        }
        drop(ledgers);

        // Check our joined ledgers (QuorumJoin records in our ledger history)
        if self.is_joined_ledger(ledger_id) {
            let elapsed = t0.elapsed();
            if elapsed.as_millis() > 1 {
                tracing::info!(
                    "[PROFILE] is_quorum_member_of_ledger (found via history scan): {:?}",
                    elapsed
                );
            }
            return true;
        }

        let elapsed = t0.elapsed();
        if elapsed.as_millis() > 1 {
            tracing::info!(
                "[PROFILE] is_quorum_member_of_ledger (not found, full scan): {:?}",
                elapsed
            );
        }
        false
    }

    /// Find the tracking key for a ledger, preferring dispute forks over originals.
    ///
    /// When a dispute is active, we want to operate on the fork (compound key),
    /// not the original Partner copy. This scans ledgers by prefix and returns
    /// the fork key if one exists, otherwise the original key.
    pub(crate) fn find_fork_or_original_by_prefix(&self, ledger_prefix: &str) -> Option<String> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        let mut original: Option<String> = None;
        let mut fork: Option<String> = None;

        for key in ledgers.keys() {
            if key.starts_with(ledger_prefix) {
                if key.len() > 64 {
                    // Fork key (compound format with seq + operator prefix)
                    fork = Some(key.clone());
                } else {
                    // Original key (plain ledger_id, 64 hex chars)
                    original = Some(key.clone());
                }
            }
        }

        // Prefer fork over original for dispute operations
        fork.or(original)
    }

    /// Create a dispute fork of a ledger at the given divergence point.
    ///
    /// Takes the Partner copy's history up to `last_valid_seq`, rebuilds the
    /// state there from genesis (`fork_state_at`: nothing is inherited from
    /// the Partner copy's current state, which may include the fault), and
    /// stores the fork under a compound tracking key. The original Partner
    /// copy stays untouched for evidence/auditing.
    ///
    /// Returns the compound tracking key for the fork.
    pub(crate) fn create_dispute_fork(
        &self,
        ledger_id: &str,
        last_valid_seq: u64,
        punitive: bool,
    ) -> Result<String, Error> {
        // One creation at a time per ledger: the choice below and the insert
        // at the end must be one step (`DepositsHandler::creating_fork`).
        self.handler.creating_fork(ledger_id, || {
            self.create_dispute_fork_serialized(ledger_id, last_valid_seq, punitive, false)
        })
    }

    /// [`Self::create_dispute_fork`], under its lock; `again` as for
    /// [`fork_for_entry`](super::dispute::fork_for_entry).
    pub(super) fn create_dispute_fork_serialized(
        &self,
        ledger_id: &str,
        last_valid_seq: u64,
        punitive: bool,
        again: bool,
    ) -> Result<String, Error> {
        use crate::handler::DepositsHandler;

        // Operator pubkey straight from the signer — no per-call seed
        // derivation, and no operator_secret field on Wallet anymore.
        let our_pubkey = self.node_id;

        // DEP-06 §Enter: never a fork of a ledger we operate, not even an
        // existing one (a self-fork left on disk by an older binary is void).
        if self.operates_ledger(ledger_id) {
            return Err(Error::Protocol(format!(
                "refusing to fork ledger {}: we operate it (DEP-06 §Enter)",
                &ledger_id[..16.min(ledger_id.len())]
            )));
        }

        // Our forks of this ledger, and which of them this dispute may use
        // (`fork_for_dispute`). A punitive dispute is never absorbed by an
        // un-armed expiry fork: ref7 (signet, 2026-11-20) self-detected the
        // Equivocation on 5effb9e8, reused its un-armed quorum_expired fork of
        // 2026-11-14, signed no punitive DisputeEnter, and was proved derelict.
        let exact = DepositsHandler::fork_tracking_key(ledger_id, last_valid_seq, &our_pubkey);
        let ours = self.our_fork_kinds(ledger_id);
        match super::dispute::fork_for_entry(&exact, punitive, again, &ours) {
            super::dispute::ForkChoice::Use(existing_fork) => {
                tracing::info!(
                    "Already have fork for ledger {}: {}",
                    &ledger_id[..16],
                    &existing_fork[..32.min(existing_fork.len())]
                );
                return Ok(existing_fork);
            }
            super::dispute::ForkChoice::Refuse(why) => return Err(Error::Protocol(why)),
            super::dispute::ForkChoice::Create { bypassed } => {
                for k in bypassed.iter().filter(|_| !again) {
                    tracing::warn!(
                        "Dispute on {}: not absorbed by our un-armed expiry fork {} \
                         (it stands down when its ground is answered); forking at {}",
                        &ledger_id[..16],
                        &k[..32.min(k.len())],
                        last_valid_seq
                    );
                }
            }
        }

        // Clone the Partner copy of the disputed ledger
        let original_arc = self
            .handler
            .ledgers
            .lock()
            .unwrap()
            .get(ledger_id)
            .cloned()
            .ok_or_else(|| {
                Error::Protocol(format!("Don't have disputed ledger: {}", &ledger_id[..16]))
            })?;
        let original = original_arc.read().unwrap();

        // Truncate history to last_valid_seq
        let truncated_history: Vec<_> = original
            .history
            .iter()
            .filter(|u| u.sequence_number <= last_valid_seq)
            .cloned()
            .collect();

        // Rebuild the fork's state as of `last_valid_seq` from genesis.
        //
        // The fork's state is the ledger AT THE FORK POINT: everything the
        // dispute computes from it (the replacement-collateral floor in
        // auto-arm, and the recovered ledger's balances) must exclude the
        // fault. It used to be `original.state.clone()` with a few fields
        // cleared and the prefix replayed on top, but the base replica has
        // applied the faulty update (see `LedgerActor::apply_inbound`), and
        // the clone kept every field the reset list missed, among them the
        // cached `total_deposit_balance`. Replay then ADDED the prefix's
        // balances to the post-fault total: on ledger C, 40,480,000,000 msat
        // (after a fraudulent 40,000,000,000 credit) + 480,000,000 replayed,
        // so ref3 demanded 61,445,000 sats of replacement collateral where
        // 725,000 was right, and armed without any.
        //
        // In-memory history is capped (`history_retain`), so when it no
        // longer reaches genesis the chain comes from the on-disk JSONL.
        let replay_chain: Vec<deposits_core::SignedLedgerUpdate> =
            if original.history.first().map(|u| u.sequence_number) == Some(0) {
                truncated_history.clone()
            } else {
                self.handler
                    .read_persisted_history(ledger_id)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|u| u.sequence_number <= last_valid_seq)
                    .collect()
            };
        let fork_state = match fork_state_at(&original.state, &replay_chain, last_valid_seq) {
            Some(state) => state,
            None => {
                return Err(Error::Protocol(format!(
                    "cannot rebuild ledger {} at fork point {}: no LedgerOpen (seq 0) \
                     in memory or on disk",
                    &ledger_id[..16.min(ledger_id.len())],
                    last_valid_seq
                )));
            }
        };

        // what the fork's own chain credited below the window it starts with
        let mut credits_dropped = original.credits_dropped.clone();
        credits_dropped.retain(|_, seq| *seq <= last_valid_seq);
        let mut payments_dropped = original.payments_dropped.clone();
        payments_dropped.retain(|_, (seq, _)| *seq <= last_valid_seq);
        let fork = Ledger {
            state: fork_state,
            protocol: Default::default(),
            role: deposits_core::ledger::LedgerRole::Operator, // We operate the fork
            history: truncated_history,
            created_at: Default::default(),
            pre_quorum_begin: None,
            credits_dropped,
            payments_dropped,
            verified_checkpoint: Default::default(),
        };
        drop(original);

        // Store under compound key
        let fork_key = DepositsHandler::fork_tracking_key(ledger_id, last_valid_seq, &our_pubkey);

        tracing::info!(
            "Created dispute fork: {} (diverged at seq {}, {} updates)",
            &fork_key[..32.min(fork_key.len())],
            last_valid_seq,
            fork.history.len(),
        );

        self.handler
            .ledgers
            .lock()
            .unwrap()
            .insert(fork_key.clone(), Arc::new(RwLock::new(fork)));

        Ok(fork_key)
    }
}

/// The ledger's state at `last_valid_seq`, replayed from a FRESH state over
/// `chain` (the base replica's updates, oldest first). Nothing is carried over
/// from `current`, which may already include the fault being disputed, except
/// `reserves_outpoint`, which no operation sets. `None` when `chain` does not
/// start with the seq-0 `LedgerOpen`, since then there is nothing to replay from.
///
/// Mirrors `Ledger::recompute_state` (the same per-update post-hooks), but a
/// single op that fails to apply is logged and skipped rather than aborting,
/// as the JSONL loader does, so a quirk deep in a long history cannot stop an
/// honest member from disputing.
/// A verifier's chain with one spend already read from it (DEP-06 proof 10): the answer to a
/// spend is looked for at the height the chain held it at, and the verdict must rest on that
/// same reading, not on a second one a reorganisation or a failed lookup could make differ.
pub(crate) struct SpendRead<'a> {
    pub chain: &'a dyn deposits_core::fraud::BlockOracle,
    pub read: Option<&'a ([u8; 32], [u8; 32], deposits_core::fraud::ChainOutput)>,
}

impl deposits_core::fraud::BlockOracle for SpendRead<'_> {
    fn confirms(&self, block_hash: &[u8; 32]) -> Option<u32> {
        self.chain.confirms(block_hash)
    }

    fn output_in_block(
        &self,
        txid: &[u8; 32],
        vout: u32,
        block_hash: &[u8; 32],
    ) -> deposits_core::fraud::ChainOutput {
        match self.read {
            Some((t, b, out)) if t == txid && b == block_hash && vout == 0 => out.clone(),
            _ => self.chain.output_in_block(txid, vout, block_hash),
        }
    }
}

pub(crate) fn fork_state_at(
    current: &deposits_core::types::LedgerState,
    chain: &[deposits_core::SignedLedgerUpdate],
    last_valid_seq: u64,
) -> Option<deposits_core::types::LedgerState> {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::types::LedgerState;
    use deposits_core::TlvDecode;

    let genesis = chain.first().filter(|u| u.sequence_number == 0)?;
    let (operator_id, reserves_id, genesis_block) =
        match LedgerOperation::tlv_decode(&genesis.message) {
            Ok(LedgerOperation::LedgerOpen {
                operator_id,
                reserves_id,
                genesis_block,
                ..
            }) => (operator_id, reserves_id, genesis_block),
            _ => return None,
        };
    let mut state = LedgerState::new(operator_id, reserves_id, genesis_block);
    for update in chain.iter().filter(|u| u.sequence_number <= last_valid_seq) {
        if let Err(e) = state.apply_update_in_place(update) {
            tracing::warn!(
                "Fork replay seq {}: failed to apply: {}",
                update.sequence_number,
                e
            );
        }
    }
    state.reserves_outpoint = current.reserves_outpoint.clone();
    Some(state)
}

/// Whether `update` is authentic and `ledger_id`'s own.
fn authentic_for(
    ledger_id: &str,
    update: &deposits_core::SignedLedgerUpdate,
) -> Result<(), String> {
    if update.ledger_id_hex() != ledger_id {
        return Err(format!("seq {}: another ledger's", update.sequence_number));
    }
    update.verify_authentic()
}

/// `advertised` then `held`, first occurrence kept, only 64-hex ledger ids.
pub(crate) fn merge_ledger_ids(advertised: Vec<String>, held: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for id in advertised.into_iter().chain(held) {
        if id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) && !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

/// The sequence a dispute started from a verified fraud proof on
/// `ledger_id` forks after. Where the evidence names a fault on this ledger
/// that is its predecessor (cl: `(1- fault-sequence)`): NonConformingUpdate's
/// `fault_sequence`, Equivocation's `sequence`, the uncredited payments'
/// `proof_sequence`, NonConforming's `sequence`, and NonConformingCosignature's
/// `fault_sequence` when the fault ledger is this one. Otherwise the chain is
/// valid up to `replica_tip`: QuorumExpired (a deadline miss), a
/// NonConformingCosignature on another ledger (cross-ledger contagion: this
/// ledger's own chain is intact), and the rest. Before this, NonConformingUpdate
/// fell to the replica tip: ref3 disputed C's fault at 17,840 from 20,181.
///
/// An equivocation's is [`equivocation_fork_point`] where the disputant's chain is cosigned.
pub(crate) fn fraud_proof_last_valid_seq(
    evidence: &deposits_core::fraud::FraudEvidence,
    ledger_id: &str,
    replica_tip: u64,
) -> u64 {
    use deposits_core::fraud::FraudEvidence as E;
    let fault = match evidence {
        E::NonConformingUpdate { fault_sequence, .. } => Some(*fault_sequence),
        E::Equivocation { sequence, .. } => Some(*sequence),
        // An uncredited payment is an omission: the update at `proof_sequence` is valid and is
        // the evidence (the operator signed past the deadline without crediting), so the dispute
        // forks from our tip, keeping it (DEP-06 §Entering a dispute). Forking before it dropped a
        // valid update and left the proof unverifiable from our own fork, so the payment was
        // never recorded as owed (regtest 2026-11-04).
        E::NonConforming { sequence, .. } => Some(*sequence),
        E::NonConformingCosignature {
            fault_ledger_id,
            fault_sequence,
            ..
        } if fault_ledger_id.eq_ignore_ascii_case(ledger_id) => Some(*fault_sequence),
        _ => None,
    };
    match fault {
        Some(seq) => seq.saturating_sub(1),
        None => replica_tip,
    }
}

/// The last valid sequence for an equivocation at `seq`, for a member whose chain runs to `tip`;
/// `cosigned`: every update of it carries its cosignatures. Vector `dispute_entry.txt` (forkpoint
/// rows).
pub(crate) fn equivocation_fork_point(seq: u64, tip: u64, cosigned: bool) -> u64 {
    if cosigned && tip >= seq {
        tip
    } else {
        tip.min(seq.saturating_sub(1))
    }
}

/// Why a verified proof must not open a dispute of its ledger, or `None` when it may
/// (DEP-03 §When the set is final). `vault_confiscated`: the dispute's vault is already spent by
/// its landed confiscation, so there is nothing left to dispute, and a DisputeEnter now would take
/// no part in it anyway; a proof of an unauthorised spend of that vault is the exception, being
/// about the spend itself. `armed_on_it`: a fork of ours already entered on this very proof and
/// armed, so a re-sent copy has nothing to add. Mirrors cl's `enter-dispute` refusal and its
/// contagion guard.
pub(crate) fn proof_dispute_refusal(
    evidence: &deposits_core::fraud::FraudEvidence,
    vault_confiscated: bool,
    armed_on_it: bool,
) -> Option<&'static str> {
    if armed_on_it {
        return Some("a fork of ours already entered and armed on this proof (a re-sent copy)");
    }
    if vault_confiscated
        && !matches!(
            evidence,
            deposits_core::fraud::FraudEvidence::UnauthorizedVaultSpend { .. }
        )
    {
        return Some("its vault was confiscated; the dispute it would open is over");
    }
    None
}

/// Whether `forks` (each a fork's history) hold a DisputeEnter of `me` citing `proof_hash` and,
/// after it on the same fork, a DisputeArmed of `me`.
pub(crate) fn armed_on_proof_in<'a>(
    forks: impl IntoIterator<Item = &'a [deposits_core::SignedLedgerUpdate]>,
    me: &bitcoin::secp256k1::PublicKey,
    proof_hash: &[u8; 32],
    fault: Option<[u8; 32]>,
) -> bool {
    use deposits_core::fraud::{FraudBroadcast, FraudProof};
    use deposits_core::messages::LedgerOperation;
    use deposits_core::TlvDecode;
    // The proof our entry carries is `fault`'s: the same proof under the other form of its
    // accused's key, or with an update it carries as a parity copy (DEP-06 `same_fault`).
    let same = |body: &Option<String>| {
        let carried = body.as_deref().and_then(|j| {
            serde_json::from_str::<FraudBroadcast>(j)
                .map(|b| b.proof)
                .or_else(|_| serde_json::from_str::<FraudProof>(j))
                .ok()
        });
        fault.is_some() && carried.map(|p| p.same_fault()) == fault
    };
    forks.into_iter().any(|h| {
        let enter = h.iter().find(|u| {
            u.operator_id == *me
                && matches!(
                    LedgerOperation::tlv_decode(&u.message),
                    Ok(LedgerOperation::DisputeEnter { fraud_proof_hash: Some(p), fraud_proof, .. })
                        if p == *proof_hash || same(&fraud_proof)
                )
        });
        enter.is_some_and(|e| {
            h.iter().any(|u| {
                u.operator_id == *me
                    && u.sequence_number > e.sequence_number
                    && matches!(
                        LedgerOperation::tlv_decode(&u.message),
                        Ok(LedgerOperation::DisputeArmed { .. })
                    )
            })
        })
    })
}

/// Whether `evidence` is a `NonConformingCosignature` (contagion) presented
/// against its own fault ledger. Contagion disputes the accused's *other*
/// ledgers; the fault ledger is judged by its own dispute from before the
/// fault, so such a proof must not start a second one there. With operator
/// contagion the accused is the fault ledger's current operator, so the
/// stale-proof rule alone would let it through.
pub(crate) fn contagion_proof_on_its_fault_ledger(
    evidence: &deposits_core::fraud::FraudEvidence,
    ledger_id: &str,
) -> bool {
    matches!(
        evidence,
        deposits_core::fraud::FraudEvidence::NonConformingCosignature { fault_ledger_id, .. }
            if fault_ledger_id.eq_ignore_ascii_case(ledger_id)
    )
}

/// Why this node must not dispute a ledger on a proof, or `None` when it may.
///
/// What came of a fraud proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Judged {
    /// It is false.
    Refused,
    /// It cannot be judged yet: it was parked, if there was room.
    NotYet,
    /// It stands and was acted on, or it is not ours to judge.
    Done,
}

/// DEP-06 §Enter: the accused operator never signs a `DisputeEnter` on its own
/// ledger. A node refuses when the proof accuses its own key, or when it is the
/// ledger's current operator (`parent_pubkey` of its copy) whoever the proof
/// names. Its key already signs the ledger's chain, so any fork it opened would
/// put a second update under that key at the fork's first sequence: an
/// equivocation proof against itself, handed to its members. Vector
/// `self_dispute.json`.
pub(crate) fn self_dispute_refusal(
    our_key: &bitcoin::secp256k1::PublicKey,
    accused_hex: &str,
    current_operator: Option<&bitcoin::secp256k1::PublicKey>,
) -> Option<&'static str> {
    // by x (DEP-06 "The accused is a party, not 33 bytes")
    if deposits_core::fraud::accused_is(accused_hex, our_key) {
        return Some("the proof accuses us");
    }
    if current_operator == Some(our_key) {
        return Some("we operate the ledger");
    }
    None
}

/// Whether a verified fraud proof accuses the ledger's current operator
/// (`parent_pubkey` of our replica), the only case in which it may dispute
/// the ledger. A proof against a former operator, whose custody has already
/// moved at a DisputeAcquire, is stale: acting on it would dispute the new
/// custodian for its predecessor's fault. An unknown operator (ledger not
/// held) or an unparseable `accused` is not acted on either.
pub(crate) fn fraud_proof_accuses_current_operator(
    accused_hex: &str,
    current_operator: Option<&bitcoin::secp256k1::PublicKey>,
) -> bool {
    current_operator
        .is_some_and(|op| deposits_core::fraud::accused_is(accused_hex, op))
}

/// Whether `update` belongs to ledger `ledger_id`, whose `history` we hold,
/// by what its operator signed: a genesis opening that ledger, or an
/// update whose `previous_hash` is one of our updates' `chain_hash`. Its
/// `ledger_id` field says nothing: no signature covers it, and one operator
/// key runs several ledgers (a cl node signs its own ledger and the one it
/// operates with its node key), so anyone can republish an honest update of
/// the operator's other ledger tagged as this one, at a sequence we hold.
/// Without this, that looked like double-signing and armed a dispute.
pub(crate) fn inbound_binds_to_ledger(
    update: &deposits_core::types::SignedLedgerUpdate,
    ledger_id: &[u8; 32],
    history: &[deposits_core::types::SignedLedgerUpdate],
) -> bool {
    if update.sequence_number == 0 {
        return deposits_core::fraud::update_opens_ledger(update, ledger_id);
    }
    history
        .iter()
        .rev()
        .any(|h| h.chain_hash() == update.previous_hash)
}

/// The pair a member may enter a dispute on: [`updates_equivocate`], and BOTH operator signatures
/// verify. An update whose signature fails is no one's, never one side of an equivocation (DEP-06,
/// vector `equivocation_detect.json`). `updates_equivocate` alone took a stranger's branch under
/// the operator's key with a random signature for double-signing: both reference members disputed
/// and armed against an honest ledger and refused to cosign it from then on ("deposed: we
/// disputed this ledger"), regtest 1213-200635 invalid-branch, bed90cf0 seq 12. The receivers'
/// `verify_equivocation` rejects such a proof, but this node had already entered and armed.
pub(crate) fn inbound_equivocates(
    committed: &deposits_core::types::SignedLedgerUpdate,
    incoming: &deposits_core::types::SignedLedgerUpdate,
) -> bool {
    updates_equivocate(committed, incoming)
        && incoming.verify_operator_signature().is_ok()
        && committed.verify_operator_signature().is_ok()
}

/// Two updates double-sign the same slot: same ledger + sequence + operator,
/// but different operator digests: two statements, if the operator signed both
/// (which this does NOT check: [`inbound_equivocates`] does). Not different
/// `content_hash`es: a copy with a cosignature's `member_ledger_hash` altered has
/// another one, and the operator's signature still verifies on it (DEP-06).
pub(crate) fn updates_equivocate(
    a: &deposits_core::types::SignedLedgerUpdate,
    b: &deposits_core::types::SignedLedgerUpdate,
) -> bool {
    a.ledger_id == b.ledger_id
        && a.sequence_number == b.sequence_number
        && a.operator_id == b.operator_id
        && a.operator_digest() != b.operator_digest()
}

#[cfg(test)]
mod contagion_target_tests {
    use super::merge_ledger_ids;

    #[test]
    fn advertised_and_held_ledgers_merge_without_duplicates() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let c = "c".repeat(64);
        let merged = merge_ledger_ids(
            vec![
                a.clone(),
                b.clone(),
                a.clone(),
                "short".into(),
                "z".repeat(64),
            ],
            vec![b.clone(), c.clone()],
        );
        assert_eq!(merged, vec![a, b, c]);
    }
}

#[cfg(test)]
mod late_proof_tests {
    use super::{armed_on_proof_in, proof_dispute_refusal};
    use deposits_core::fraud::{FraudBroadcast, FraudEvidence};
    use deposits_core::messages::LedgerOperation;
    use deposits_core::{SignedLedgerUpdate, TlvDecode};

    /// ref6's own fork of 12bc96d2 (regtest 2026-11-21), from the shared vector: its
    /// DisputeEnter at seq 9 (block 34763) on the re-sent contagion proof, then its arm at seq 20.
    fn ref6_fork() -> (
        Vec<SignedLedgerUpdate>,
        bitcoin::secp256k1::PublicKey,
        [u8; 32],
        FraudEvidence,
    ) {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/rearm_round_agree.json"))
                .unwrap();
        let me: bitcoin::secp256k1::PublicKey =
            "02a417593a974f4fce663f30c8cbb8ab71c59093e9f8a877b018e24883b341acfd"
                .parse()
                .unwrap();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"].as_str().unwrap().starts_with("12bc96d2"))
            .unwrap();
        let fork: Vec<SignedLedgerUpdate> = case["updates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| {
                SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap()
            })
            .filter(|u| u.operator_id == me)
            .collect();
        let (hash, proof) = fork
            .iter()
            .find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
                Ok(LedgerOperation::DisputeEnter {
                    fraud_proof_hash: Some(h),
                    fraud_proof: Some(p),
                    ..
                }) => Some((h, p)),
                _ => None,
            })
            .unwrap();
        let b: FraudBroadcast = serde_json::from_str(&proof).unwrap();
        (fork, me, hash, b.proof.evidence)
    }

    #[test]
    fn a_fork_entered_and_armed_on_the_proof_is_found() {
        let (fork, me, hash, _) = ref6_fork();
        assert!(armed_on_proof_in([fork.as_slice()], &me, &hash, None));
        assert!(
            !armed_on_proof_in([fork.as_slice()], &me, &[7u8; 32], None),
            "another proof"
        );
        let other: bitcoin::secp256k1::PublicKey =
            "02c30c1b294a94885384ff612fb8b3ad81115338797655ad66610cf4c83dda0253"
                .parse()
                .unwrap();
        assert!(
            !armed_on_proof_in([fork.as_slice()], &other, &hash, None),
            "another member's fork"
        );
        // Entered but not armed yet: the proof may still arm it.
        let entered: Vec<SignedLedgerUpdate> = fork
            .iter()
            .filter(|u| {
                !matches!(
                    LedgerOperation::tlv_decode(&u.message),
                    Ok(LedgerOperation::DisputeArmed { .. })
                )
            })
            .cloned()
            .collect();
        assert!(!armed_on_proof_in([entered.as_slice()], &me, &hash, None));
    }

    /// DEP-03 §When the set is final, locally: the re-sent proof opens no dispute of the
    /// confiscated 12bc96d2, a fresh one on an unconfiscated vault still does, and a proof of an
    /// unauthorised spend of the vault is never refused for the spend having happened.
    #[test]
    fn no_dispute_of_a_confiscated_vault_nor_a_second_on_one_proof() {
        let (_, _, _, evidence) = ref6_fork();
        assert!(matches!(
            evidence,
            FraudEvidence::NonConformingCosignature { .. }
        ));
        assert!(proof_dispute_refusal(&evidence, true, false).is_some());
        assert!(proof_dispute_refusal(&evidence, false, true).is_some());
        assert_eq!(proof_dispute_refusal(&evidence, false, false), None);
        let spend = FraudEvidence::UnauthorizedVaultSpend {
            spent_ledger_id: "00".repeat(32),
            governing_quorumbegin_seq: 8,
            spend_tx_hex: String::new(),
            spend_block_hash: [0; 32],
            prevouts: Vec::new(),
            challenge_update: None,
            lapse_block_hash: None,
        };
        assert_eq!(proof_dispute_refusal(&spend, true, false), None);
    }
}

#[cfg(test)]
mod fraud_proof_base_tests {
    use super::{
        contagion_proof_on_its_fault_ledger, fraud_proof_accuses_current_operator,
        fraud_proof_last_valid_seq,
    };
    use deposits_core::fraud::FraudEvidence;

    fn key(b: u8) -> bitcoin::secp256k1::PublicKey {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[b; 32]).unwrap();
        bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk)
    }

    /// Ledger A was taken over: cld1's forged update at seq 6969 was
    /// disputed and confiscated, and cld3 acquired custody. The old proof
    /// against cld1 still verifies when re-broadcast, but it must not
    /// dispute A again under cld3. A proof against cld3 still does.
    /// DEP-06 §Entering a dispute, where it forks (shared with cl-deposits,
    /// `dispute_entry.txt` forkpoint rows): the fault or cited evidence at 40, our tip at 52.
    #[test]
    fn dispute_fork_point_vector() {
        let text = include_str!("../../../deposits-protocol/tests/vectors/dispute_entry.txt");
        let evidence = |t: &str| -> Option<FraudEvidence> {
            match t {
                "NonConformingUpdate" => Some(FraudEvidence::NonConformingUpdate {
                    fault_sequence: 40,
                    fault_update_hex: String::new(),
                }),
                "Equivocation" => Some(FraudEvidence::Equivocation {
                    sequence: 40,
                    update_a_hex: String::new(),
                    update_b_hex: String::new(),
                }),
                "UncreditedOnchainPayment" => Some(FraudEvidence::UncreditedOnchain {
                    offer_id: String::new(),
                    deposit_id: String::new(),
                    descriptor: String::new(),
                    funding_address: String::new(),
                    accused_operator_pubkey: String::new(),
                    deadline_block: 0,
                    cosigner_pubkey: String::new(),
                    cosigner_ledger_hash: String::new(),
                    cosign_signature: String::new(),
                    txid: String::new(),
                    vout: 0,
                    amount_sats: 0,
                    confirmed_at_block_hash: [0; 32],
                    required_confirmations: 0,
                    proof_sequence: 40,
                    min_sats: None,
                    max_sats: None,
                    operator_signature: None,
                }),
                // the other types carry no fault sequence; they fork from the tip
                _ => None,
            }
        };
        let mut n = 0;
        for line in text.lines().filter(|l| l.starts_with("forkpoint ")) {
            let w: Vec<&str> = line.split_whitespace().collect();
            let want = if w[2] == "tip" { 52 } else { 39 };
            match evidence(w[1]) {
                Some(e) => assert_eq!(fraud_proof_last_valid_seq(&e, C, 52), want, "{line}"),
                None => assert_eq!(want, 52, "{line}"),
            }
            n += 1;
        }
        assert_eq!(n, 7);
        // a member whose whole chain is cosigned (`equivocation_last_valid_seq`)
        let cosigned: Vec<u64> = text
            .lines()
            .filter_map(|l| l.strip_prefix("forkpoint-cosigned "))
            .map(|l| {
                let w: Vec<&str> = l.split_whitespace().collect();
                let got = match w[0] {
                    "Equivocation" => super::equivocation_fork_point(40, 52, true),
                    t => fraud_proof_last_valid_seq(&evidence(t).unwrap(), C, 52),
                };
                assert_eq!(got, if w[1] == "tip" { 52 } else { 39 }, "{l}");
                got
            })
            .collect();
        assert_eq!(cosigned, [52, 39]);
        assert_eq!(super::equivocation_fork_point(40, 52, false), 39);
        assert_eq!(super::equivocation_fork_point(40, 30, true), 30);
    }

    /// What `handle_fraud_proof` does with a VERIFIED proof once it holds the
    /// ledger: enter only when the proof accuses the current operator and we
    /// are not that operator (nor the accused).
    fn enters_dispute(
        us: &bitcoin::secp256k1::PublicKey,
        accused: &str,
        operator: Option<&bitcoin::secp256k1::PublicKey>,
    ) -> bool {
        super::self_dispute_refusal(us, accused, operator).is_none()
            && fraud_proof_accuses_current_operator(accused, operator)
    }

    fn vector_key(n: &str) -> bitcoin::secp256k1::PublicKey {
        match n {
            "op" => key(1),
            "m1" => key(2),
            "m2" => key(3),
            "w" => key(4),
            other => panic!("unknown key name {other}"),
        }
    }

    /// DEP-06 §Enter, shared with cl-deposits (`self_dispute.json`,
    /// `proof_cases`): an operator node that receives a proof against itself
    /// opens no fork and signs nothing.
    #[test]
    fn self_dispute_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/self_dispute.json")).unwrap();
        let mut n = 0;
        for case in v["proof_cases"].as_array().unwrap() {
            let us = vector_key(case["us"].as_str().unwrap());
            let operator = case["operator"].as_str().map(vector_key);
            let accused = hex::encode(vector_key(case["accused"].as_str().unwrap()).serialize());
            let dispute = enters_dispute(&us, &accused, operator.as_ref());
            assert_eq!(
                dispute,
                case["expect"]["dispute"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
            // Entering signs exactly one update, the fork's DisputeEnter.
            assert_eq!(
                if dispute { 1 } else { 0 },
                case["expect"]["signatures"].as_u64().unwrap(),
                "{}",
                case["name"]
            );
            n += 1;
        }
        assert_eq!(n, 9);
    }

    /// The property the rule keeps: for every (us, operator, accused) the
    /// decision lets through, the fork it would open puts no update under our
    /// key that conflicts with one we signed on the base chain; and for the
    /// operator, the fork it is refused WOULD have (so the guard is the thing
    /// standing between it and an equivocation proof against itself).
    #[test]
    fn no_permitted_dispute_makes_us_equivocate() {
        use crate::node::fork_publish::{fork_tail, own_conflicting_signatures};
        use deposits_core::SignedLedgerUpdate;
        let signed = |seq: u64, by: bitcoin::secp256k1::PublicKey, c: u8| SignedLedgerUpdate {
            message: Vec::new(),
            message_type: 0,
            operator_id: by,
            ledger_id: [7u8; 32],
            sequence_number: seq,
            previous_hash: [0u8; 32],
            content_hash: [c; 32],
            block_height: 0,
            block_hash: [0u8; 32],
            operator_signature: [0u8; 64],
            cosignatures: Vec::new(),
        };
        let names = ["op", "m1", "m2", "w"];
        let mut permitted = 0;
        for us_n in names {
            for op_n in names {
                for acc_n in names {
                    let (us, op) = (vector_key(us_n), vector_key(op_n));
                    let accused = hex::encode(vector_key(acc_n).serialize());
                    // The operator keeps signing its chain past any fork point.
                    let base: Vec<_> = (0..=20u64).map(|s| signed(s, op, 1)).collect();
                    let fork_point = 9;
                    let mut fork: Vec<_> = base
                        .iter()
                        .filter(|u| u.sequence_number <= fork_point)
                        .cloned()
                        .collect();
                    fork.push(signed(fork_point + 1, us, 2)); // our DisputeEnter
                    let conflicts =
                        own_conflicting_signatures(&us, &base, &fork_tail(&fork, fork_point));
                    if enters_dispute(&us, &accused, Some(&op)) {
                        permitted += 1;
                        assert!(conflicts.is_empty(), "{us_n} {op_n} {acc_n}");
                    }
                    if us == op {
                        assert!(!enters_dispute(&us, &accused, Some(&op)));
                        assert_eq!(conflicts, vec![fork_point + 1]);
                    }
                }
            }
        }
        // A member (3 choices of us != op) disputing the operator it accuses: 4 * 3.
        assert_eq!(permitted, 12);
    }

    #[test]
    fn a_proof_against_a_former_operator_does_not_dispute_the_successor() {
        let (cld1, cld3) = (key(1), key(3));
        let accuses = |k: bitcoin::secp256k1::PublicKey| hex::encode(k.serialize());
        assert!(!fraud_proof_accuses_current_operator(
            &accuses(cld1),
            Some(&cld3)
        ));
        assert!(fraud_proof_accuses_current_operator(
            &accuses(cld3),
            Some(&cld3)
        ));
        assert!(fraud_proof_accuses_current_operator(
            &accuses(cld1),
            Some(&cld1)
        ));
        // The accused is a party, not 33 bytes (DEP-06): named with the other parity byte it is
        // the operator all the same, and "the proof accuses us" all the same.
        let other = |k: bitcoin::secp256k1::PublicKey| {
            let mut b = k.serialize();
            b[0] ^= 1;
            hex::encode(b)
        };
        assert!(fraud_proof_accuses_current_operator(&other(cld3), Some(&cld3)));
        assert!(!fraud_proof_accuses_current_operator(&other(cld1), Some(&cld3)));
        assert_eq!(super::self_dispute_refusal(&cld1, &other(cld1), Some(&cld3)), Some("the proof accuses us"));
        // Nothing to judge against, or garbage: not acted on.
        assert!(!fraud_proof_accuses_current_operator(&accuses(cld1), None));
        assert!(!fraud_proof_accuses_current_operator("zz", Some(&cld1)));
    }

    const C: &str = "ab";

    /// ref3 verified cl's NonConformingUpdate proof of ledger C's seq 17,840
    /// and initiated a dispute at last_valid_seq=20181, its replica's tip.
    #[test]
    fn a_verified_proof_forks_before_its_fault_not_at_the_replica_tip() {
        let ncu = FraudEvidence::NonConformingUpdate {
            fault_sequence: 17_840,
            fault_update_hex: String::new(),
        };
        assert_eq!(fraud_proof_last_valid_seq(&ncu, C, 20_181), 17_839);
        let equivocation = FraudEvidence::Equivocation {
            sequence: 17_840,
            update_a_hex: String::new(),
            update_b_hex: String::new(),
        };
        assert_eq!(fraud_proof_last_valid_seq(&equivocation, C, 20_181), 17_839);
        let cosig = |ledger: &str| FraudEvidence::NonConformingCosignature {
            fault_ledger_id: ledger.to_string(),
            fault_sequence: 17_840,
            governing_quorumbegin_seq: 1,
            fault_update_hex: String::new(),
        };
        // On this ledger: before the fault. On another (contagion): this
        // ledger's chain is intact, so its tip.
        assert_eq!(fraud_proof_last_valid_seq(&cosig("AB"), C, 20_181), 17_839);
        assert_eq!(fraud_proof_last_valid_seq(&cosig("cd"), C, 20_181), 20_181);
    }

    /// Operator contagion: cld1 forges on M. An operator-accused
    /// NonConformingCosignature disputes cld1's other ledger A at A's tip,
    /// but one presented against M itself is not acted on: M is judged by
    /// its own dispute from before the fault, and cld1 is M's current
    /// operator, so the stale-proof rule would not stop a second one.
    #[test]
    fn a_contagion_proof_never_disputes_its_own_fault_ledger_again() {
        let (m, a) = ("ab".repeat(32), "cd".repeat(32));
        let cosig = FraudEvidence::NonConformingCosignature {
            fault_ledger_id: m.clone(),
            fault_sequence: 6_969,
            governing_quorumbegin_seq: 1,
            fault_update_hex: String::new(),
        };
        assert!(contagion_proof_on_its_fault_ledger(&cosig, &m));
        assert!(contagion_proof_on_its_fault_ledger(
            &cosig,
            &m.to_uppercase()
        ));
        assert!(!contagion_proof_on_its_fault_ledger(&cosig, &a));
        assert_eq!(fraud_proof_last_valid_seq(&cosig, &a, 7_100), 7_100);
        // The fault ledger's own proof is not contagion: it still disputes.
        let ncu = FraudEvidence::NonConformingUpdate {
            fault_sequence: 6_969,
            fault_update_hex: String::new(),
        };
        assert!(!contagion_proof_on_its_fault_ledger(&ncu, &m));
        assert_eq!(fraud_proof_last_valid_seq(&ncu, &m, 7_100), 6_968);
    }
}

#[cfg(test)]
mod equivocation_detection_tests {
    use super::updates_equivocate;
    use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
    use deposits_core::types::SignedLedgerUpdate;

    fn pk(seed: u8) -> PublicKey {
        let secp = Secp256k1::new();
        PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[seed; 32]).unwrap())
    }

    fn upd(ledger: [u8; 32], seq: u64, op: PublicKey, content: [u8; 32]) -> SignedLedgerUpdate {
        SignedLedgerUpdate {
            // what the operator signs (content_hash alone is nothing it signed)
            message: content.to_vec(),
            message_type: 0,
            operator_id: op,
            ledger_id: ledger,
            sequence_number: seq,
            previous_hash: [0u8; 32],
            content_hash: content,
            block_height: 0,
            block_hash: [0u8; 32],
            operator_signature: [0u8; 64],
            cosignatures: Vec::new(),
        }
    }

    /// A relay can republish an honest update of the operator's other ledger
    /// tagged as this one: same operator, same sequence, different content.
    /// It follows nothing we hold, so it is not treated as double-signing;
    /// a sibling of our update, following our predecessor, is.
    #[test]
    fn only_an_update_following_our_chain_binds_to_the_ledger() {
        use super::inbound_binds_to_ledger;
        let (l, op) = ([1u8; 32], pk(0x11));
        let mut ours = vec![upd(l, 0, op, [0x10; 32])];
        for seq in 1..4u64 {
            let mut u = upd(l, seq, op, [0x10 + seq as u8; 32]);
            u.previous_hash = ours.last().unwrap().chain_hash();
            ours.push(u);
        }
        // Our seq 3's sibling, off our seq 2: binds, and equivocates.
        let mut sibling = upd(l, 3, op, [0xCC; 32]);
        sibling.previous_hash = ours[2].chain_hash();
        assert!(inbound_binds_to_ledger(&sibling, &l, &ours));
        assert!(updates_equivocate(&ours[3], &sibling));
        // The other ledger's seq 3, relabelled: equivocates on its face, but
        // follows an update we don't have.
        let mut relabelled = upd(l, 3, op, [0xDD; 32]);
        relabelled.previous_hash = [0x77; 32];
        assert!(updates_equivocate(&ours[3], &relabelled));
        assert!(!inbound_binds_to_ledger(&relabelled, &l, &ours));
        // A seq-0 update binds only if it opens this ledger.
        assert!(!inbound_binds_to_ledger(
            &upd(l, 0, op, [0xEE; 32]),
            &l,
            &ours
        ));
    }

    #[test]
    fn same_slot_different_content_is_equivocation() {
        let (l, op) = ([1u8; 32], pk(0x11));
        let a = upd(l, 11080, op, [0xAA; 32]);
        let b = upd(l, 11080, op, [0xBB; 32]);
        assert!(updates_equivocate(&a, &b));
    }

    #[test]
    fn identical_update_is_not_equivocation() {
        let (l, op) = ([1u8; 32], pk(0x11));
        let a = upd(l, 11080, op, [0xAA; 32]);
        assert!(!updates_equivocate(&a, &a.clone()));
    }

    #[test]
    fn different_sequence_is_not_equivocation() {
        let (l, op) = ([1u8; 32], pk(0x11));
        let a = upd(l, 11080, op, [0xAA; 32]);
        let b = upd(l, 11081, op, [0xBB; 32]);
        assert!(!updates_equivocate(&a, &b));
    }

    #[test]
    fn different_operator_is_not_equivocation() {
        // Two operators colliding on a seq isn't one operator double-signing.
        let l = [1u8; 32];
        let a = upd(l, 11080, pk(0x11), [0xAA; 32]);
        let b = upd(l, 11080, pk(0x22), [0xBB; 32]);
        assert!(!updates_equivocate(&a, &b));
    }

    #[test]
    fn different_ledger_is_not_equivocation() {
        let op = pk(0x11);
        let a = upd([1u8; 32], 11080, op, [0xAA; 32]);
        let b = upd([2u8; 32], 11080, op, [0xBB; 32]);
        assert!(!updates_equivocate(&a, &b));
    }
}

#[cfg(test)]
mod equivocation_detect_vector {
    use super::inbound_equivocates;
    use deposits_core::tlv::TlvDecode;
    use deposits_core::types::SignedLedgerUpdate;

    /// `equivocation_detect.json` (shared with cl-deposits and the spec): whether a held update and
    /// an incoming one at the same slot are the operator double-signing it.
    #[test]
    fn detection_matches_the_shared_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/equivocation_detect.json"))
                .unwrap();
        let dec = |h: &str| SignedLedgerUpdate::tlv_decode(&hex::decode(h).unwrap()).unwrap();
        let mut n = 0;
        for c in v["cases"].as_array().unwrap() {
            let (a, b) = (
                dec(c["ours"].as_str().unwrap()),
                dec(c["incoming"].as_str().unwrap()),
            );
            assert_eq!(
                inbound_equivocates(&a, &b),
                c["equivocation"].as_bool().unwrap(),
                "equivocation_detect: {}",
                c["name"]
            );
            n += 1;
        }
        assert_eq!(n, 13);
    }
}

#[cfg(test)]
mod fork_point_collateral_tests {
    //! Finding 9a (cl-deposits REDTEAM, 2026-09-28): a colluding operator's
    //! non-conforming 40,000,000,000 msat credit on ledger C (obligations
    //! 480,000,000 msat, collateral/reserves = 30e9/20e9) made the honest
    //! disputant demand 61,445,000 sats of replacement collateral instead of
    //! 725,000, so it armed without any. DEP-06 §Phase 1 sizes the bond from
    //! obligations at `last_valid_sequence`. These pin both the arming side
    //! (`fork_state_at`) and the cosigner side (`collateral_basis_at`) to that.
    use super::fork_state_at;
    use crate::node::replacement_collateral::{
        collateral_basis_at, compute_required_replacement_sats, CollateralPolicy,
    };
    use bitcoin::hashes::{sha256, Hash};
    use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
    use deposits_core::messages::{LedgerOperation, QuorumMemberRef};
    use deposits_core::types::LedgerState;
    use deposits_core::{SignedLedgerUpdate, TlvEncode};

    const RESERVES: u64 = 20_000_000_000;
    const COLLATERAL: u64 = 30_000_000_000;
    const HONEST: u64 = 480_000_000;
    const FRAUD: u64 = 40_000_000_000;
    const LVS: u64 = 3;

    fn pk(seed: u8) -> PublicKey {
        let secp = Secp256k1::new();
        PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[seed; 32]).unwrap())
    }

    fn signed(
        seq: u64,
        operator: PublicKey,
        op: &LedgerOperation,
        prev: [u8; 32],
    ) -> SignedLedgerUpdate {
        let message = op.tlv_encode();
        let mut u = SignedLedgerUpdate {
            message,
            message_type: 0x8001,
            operator_id: operator,
            ledger_id: [7u8; 32],
            sequence_number: seq,
            previous_hash: prev,
            content_hash: [0u8; 32],
            block_height: 100 + seq as u32,
            block_hash: [0u8; 32],
            operator_signature: [seq as u8 + 1; 64],
            cosignatures: Vec::new(),
        };
        u.content_hash = u.compute_hash();
        u
    }

    fn credit(n: u8, amount: u64) -> LedgerOperation {
        LedgerOperation::OnchainCredit {
            txid: [n; 32],
            vout: 0,
            deposit_id: [0xAB; 16],
            amount,
            funding_address: "bcrt1qfund".to_string(),
            commitment: None,
        }
    }

    /// seq 0 LedgerOpen, 1 QuorumBegin, 2 DepositOpen, 3 the honest credit
    /// (the last valid update), 4 the fraudulent credit.
    fn ledger_c() -> (PublicKey, Vec<SignedLedgerUpdate>) {
        let operator = pk(1);
        let ops = [
            LedgerOperation::LedgerOpen {
                operator_id: operator,
                reserves_id: "bcrt1qreserves".to_string(),
                genesis_block: 0,
                reserves_amount: RESERVES,
                collateral_amount: COLLATERAL,
                protocol_version: None,
            },
            LedgerOperation::QuorumBegin {
                exit_cutoff_height: None,
                exit_outputs: Vec::new(),
                splice_in_outpoint: None,
                splice_in_amount: None,
                reference_feerate: None,
                dormancy_outputs: Vec::new(),
                migration_manifest: Vec::new(),
                migration_receiver: None,
                migration_vout: None,
                consumed_notice: None,
                rotation_rungs: vec![],
                max_op_expiry_blocks: None,
                reserves_id: "bcrt1qreserves".to_string(),
                spending_txid: [0; 32],
                new_outpoint_txid: [1; 32],
                new_outpoint_vout: 0,
                amount: RESERVES,
                quorum_expiry: 1_000_000,
                ledger_hash: [0; 32],
                quorum_members: vec![QuorumMemberRef::pubkey_only(pk(2))],
                collateral_amount: COLLATERAL,
                protocol_version: Some("cltv-offset-v2".to_string()),
            },
            LedgerOperation::DepositOpen {
                deposit_id: [0xAB; 16],
                descriptor: "wpkh(deadbeef)".to_string(),
                fees: None,
                transfer_fees: None,
                payment_hash: None,
                invoice: None,
                cosigner_guarantee_signature: None,
                receive_requires_sig: false,
                fee_change_after_blocks: None,
                fee_change_notice_blocks: None,
                fee_change_limit_bps: None,
                commitment: None,
            },
            credit(1, HONEST),
            credit(2, FRAUD),
        ];
        let mut chain = Vec::new();
        let mut prev = [0u8; 32];
        for (seq, op) in ops.iter().enumerate() {
            let u = signed(seq as u64, operator, op, prev);
            prev = u.chain_hash();
            chain.push(u);
        }
        (operator, chain)
    }

    /// The base replica's state: it applies the non-conforming update too
    /// (`LedgerActor::apply_inbound` logs the violations and applies).
    fn base_state(operator: PublicKey, chain: &[SignedLedgerUpdate]) -> LedgerState {
        use deposits_core::TlvDecode;
        let mut state = LedgerState::new(operator, String::new(), 0);
        for u in chain {
            state.apply_update_in_place(u).unwrap();
        }
        state
    }

    fn required(obligations: u64) -> u64 {
        compute_required_replacement_sats(
            obligations,
            COLLATERAL,
            RESERVES,
            &CollateralPolicy::default(),
        )
        .unwrap()
    }

    #[test]
    fn fork_state_is_the_fork_point_not_the_faulted_base() {
        let (operator, chain) = ledger_c();
        let base = base_state(operator, &chain);
        assert_eq!(base.total_deposit_balance(), HONEST + FRAUD);

        let fork = fork_state_at(&base, &chain, LVS).unwrap();
        assert_eq!(fork.total_deposit_balance(), HONEST);
        assert_eq!(
            fork.fold_deposit_balance(),
            HONEST,
            "cache matches the deposits map"
        );
        assert_eq!(fork.sequence, LVS);
        assert_eq!(fork.chain_tip_hash, chain[LVS as usize].chain_hash());
        assert_eq!(
            (fork.collateral_amount, fork.reserves_amount),
            (COLLATERAL, RESERVES)
        );
        assert_eq!(fork.quorum_begin_sequence, Some(1));
    }

    #[test]
    fn required_collateral_uses_obligations_at_the_fork_point() {
        let (operator, chain) = ledger_c();
        let base = base_state(operator, &chain);
        let fork = fork_state_at(&base, &chain, LVS).unwrap();

        // 480,000,000 msat × 1.5 / 1000 + 5,000: what cl pledged against.
        let at_fork = required(fork.total_deposit_balance());
        assert_eq!(at_fork, 725_000);
        // The faulted tip would demand 60,725,000; the old fork rebuild
        // (clone of the base, deposits cleared, cached total NOT cleared,
        // prefix replayed on top) demanded 61,445,000, the logged figure.
        assert_eq!(required(base.total_deposit_balance()), 60_725_000);
        assert_eq!(required(HONEST + FRAUD + HONEST), 61_445_000);
        assert!(at_fork < required(base.total_deposit_balance()));
    }

    #[test]
    fn fork_state_ignores_the_callers_current_state() {
        // Whatever the base replica holds (here a cached total the replay
        // must not add to), the rebuild starts fresh.
        let (operator, chain) = ledger_c();
        let mut base = base_state(operator, &chain);
        base.total_deposit_balance = u64::MAX / 2;
        base.fees_accumulated = 12345;
        let fork = fork_state_at(&base, &chain[..=LVS as usize], LVS).unwrap();
        assert_eq!(fork.total_deposit_balance(), HONEST);
        assert_eq!(fork.fees_accumulated, 0);
    }

    #[test]
    fn fork_state_needs_genesis() {
        let (operator, chain) = ledger_c();
        let base = base_state(operator, &chain);
        assert!(fork_state_at(&base, &chain[1..], LVS).is_none());
    }

    #[test]
    fn cosigner_basis_is_the_fork_point_and_agrees_with_the_armer() {
        // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
        deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
        let (operator, mut chain) = ledger_c();
        // A disputant's fork-branch updates past lvs are on the relay too.
        let disputant = pk(3);
        chain.push(signed(LVS + 1, disputant, &credit(9, FRAUD), [9; 32]));
        chain.sort_by_key(|u| (u.sequence_number, u.operator_id));

        let basis = collateral_basis_at(&chain, LVS).unwrap();
        assert_eq!(basis.obligations_msat, HONEST);
        assert_eq!(
            (
                basis.qb_collateral_msat,
                basis.qb_reserves_msat,
                basis.qb_seq
            ),
            (COLLATERAL, RESERVES, 1)
        );
        let policy = CollateralPolicy::default();
        assert_eq!(basis.required_sats(&policy), Some(725_000));

        // Armer and cosigner size the bond the same way.
        let base = base_state(
            operator,
            &chain
                .iter()
                .filter(|u| u.operator_id == operator)
                .cloned()
                .collect::<Vec<_>>(),
        );
        let fork = fork_state_at(
            &base,
            &chain
                .iter()
                .filter(|u| u.operator_id == operator)
                .cloned()
                .collect::<Vec<_>>(),
            LVS,
        )
        .unwrap();
        assert_eq!(
            compute_required_replacement_sats(
                fork.total_deposit_balance(),
                fork.collateral_amount,
                fork.reserves_amount,
                &policy
            ),
            basis.required_sats(&policy)
        );

        // At the faulted tip the basis would include the fraud.
        let tip = collateral_basis_at(&chain, LVS + 1).unwrap();
        assert_eq!(tip.obligations_msat, HONEST + FRAUD);
    }

    #[test]
    fn cosigner_basis_refuses_without_a_quorum_begin() {
        let (operator, chain) = ledger_c();
        assert!(collateral_basis_at(&chain, 0).is_err());
    }
}

/// Broadcasts that verified here, by proof hash, as their DEP-06 JSON form: the grounds a
/// `DisputeEnter` acting on one carries (DEP-02 TLV 345). One node per process.
fn known_broadcasts() -> &'static std::sync::Mutex<std::collections::HashMap<[u8; 32], String>> {
    static KNOWN: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<[u8; 32], String>>,
    > = std::sync::OnceLock::new();
    KNOWN.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Received fraud broadcasts that verified here, by the hash of the whole broadcast (proof,
/// embedding and causal chain), for [`RECENT_VERIFIED_TTL`]. A sender that re-sends one proof
/// every pass (cld7 on signet: four QuorumExpired proofs every ~72 s, 2026-11-21) had each copy
/// re-verified, gap-fill and relay fetches included. A copy inside the window skips only the
/// verification: everything after it (custody moved, membership, the dispute itself) is judged
/// again from current state, as before. Only a SUCCESS is kept, never a rejection: a proof that
/// cannot verify yet (a QuorumExpired before its expiry height, history not reached) must be
/// judged again on its next copy. The window bounds how long a verdict that rests on the chain
/// (a reorg) is trusted.
#[derive(Default)]
pub(crate) struct RecentVerified {
    at: std::collections::HashMap<[u8; 32], std::time::Instant>,
    /// Verifications skipped, for logs and tests.
    pub skipped: u64,
}

pub(crate) const RECENT_VERIFIED_TTL: std::time::Duration = std::time::Duration::from_secs(10 * 60);
const RECENT_VERIFIED_CAP: usize = 4096;

impl RecentVerified {
    /// The key: SHA-256 of the broadcast's canonical JSON.
    pub(crate) fn key(b: &deposits_core::fraud::FraudBroadcast) -> Option<[u8; 32]> {
        use bitcoin::hashes::{sha256, Hash};
        serde_json::to_vec(b)
            .ok()
            .map(|j| sha256::Hash::hash(&j).to_byte_array())
    }

    /// Whether `key` verified within the window at `now`; counts a hit as a skip.
    pub(crate) fn hit(&mut self, key: &[u8; 32], now: std::time::Instant) -> bool {
        match self.at.get(key) {
            Some(t) if now.saturating_duration_since(*t) < RECENT_VERIFIED_TTL => {
                self.skipped += 1;
                true
            }
            Some(_) => {
                self.at.remove(key);
                false
            }
            None => false,
        }
    }

    /// `key` verified at `now`. Bounded: expired entries go first, then everything.
    pub(crate) fn insert(&mut self, key: [u8; 32], now: std::time::Instant) {
        if self.at.len() >= RECENT_VERIFIED_CAP {
            self.at
                .retain(|_, t| now.saturating_duration_since(*t) < RECENT_VERIFIED_TTL);
            if self.at.len() >= RECENT_VERIFIED_CAP {
                self.at.clear();
            }
        }
        self.at.insert(key, now);
    }
}

pub(crate) fn remember_broadcast(b: &deposits_core::fraud::FraudBroadcast) {
    if let Ok(j) = serde_json::to_string(b) {
        let mut known = known_broadcasts().lock().unwrap();
        if known.len() > 10_000 {
            known.clear();
        }
        known.insert(b.proof.proof_hash(), j);
    }
}

/// The broadcast whose proof hash is `h`, if one verified here.
pub(crate) fn known_broadcast_json(h: &[u8; 32]) -> Option<String> {
    known_broadcasts().lock().unwrap().get(h).cloned()
}

impl crate::node::Node {
    /// Every disputant's grounds in the current dispute (DEP-03 §Grounded arms): an expiry
    /// ground, none, or its carried proof verified as a received proof is. A proof whose
    /// evidence this node does not hold is `Unknown`, never a verdict.
    pub(crate) async fn grounds_verdicts(
        &self,
        updates: &[deposits_core::SignedLedgerUpdate],
    ) -> crate::node::armers::GroundsVerdicts {
        use crate::node::armers::{dispute_enter_grounds, GroundsClass, GroundsVerdicts, Verdict};
        let mut judged = Vec::new();
        for (k, reason, class) in dispute_enter_grounds(updates) {
            let v = match class {
                GroundsClass::Expiry => (Verdict::Grounded, "an expiry ground".to_string()),
                GroundsClass::Ungrounded(w) => (Verdict::Ungrounded, w),
                #[cfg(test)]
                GroundsClass::Verify(..)
                    if super::named_dispute_tests::holds_the_evidence(&self.node_id, updates) =>
                {
                    (Verdict::Grounded, "its proof verifies".to_string())
                }
                GroundsClass::Verify(b, lvs) => match self.verify_fraud_grounds(&b, lvs).await {
                    Ok(()) => (Verdict::Grounded, "its proof verifies".to_string()),
                    Err(e) if self.grounds_unjudged(&b.proof, &e) => (Verdict::Unknown, e),
                    Err(e) => (
                        Verdict::Ungrounded,
                        format!("its proof does not verify: {e}"),
                    ),
                },
            };
            judged.push((k, reason, v));
        }
        GroundsVerdicts::from_judged(updates, judged)
    }

    /// Whether `e`, the failure of a `DisputeEnter`'s proof here, is no verdict on it: what it rests
    /// on is not held, or not held far enough (DEP-06 §Judging a proof, as for a received one).
    pub(crate) fn grounds_unjudged(
        &self,
        proof: &deposits_core::fraud::FraudProof,
        e: &str,
    ) -> bool {
        // a vault spend's chain is read, and measured, where it is verified
        let spend = matches!(
            proof.evidence,
            deposits_core::fraud::FraudEvidence::UnauthorizedVaultSpend { .. }
        );
        e.contains("not available")
            || deposits_core::fraud::is_no_verdict(e)
            || deposits_core::acceptance::is_not_vouched(e)
            || !spend
                && !super::parked_proofs::unmet_needs(&proof.history_needs(), |l| {
                    self.replica_tip(l)
                })
                .is_empty()
    }

    /// The lottery's recovery voters and threshold, judged with this node's grounds verdicts
    /// ([`crate::node::armers::lottery_voters_with`]).
    pub(crate) async fn lottery_voters(
        &self,
        updates: &[deposits_core::SignedLedgerUpdate],
    ) -> Option<(Vec<bitcoin::secp256k1::XOnlyPublicKey>, usize)> {
        let grounds = Box::pin(self.grounds_verdicts(updates)).await;
        crate::node::armers::lottery_voters_with(updates, &grounds)
    }
}

#[cfg(test)]
mod recent_verified_tests {
    use super::{RecentVerified, RECENT_VERIFIED_TTL};

    /// A verified broadcast's copies skip verification for the window, then are verified again;
    /// a broadcast that differs in anything (here, the key) is never skipped.
    #[test]
    fn copies_of_a_verified_broadcast_skip_verification_within_the_window() {
        let mut r = RecentVerified::default();
        let now = std::time::Instant::now();
        let k = [7u8; 32];
        assert!(!r.hit(&k, now), "never verified: verify");
        r.insert(k, now);
        assert!(r.hit(&k, now + std::time::Duration::from_secs(72)));
        assert!(!r.hit(&[8u8; 32], now), "another broadcast: verify");
        assert!(
            !r.hit(&k, now + RECENT_VERIFIED_TTL),
            "the window passed: verify again"
        );
        assert!(!r.hit(&k, now + RECENT_VERIFIED_TTL), "and it was dropped");
        assert_eq!(r.skipped, 1);
    }

    /// The key covers the whole broadcast: one proof with another expiry, or another ledger, is
    /// another key; an identical copy is the same key.
    #[test]
    fn the_key_is_the_whole_broadcast() {
        use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
        let mk = |expiry: u32, ledger: &str| FraudBroadcast {
            proof: FraudProof {
                proof_type: FraudProofType::QuorumExpired,
                accused: "02".repeat(33),
                ledger_id: ledger.to_string(),
                evidence: FraudEvidence::QuorumExpired {
                    anchor_block_hash: [3u8; 32],
                    quorum_expiry: expiry,
                },
            },
            embedding: None,
            causal_chain: Vec::new(),
        };
        let a = mk(5, &"a".repeat(64));
        assert!(RecentVerified::key(&a).is_some());
        assert_eq!(RecentVerified::key(&a), RecentVerified::key(&a.clone()));
        assert_ne!(
            RecentVerified::key(&a),
            RecentVerified::key(&mk(6, &"a".repeat(64)))
        );
        assert_ne!(
            RecentVerified::key(&a),
            RecentVerified::key(&mk(5, &"b".repeat(64)))
        );
    }
}

/// Whether a refused `cosign_update` is answered rather than dropped: the "not caught up"
/// refusal is (DEP-04 §Response Format: `success: false` with an `error`; DEP-03 lets a refusing
/// cosigner emit a diagnostic). cl's member answers every refusal; a requester that hears a
/// member is behind stops waiting on it (cl's round settles once every signer has answered)
/// instead of waiting out `cosign_response_seconds`.
pub(crate) fn cosign_refusal_is_sent(error: Option<&str>) -> bool {
    error.is_some_and(|e| e.starts_with(super::request_handlers::cosign::COSIGN_STALE_PREFIX))
}

/// Whether a cosign request `age_secs` old (now minus its `created_at`, so relay transit and
/// every queue it sat in on the way, whole seconds) is past answering.
///
/// The bound is DEP-05's `cosign_response_seconds` (30): the least time an operator waits for a
/// round's answers, and the time a member SHOULD answer within. An answer inside it is counted
/// (cl keeps late cosignatures for the round's retry; our own collector waits the same 30 s).
/// The old bound, 2 s, was sized to a requester that retried every 500 ms; against a 30 s
/// requester it threw away answerable requests whenever the run loop or the relay ran a few
/// seconds behind: ref6 dropped cosign requests at age 4 s behind each 5 s request-poll stall
/// (regtest, 2026-12-11), and the cl operator waited out its 30 s for an answer that never came.
pub(crate) fn cosign_request_expired(age_secs: f64) -> bool {
    age_secs >= super::cosign_rounds::COSIGN_RESPONSE_SECONDS as f64
}

#[cfg(test)]
mod cosign_freshness_tests {
    use super::{cosign_refusal_is_sent, cosign_request_expired};
    use crate::node::request_handlers::cosign::cosign_relay_catchup_gap;

    #[test]
    fn a_member_behind_says_so_and_other_refusals_stay_silent() {
        assert!(cosign_refusal_is_sent(Some("Stale: have seq 6, need 7")));
        assert!(!cosign_refusal_is_sent(Some("Ledger 1234... deposed: x")));
        assert!(!cosign_refusal_is_sent(None));
    }

    #[test]
    fn a_small_gap_is_closed_from_the_relay_and_a_resync_is_not() {
        assert!(
            !cosign_relay_catchup_gap(7, 7),
            "caught up: nothing to fetch"
        );
        assert!(
            cosign_relay_catchup_gap(6, 7),
            "have N, need N+1 (ref6's 10k refusals)"
        );
        assert!(cosign_relay_catchup_gap(3, 7));
        assert!(
            !cosign_relay_catchup_gap(2, 7),
            "further behind: the background resync's job"
        );
        assert!(!cosign_relay_catchup_gap(8, 7));
    }

    #[test]
    fn a_request_behind_a_stall_is_still_answered() {
        // ref6's drops: age 4 s and 11 s behind a stalled run loop.
        assert!(!cosign_request_expired(0.0));
        assert!(!cosign_request_expired(4.0));
        assert!(!cosign_request_expired(11.0));
        assert!(!cosign_request_expired(29.0));
    }

    #[test]
    fn a_request_past_the_requesters_wait_is_dropped() {
        assert!(cosign_request_expired(30.0));
        assert!(cosign_request_expired(3600.0));
    }
}

impl Node {
    /// Judge every fault the replica finds from now on, and every one noted before this start, and
    /// dispute the cosigned ones that are ours to dispute.
    pub(crate) fn dispute_faults(self: &std::sync::Arc<Self>) {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        self.handler.report_faults_to(tx);
        let node = std::sync::Arc::clone(self);
        tokio::spawn(async move {
            for (f, at_start) in node.faults_to_judge_at_start().await {
                let id = &f.ledger_id[..16.min(f.ledger_id.len())];
                let seq = f.update.sequence_number;
                tracing::info!("{id}... seq {seq}: a fault noted before this start: {at_start:?}");
                node.judge_fault(f, at_start).await;
            }
        });
        let node = std::sync::Arc::downgrade(self);
        tokio::spawn(async move {
            while let Some(f) = rx.recv().await {
                let Some(node) = node.upgrade() else { return };
                tokio::spawn(async move { node.judge_fault(f, AtStart::Dispute).await });
            }
        });
    }

    /// Every fault noted, each with what a start does with it. Each is judged again from the
    /// history (a note that does not hold is dropped). Its dispute is ours only if we were a
    /// member of the quorum the fault was signed under (its governing QuorumBegin, not the one
    /// our replica has followed the chain to since: colluders who cosign a theft and then a
    /// rotation that leaves us out must not leave it undisputed). Where custody has changed since,
    /// the lottery is over, or the vault is spent, the proof and the contagion still go out, which
    /// need no vault unspent, but nothing is armed or pledged: a start must not open a pile of
    /// disputes for ledgers long gone.
    pub(crate) async fn faults_to_judge_at_start(
        &self,
    ) -> Vec<(crate::handler::Fault, AtStart)> {
        let (mut noted, missing) = self.handler.noted_faults_to_judge();
        noted.extend(self.noted_faults_off_the_relays(missing).await);
        let mut out = Vec::new();
        for (f, forked) in noted {
            let seq = f.update.sequence_number;
            let (member, start) = {
                let ledgers = self.handler.ledgers.lock().unwrap();
                ledgers.get(&f.ledger_id).map_or((false, 0), |l| {
                    let l = l.read().unwrap();
                    let member = f.governing_qb.is_some_and(|qb| {
                        (l.history.iter())
                            .find(|u| u.sequence_number == qb && u.operator_id == f.update.operator_id)
                            .or_else(|| l.history.iter().find(|u| u.sequence_number == qb))
                            .and_then(|u| {
                                <deposits_core::messages::LedgerOperation as deposits_core::TlvDecode>::tlv_decode(&u.message).ok()
                            })
                            .is_some_and(|op| match op {
                                deposits_core::messages::LedgerOperation::QuorumBegin {
                                    quorum_members,
                                    ..
                                } => quorum_members.iter().any(|m| m.pubkey == self.node_id),
                                _ => false,
                            })
                    });
                    (member, l.state.custody_start())
                })
            };
            let at_start = if !f.cosigned {
                AtStart::JudgeOnly("not cosigned")
            } else if forked {
                AtStart::JudgeOnly("we have disputed it")
            } else if !member {
                AtStart::JudgeOnly("we were no member of the quorum it was signed under")
            } else if start > seq {
                AtStart::ProveOnly("its custody has changed since")
            } else if self.lottery_completed(&f.ledger_id) {
                AtStart::ProveOnly("its lottery is over")
            } else if self.dispute_vault_spent(&f.ledger_id, seq.saturating_sub(1)).await
                == Some(true)
            {
                AtStart::ProveOnly("its vault is spent")
            } else {
                AtStart::Dispute
            };
            out.push((f, at_start));
        }
        out
    }

    /// Notes whose update has left the replica's history, in memory and on disk, and of which we
    /// kept no copy: each looked for on the relays at its sequence, a few times. A note with a hash
    /// takes the update of that hash. A note without one (older builds) takes every authentic
    /// update the relays hold there that proves a fault, each kept as a note of its own: where the
    /// operator signed two at one sequence, the honest one hides nothing. A note the relays
    /// answered for, whole, and that nothing there proves is dropped, and logged: a note nobody
    /// can judge must not stop our cosigning on the ledger for good. Where the relays did not
    /// answer, it is kept for the next start.
    pub(crate) async fn noted_faults_off_the_relays(
        &self,
        missing: Vec<(String, u64, Option<[u8; 32]>)>,
    ) -> Vec<(crate::handler::Fault, bool)> {
        const TRIES: usize = 3;
        let mut out = Vec::new();
        for (id, seq, hash) in missing {
            let short = &id[..16.min(id.len())];
            // what we hold before it, for the QuorumBegin that governs it
            let before = {
                let l = self.handler.ledgers.lock().unwrap().get(&id).cloned();
                let held = l.map(|l| l.read().unwrap().history.clone()).unwrap_or_default();
                let mut whole = self.handler.complete_history(&id, held);
                whole.retain(|w| w.sequence_number < seq);
                whole
            };
            let mut answered = false;
            let mut found = Vec::new();
            for i in 0..TRIES {
                if i > 0 {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
                match self.nostr.fetch_ledger_updates_at_seq(&id, seq).await {
                    Ok(at) => {
                        answered = true;
                        let mut seen = std::collections::HashSet::new();
                        // each as the update it is a copy of (`restored_at_the_door`), before one of
                        // a hash is taken: a parity copy of the fault, newer on the relay than the
                        // fault, was taken in its place, proved nothing (its proof named the key's
                        // other form), and the note was dropped for good (review 2026-12-23)
                        found = at
                            .into_iter()
                            .map(|u| self.restored_at_the_door(&id, u))
                            .filter(|u| {
                                u.sequence_number == seq
                                    && u.ledger_id_hex() == id.split('_').next().unwrap_or(&id)
                                    && hash.is_none_or(|h| h == u.content_hash)
                                    && u.verify_authentic().is_ok()
                                    && seen.insert(u.content_hash)
                            })
                            .collect();
                        if !found.is_empty() {
                            break;
                        }
                    }
                    Err(e) => tracing::debug!("{short}... seq {seq}: the relays did not answer ({e})"),
                }
            }
            if hash.is_none() {
                let mut proving = Vec::new();
                for u in found {
                    if self.verify_fraud_broadcast_locally(&ncu_of(&id, &u)).await.is_ok() {
                        proving.push(u);
                    }
                }
                found = proving;
            }
            let fork = format!("{id}_");
            let forked = (self.handler.ledgers.lock().unwrap().keys()).any(|k| k.starts_with(&fork));
            if found.is_empty() {
                if answered {
                    tracing::warn!(
                        "{short}... seq {seq}: noted as a fault, but the update is in neither our history nor the relays': the note is dropped"
                    );
                    self.handler.drop_fault(&id, seq, hash);
                } else {
                    tracing::warn!(
                        "{short}... seq {seq}: noted as a fault, the update is not in our history, and the relays did not answer: kept for the next start"
                    );
                }
                continue;
            }
            for u in found {
                tracing::info!("{short}... seq {seq}: the update noted as a fault, read off the relays");
                // our own copy from now on, a note of its own (it replaces one without a hash)
                self.handler.note_fault_kept(&id, &u);
                out.push((crate::handler::Fault::at(&id, &before, &u, Some(u.content_hash)), forked));
            }
        }
        out
    }

    /// The notes of `ledger_id` judged again, after its replica was repaired.
    pub(crate) async fn rejudge_faults(self: &std::sync::Arc<Self>, ledger_id: &str) {
        for (f, _) in self.handler.noted_faults_to_judge().0 {
            if f.ledger_id == ledger_id {
                Box::pin(self.judge_fault(f, AtStart::JudgeOnly("its replica was repaired"))).await;
            }
        }
    }

    /// DEP-06: judge `f` from the history, as any verifier would: a note the history does not
    /// prove is dropped, and the replica it came from is repaired. A proven fault the quorum
    /// cosigned (it colluded, or a cosigner is faulty: honest cosigners refuse non-conforming
    /// updates at cosign time) is disputed as `what` says: its proof published, our dispute armed,
    /// and the contagion proofs against its cosigners. An update WE cosigned passes (we checked
    /// it), so honest flow never arms; and we never accuse ourselves.
    pub(crate) async fn judge_fault(self: &std::sync::Arc<Self>, f: crate::handler::Fault, what: AtStart) {
        let crate::handler::Fault {
            ledger_id,
            update: fault,
            governing_qb,
            cosigned,
            note,
        } = f;
        let node = self;
        // whatever handed it over (the replica, a copy kept on disk, the relays): the update, never
        // a parity copy of it, whose proof would name the key's other form and prove nothing
        let fault = node.restored_at_the_door(&ledger_id, fault);
        let last_valid = fault.sequence_number.saturating_sub(1);
        let ncu = ncu_of(&ledger_id, &fault);
        // DEP-06 "Verify before publishing": the replica's verdict can be wrong.
        if let Err(e) = node.verify_fraud_broadcast_locally(&ncu).await {
            tracing::warn!(
                "{}... seq {}: the history does not prove the fault noted ({}); our replica's \
                 state is suspect: dropping the note, repairing it, accusing no one",
                &ledger_id[..16.min(ledger_id.len())],
                fault.sequence_number,
                e
            );
            node.handler.drop_fault(&ledger_id, fault.sequence_number, note);
            if !matches!(what, AtStart::JudgeOnly("its replica was repaired")) {
                node.repair_replica(&ledger_id);
                Box::pin(node.rejudge_faults(&ledger_id)).await;
            }
            return;
        }
        if !cosigned || fault.operator_id == node.node_id {
            return;
        }
        let arm = match what {
            AtStart::JudgeOnly(_) => return,
            AtStart::ProveOnly(_) => false,
            AtStart::Dispute => true,
        };
        tracing::warn!(
            "NON-CONFORMING COSIGNED update on {}... seq {}: quorum cosigned an update that fails conformance — {}",
            &ledger_id[..16.min(ledger_id.len())],
            fault.sequence_number,
            if arm { "arming dispute" } else { "proving it, arming nothing" }
        );
        {
            // The proof itself, for whoever does not hold the history to find the
            // fault in: until now only the dispute and the proofs against the signers'
            // other ledgers went out, and the fault on this ledger was left for each
            // reader to work out (cl-deposits publishes it).
            if let Err(e) = node.publish_fraud_proof(&ncu).await {
                tracing::error!(
                    "Non-conforming-cosig on {}... seq {}: could not publish the proof: {}",
                    &ledger_id[..16.min(ledger_id.len())],
                    fault.sequence_number,
                    e
                );
            }
            if !arm {
            } else if let Err(e) = node
                .auto_arm_for_dispute_on_proof(
                    &ledger_id,
                    last_valid,
                    ncu.proof.proof_hash(),
                    "non_conforming_update",
                )
                .await
            {
                tracing::error!(
                    "Non-conforming-cosig: failed to arm dispute on {}...: {}",
                    &ledger_id[..16.min(ledger_id.len())],
                    e
                );
            }
            match governing_qb {
                Some(qb) => node.broadcast_contagion(&fault, qb).await,
                None => tracing::warn!(
                    "Non-conforming-cosig on {}... seq {}: no QuorumBegin at or before \
                     it in our history — no contagion proofs",
                    &ledger_id[..16.min(ledger_id.len())],
                    fault.sequence_number
                ),
            }
        }
    }
}

/// What a node does with a fault it judges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AtStart {
    /// Judge it, and dispute it if cosigned.
    Dispute,
    /// Judge it and publish its proofs, but arm nothing: why.
    ProveOnly(&'static str),
    /// Judge it only: why.
    JudgeOnly(&'static str),
}

/// The non-conforming-update proof of `fault` on `ledger_id` (DEP-06).
fn ncu_of(ledger_id: &str, fault: &deposits_core::types::SignedLedgerUpdate) -> deposits_core::fraud::FraudBroadcast {
    use deposits_core::TlvEncode;
    deposits_core::fraud::FraudBroadcast {
        proof: deposits_core::fraud::FraudProof {
            proof_type: deposits_core::fraud::FraudProofType::NonConformingUpdate,
            accused: hex::encode(fault.operator_id.serialize()),
            ledger_id: ledger_id.to_string(),
            evidence: deposits_core::fraud::FraudEvidence::NonConformingUpdate {
                fault_sequence: fault.sequence_number,
                fault_update_hex: hex::encode(fault.tlv_encode()),
            },
        },
        embedding: None,
        causal_chain: Vec::new(),
    }
}
