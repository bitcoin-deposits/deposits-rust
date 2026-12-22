//! Cosign request handlers — split out of the monolithic
//! request_handlers.rs. See the sibling mod.rs.

use super::super::*;

/// The error a cosign refusal carries when we are behind the requested sequence ("not caught
/// up"). Unlike other refusals it is SENT (inbound.rs): the requester can do nothing about a
/// policy refusal, but it should know a member is merely behind.
pub(crate) const COSIGN_STALE_PREFIX: &str = "Stale:";

/// Our answer to a cosign request for a ledger whose quorum we are not in. The only refusal that is
/// not sent (inbound.rs): every node that follows the ledger hears the request.
pub(crate) const NOT_A_MEMBER: &str =
    "No ledger found with QuorumJoin to target - not a quorum member";

/// Most updates a cosign request fetches from the relay to catch up before answering. A member
/// further behind is resyncing, which the background gap-fill does; this is for a member one or
/// two updates behind the operator (relays reorder, and an update's event can trail the cosign
/// request for the next one).
pub(crate) const COSIGN_RELAY_CATCHUP_MAX_GAP: u64 = 4;

/// Milliseconds a cosign request spends fetching and applying those updates, inside the cosign
/// worker's budget (`Node::COSIGN_WORKER_BUDGET_SECS`).
const COSIGN_RELAY_CATCHUP_MS: u64 = 4000;

/// Whether a member at `have` (its next sequence) fetches from the relay to answer a cosign
/// request for `need`.
pub(crate) fn cosign_relay_catchup_gap(have: u64, need: u64) -> bool {
    need > have && need - have <= COSIGN_RELAY_CATCHUP_MAX_GAP
}

/// Least time between two cosign-driven relay catch-ups of one ledger, from the start of one to
/// the start of the next. Without it any peer could name a ledger we are a member of in a
/// stream of cosign requests one update ahead and turn each into relay fetches (red-team
/// "catchup-amplify").
pub(crate) const COSIGN_RELAY_CATCHUP_MIN_INTERVAL_MS: u64 = 2000;

/// DEP-05 §Cosign Rounds, catching up to answer: whether a member at `have` (its next sequence)
/// fetches from the relay to answer a cosign request for `need`. Fetch iff
/// `1 <= need - have <= max_gap`, no catch-up of this ledger is in flight, and it never fetched
/// or the last fetch STARTED at least [`COSIGN_RELAY_CATCHUP_MIN_INTERVAL_MS`] ago. Shared with
/// cl (`catchup-admit-p`) and the spec through `tests/vectors/catchup_gate.json`.
pub(crate) fn catchup_admit(
    have: u64,
    need: u64,
    inflight: bool,
    last_fetch_ms: Option<u64>,
    now_ms: u64,
) -> bool {
    cosign_relay_catchup_gap(have, need)
        && !inflight
        && last_fetch_ms
            .is_none_or(|last| now_ms.saturating_sub(last) >= COSIGN_RELAY_CATCHUP_MIN_INTERVAL_MS)
}

/// Per-ledger state of the cosign relay catch-up gate (`Node::cosign_catchup_gates`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CatchupGate {
    /// A catch-up of this ledger is running.
    pub(crate) inflight: bool,
    /// When the last one started, in [`catchup_now_ms`] milliseconds.
    pub(crate) last_start_ms: Option<u64>,
}

/// Admit a catch-up of `ledger_id` through [`catchup_admit`] and, if admitted, mark it in flight
/// and record its start. The caller must [`catchup_finish`] an admitted catch-up.
pub(crate) fn catchup_try_admit(
    gates: &mut HashMap<String, CatchupGate>,
    ledger_id: &str,
    have: u64,
    need: u64,
    now_ms: u64,
) -> bool {
    let gate = gates.get(ledger_id).copied().unwrap_or_default();
    if !catchup_admit(have, need, gate.inflight, gate.last_start_ms, now_ms) {
        return false;
    }
    gates.insert(
        ledger_id.to_string(),
        CatchupGate {
            inflight: true,
            last_start_ms: Some(now_ms),
        },
    );
    true
}

/// End an admitted catch-up of `ledger_id`: no longer in flight, its start time kept.
pub(crate) fn catchup_finish(gates: &mut HashMap<String, CatchupGate>, ledger_id: &str) {
    if let Some(gate) = gates.get_mut(ledger_id) {
        gate.inflight = false;
    }
}

/// Monotonic milliseconds for the catch-up gate (since its first use in this process).
fn catchup_now_ms() -> u64 {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    EPOCH
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

/// What [`Node::cosign_catch_up_from_relay`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CosignRelayCatchUp {
    /// The replica already reached the requested sequence; nothing fetched.
    Current,
    /// Not fetched: unknown ledger, gap outside `1..=max_gap`, a catch-up of it in flight, or
    /// inside the interval since the last ([`catchup_admit`]).
    NotAdmitted,
    /// Admitted and fetched; `caught_up` once the replica reached the requested sequence.
    Fetched { caught_up: bool },
}

/// Clears a ledger's in-flight mark on every exit of an admitted catch-up, cancellation included.
struct CatchupInflight<'a> {
    gates: &'a Mutex<HashMap<String, CatchupGate>>,
    ledger_id: &'a str,
}

impl Drop for CatchupInflight<'_> {
    fn drop(&mut self) {
        let mut gates = self.gates.lock().unwrap_or_else(|e| e.into_inner());
        catchup_finish(&mut gates, self.ledger_id);
    }
}

impl Node {
    /// Fetch the updates `[next_sequence, need)` of `ledger_id` from the relay and hand them to
    /// the ledger's actor (the same validated Inbound path a piggybacked `previous_updates`
    /// takes), then wait for them to apply. True once the replica's next sequence reaches
    /// `need`, within [`COSIGN_RELAY_CATCHUP_MS`]. Gated per ledger by [`catchup_admit`]: one
    /// catch-up of a ledger at a time, and at most one per
    /// [`COSIGN_RELAY_CATCHUP_MIN_INTERVAL_MS`], whoever asks.
    pub(crate) async fn cosign_catch_up_from_relay(
        &self,
        ledger_id: &str,
        need: u64,
    ) -> CosignRelayCatchUp {
        let next_seq = || {
            self.handler
                .ledgers
                .lock()
                .unwrap()
                .get(ledger_id)
                .map(|arc| arc.read().unwrap().next_sequence())
        };
        let Some(have) = next_seq() else {
            return CosignRelayCatchUp::NotAdmitted;
        };
        if have >= need {
            return CosignRelayCatchUp::Current;
        }
        if !catchup_try_admit(
            &mut self.cosign_catchup_gates.lock().unwrap(),
            ledger_id,
            have,
            need,
            catchup_now_ms(),
        ) {
            return CosignRelayCatchUp::NotAdmitted;
        }
        let _inflight = CatchupInflight {
            gates: &self.cosign_catchup_gates,
            ledger_id,
        };
        let deadline =
            tokio::time::Instant::now() + std::time::Duration::from_millis(COSIGN_RELAY_CATCHUP_MS);
        let mut fetched_any = false;
        for seq in have..need {
            let updates = match tokio::time::timeout_at(
                deadline,
                self.nostr.fetch_ledger_updates_at_seq(ledger_id, seq),
            )
            .await
            {
                Ok(Ok(u)) => u,
                _ => break,
            };
            if updates.is_empty() {
                break;
            }
            for update in updates {
                fetched_any |= self.deliver_update(ledger_id, update);
            }
        }
        if !fetched_any {
            return CosignRelayCatchUp::Fetched { caught_up: false };
        }
        self.catch_up_ledger_from_event_store(ledger_id);
        let wakeup = self
            .ledger_actors
            .lock()
            .unwrap()
            .get(ledger_id)
            .map(|h| std::sync::Arc::clone(&h.apply_wakeup));
        loop {
            if next_seq().is_some_and(|n| n >= need) {
                metrics::record_cosign_freshness_recovery("relay");
                tracing::info!(
                    "Cosign freshness: caught up {}... from {} to {} from the relay",
                    &ledger_id[..16.min(ledger_id.len())],
                    have,
                    need
                );
                return CosignRelayCatchUp::Fetched { caught_up: true };
            }
            if tokio::time::Instant::now() >= deadline {
                return CosignRelayCatchUp::Fetched { caught_up: false };
            }
            match &wakeup {
                Some(w) => {
                    tokio::select! {
                        _ = w.notified() => {}
                        _ = tokio::time::sleep_until(deadline) => {}
                    }
                }
                None => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
            }
        }
    }

    /// Process a co-sign request from an operator.
    ///
    /// When another operator wants to update their ledger where we are a quorum member,
    pub(crate) fn format_op_short(op: &LedgerOperation) -> String {
        format!("disc:{}", op.discriminant())
    }

    /// they send us a co-sign request. We validate the update and return our ECDSA signature.
    ///
    /// The signature covers: cosign_data || our_ledger_content_hash
    /// This binds the co-signature to the current state of our own ledger.
    // Cosigner side of the round-trip. Tagged with the same `content_hash` the
    // requester's `request_cosign` span carries, so a slow cosign can be traced
    // across the two processes by grepping that hash.
    #[tracing::instrument(
        name = "cosign_sign",
        skip_all,
        fields(content_hash = request.params.get("content_hash_hex").and_then(|v| v.as_str()).unwrap_or(""))
    )]
    pub(crate) async fn process_cosign_request(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> (bool, Option<String>, Option<String>) {
        use bitcoin::hashes::{sha256, Hash};
        use bitcoin::secp256k1::Message;

        let t1_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);
        let t0_us = request
            .params
            .get("t0_us")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        tracing::debug!(
            "PROC cosign_update: ledger={}...",
            &request.ledger_id[..16.min(request.ledger_id.len())]
        );
        if let Some(f) = self.chain_fault_known().filter(|f| f.cosign_too) {
            return (false, None, Some(format!("not yet: {}", f.why)));
        }

        // Extract sequence_number early — we need it for the freshness check.
        let sequence_number = match request
            .params
            .get("sequence_number")
            .and_then(|v| v.as_u64())
        {
            Some(seq) => seq,
            None => {
                return (
                    false,
                    None,
                    Some("Missing sequence_number parameter".to_string()),
                )
            }
        };

        // Forward piggybacked updates to the actor before freshness
        // check. The requester includes the previous signed update
        // (seq N-1) so we can catch up inline without waiting for
        // relay delivery. Each update is inserted into the event
        // store and dispatched to the ledger's actor; the actor's
        // `Inbound` handler enforces chain continuity and persists.
        if let Some(prev_arr) = request
            .params
            .get("previous_updates")
            .and_then(|v| v.as_array())
        {
            use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
            let mut forwarded = 0usize;
            for item in prev_arr {
                if let Some(b64) = item.as_str() {
                    if let Ok(tlv) = BASE64.decode(b64) {
                        if let Ok(update) = deposits_core::SignedLedgerUpdate::tlv_decode(&tlv) {
                            forwarded +=
                                usize::from(self.deliver_update(&request.ledger_id, update));
                        }
                    }
                }
            }
            if forwarded > 0 {
                self.catch_up_ledger_from_event_store(&request.ledger_id);
                tracing::debug!(
                    "Forwarded {} piggybacked updates to actor for {}...",
                    forwarded,
                    &request.ledger_id[..16.min(request.ledger_id.len())]
                );
            }
        }

        // Behind the requested sequence by an update or two: fetch them from the relay now and
        // answer, as cl's member does (`catch-up-to` before it judges the sequence). Left to the
        // background gap-fill, the request was dropped with no reply and a cl operator waited
        // out its whole 30 s round (regtest 2026-12-11: ref6 logged "Cosign stale: have N, need
        // N+1" 10k times). The event store is tried first; it costs nothing.
        let behind = |node: &Self| {
            node.handler
                .ledgers
                .lock()
                .unwrap()
                .get(&request.ledger_id)
                .is_some_and(|arc| arc.read().unwrap().next_sequence() < sequence_number)
        };
        // Whether THIS request's relay catch-up was admitted (catchup_admit): only then may the
        // still-stale path below reset the background fetch's cooldown, or a stream of cosign
        // requests would keep resetting it and defeat its backoff.
        let mut relay_catchup_admitted = false;
        if behind(self) {
            self.catch_up_ledger_from_event_store(&request.ledger_id);
            if behind(self) {
                relay_catchup_admitted = matches!(
                    self.cosign_catch_up_from_relay(&request.ledger_id, sequence_number)
                        .await,
                    CosignRelayCatchUp::Fetched { .. }
                );
            }
        }

        // Freshness check with event-store recovery.
        //
        // If our ledger history is behind the requested sequence, try to catch up
        // from the event store (pure in-memory, no relay I/O) before giving up.
        // This avoids returning "stale" when the event store already has the events
        // but the ledger history hasn't been updated yet.
        let rule_break = self.handler.flagged_non_conforming(&request.ledger_id);
        {
            let ledgers = self.handler.ledgers.lock().unwrap();
            if let Some(ledger_arc) = ledgers.get(&request.ledger_id) {
                let ledger = ledger_arc.read().unwrap();
                // DEP-05 §Co-signing: a member signs from its validated tip, and what the
                // operator builds on an update that broke a rule is refused. This replica
                // applies such an update (it follows the chain to find where a dispute
                // forks), so its tip alone does not say so. Only while nobody has forked the
                // ledger: after that §"Deposed operator" below decides, on the forks.
                let fork_prefix = format!("{}_", request.ledger_id);
                if let Some(bad) = rule_break.filter(|bad| {
                    *bad < ledger.next_sequence()
                        && sequence_number > *bad
                        && !ledgers.keys().any(|k| k.starts_with(&fork_prefix))
                }) {
                    return (
                        false,
                        None,
                        Some(format!(
                            "Ledger {}...: the update at seq {} breaks a rule; not co-signing on it (DEP-05 §Co-signing)",
                            &request.ledger_id[..16.min(request.ledger_id.len())],
                            bad
                        )),
                    );
                }
                // DEP-05 §"Deposed operator" (an expiry dispute does not freeze).
                if let Some(why) = crate::node::cosign_policy::refusal_for(
                    &ledgers,
                    &request.ledger_id,
                    &ledger,
                    &self.node_id_hex,
                ) {
                    return (
                        false,
                        None,
                        Some(format!(
                            "Ledger {}... deposed: {}",
                            &request.ledger_id[..16.min(request.ledger_id.len())],
                            why
                        )),
                    );
                }
                let local_seq = ledger.next_sequence();
                if local_seq < sequence_number {
                    // Release locks before attempting recovery
                    drop(ledger);
                    drop(ledgers);

                    // Try to catch up from event store (no relay I/O)
                    let caught_up = self.catch_up_ledger_from_event_store(&request.ledger_id);
                    if caught_up > 0 {
                        metrics::record_cosign_freshness_recovery("recovered");
                        tracing::info!(
                            "Cosign freshness: caught up {} events from event store for ledger {}...",
                            caught_up, &request.ledger_id[..16.min(request.ledger_id.len())],
                        );
                    }

                    // Re-check after catch-up
                    let still_stale = {
                        let ledgers = self.handler.ledgers.lock().unwrap();
                        ledgers
                            .get(&request.ledger_id)
                            .map(|arc| {
                                let l = arc.read().unwrap();
                                l.next_sequence() < sequence_number
                            })
                            .unwrap_or(true)
                    };

                    if still_stale {
                        // Still behind after event store + relay catch-up. Queue for background
                        // relay fetch; clear the per-ledger cooldown so the next reload-loop
                        // iteration fires immediately, and tell the requester why (below: the
                        // refusal is sent, DEP-04 §Response Format), so it does not wait for an
                        // answer that is not coming.
                        metrics::record_cosign_freshness_recovery("stale");
                        metrics::record_pre_cosign_drain(0, false);
                        if relay_catchup_admitted {
                            self.stale_joined_ledgers
                                .lock()
                                .unwrap()
                                .insert(request.ledger_id.clone());
                            // Reset relay-fetch cooldown so next reload cycle fetches
                            // immediately -- only for a request whose own catch-up was admitted
                            // (at most one per ledger per COSIGN_RELAY_CATCHUP_MIN_INTERVAL_MS),
                            // so a stream of cosign requests cannot keep resetting the backoff
                            // and forcing reimports (red-team "catchup-amplify").
                            self.last_relay_fetch_times
                                .lock()
                                .unwrap()
                                .remove(&request.ledger_id);
                        }
                        let current_len = {
                            let ledgers = self.handler.ledgers.lock().unwrap();
                            ledgers
                                .get(&request.ledger_id)
                                .map(|arc| arc.read().unwrap().next_sequence())
                                .unwrap_or(0)
                        };
                        tracing::info!(
                            "Cosign stale: have {}, need {} for {}...",
                            current_len,
                            sequence_number,
                            &request.ledger_id[..16.min(request.ledger_id.len())]
                        );
                        return (
                            false,
                            None,
                            Some(format!(
                                "{} have seq {}, need {}",
                                COSIGN_STALE_PREFIX, current_len, sequence_number
                            )),
                        );
                    }
                }
            }
        }

        let cosign_data_hex = match request
            .params
            .get("cosign_data_hex")
            .and_then(|v| v.as_str())
        {
            Some(hex) => hex.to_string(),
            None => {
                return (
                    false,
                    None,
                    Some("Missing cosign_data_hex parameter".to_string()),
                )
            }
        };

        let content_hash_hex = match request
            .params
            .get("content_hash_hex")
            .and_then(|v| v.as_str())
        {
            Some(hex) => hex.to_string(),
            None => {
                return (
                    false,
                    None,
                    Some("Missing content_hash_hex parameter".to_string()),
                )
            }
        };

        // Decode cosign data
        let cosign_data = match hex::decode(&cosign_data_hex) {
            Ok(data) => data,
            Err(e) => return (false, None, Some(format!("Invalid cosign_data_hex: {}", e))),
        };

        // Decode current hash (used for validation logging)
        let _content_hash: [u8; 32] = match hex::decode(&content_hash_hex) {
            Ok(bytes) if bytes.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                arr
            }
            Ok(_) => {
                return (
                    false,
                    None,
                    Some("content_hash_hex must be 32 bytes".to_string()),
                )
            }
            Err(e) => {
                return (
                    false,
                    None,
                    Some(format!("Invalid content_hash_hex: {}", e)),
                )
            }
        };

        // Find the operator's ledger where we are a quorum member (for sequence validation)
        // Get the target ledger and extract operator/reserves for matching.
        //
        // If we don't have a local replica of the disputed ledger we
        // refuse outright: validate_for_cosign, the chain-continuity
        // check, and the sequence-matches-our-tip check all depend on a
        // replica. Signing blind — as the code used to do whenever the
        // replica was absent — means rubber-stamping whatever sighash
        // arrives.
        let (operator_ledger_arc, target_operator_id, _target_reserves_key) = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            if let Some(arc) = ledgers.get(&request.ledger_id) {
                let ledger = arc.read().unwrap();
                (
                    arc.clone(),
                    ledger.operator_key(),
                    ledger.reserves_key().to_string(),
                )
            } else {
                tracing::warn!(
                    "Cosign REFUSED: no local replica for ledger {} — \
                     can't validate without state",
                    &request.ledger_id[..16.min(request.ledger_id.len())]
                );
                return (
                    false,
                    None,
                    Some(format!(
                        "No local replica for ledger {}; \
                         cosign requires a synced view to validate",
                        &request.ledger_id[..16.min(request.ledger_id.len())]
                    )),
                );
            }
        };
        // DEP-04 §Who may ask: its operator's word, as our replica has it once it caught up. The
        // request carries no signature of the operator's, and a stranger's draft at the next
        // sequence, once signed, is the one a separate signer remembers: it refused the operator's
        // own there for good, and the ledger stood still (2026-12-17).
        if let Err(why) = self.check_asked_by_operator(request) {
            return (false, None, Some(why));
        }
        let target_operator_id = Some(target_operator_id);
        let operator_ledger_arc = Some(operator_ledger_arc);

        // Parse the v2 cosign_data (DEP-02 §Signing). Everything below reads the
        // signed fields from here, so what we check is exactly what we sign.
        let fields = match deposits_core::types::CosignData::parse(&cosign_data) {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!("Cosign REFUSED: {}", e);
                return (false, None, Some(e));
            }
        };
        if let Err(msg) = check_cosign_header(
            &fields,
            sequence_number,
            operator_ledger_arc
                .as_ref()
                .map(|arc| arc.read().unwrap().ledger_id()),
            self.height_for(fields.block_height, COSIGN_MAX_BLOCK_SKEW),
            operator_ledger_arc.as_ref().and_then(|arc| {
                let l = arc.read().unwrap();
                (fields.sequence_number == l.next_sequence())
                    .then(|| l.history.last().map(|u| u.block_height))
                    .flatten()
            }),
        ) {
            tracing::warn!(
                "Cosign REFUSED for {}... seq {}: {}",
                &request.ledger_id[..16.min(request.ledger_id.len())],
                sequence_number,
                msg
            );
            return (false, None, Some(msg));
        }

        // If we don't have the ledger locally, get the operator from the request sender
        // The sender of a cosign_update request IS the operator who needs the co-signature
        let target_operator_id = if target_operator_id.is_none() {
            // The request.sender is a Nostr x-only pubkey (32 bytes / 64 hex chars)
            // We need to convert to secp256k1 PublicKey (33 bytes with 02/03 prefix)
            match hex::decode(&request.sender) {
                Ok(x_only_bytes) if x_only_bytes.len() == 32 => {
                    // Convert x-only to compressed pubkey (assume even y-coordinate)
                    let mut compressed = [0u8; 33];
                    compressed[0] = 0x02;
                    compressed[1..].copy_from_slice(&x_only_bytes);
                    match PublicKey::from_slice(&compressed) {
                        Ok(sender_key) => {
                            tracing::debug!(
                                "Using request sender as target operator: {}...",
                                &request.sender[..16]
                            );
                            Some(sender_key)
                        }
                        Err(e) => {
                            tracing::warn!("Failed to parse sender as pubkey: {}", e);
                            None
                        }
                    }
                }
                _ => {
                    tracing::warn!(
                        "Invalid sender pubkey format: {}",
                        &request.sender[..16.min(request.sender.len())]
                    );
                    None
                }
            }
        } else {
            target_operator_id
        };

        // Note: We don't strictly need target_reserves_key for matching
        // We can match by operator_id alone since each operator has one ledger

        // Validate sequence number if we have local ledger state.
        // sequence_number = operator's history.len() BEFORE pushing the new update
        // (0-indexed: first entry = seq 0).  Our local copy should have the same
        // number of entries as the operator had before appending.
        //
        // Anti-equivocation gate: a cosigner only ever signs a STRICTLY-ADVANCING
        // sequence (the next one we don't have yet), or — idempotently — the
        // *exact* update it already holds at an already-committed sequence.
        // Putting our signature on a DIFFERENT update at a sequence we've already
        // committed is equivocation, and it's the whole reason a single operator
        // state-rollback cascaded into two separately-2/2-cosigned seq-11080s:
        // the old gate only rejected "ahead of me" and happily re-signed anything
        // at-or-below our tip. Cosigners are kept current by the freshness barrier,
        // so checking the request against our own committed history is sufficient.
        // Set when the request is for the exact update we already committed at
        // that sequence (an idempotent re-sign, e.g. a request that queued behind
        // a stall until the update had landed). It was validated when we applied
        // it; validating it again against the state it produced double-counts it
        // (a TransferLock reads as locking twice), so that step is skipped below.
        let mut already_committed = false;
        if let Some(ref arc) = operator_ledger_arc {
            let ledger = arc.read().unwrap();
            let expected_seq = ledger.next_sequence();
            // For an already-committed sequence, decide idempotent-vs-equivocation
            // from the SIGNED bytes: does cosign_data (every signed field)
            // reconstruct the exact update we hold at that seq? We deliberately do
            // NOT key off the request's content_hash_hex — it's attacker-supplied
            // and decoupled from what actually gets signed, so a requester could
            // pass the genuine committed hash here while signing a different
            // cosign_data. `None` = the seq is below our in-memory window.
            let resign_matches = if sequence_number < expected_seq {
                deposits_core::ledger::updates_at_seq(&ledger.history, sequence_number)
                    .last()
                    .map(|u| u.cosign_fields() == fields)
            } else {
                None
            };
            already_committed = resign_matches == Some(true);
            let lid = &request.ledger_id[..16.min(request.ledger_id.len())];
            match cosign_seq_gate(sequence_number, expected_seq, resign_matches) {
                CosignSeqGate::Allow => {}
                CosignSeqGate::Behind => {
                    tracing::info!(
                        "Cosign seq mismatch: expected {}, got {} for {}...",
                        expected_seq,
                        sequence_number,
                        lid
                    );
                    return (
                        false,
                        None,
                        Some(format!(
                            "Seq mismatch: expected {}, got {}",
                            expected_seq, sequence_number
                        )),
                    );
                }
                CosignSeqGate::Equivocation => {
                    tracing::warn!(
                        "Cosign REFUSED (equivocation): seq {} already committed to a \
                         different update than requested ({}…) for {}...",
                        sequence_number,
                        hex::encode(&_content_hash[..4]),
                        lid
                    );
                    return (
                        false,
                        None,
                        Some(format!(
                            "Equivocation refused: seq {} already committed to a different update",
                            sequence_number
                        )),
                    );
                }
                CosignSeqGate::OutsideWindow => {
                    tracing::warn!(
                        "Cosign REFUSED: seq {} below tip {} but outside history window \
                         for {}... — cannot verify non-equivocation",
                        sequence_number,
                        expected_seq.saturating_sub(1),
                        lid
                    );
                    return (
                        false,
                        None,
                        Some(format!(
                            "Cannot verify seq {} (below tip, outside window)",
                            sequence_number
                        )),
                    );
                }
            }
        }

        // Auto-detect which of OUR ledgers is bound to the requesting ledger.
        // Uses a cache (target_ledger_id → our_member_ledger_key) to avoid the
        // expensive O(N) history TLV-decode scan on every cosign request.
        let member_ledger_hash: [u8; 32] = {
            // Fast path: check cache
            let cached_key = self
                .cosign_member_cache
                .lock()
                .unwrap()
                .get(&request.ledger_id)
                .cloned();

            let member_key =
                if let Some(key) = cached_key {
                    key
                } else {
                    // Cache miss: do the full scan, then cache the result
                    let t_scan = std::time::Instant::now();
                    let ledgers = self.handler.ledgers.lock().unwrap();
                    let mut found_key = None;

                    for (ledger_key, arc) in ledgers.iter() {
                        let ledger = arc.read().unwrap();
                        if ledger.operator_key() != self.node_id {
                            continue;
                        }

                        let history_len = ledger.history.len();
                        let jq_count = ledger.state.joined_quorums.len();
                        // Use derived joined_quorums state instead of scanning history
                        let has_join = ledger.state.joined_quorums.iter().any(|jq| {
                            if jq.ledger_id == request.ledger_id {
                                return true;
                            }
                            if let Some(target_op) = &target_operator_id {
                                let jq_x = &jq.operator_id.serialize()[1..];
                                let target_x = &target_op.serialize()[1..];
                                if jq_x == target_x {
                                    return true;
                                }
                            }
                            false
                        });
                        tracing::info!(
                            "cosign scan: ledger={}..., history={}, joined_quorums={}, match={}",
                            &ledger_key[..16.min(ledger_key.len())],
                            history_len,
                            jq_count,
                            has_join
                        );

                        let scan_elapsed = t_scan.elapsed();
                        if scan_elapsed.as_millis() > 0 {
                            tracing::info!(
                                "[PROFILE] cosign QuorumJoin scan (cache miss): {} entries in {:?}",
                                history_len,
                                scan_elapsed
                            );
                        }

                        if has_join {
                            found_key = Some(ledger_key.clone());
                            break;
                        }
                    }
                    drop(ledgers);

                    match found_key {
                        Some(key) => {
                            self.cosign_member_cache
                                .lock()
                                .unwrap()
                                .insert(request.ledger_id.clone(), key.clone());
                            key
                        }
                        None => return (
                            false,
                            None,
                            Some(NOT_A_MEMBER.to_string()),
                        ),
                    }
                };

            // O(1) hash lookup using the cached member ledger key
            let ledgers = self.handler.ledgers.lock().unwrap();
            match ledgers.get(&member_key) {
                Some(arc) => {
                    let ledger = arc.read().unwrap();
                    let hash = ledger
                        .history
                        .last()
                        .map(|u| u.content_hash)
                        .unwrap_or([0u8; 32]);
                    tracing::trace!(
                        "Member ledger {} hash {}...",
                        &member_key[..16.min(member_key.len())],
                        &hex::encode(&hash[..4])
                    );
                    hash
                }
                None => {
                    // Ledger disappeared — invalidate cache entry and fail
                    self.cosign_member_cache
                        .lock()
                        .unwrap()
                        .remove(&request.ledger_id);
                    return (
                        false,
                        None,
                        Some("Member ledger no longer found".to_string()),
                    );
                }
            }
        };

        // Validate the operation before signing.
        //
        // Verify the update chains from our local tip — if it doesn't, we haven't
        // validated the intervening updates and MUST refuse to sign.
        {
            let cosign_prev_hash = fields.previous_hash;

            // Check chain continuity: the update must build on our validated tip
            if let Some(ref arc) = operator_ledger_arc {
                let ledger = arc.read().unwrap();
                let our_tip = ledger.tail_hash();
                if sequence_number == ledger.next_sequence() && cosign_prev_hash != our_tip {
                    tracing::warn!(
                        "Cosign REFUSED: prev_hash mismatch at seq {} — update chains from {} but our tip is {}",
                        sequence_number,
                        &hex::encode(cosign_prev_hash)[..16],
                        &hex::encode(our_tip)[..16],
                    );
                    return (
                        false,
                        None,
                        Some(
                            "Chain mismatch: update prev_hash doesn't match our validated tip"
                                .to_string(),
                        ),
                    );
                }
            }

            match LedgerOperation::tlv_decode(fields.message) {
                Ok(operation) => {
                    // Validate against local ledger state — unless it is already
                    // part of that state (see `already_committed`).
                    let validate_against = if already_committed {
                        None
                    } else {
                        operator_ledger_arc.as_ref()
                    };
                    if let Some(arc) = validate_against {
                        let ledger = arc.read().unwrap();
                        // Cosigner-edge expiry check (DEP-05 §Lifecycle):
                        // past `quorum_expiry` a value-moving op is refused,
                        // and an establishment op is cosignable at the
                        // tier's threshold. We use the wallet's view of the
                        // chain tip — fresh enough since the wallet syncs
                        // every periodic_interval.
                        let current_block_height = self.wallet.get_block_height().unwrap_or(0);
                        // Member policy (ruled 2026-11-14: "we can allow it,
                        // but we can't require members to sign"): a rotation
                        // past expiry is cosigned by default, and refused with
                        // DEPOSITS_REFUSE_POST_EXPIRY_ROTATION=1. Never a fault.
                        let establishment = matches!(
                            deposits_core::cosign_threshold::OperationClass::of(&operation),
                            deposits_core::cosign_threshold::OperationClass::Establishment
                        );
                        if !deposits_core::types::member_cosigns_post_expiry(
                            fields.block_height,
                            ledger.state.quorum_expiry,
                            establishment,
                            deposits_core::types::cosign_post_expiry_policy(),
                        ) && establishment
                        {
                            tracing::info!(
                                "Cosign declined (member policy): seq={} op={} past quorum_expiry {:?}",
                                sequence_number,
                                Self::format_op_short(&operation),
                                ledger.state.quorum_expiry
                            );
                            return (
                                false,
                                None,
                                Some(
                                    "Cosign refused: member policy: we do not cosign a rotation past quorum_expiry"
                                        .to_string(),
                                ),
                            );
                        }
                        if let Err(e) = ledger
                            .validate_for_cosign_at(
                                &operation,
                                current_block_height,
                                fields.block_height,
                            )
                            .and_then(|()| {
                                ledger.check_quorum_begin_at(&operation, fields.block_height)
                            })
                        {
                            tracing::warn!(
                                "Cosign validation FAILED (policy/expiry): seq={} op={} error={}",
                                sequence_number,
                                Self::format_op_short(&operation),
                                e
                            );
                            return (false, None, Some(format!("Cosign refused: {}", e)));
                        }
                        // Cosigner's pre-sign gate. `check_speculative`
                        // is the canonical "would this op be conforming
                        // if I signed it?" check: it runs the state
                        // transition speculatively and the conformance
                        // verifier (reserve sufficiency on Credit/
                        // Complete ops, witness verification on Lock/
                        // Fulfill ops, etc.), folding any state-machine
                        // rejection into a `ConformanceViolation::
                        // StateMachineRejected` so we get a single
                        // unified Vec back. By refusing to sign anything
                        // that surfaces a violation here, we maintain
                        // the invariant that every `SignedLedgerUpdate`
                        // that advances `LedgerState` (via
                        // `apply_signed`) has already been blessed for
                        // conformance.
                        //
                        // DEP-02: every rule, signature windows included,
                        // reads the update's signed block_height (already
                        // bounded to 6 blocks from our tip above), so the
                        // verdict is the one every replica reaches folding it.
                        // DEP-05 §Operation expiry window: within it we MUST cosign; past
                        // it we may refuse, and do unless DEPOSITS_COSIGN_BEYOND_EXPIRY_WINDOW.
                        if let Some(why) = deposits_core::types::expiry_window_refusal(
                            &operation,
                            ledger.state.max_op_expiry_blocks,
                            fields.block_height,
                        ) {
                            tracing::info!(
                                "Cosign declined (expiry window): seq={} op={} {}",
                                sequence_number,
                                Self::format_op_short(&operation),
                                why
                            );
                            return (false, None, Some(format!("Cosign refused: {}", why)));
                        }
                        // DEP-05 §service_response_blocks (member policy): no member seated, and no
                        // quorum begun, with terms past the cap: a u32 a member declares is every
                        // window the accused is given
                        if let Some(v) = Self::service_terms_refusal(&ledger.state, &operation) {
                            return (
                                false,
                                None,
                                Some(format!(
                                    "Cosign refused: ServiceTermsCap: service_response_blocks {v} is outside {}..={}",
                                    deposits_core::request_budgets::SERVICE_RESPONSE_FLOOR,
                                    deposits_core::request_budgets::SERVICE_RESPONSE_CAP
                                )),
                            );
                        }
                        let violations = ledger.state.check_speculative_at(
                            &operation,
                            &deposits_core::dep16::Dep16Authorizer::new(),
                            fields.block_height,
                            fields.block_height,
                        );
                        if !violations.is_empty() {
                            tracing::warn!(
                                "Cosign validation FAILED (conformance): seq={} op={} violations={:?}",
                                sequence_number,
                                Self::format_op_short(&operation),
                                violations
                            );
                            return (
                                false,
                                None,
                                Some(format!(
                                    "Cosign refused: conformance violations {:?}",
                                    violations
                                )),
                            );
                        }
                        tracing::debug!(
                            "Cosign validation passed: seq={} op={}",
                            sequence_number,
                            Self::format_op_short(&operation)
                        );
                    }

                    // DEP-10 §Depth: money from the chain is credited once it is deep.
                    if matches!(
                        operation,
                        LedgerOperation::OnchainCredit { .. }
                            | LedgerOperation::MigrationCredit { .. }
                            | LedgerOperation::Batch(_)
                    ) {
                        let state = {
                            let ledgers = self.handler.ledgers.lock().unwrap();
                            ledgers
                                .get(&request.ledger_id)
                                .map(|arc| arc.read().unwrap().state.clone())
                        };
                        let Some(state) = state else {
                            return (false, None, Some("ledger not locally held".into()));
                        };
                        if let Err(msg) = self.credit_depth_refusal(&state, &operation) {
                            tracing::warn!("Refusing cosign: {}", msg);
                            return (false, None, Some(msg));
                        }
                    }

                    // For QuorumBegin, verify the referenced reserves outpoint
                    // exists on-chain, is unspent, has enough confirmations,
                    // and carries the declared value. Without this, a
                    // cosigner attesting the rotation would be rubber-
                    // stamping a UTXO they never checked — exactly the gap
                    // that motivated this check.
                    // DEP-03 §"Rotation ordering": a QuorumBegin that rotates the
                    // current vault is recorded before its rotation is broadcast; the
                    // request carries the signed rotation, which we verify instead.
                    // DEP-03 Reference feerate: a recorded feerate must lie within the bounds
                    // the last 6 blocks give (skipped when our backend cannot read them).
                    if let LedgerOperation::QuorumBegin {
                        reference_feerate: Some(f),
                        ..
                    } = &operation
                    {
                        if let Some(m) = self.wallet.median_feerate(fields.block_height) {
                            let (lo, hi) = deposits_core::rotation_order::feerate_bounds(m);
                            if (*f as u64) < lo || (*f as u64) > hi {
                                let msg = format!(
                                    "reference feerate {f} outside [{lo}, {hi}] (median {m})"
                                );
                                tracing::warn!("Refusing cosign: {}", msg);
                                return (false, None, Some(msg));
                            }
                        }
                    }
                    // DEP-20 §8.3 (L4): a notice's receiver must be an existing, current, funded
                    // quorum-backed ledger.
                    if let LedgerOperation::DormancyNotice {
                        migration_receiver: Some(_),
                        dormancy_accept: Some(a),
                        receiver_quorum_begin: Some(q),
                        ..
                    } = &operation
                    {
                        use deposits_core::TlvDecode;
                        let decoded = (
                            deposits_core::SignedLedgerUpdate::tlv_decode(a),
                            deposits_core::SignedLedgerUpdate::tlv_decode(q),
                        );
                        let check = match decoded {
                            (Ok(au), Ok(qu)) => {
                                self.check_migration_receiver(&au, &qu, &request.ledger_id)
                                    .await
                            },
                            _ => Err(
                                "the notice's accept or receiver QuorumBegin does not decode"
                                    .into(),
                            ),
                        };
                        if let Err(msg) = check {
                            tracing::warn!("Refusing cosign: {}", msg);
                            return (false, None, Some(msg));
                        }
                    }
                    // DEP-20 §8.3: a MigrationCredit is one its members stand behind only when the
                    // accept, our chain and its source's own ledger bear it out.
                    let credits = match &operation {
                        LedgerOperation::Batch(ops) => ops.iter().collect::<Vec<_>>(),
                        op => vec![op],
                    };
                    for op in credits {
                        let LedgerOperation::MigrationCredit {
                            source_notice_update,
                            source_qb_update,
                            confiscation_tx,
                        } = op
                        else {
                            continue;
                        };
                        let state = {
                            let ledgers = self.handler.ledgers.lock().unwrap();
                            ledgers
                                .get(&request.ledger_id)
                                .map(|arc| arc.read().unwrap().state.clone())
                        };
                        let Some(state) = state else {
                            return (false, None, Some("ledger not locally held".into()));
                        };
                        // Of an accept it took over with custody, the confiscation may have swept it.
                        let conf: Option<bitcoin::Transaction> = confiscation_tx
                            .as_ref()
                            .filter(|_| state.accept_taken_over().is_some())
                            .and_then(|b| bitcoin::consensus::deserialize(b).ok());
                        let source = state.dormancy_accept.as_ref().and_then(|a| a.source);
                        let chains = match source {
                            Some(s) => match self.source_chains_soon(&hex::encode(s)).await {
                                Ok(chains) => chains,
                                Err(msg) => return (false, None, Some(msg)),
                            },
                            None => Vec::new(),
                        };
                        if let Err(msg) = self.check_migration_credit(
                            &state,
                            source_notice_update,
                            source_qb_update,
                            conf.as_ref(),
                            &chains,
                        ) {
                            tracing::warn!("Refusing cosign: {}", msg);
                            return (false, None, Some(msg));
                        }
                    }
                    // DEP-20 §8.3: a receiver's DormancyAccept carries the manifest; it must hash
                    // to the accept's, and every deposit's fees must meet each member's floor.
                    if let LedgerOperation::DormancyAccept {
                        manifest_hash,
                        exit_address,
                        source_ledger_id,
                        ..
                    } = &operation
                    {
                        if source_ledger_id.is_none() {
                            let msg = "the accept does not name its source ledger".to_string();
                            tracing::warn!("Refusing cosign: {}", msg);
                            return (false, None, Some(msg));
                        }
                        let terms = self.complete_ledger_history(&request.ledger_id);
                        if let Err(msg) = self.check_migration_terms(&terms) {
                            tracing::warn!("Refusing cosign: {}", msg);
                            return (false, None, Some(msg));
                        }
                        // DEP-20 §8.3: the accept names our current vault script.
                        let vault_spk = {
                            let ledgers = self.handler.ledgers.lock().unwrap();
                            ledgers.get(&request.ledger_id).and_then(|arc| {
                                arc.read()
                                    .unwrap()
                                    .state
                                    .reserves_key
                                    .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                                    .ok()
                                    .map(|a| a.assume_checked().script_pubkey().to_bytes())
                            })
                        };
                        if vault_spk.as_ref() != Some(exit_address) {
                            let msg =
                                "the accept does not name our current vault script".to_string();
                            tracing::warn!("Refusing cosign: {}", msg);
                            return (false, None, Some(msg));
                        }
                        let manifest = request
                            .params
                            .get("migration_manifest")
                            .and_then(|v| v.as_str())
                            .and_then(|h| hex::decode(h).ok());
                        let refuse = |msg: String| {
                            tracing::warn!("Refusing cosign: {}", msg);
                            (false, None, Some(msg))
                        };
                        let Some(bytes) = manifest else {
                            return refuse(
                                "a DormancyAccept cosign must carry the manifest".into(),
                            );
                        };
                        use bitcoin::hashes::{sha256, Hash};
                        if sha256::Hash::hash(&bytes).to_byte_array() != *manifest_hash {
                            return refuse("manifest does not hash to the accept's".into());
                        }
                        let Ok(entries) = deposits_core::messages::decode_manifest(&bytes) else {
                            return refuse("manifest does not decode".into());
                        };
                        let members = {
                            let ledgers = self.handler.ledgers.lock().unwrap();
                            ledgers
                                .get(&request.ledger_id)
                                .map(|arc| arc.read().unwrap().state.quorum_members.clone())
                                .unwrap_or_default()
                        };
                        for m in &members {
                            for e in &entries {
                                if m.min_fee_bps.is_some_and(|f| e.fees.annualized_bps < f)
                                    || m.min_fee_fixed.is_some_and(|f| e.fees.annualized_msats < f)
                                {
                                    return refuse(format!(
                                        "deposit {}'s fees are below a member's floor",
                                        hex::encode(e.deposit_id)
                                    ));
                                }
                            }
                        }
                    }
                    let rotating_history: Option<(
                        Vec<deposits_core::SignedLedgerUpdate>,
                        deposits_core::LedgerState,
                    )> = if matches!(operation, LedgerOperation::QuorumBegin { .. }) {
                        let snap = {
                            let ledgers = self.handler.ledgers.lock().unwrap();
                            ledgers.get(&request.ledger_id).map(|arc| {
                                let l = arc.read().unwrap();
                                (l.history.clone(), l.state.clone())
                            })
                        };
                        // The governing QuorumBegin is often older than the in-memory history
                        // (capped at `history_retain`): decide on the whole chain, or a rotating
                        // QuorumBegin is judged as a fresh one whose new outpoint must already be
                        // on chain (signet soak, 2026-11-14: every reference rotation refused).
                        // Only the custody rows of the part on disk: a rotation is judged by
                        // nothing else, and whoever asks has 30 s.
                        snap.and_then(|(history, state)| {
                            let history = if deposits_core::rotation_order::rotating_quorum_begin_seq(
                                &history,
                            )
                            .is_some()
                            {
                                history
                            } else {
                                self.handler.custody_history(&request.ledger_id, history)
                            };
                            deposits_core::rotation_order::rotating_quorum_begin_seq(&history)
                                .map(|_| (history, state))
                        })
                    } else {
                        None
                    };
                    if let Some((history, pre_state)) = rotating_history {
                        // DEP-05 §QuorumBegin: the rungs pay `reserves_id`, so it must be the
                        // vault of the quorum this declares, not any address of the operator's.
                        if let Err(msg) = crate::node::acquisition_rules::declared_vault_script(
                            &operation,
                            &pre_state.operator_key,
                            self.wallet.network(),
                        ) {
                            tracing::warn!("Refusing cosign: {}", msg);
                            return (false, None, Some(msg));
                        }
                        let history = self.handler.custody_history(&request.ledger_id, history);
                        // DEP-03 §Rotation ordering: the unsigned rungs, rebuilt byte for byte.
                        let rungs: Vec<bitcoin::Transaction> = request
                            .params
                            .get("rotation_rungs_tx")
                            .and_then(|v| v.as_array())
                            .map(|a| {
                                a.iter()
                                    .filter_map(|v| v.as_str())
                                    .filter_map(|h| hex::decode(h).ok())
                                    .filter_map(|b| bitcoin::consensus::deserialize(&b).ok())
                                    .collect()
                            })
                            .unwrap_or_default();
                        if rungs.is_empty() {
                            let msg =
                                "a rotating QuorumBegin must carry rotation_rungs_tx".to_string();
                            tracing::warn!("Refusing cosign: {}", msg);
                            return (false, None, Some(msg));
                        }
                        let splice_prevout = match &operation {
                            LedgerOperation::QuorumBegin {
                                splice_in_outpoint: Some((stxid, svout)),
                                ..
                            } => match self
                                .wallet
                                .splice_prevout(*stxid, *svout, self.deposit_depth()) {
                                Ok(p) => Some(p),
                                Err(e) => {
                                    tracing::warn!("Refusing cosign: {}", e);
                                    return (false, None, Some(e));
                                }
                            },
                            _ => None,
                        };
                        // DEP-03 §Fee ladder: the vault is output 0 of the governing ladder's
                        // confirmed rung (rung 0, at its recorded amounts, by default).
                        let vault = {
                            let gov =
                                deposits_core::rotation_order::rotating_quorum_begin_seq(&history);
                            let rungs_gov: Vec<[u8; 32]> = history
                                .iter()
                                .filter(|u| Some(u.sequence_number) == gov)
                                .find_map(|u| LedgerOperation::tlv_decode(&u.message).ok())
                                .map(|op| deposits_core::vault_spend::quorum_begin_rungs(&op))
                                .unwrap_or_default();
                            rungs_gov.iter().enumerate().skip(1).find_map(|(_, t)| {
                                let txid = bitcoin::Txid::from_byte_array(*t);
                                match self.wallet.get_outpoint_value_and_confs(txid, 0) {
                                    Ok(Some((sats, _))) => {
                                        Some((bitcoin::OutPoint::new(txid, 0), sats))
                                    }
                                    _ => None,
                                }
                            })
                        };
                        // DEP-06 §Race: a confiscation that confirmed first decided it; no
                        // rotation of that vault can be spent, so we never record one. Read from
                        // the chain, not from the relay's dispute events, which lag the block
                        // (regtest 2026-11-15: a QuorumBegin was cosigned over a vault confiscated
                        // a block earlier). The rotation's own rungs are signed only after it is
                        // final, so any confirmed spend of the vault is another's; a mempool-only
                        // spend is no confirmed spend (the race is still open).
                        let governing_vault = vault.map(|(o, _)| o).or_else(|| {
                            crate::node::vault_watch::current_vault(&history).map(|(o, _)| o)
                        });
                        let reserves_spk = pre_state
                            .reserves_key
                            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                            .ok()
                            .and_then(|a| a.require_network(self.wallet.network()).ok())
                            .map(|a| a.script_pubkey());
                        if let (Some(o), Some(spk)) = (governing_vault, reserves_spk) {
                            // Whether, not where: the request is anyone's to send, so it must
                            // not set off a search of the chain for the spend.
                            let spend = self.wallet.chain_backend().spent_in_a_block(&o, &spk);
                            // A vault in no block was never created: the rotation recorded to
                            // create it never executed. Refused as before, but not as a
                            // confiscation (P1 decides which vault such a ledger names).
                            if matches!(spend, Ok(crate::chain_backend::ConfirmedSpend::Unknown)) {
                                let msg = format!(
                                    "the vault {} the ledger names is not on chain (the rotation \
                                     recorded to create it never executed): no rotation of it can \
                                     be spent",
                                    o
                                );
                                tracing::warn!(
                                    "Refusing cosign: {} (ledger {})",
                                    msg,
                                    &request.ledger_id[..16]
                                );
                                return (false, None, Some(msg));
                            }
                            if matches!(
                                spend,
                                Ok(crate::chain_backend::ConfirmedSpend::SpentAt(_))
                                    | Ok(crate::chain_backend::ConfirmedSpend::SpentBefore(_))
                            ) {
                                let msg = "the vault's confiscation confirmed: no rotation of it can be spent"
                                    .to_string();
                                tracing::warn!(
                                    "Refusing cosign: {} ({} for ledger {})",
                                    msg,
                                    o,
                                    &request.ledger_id[..16]
                                );
                                return (false, None, Some(msg));
                            }
                        }
                        if let Err(e) = deposits_core::rotation_order::verify_rotation_rungs(
                            &history,
                            &pre_state,
                            fields.block_height,
                            &operation,
                            &rungs,
                            self.wallet.network(),
                            splice_prevout,
                            vault,
                            fields.previous_hash,
                        ) {
                            tracing::warn!("Refusing cosign: {}", e);
                            return (false, None, Some(e));
                        }
                    } else if let LedgerOperation::QuorumBegin {
                        new_outpoint_txid,
                        new_outpoint_vout,
                        amount: reserves_amount_msats,
                        collateral_amount: collateral_amount_msats,
                        ..
                    } = &operation
                    {
                        // DEP-05 §QuorumBegin, DEP-06 §Phase 4: the vault is the declared
                        // quorum's, funded (after an acquire) by the claim, whole.
                        let held = {
                            let ledgers = self.handler.ledgers.lock().unwrap();
                            ledgers.get(&request.ledger_id).map(|arc| {
                                let l = arc.read().unwrap();
                                (l.history.clone(), l.state.clone())
                            })
                        };
                        let judged = match held {
                            Some((history, state)) => {
                                self.check_new_vault_of(
                                    &request.ledger_id,
                                    &operation,
                                    &state,
                                    history,
                                )
                            }
                            None => Err("not yet: no replica of this ledger".into()),
                        };
                        if let Err(msg) = judged {
                            tracing::warn!("Refusing cosign: {}", msg);
                            return (false, None, Some(msg));
                        }
                        let required_confs =
                            deposits_core::quorum_policy::default_quorum_begin_confs(
                                self.wallet.network(),
                            );
                        let expected_sats =
                            reserves_amount_msats.saturating_add(*collateral_amount_msats) / 1000;
                        let txid = bitcoin::Txid::from_raw_hash(
                            bitcoin::hashes::sha256d::Hash::from_byte_array(*new_outpoint_txid),
                        );
                        match self
                            .wallet
                            .get_outpoint_value_and_confs(txid, *new_outpoint_vout)
                        {
                            Ok(Some((value_sats, confs))) => {
                                if value_sats != expected_sats {
                                    let msg = format!(
                                        "QuorumBegin UTXO value mismatch: \
                                         outpoint {}:{} has {} sats, op declares {} sats \
                                         (reserves {} msats + collateral {} msats)",
                                        txid,
                                        new_outpoint_vout,
                                        value_sats,
                                        expected_sats,
                                        reserves_amount_msats,
                                        collateral_amount_msats,
                                    );
                                    tracing::warn!("Refusing cosign: {}", msg);
                                    return (false, None, Some(msg));
                                }
                                if confs < required_confs {
                                    let msg = format!(
                                        "QuorumBegin UTXO under-confirmed: \
                                         outpoint {}:{} has {} confs, need {} on network {:?}",
                                        txid,
                                        new_outpoint_vout,
                                        confs,
                                        required_confs,
                                        self.wallet.network(),
                                    );
                                    tracing::warn!("Refusing cosign: {}", msg);
                                    return (false, None, Some(msg));
                                }
                                tracing::debug!(
                                    "QuorumBegin UTXO verified: {}:{} = {} sats, {} confs",
                                    txid,
                                    new_outpoint_vout,
                                    value_sats,
                                    confs
                                );
                            }
                            Ok(None) => {
                                let msg = format!(
                                    "QuorumBegin UTXO not found or already spent: {}:{}",
                                    txid, new_outpoint_vout
                                );
                                tracing::warn!("Refusing cosign: {}", msg);
                                return (false, None, Some(msg));
                            }
                            Err(e) => {
                                let msg = format!(
                                    "QuorumBegin UTXO lookup failed for {}:{}: {}",
                                    txid, new_outpoint_vout, e
                                );
                                tracing::warn!("Refusing cosign: {}", msg);
                                return (false, None, Some(msg));
                            }
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!("Cosign: failed to decode operation TLV: {}", e);
                    return (
                        false,
                        None,
                        Some(format!("Failed to decode operation: {}", e)),
                    );
                }
            }
        }

        // DEP-02 v2 cosign digest over the exact bytes the operator sent (which
        // parse above has checked are a well-formed cosign_data).
        let hash = deposits_core::types::SignedLedgerUpdate::cosign_digest_for_data(
            &cosign_data,
            &member_ledger_hash,
        );

        // Sign with Schnorr (BIP-340) via the Signer — anti-equivocation
        // policy keys off cosign_update(operator_ledger, seq, member_head).
        let operator_ledger_id_bytes: [u8; 32] = match hex::decode(&request.ledger_id)
            .ok()
            .and_then(|v| v.try_into().ok())
        {
            Some(b) => b,
            None => return (false, None, Some("invalid operator ledger_id".to_string())),
        };
        use deposits_signer_api::SignContext;
        let sig_bytes = match self.handler.signer.bip340_sign(
            &SignContext::cosign_update(
                operator_ledger_id_bytes,
                sequence_number,
                member_ledger_hash,
            ),
            &hash,
        ) {
            Ok(s) => s,
            Err(e) => return (false, None, Some(format!("cosign sign: {}", e))),
        };

        tracing::debug!(
            "Co-signed update seq={} for ledger {}... (member_ledger_hash: {}...)",
            sequence_number,
            &request.ledger_id[..16],
            &hex::encode(&member_ledger_hash[..4])
        );

        // Return the signature, our pubkey, and our ledger hash
        let t2_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);
        let result = serde_json::json!({
            "cosign_signature_hex": hex::encode(sig_bytes),
            "cosigner_pubkey": self.node_id_hex.clone(),
            "sequence_number": sequence_number,
            "member_ledger_hash_hex": hex::encode(member_ledger_hash),
            "t0_us": t0_us,
            "t1_recv_us": t1_us,
            "t2_send_us": t2_us,
        });

        if t0_us > 0 {
            tracing::info!(
                "[COSIGN-TRACE] seq={} relay_in={}us process={}us",
                sequence_number,
                t1_us.saturating_sub(t0_us),
                t2_us.saturating_sub(t1_us)
            );
        }

        (true, Some(result.to_string()), None)
    }

    /// Process a cosign_offer request from an operator.
    ///
    /// This is called by quorum members when an operator needs a co-signature
    /// on a deposit offer. The co-signature proves the operator has valid
    /// quorum backing, preventing rogue former operators from creating offers
    /// after custody recovery.
    ///
    /// Params:
    /// - offer_id: hex-encoded 32-byte offer ID
    /// - operator_id: hex-encoded compressed public key of the operator
    /// - funding_address: the Bitcoin address for the deposit
    /// - deadline_block: block height when offer expires
    /// - min_sats, max_sats: the range the operator credits
    /// - operator_signature: hex-encoded, the operator's on the offer ([`offer_digest`]); without it
    ///   a member's cosignature alone would be evidence of an offer the operator never made
    ///
    /// [`offer_digest`]: deposits_core::signature_utils::offer_digest
    pub(crate) async fn process_cosign_offer_request(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> (bool, Option<String>, Option<String>) {
        use std::str::FromStr;

        tracing::info!(
            "Processing cosign_offer request for ledger {}...",
            &request.ledger_id[..16.min(request.ledger_id.len())]
        );
        if let Some(f) = self.chain_fault_known().filter(|f| f.cosign_too) {
            return (false, None, Some(format!("not yet: {}", f.why)));
        }

        // Refuse to co-sign if the ledger is in a disputed state.
        // Don't block on reimport — the background sync will catch up.
        {
            let ledgers = self.handler.ledgers.lock().unwrap();
            if let Some(ledger_arc) = ledgers.get(&request.ledger_id) {
                let ledger = ledger_arc.read().unwrap();
                if let Some(why) = crate::node::cosign_policy::refusal_for(
                    &ledgers,
                    &request.ledger_id,
                    &ledger,
                    &self.node_id_hex,
                ) {
                    tracing::warn!(
                        "Refusing to cosign offer for ledger {} - deposed: {}",
                        &request.ledger_id[..16.min(request.ledger_id.len())],
                        why
                    );
                    return (
                        false,
                        None,
                        Some(format!(
                            "Ledger operator is deposed ({why}) - cannot co-sign offers"
                        )),
                    );
                }
            }
        }

        // Extract required parameters
        let offer_id_hex = match request.params.get("offer_id").and_then(|v| v.as_str()) {
            Some(id) => id.to_string(),
            None => return (false, None, Some("Missing offer_id parameter".to_string())),
        };

        let offer_id: [u8; 32] = match hex::decode(&offer_id_hex) {
            Ok(bytes) if bytes.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                arr
            }
            Ok(_) => return (false, None, Some("offer_id must be 32 bytes".to_string())),
            Err(e) => return (false, None, Some(format!("Invalid offer_id hex: {}", e))),
        };

        let operator_id_hex = match request.params.get("operator_id").and_then(|v| v.as_str()) {
            Some(id) => id.to_string(),
            None => {
                return (
                    false,
                    None,
                    Some("Missing operator_id parameter".to_string()),
                )
            }
        };

        let operator_id = match PublicKey::from_str(&operator_id_hex) {
            Ok(pk) => pk,
            Err(e) => return (false, None, Some(format!("Invalid operator_id: {}", e))),
        };

        let funding_address = match request
            .params
            .get("funding_address")
            .and_then(|v| v.as_str())
        {
            Some(addr) => addr.to_string(),
            None => {
                return (
                    false,
                    None,
                    Some("Missing funding_address parameter".to_string()),
                )
            }
        };

        let deadline_block = match request
            .params
            .get("deadline_block")
            .and_then(|v| v.as_u64())
        {
            Some(b) if b <= u64::from(u32::MAX) => b as u32,
            _ => {
                return (
                    false,
                    None,
                    Some("Missing deadline_block parameter".to_string()),
                )
            }
        };

        // Auto-detect which of OUR ledgers is bound to the requesting ledger.
        // By ledger id alone: a seat on another of this operator's ledgers is no seat on this one.
        let member_ledger_hash: [u8; 32] = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let mut found_hash = None;

            for arc in ledgers.values() {
                let ledger = arc.read().unwrap();

                // Only look at ledgers where we are the operator
                if ledger.operator_key() != self.node_id {
                    continue;
                }

                // Use derived joined_quorums state instead of scanning history
                let has_join = ledger
                    .state
                    .joined_quorums
                    .iter()
                    .any(|jq| jq.ledger_id == request.ledger_id);

                if has_join {
                    found_hash = Some(
                        ledger
                            .history
                            .last()
                            .map(|u| u.content_hash)
                            .unwrap_or([0u8; 32]),
                    );
                    break;
                }
            }

            match found_hash {
                Some(h) => h,
                None => {
                    return (
                        false,
                        None,
                        Some(
                            "No ledger found with QuorumJoin to target - not a quorum member"
                                .to_string(),
                        ),
                    )
                }
            }
        };

        let Some(deposit_id) = request
            .params
            .get("deposit_id")
            .and_then(|v| v.as_str())
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| <[u8; 16]>::try_from(b).ok())
        else {
            return (
                false,
                None,
                Some("an offer names its deposit_id (DEP-10)".to_string()),
            );
        };
        // `operator_id` is the ledger's operator: `check_asked_by_operator` refuses another.
        use deposits_core::signature_utils as sigs;
        let sats = |k: &str| request.params.get(k).and_then(|v| v.as_u64());
        let (Some(min_sats), Some(max_sats)) = (sats("min_sats"), sats("max_sats")) else {
            return (
                false,
                None,
                Some("an offer names its min_sats and max_sats (DEP-10)".to_string()),
            );
        };
        let offer_digest = sigs::offer_digest(
            &request.ledger_id,
            &offer_id,
            &deposit_id,
            &funding_address,
            deadline_block,
            min_sats,
            max_sats,
        );
        let operator_signature = request
            .params
            .get("operator_signature")
            .and_then(|v| v.as_str())
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| <[u8; 64]>::try_from(b).ok())
            .filter(|sig| sigs::schnorr_verifies(&operator_id, &offer_digest, sig));
        let Some(operator_signature) = operator_signature else {
            return (
                false,
                None,
                Some("the operator's signature on the offer does not verify (DEP-10)".to_string()),
            );
        };
        if min_sats > max_sats || !(1..=255).contains(&funding_address.len()) {
            return (
                false,
                None,
                Some("the offer's range or address is out of bounds".to_string()),
            );
        }
        let msg_hash = sigs::signed_offer_cosign_digest(
            &offer_digest,
            &operator_id,
            &operator_signature,
            &member_ledger_hash,
        );

        // Sign with Schnorr (BIP-340) via the Signer.
        use deposits_signer_api::{SigPurpose, SignContext};
        let sig_bytes = match self
            .handler
            .signer
            .bip340_sign(&SignContext::no_ledger(SigPurpose::DepositOffer), &msg_hash)
        {
            Ok(s) => s,
            Err(e) => return (false, None, Some(format!("offer cosign sign: {}", e))),
        };

        tracing::info!(
            "Co-signed offer {} for ledger {}... (member_ledger_hash: {}...)",
            &offer_id_hex[..16],
            &request.ledger_id[..16],
            &hex::encode(&member_ledger_hash[..4])
        );

        // Return the signature, our pubkey, and our ledger hash
        let result = serde_json::json!({
            "signature_hex": hex::encode(sig_bytes),
            "cosigner_pubkey": self.node_id_hex.clone(),
            "member_ledger_hash_hex": hex::encode(member_ledger_hash),
        });

        (true, Some(result.to_string()), None)
    }
}

/// Outcome of the anti-equivocation sequence gate (see `cosign_seq_gate`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CosignSeqGate {
    /// Sign it: either the next sequence we don't have, or the *identical*
    /// update we already hold at an already-committed sequence (idempotent).
    Allow,
    /// The request is ahead of us — we're missing history; catch up, don't sign.
    Behind,
    /// A *different* update at a sequence we already committed → equivocation.
    Equivocation,
    /// Below our tip but pruned out of our history window — can't prove it isn't
    /// equivocation, so refuse.
    OutsideWindow,
}

/// Maximum distance, in blocks, between an update's `block_height` and the
/// cosigner's own chain height.
pub(crate) const COSIGN_MAX_BLOCK_SKEW: u32 = 6;

/// Header checks a cosigner makes on the v2 `cosign_data` before signing it
/// (DEP-02 §Signing binds `ledger_id`, `block_height` and `block_hash`):
///
/// - `sequence_number` is the one the request names;
/// - `ledger_id` is the ledger we replicate and are answering about;
/// - when our chain height is known (nonzero), `block_height` is within
///   [`COSIGN_MAX_BLOCK_SKEW`] of it (`height_for` first waits for our view to catch up);
/// - `block_height` is not below the height of the update it follows (`tip_height`), and
///   `block_hash` is present (DEP-02 §Block height and hash). The hash is never checked
///   against our chain: a reorganised-out block is not a fault.
pub(crate) fn check_cosign_header(
    fields: &deposits_core::types::CosignData<'_>,
    request_sequence: u64,
    replica_ledger_id: Option<[u8; 32]>,
    own_height: u32,
    tip_height: Option<u32>,
) -> Result<(), String> {
    if fields.sequence_number != request_sequence {
        return Err(format!(
            "sequence mismatch: request says {}, cosign_data says {}",
            request_sequence, fields.sequence_number
        ));
    }
    match replica_ledger_id {
        Some(id) if id == fields.ledger_id => {}
        _ => return Err("ledger_id mismatch".to_string()),
    }
    if own_height != 0 && fields.block_height.abs_diff(own_height) > COSIGN_MAX_BLOCK_SKEW {
        return Err(format!(
            "block_height {} is more than {} blocks from our height {}",
            fields.block_height, COSIGN_MAX_BLOCK_SKEW, own_height
        ));
    }
    if fields.block_hash == [0u8; 32] {
        return Err("MissingBlockHash: the update names no block".to_string());
    }
    if let Some(t) = tip_height {
        if fields.block_height < t {
            return Err(format!(
                "HeightDecreases: block_height {} follows height {}",
                fields.block_height, t
            ));
        }
    }
    Ok(())
}

/// The cosigner's core safety rule, factored out pure so it's unit-testable.
///
/// A correct cosigner only ever puts its signature on a STRICTLY-ADVANCING
/// sequence (`expected_seq`, the next one it doesn't yet have), or — to tolerate
/// the high-TPS case where a member runs 1-2 seqs ahead of the cosign request —
/// the *exact same* update it already committed at an already-passed sequence.
/// Signing a *different* update at an already-committed sequence is equivocation,
/// which is how one operator state-rollback produced two separately-2/2-cosigned
/// seq-11080s. The old gate only rejected the `Behind` case.
///
/// For the already-committed (`< expected_seq`) case the caller passes
/// `resign_matches_committed`: `Some(true)` iff the *signed bytes* (`cosign_data`'s
/// `previous_hash` + `message`) reconstruct the exact update we hold at that
/// sequence, `Some(false)` if they reconstruct a different one (equivocation),
/// `None` if the sequence is below our in-memory window. This MUST be derived
/// from `cosign_data` (what actually gets signed), never from the request's
/// `content_hash_hex` claim — that field is attacker-supplied and decoupled from
/// the signature, so trusting it would let a requester pass the genuine
/// committed hash through the gate while signing a different update.
pub(crate) fn cosign_seq_gate(
    sequence_number: u64,
    expected_seq: u64,
    resign_matches_committed: Option<bool>,
) -> CosignSeqGate {
    use std::cmp::Ordering::*;
    match sequence_number.cmp(&expected_seq) {
        Greater => CosignSeqGate::Behind,
        Equal => CosignSeqGate::Allow, // the next update we don't have yet
        Less => match resign_matches_committed {
            Some(true) => CosignSeqGate::Allow, // idempotent re-sign of the same bytes
            Some(false) => CosignSeqGate::Equivocation,
            None => CosignSeqGate::OutsideWindow,
        },
    }
}

#[cfg(test)]
mod cosign_seq_gate_tests {
    use super::{cosign_seq_gate, CosignSeqGate};

    #[test]
    fn signs_the_next_sequence() {
        // tip=9 (expected_seq=10), asked to sign 10 → the normal next update.
        assert_eq!(cosign_seq_gate(10, 10, None), CosignSeqGate::Allow);
    }

    #[test]
    fn refuses_when_behind() {
        // asked to sign 12 but we only expect 10 → we're missing history.
        assert_eq!(cosign_seq_gate(12, 10, None), CosignSeqGate::Behind);
    }

    #[test]
    fn idempotent_resign_of_identical_bytes_allowed() {
        // We're ahead (expected 10), re-sign 8, and cosign_data reconstructs the
        // SAME update we committed there → fine (high-TPS retry case).
        assert_eq!(cosign_seq_gate(8, 10, Some(true)), CosignSeqGate::Allow);
    }

    #[test]
    fn different_bytes_at_committed_seq_is_equivocation() {
        // The whole incident: cosign_data reconstructs a DIFFERENT update than
        // what we committed at that seq → refuse. (Pre-fix the gate keyed off the
        // attacker-supplied content_hash and could be tricked into Allow.)
        assert_eq!(
            cosign_seq_gate(8, 10, Some(false)),
            CosignSeqGate::Equivocation
        );
    }

    #[test]
    fn below_tip_but_pruned_is_refused() {
        // Below tip but not in our window → can't verify → refuse.
        assert_eq!(cosign_seq_gate(8, 10, None), CosignSeqGate::OutsideWindow);
    }
}

#[cfg(test)]
mod cosign_header_tests {
    use super::{check_cosign_header, COSIGN_MAX_BLOCK_SKEW};
    use deposits_core::types::CosignData;

    fn fields(block_height: u32, block_hash: [u8; 32]) -> CosignData<'static> {
        CosignData {
            sequence_number: 7,
            ledger_id: [0xaa; 32],
            block_height,
            block_hash,
            previous_hash: [0xcc; 32],
            message: &[0, 1, 42],
        }
    }

    #[test]
    fn accepts_matching_header() {
        let f = fields(850_000, [0xbb; 32]);
        assert_eq!(
            check_cosign_header(&f, 7, Some([0xaa; 32]), 850_002, Some(850_000)),
            Ok(())
        );
    }

    #[test]
    fn refuses_other_ledger() {
        let f = fields(850_000, [0xbb; 32]);
        assert_eq!(
            check_cosign_header(&f, 7, Some([0xab; 32]), 850_000, None),
            Err("ledger_id mismatch".to_string())
        );
    }

    #[test]
    fn refuses_sequence_other_than_requested() {
        let f = fields(850_000, [0xbb; 32]);
        assert!(check_cosign_header(&f, 8, Some([0xaa; 32]), 850_000, None).is_err());
    }

    #[test]
    fn block_height_skew() {
        let f = fields(850_000, [0xbb; 32]);
        let ok = |own| check_cosign_header(&f, 7, Some([0xaa; 32]), own, None);
        assert!(ok(850_000 + COSIGN_MAX_BLOCK_SKEW).is_ok());
        assert!(ok(850_000 - COSIGN_MAX_BLOCK_SKEW).is_ok());
        assert!(ok(850_001 + COSIGN_MAX_BLOCK_SKEW).is_err());
        assert!(ok(849_999 - COSIGN_MAX_BLOCK_SKEW).is_err());
        // Own height unknown: no skew check.
        assert!(ok(0).is_ok());
        // Absent block_height is zero, which is far from any known height.
        let z = fields(0, [0xbb; 32]);
        assert!(check_cosign_header(&z, 7, Some([0xaa; 32]), 850_000, None).is_err());
    }

    #[test]
    fn block_hash_required_never_checked_against_our_chain() {
        // Any well-formed hash: a reorganised-out block is not a fault (DEP-02).
        let f = fields(850_000, [0xbb; 32]);
        assert!(check_cosign_header(&f, 7, Some([0xaa; 32]), 850_000, None).is_ok());
        // No hash: refused.
        let z = fields(850_000, [0u8; 32]);
        assert!(check_cosign_header(&z, 7, Some([0xaa; 32]), 850_000, None).is_err());
    }

    #[test]
    fn height_never_decreases() {
        let f = fields(850_000, [0xbb; 32]);
        assert!(check_cosign_header(&f, 7, Some([0xaa; 32]), 850_000, Some(850_000)).is_ok());
        assert!(check_cosign_header(&f, 7, Some([0xaa; 32]), 850_000, Some(850_001)).is_err());
    }
}

#[cfg(test)]
mod catchup_gate_tests {
    use super::{
        catchup_admit, catchup_finish, catchup_try_admit, CatchupGate,
        COSIGN_RELAY_CATCHUP_MAX_GAP, COSIGN_RELAY_CATCHUP_MIN_INTERVAL_MS,
    };
    use std::collections::HashMap;

    /// The shared vector (cl `catchup-admit-p`, the spec): every case, and exactly ten of them.
    #[test]
    fn catchup_admit_matches_the_shared_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/vectors/catchup_gate.json")).unwrap();
        assert_eq!(v["max_gap"].as_u64(), Some(COSIGN_RELAY_CATCHUP_MAX_GAP));
        assert_eq!(
            v["min_interval_ms"].as_u64(),
            Some(COSIGN_RELAY_CATCHUP_MIN_INTERVAL_MS)
        );
        let cases = v["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 10);
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let got = catchup_admit(
                c["have"].as_u64().unwrap(),
                c["need"].as_u64().unwrap(),
                c["inflight"].as_bool().unwrap(),
                c["last_fetch_ms"].as_u64(),
                c["now_ms"].as_u64().unwrap(),
            );
            assert_eq!(got, c["fetch"].as_bool().unwrap(), "case {name:?}");
        }
    }

    /// The per-ledger state: a second request is refused while the first is in flight and,
    /// once it ends, until the interval since its START has passed; other ledgers are not held.
    #[test]
    fn catchup_gate_refuses_while_in_flight_and_within_the_interval() {
        let mut gates: HashMap<String, CatchupGate> = HashMap::new();
        assert!(catchup_try_admit(&mut gates, "L", 10, 11, 5000));
        assert_eq!(
            gates["L"],
            CatchupGate {
                inflight: true,
                last_start_ms: Some(5000)
            }
        );
        // In flight: refused even long after it started.
        assert!(!catchup_try_admit(&mut gates, "L", 10, 11, 60_000));
        // Another ledger is its own gate.
        assert!(catchup_try_admit(&mut gates, "M", 10, 12, 5000));
        catchup_finish(&mut gates, "L");
        assert_eq!(
            gates["L"],
            CatchupGate {
                inflight: false,
                last_start_ms: Some(5000)
            }
        );
        // Done, but inside the interval since its start.
        assert!(!catchup_try_admit(&mut gates, "L", 10, 11, 6999));
        // A refusal records nothing: the next admission is still timed from 5000.
        assert!(catchup_try_admit(&mut gates, "L", 10, 11, 7000));
        catchup_finish(&mut gates, "L");
        // A gap too wide is refused however long it has been, and does not start the clock.
        assert!(!catchup_try_admit(&mut gates, "L", 10, 15, 100_000));
        assert_eq!(gates["L"].last_start_ms, Some(7000));
    }
}

impl Node {
    /// The `service_response_blocks` past [`deposits_core::request_budgets::SERVICE_RESPONSE_CAP`]
    /// that `op` would seat (a QuorumAddMember's own, or a QuorumBegin's members' as staged), inside
    /// a Batch too; mirrors cl-deposits' `service-terms-refusal`.
    pub(crate) fn service_terms_refusal(
        state: &deposits_core::types::LedgerState,
        op: &LedgerOperation,
    ) -> Option<u32> {
        let declared: Vec<Option<u32>> = op
            .leaves()
            .iter()
            .flat_map(|leaf| match leaf {
                LedgerOperation::QuorumAddMember { service_response_blocks, .. } => vec![*service_response_blocks],
                LedgerOperation::QuorumBegin { quorum_members, .. } => quorum_members
                    .iter()
                    .map(|m| {
                        let mut staged = state.next_quorum_members.iter().chain(state.quorum_members.iter());
                        staged.find(|s| s.pubkey == m.pubkey).and_then(|s| s.service_response_blocks)
                    })
                    .collect(),
                _ => Vec::new(),
            })
            .collect();
        deposits_core::request_budgets::service_terms_refusal(&declared)
    }
}
