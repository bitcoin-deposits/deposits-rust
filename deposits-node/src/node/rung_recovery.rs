//! DEP-03 §Rotation ordering: completing a rotation that was RECORDED (its `QuorumBegin` is final
//! and published) but never EXECUTED (none of its rungs was signed and broadcast).
//!
//! The plan an operator signs the rungs from (`pending_rotation_plans`) lived in memory only, and
//! the only search for in-flight rotations read the in-memory history, capped at
//! `history_retain`. So a restart lost the plan (ledgers L and D on the signet devnet) and the
//! retries stopped the moment the `QuorumBegin` aged out of memory; every later rotation then
//! failed "no rung of the governing QuorumBegin's ladder is unspent" against a ladder that never
//! existed, while the vault it spends sat unspent.
//!
//! Nothing here needs to be persisted: the ladder a final `QuorumBegin` names is DERIVABLE, which
//! is what lets every member verify it (`rotation_order::recorded_rotation_ladder`). The operator
//! rebuilds it the same way, from the ledger before the `QuorumBegin` (memory, else the disk
//! log), requires the txids it gets to be exactly the ones recorded, and signs.

use super::*;
use bitcoin::hashes::Hash;
use deposits_core::tapscript_reserves::{TapscriptReservesBuilder, VoterSet};
use deposits_core::TlvDecode;

/// Backoff of automatic rotation work that keeps failing for the same reason: from one minute,
/// doubling, to at most an hour.
pub(crate) fn rotation_backoff_delay(failures: u32) -> std::time::Duration {
    std::time::Duration::from_secs((60u64 << failures.min(6)).min(3600))
}

/// What became of the rotation the latest `QuorumBegin` of a ledger recorded.
#[derive(Debug, Clone)]
pub(crate) enum RecordedRotation {
    /// The latest `QuorumBegin` rotates nothing (the first one, or the first after an
    /// acquisition: it is funded, not rotated), or there is none.
    NotRotating,
    /// A rung of it is known to the chain (in the mempool, confirmed, or confirmed and spent
    /// since): it was executed.
    Executed,
    /// None of its rungs is known to the chain: recorded, never executed.
    Unexecuted(deposits_core::types::SignedLedgerUpdate),
}

/// Why the recorded rungs cannot be rebuilt or signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RebuildError {
    /// The vault the rungs spend (the governing ladder's) is gone: spent by something else, or
    /// never confirmed. Not a rotation that can be completed.
    VaultGone(String),
    /// The rungs are rebuilt but too few members have signed them yet (retried; late answers
    /// still count).
    Signing(String),
    /// Anything else (history missing, a ladder that does not match the recorded txids...).
    Other(String),
}

impl std::fmt::Display for RebuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RebuildError::VaultGone(s) | RebuildError::Signing(s) | RebuildError::Other(s) => {
                f.write_str(s)
            }
        }
    }
}

/// The latest `QuorumBegin` of `ledger_id` without reading the disk: the in-memory one, which is
/// remembered for when it ages out of the window (else an older one read from disk earlier would
/// stand for it, and its unexecuted rotation would silently stop being completed), or the one
/// remembered. `None` when the disk has to be read.
#[allow(clippy::option_option)]
fn known_quorum_begin(
    cache: &mut std::collections::HashMap<String, Option<deposits_core::types::SignedLedgerUpdate>>,
    ledger_id: &str,
    in_memory: Option<deposits_core::types::SignedLedgerUpdate>,
) -> Option<Option<deposits_core::types::SignedLedgerUpdate>> {
    if in_memory.is_some() {
        cache.insert(ledger_id.to_string(), in_memory);
    }
    cache.get(ledger_id).cloned()
}

/// Whether `qb` was recorded before custody of the ledger came to the operator `state` names: the
/// dispute's confiscation spent the vault it rotates, and completing it is nobody's to do. It stays
/// the ledger's latest `QuorumBegin` until the acquirer records its own (acquire_rotation.rs),
/// which is funded and confirmed before it is recorded and so rotates nothing.
pub(crate) fn ended_by_custody_change(
    qb: &deposits_core::types::SignedLedgerUpdate,
    state: &deposits_core::LedgerState,
) -> bool {
    qb.operator_id != state.operator_key
        || state
            .custody_fork_sequence
            .is_some_and(|fork| qb.sequence_number <= fork)
}

/// The plan of the rotation the `QuorumBegin` `qb` recorded, rebuilt from the ledger before it
/// (`history`, `state`): `gov` the `QuorumBegin` whose vault, with script `reserves_script`, its
/// rungs spend, `vault` that vault's unspent rung and value.
#[allow(clippy::too_many_arguments)]
fn recorded_plan(
    history: &[deposits_core::types::SignedLedgerUpdate],
    state: &deposits_core::LedgerState,
    qb: &deposits_core::types::SignedLedgerUpdate,
    gov: &LedgerOperation,
    network: bitcoin::Network,
    reserves_script: bitcoin::ScriptBuf,
    vault: (bitcoin::OutPoint, u64),
    splice_prevout: Option<bitcoin::TxOut>,
) -> Result<crate::handler::RotationPlan, String> {
    let op = LedgerOperation::tlv_decode(&qb.message)
        .map_err(|e| format!("QuorumBegin decode: {e:?}"))?;
    let LedgerOperation::QuorumBegin {
        splice_in_outpoint,
        rotation_rungs,
        ..
    } = &op
    else {
        return Err("not a QuorumBegin".into());
    };
    let LedgerOperation::QuorumBegin {
        quorum_members: gov_members,
        protocol_version: gov_ruleset,
        ledger_hash: gov_hash,
        quorum_expiry: gov_expiry,
        ..
    } = gov.clone()
    else {
        return Err("no vault to rotate before the QuorumBegin".into());
    };
    // The spent vault's tiers; the rungs' nLockTime is the CLTV of the tier they were planned
    // at, which the QuorumBegin does not carry: the one whose ladder has the recorded txids.
    let voter_set = VoterSet::new(
        state.operator_key,
        gov_members
            .iter()
            .map(|m| m.pubkey)
            .filter(|pk| *pk != state.operator_key)
            .collect(),
    );
    let ruleset = deposits_core::ruleset::resolve_or_current(gov_ruleset.as_deref());
    let config = (ruleset.tier_config_factory)(voter_set.all_voters().len(), gov_expiry);
    let (tier_index, ladder) = deposits_core::rotation_order::find_recorded_ladder(
        history,
        state,
        qb.block_height,
        &op,
        network,
        splice_prevout.clone(),
        Some(vault),
        qb.previous_hash,
    )
    .map_err(|e| {
        format!(
            "the recorded ladder (rung 0 {}) cannot be rebuilt: {}",
            bitcoin::Txid::from_byte_array(rotation_rungs[0]),
            e
        )
    })?;
    let tier = config
        .tiers
        .get(tier_index)
        .cloned()
        .ok_or_else(|| format!("tier {tier_index} out of range"))?;
    if ladder.vault_spk != reserves_script {
        return Err(
            "the governing QuorumBegin's vault script is not the ledger's reserves_id".into(),
        );
    }
    let builder = TapscriptReservesBuilder::new(voter_set.clone(), config, network, gov_hash);
    let leaf_script = builder
        .build_threshold_leaf(&tier)
        .map_err(|e| format!("tier-{tier_index} leaf: {e:?}"))?;
    let control_block = builder
        .build()
        .map_err(|e| format!("spent vault: {e:?}"))?
        .control_block_for_tier(tier_index)
        .ok_or_else(|| format!("no control block for tier {tier_index}"))?;
    let operator_alone = tier.threshold == 1 && tier.requires_tie_breaker;
    Ok(crate::handler::RotationPlan {
        params: ladder.params,
        rungs: ladder.rungs,
        max_rungs: ladder.max_rungs,
        tier_index,
        operator_alone,
        cosigner_threshold: if operator_alone {
            0
        } else {
            tier.threshold.saturating_sub(1)
        },
        answer_floor: deposits_core::vault_spend::answer_cosign_need(
            &builder,
            &tier,
            &state.operator_key,
        ),
        cur_voter_set: voter_set.clone(),
        prev_script_pubkey: reserves_script,
        leaf_script,
        control_block: control_block.serialize(),
        splice: match (splice_in_outpoint, splice_prevout) {
            (Some((t, v)), Some(p)) => Some((*t, *v, p)),
            _ => None,
        },
        // kept in memory only: after a restart input 1 is signed again at assembly
        splice_witnesses: Vec::new(),
        active_set: voter_set.all_voters(),
    })
}

impl Node {
    /// The latest `QuorumBegin` of `ledger_id`: from the in-memory history, else from the disk
    /// log (once per process: a newer one is seen in memory first, and remembered from there).
    pub(crate) fn latest_quorum_begin(
        &self,
        ledger_id: &str,
    ) -> Option<deposits_core::types::SignedLedgerUpdate> {
        let is_qb = |u: &deposits_core::types::SignedLedgerUpdate| {
            u.message.get(..3) == Some(&[0u8, 1, 12][..])
                && matches!(
                    LedgerOperation::tlv_decode(&u.message),
                    Ok(LedgerOperation::QuorumBegin { .. })
                )
        };
        let (in_memory, history) = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let l = ledgers.get(ledger_id)?.read().unwrap();
            match l.history.iter().rev().find(|u| is_qb(u)) {
                Some(u) => (Some(u.clone()), Vec::new()),
                // Below the in-memory window: only worth a disk read when the window does not
                // start at genesis.
                None if l.history.first().is_none_or(|u| u.sequence_number == 0) => return None,
                None => (None, l.history.first().cloned().into_iter().collect()),
            }
        };
        let mut cache = self.handler.latest_quorum_begins.lock().unwrap();
        if let Some(known) = known_quorum_begin(&mut cache, ledger_id, in_memory) {
            return known;
        }
        drop(cache);
        let found = self
            .handler
            .complete_history(ledger_id, history)
            .into_iter()
            .rev()
            .find(|u| is_qb(u));
        self.handler
            .latest_quorum_begins
            .lock()
            .unwrap()
            .insert(ledger_id.to_string(), found.clone());
        found
    }

    /// Whether `txid` is known to our chain view (mempool or a block, spent or not).
    fn tx_known_to_chain(&self, txid: bitcoin::Txid) -> bool {
        let backend = self.wallet.chain_backend();
        matches!(backend.get_tx(&txid), Ok(Some(_)))
            || matches!(backend.get_tx_block_height(&txid), Ok(Some(_)))
    }

    /// What became of the rotation `ledger_id`'s latest `QuorumBegin` recorded.
    pub(crate) fn recorded_rotation(&self, ledger_id: &str) -> RecordedRotation {
        let Some(qb) = self.latest_quorum_begin(ledger_id) else {
            return RecordedRotation::NotRotating;
        };
        let Ok(LedgerOperation::QuorumBegin { rotation_rungs, .. }) =
            LedgerOperation::tlv_decode(&qb.message)
        else {
            return RecordedRotation::NotRotating;
        };
        if rotation_rungs.is_empty() {
            return RecordedRotation::NotRotating;
        }
        let ended = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .get(ledger_id)
                .is_some_and(|arc| ended_by_custody_change(&qb, &arc.read().unwrap().state))
        };
        if ended {
            return RecordedRotation::NotRotating;
        }
        let rung0 = bitcoin::Txid::from_byte_array(rotation_rungs[0]);
        if self
            .handler
            .executed_rotations
            .lock()
            .unwrap()
            .contains(&rung0)
        {
            return RecordedRotation::Executed;
        }
        let rungs = || {
            rotation_rungs
                .iter()
                .map(|t| bitcoin::Txid::from_byte_array(*t))
        };
        if rungs().any(|t| self.tx_known_to_chain(t)) {
            // Remembered only once a rung has the confirmations a QuorumBegin's spend is asked
            // for (its vault spent since or not). A rung in the mempool can be evicted or
            // replaced, one in a shallow block reorganised out: until then the chain is asked
            // each time, and a rotation it no longer knows is unexecuted again.
            let settled = self.quorum_begin_confs().max(1);
            if rungs().any(|t| self.tx_confs(t) >= settled) {
                self.handler
                    .executed_rotations
                    .lock()
                    .unwrap()
                    .insert(rung0);
            }
            return RecordedRotation::Executed;
        }
        RecordedRotation::Unexecuted(qb)
    }

    /// The ledger before `qb`: the updates below it (memory, then the disk log) and its state
    /// (the snapshot kept at apply, the disk log's, or a replay), as a member signing the rungs
    /// reads it (`process_rotation_sign_request`).
    fn ledger_before(
        &self,
        ledger_id: &str,
        qb_seq: u64,
    ) -> Result<
        (
            Vec<deposits_core::types::SignedLedgerUpdate>,
            deposits_core::LedgerState,
        ),
        String,
    > {
        let (pre, live, snapshot) = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let l = ledgers
                .get(ledger_id)
                .ok_or("ledger not held")?
                .read()
                .unwrap();
            let pre: Vec<_> = l
                .history
                .iter()
                .filter(|u| u.sequence_number < qb_seq)
                .cloned()
                .collect();
            let snapshot = l
                .pre_quorum_begin
                .as_ref()
                .filter(|(seq, _)| *seq == qb_seq)
                .map(|(_, st)| st.clone());
            (pre, l.state.clone(), snapshot)
        };
        let pre = self.handler.complete_history_below(ledger_id, qb_seq, pre);
        if pre.last().map(|u| u.sequence_number + 1) != Some(qb_seq) {
            return Err(format!(
                "the history before the QuorumBegin at {} is not held (ends at {:?})",
                qb_seq,
                pre.last().map(|u| u.sequence_number)
            ));
        }
        let state =
            match snapshot.or_else(|| self.handler.persisted_state_before(ledger_id, qb_seq)) {
                Some(st) => st,
                None => {
                    let mut st = deposits_core::LedgerState::new(
                        live.operator_key,
                        live.reserves_key.clone(),
                        live.genesis_block,
                    );
                    for u in &pre {
                        st.apply_update_in_place(u)
                            .map_err(|e| format!("replay before the QuorumBegin: {e}"))?;
                    }
                    st
                }
            };
        Ok((pre, state))
    }

    /// Rebuild the plan that signs the rungs the final `QuorumBegin` `qb` of `ledger_id` records,
    /// from the ledger before it and the chain: the ladder is derivable (every member rebuilds it
    /// to verify it), so a plan lost to a restart is not lost.
    pub(crate) fn rebuild_rotation_plan(
        &self,
        ledger_id: &str,
        qb: &deposits_core::types::SignedLedgerUpdate,
    ) -> Result<crate::handler::RotationPlan, RebuildError> {
        let other = RebuildError::Other;
        let op = LedgerOperation::tlv_decode(&qb.message)
            .map_err(|e| other(format!("QuorumBegin decode: {e:?}")))?;
        let LedgerOperation::QuorumBegin {
            splice_in_outpoint,
            rotation_rungs,
            ..
        } = &op
        else {
            return Err(other("not a QuorumBegin".into()));
        };
        if rotation_rungs.is_empty() {
            return Err(other("the QuorumBegin rotates nothing".into()));
        }
        let (history, state) = self
            .ledger_before(ledger_id, qb.sequence_number)
            .map_err(other)?;
        let gov_op = deposits_core::rotation_order::rotating_quorum_begin_seq(&history)
            .and_then(|g| history.iter().find(|u| u.sequence_number == g))
            .and_then(|u| LedgerOperation::tlv_decode(&u.message).ok());
        let Some(
            gov @ LedgerOperation::QuorumBegin { .. },
        ) = gov_op
        else {
            return Err(other("no vault to rotate before the QuorumBegin".into()));
        };
        let network = self.wallet.network();
        let reserves_script = state
            .reserves_key
            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .ok()
            .and_then(|a| a.require_network(network).ok())
            .map(|a| a.script_pubkey())
            .ok_or_else(|| other("reserves_id does not parse".into()))?;
        // The vault the rungs spend: the governing ladder's unspent rung, as a member finds it.
        let recorded = crate::node::carried::current_vault(&history).map(|(o, _)| o);
        let rung_outpoints: Vec<bitcoin::OutPoint> =
            deposits_core::vault_spend::quorum_begin_rungs(&gov)
                .iter()
                .map(|t| {
                    bitcoin::OutPoint::new(
                        bitcoin::Txid::from_byte_array(*t),
                        recorded.map_or(0, |o| o.vout),
                    )
                })
                .collect();
        let vault = match self
            .wallet
            .vault_utxo_rungs(&rung_outpoints, &reserves_script)
        {
            Ok(Some(v)) => v,
            Ok(None) => {
                return Err(RebuildError::VaultGone(format!(
                    "the vault the recorded rungs spend (a rung of {}) is spent or unknown",
                    rung_outpoints
                        .first()
                        .map_or("?".to_string(), |o| o.to_string())
                )))
            }
            Err(e) => return Err(other(format!("vault lookup: {e}"))),
        };
        let splice_prevout = match splice_in_outpoint {
            Some((stxid, svout)) => {
                Some(self.wallet.splice_prevout(*stxid, *svout, 1).map_err(other)?)
            }
            None => None,
        };
        recorded_plan(
            &history,
            &state,
            qb,
            &gov,
            network,
            reserves_script,
            vault,
            splice_prevout,
        )
        .map_err(other)
    }

    /// Complete the rotation `ledger_id`'s latest `QuorumBegin` recorded and nothing executed:
    /// rebuild its plan if we lost it, gather the members' signatures on its rungs and broadcast.
    /// `Ok(None)` when there is nothing to complete (no rotation recorded, or a rung of it is
    /// already known to the chain); `Ok(Some(rung 0))` once broadcast.
    pub(crate) async fn complete_recorded_rotation(
        &self,
        ledger_id: &str,
    ) -> Result<Option<bitcoin::Txid>, RebuildError> {
        // a one-vault ledger's move is its vault duties' to complete (vault_recorder.rs)
        if self.rotates_one_vault(ledger_id) {
            return Ok(None);
        }
        let qb = match self.recorded_rotation(ledger_id) {
            RecordedRotation::Unexecuted(qb) => qb,
            _ => return Ok(None),
        };
        let Ok(op) = LedgerOperation::tlv_decode(&qb.message) else {
            return Ok(None);
        };
        let rung0 = deposits_core::vault_spend::quorum_begin_rungs(&op)
            .first()
            .map(|t| bitcoin::Txid::from_byte_array(*t));
        let have_plan = self
            .handler
            .pending_rotation_plans
            .lock()
            .unwrap()
            .get(ledger_id)
            .is_some_and(|p| p.rungs.first().map(|r| r.compute_txid()) == rung0);
        if !have_plan {
            let plan = self.rebuild_rotation_plan(ledger_id, &qb)?;
            tracing::info!(
                "rotation of {}...: the QuorumBegin at seq {} was recorded and never executed; \
                 its {} rungs rebuilt from the ledger (rung 0 {}), gathering their signatures",
                &ledger_id[..16.min(ledger_id.len())],
                qb.sequence_number,
                plan.rungs.len(),
                plan.rungs[0].compute_txid()
            );
            self.handler
                .pending_rotation_plans
                .lock()
                .unwrap()
                .insert(ledger_id.to_string(), plan);
        }
        let signed = self
            .sign_rotation_rungs(ledger_id, &qb)
            .await
            .map_err(|e| RebuildError::Signing(e.to_string()))?;
        Ok(signed.first().map(|t| t.compute_txid()))
    }

    /// Complete `ledger_id`'s recorded rotation now if members answered since its signatures were
    /// last counted. The pass that gathers them runs last of the watches, many minutes apart on a
    /// node with long ledgers (signet B, H: signed within 2 minutes, broadcast after 12).
    pub(crate) async fn complete_answered_rotation(&self, ledger_id: &str) {
        let answered = self
            .handler
            .rung_signatures
            .lock()
            .unwrap()
            .get(ledger_id)
            .is_some_and(|a| !a.inbox.is_empty());
        if !answered {
            return;
        }
        match self.complete_recorded_rotation(ledger_id).await {
            Ok(Some(txid)) => {
                self.note_rotation_attempt(ledger_id, true);
                tracing::info!(
                    "rotation of {}... completed: rung 0 {} signed and broadcast",
                    &ledger_id[..16.min(ledger_id.len())],
                    txid
                );
            }
            Ok(None) => {}
            Err(e) => tracing::info!(
                "rotation of {}... answered, and not complete: {}",
                &ledger_id[..16.min(ledger_id.len())],
                e
            ),
        }
    }

    /// Why no rung of `ledger_id`'s governing ladder (`rungs`, its latest `QuorumBegin`'s) is
    /// unspent, for the refusal to rotate. Two different situations used to share one message
    /// ("no rung ... is unspent"): a recorded rotation never executed (none of its rungs exists;
    /// the vault it spends is unspent, so the right action is to COMPLETE it, which spends that
    /// vault), and a ladder that did confirm and has since been spent (the real end state).
    pub(crate) fn explain_no_unspent_rung(
        &self,
        ledger_id: &str,
        rungs: &[bitcoin::Txid],
    ) -> String {
        let rung0 = rungs.first().map_or("?".to_string(), |t| t.to_string());
        if let Some(t) = rungs.iter().find(|t| self.tx_known_to_chain(**t)) {
            return format!(
                "the governing QuorumBegin's rotation executed (rung {t} is on chain) and its \
                 vault has been spent since: there is no vault the ledger names to rotate"
            );
        }
        match self.recorded_rotation(ledger_id) {
            RecordedRotation::Unexecuted(qb) => match self.rebuild_rotation_plan(ledger_id, &qb) {
                Ok(plan) => format!(
                    "the governing QuorumBegin (seq {}) recorded a rotation whose rungs were never \
                     broadcast (rung 0 {rung0}); the vault they spend ({}) is unspent: completing \
                     that rotation first (its rungs are signed and broadcast by the rotation pass), \
                     not rotating again",
                    qb.sequence_number, plan.params.vault
                ),
                Err(RebuildError::VaultGone(e)) => format!(
                    "the governing QuorumBegin (seq {}) recorded a rotation whose rungs were never \
                     broadcast (rung 0 {rung0}), and the vault they spend is gone ({e}): there is \
                     no vault the ledger names to rotate",
                    qb.sequence_number
                ),
                Err(e) => format!(
                    "the governing QuorumBegin (seq {}) recorded a rotation whose rungs were never \
                     broadcast (rung 0 {rung0}); it cannot be rebuilt to complete it: {e}",
                    qb.sequence_number
                ),
            },
            _ => format!(
                "no rung of the governing QuorumBegin's ladder is unspent on chain (rung 0 \
                 {rung0}); not rotating a vault the ledger does not name"
            ),
        }
    }

    /// Whether automatic rotation work on `ledger_id` is backing off, and record the outcome of
    /// an attempt (`ok`) for the next.
    pub(crate) fn rotation_backing_off(&self, ledger_id: &str) -> bool {
        self.handler
            .rotation_backoff
            .lock()
            .unwrap()
            .get(ledger_id)
            .is_some_and(|(_, next)| std::time::Instant::now() < *next)
    }

    pub(crate) fn note_rotation_attempt(&self, ledger_id: &str, ok: bool) -> u32 {
        let mut all = self.handler.rotation_backoff.lock().unwrap();
        if ok {
            all.remove(ledger_id);
            return 0;
        }
        let failures = all.get(ledger_id).map_or(0, |(n, _)| *n);
        all.insert(
            ledger_id.to_string(),
            (
                failures + 1,
                std::time::Instant::now() + rotation_backoff_delay(failures),
            ),
        );
        failures + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_to_an_hour() {
        assert_eq!(rotation_backoff_delay(0).as_secs(), 60);
        assert_eq!(rotation_backoff_delay(1).as_secs(), 120);
        assert_eq!(rotation_backoff_delay(5).as_secs(), 1920);
        assert_eq!(rotation_backoff_delay(6).as_secs(), 3600);
        assert_eq!(rotation_backoff_delay(40).as_secs(), 3600);
    }

    fn upd(seq: u64) -> deposits_core::types::SignedLedgerUpdate {
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        deposits_core::types::SignedLedgerUpdate {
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

    /// The winner of a ledger whose deposed operator recorded a rotation and never executed it
    /// does not try to complete it; its own rotations, after its first QuorumBegin, it does.
    #[test]
    fn the_deposed_operators_rotation_is_not_ours_to_complete() {
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        let winner = PublicKey::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[2u8; 32]).unwrap(),
        );
        let theirs = upd(5);
        let mut own = upd(12);
        own.operator_id = winner;
        let mut state = deposits_core::LedgerState::new(theirs.operator_id, "r".into(), 0);
        assert!(!ended_by_custody_change(&theirs, &state));
        state.operator_key = winner;
        assert!(ended_by_custody_change(&theirs, &state)); // acquired under an earlier build
        state.custody_fork_sequence = Some(7);
        assert!(ended_by_custody_change(&theirs, &state));
        assert!(!ended_by_custody_change(&own, &state));
        // custody came back to an operator that had lost it: its old rotation stays ended
        let mut before = upd(6);
        before.operator_id = winner;
        assert!(ended_by_custody_change(&before, &state));
    }

    /// A custodian that restarts after recording a rotation and before executing it: its log read
    /// back from disk, the plan rebuilds, signs under the custodian's own vault and is the rungs the
    /// QuorumBegin names. Rebuilt under the operator it took the ledger from, the script was not the
    /// ledger's `reserves_id`, the rebuild was refused, and every later rotation waited on it until
    /// the quorum lapsed. Vector `second_dispute.json`.
    #[test]
    fn a_custodians_recorded_rotation_is_rebuilt_from_its_log() {
        use crate::node::second_dispute_tests::{Fixture, LEDGER};
        let f = Fixture::load();
        let r = &f.v["rotation"];
        let qb_seq = r["quorum_begin"].as_u64().unwrap();
        let custodian = r["operator"].as_str().unwrap();
        let recorded = f
            .all
            .iter()
            .find(|u| {
                u.sequence_number == qb_seq && hex::encode(u.operator_id.serialize()) == custodian
            })
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut chain = f.chain_to(recorded);
        chain.push(recorded.clone());
        let ledger = f.reload(dir.path(), LEDGER, &chain);
        let qb = ledger.history.last().unwrap();
        assert_eq!(qb, recorded, "the loader kept the custodian's chain");
        let (seq, state) = ledger.pre_quorum_begin.as_ref().unwrap();
        assert_eq!(*seq, qb_seq);
        assert_eq!(hex::encode(state.operator_key.serialize()), custodian);
        let history = &ledger.history[..ledger.history.len() - 1];
        let governing = r["governing"].as_u64().unwrap();
        assert_eq!(
            deposits_core::rotation_order::rotating_quorum_begin_seq(history),
            Some(governing)
        );
        let gov = history
            .iter()
            .find(|u| u.sequence_number == governing)
            .unwrap();
        let gov = LedgerOperation::tlv_decode(&gov.message).unwrap();
        let LedgerOperation::QuorumBegin { amount, .. } = &gov else {
            panic!("the governing update is a QuorumBegin")
        };
        let (vault, _) = crate::node::carried::current_vault(history).unwrap();
        let sats = f.tx(&vault.txid).output[vault.vout as usize].value.to_sat();
        assert!(*amount > 0);
        let reserves_script = state
            .reserves_key
            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .unwrap()
            .assume_checked()
            .script_pubkey();
        let plan = recorded_plan(
            history,
            state,
            qb,
            &gov,
            bitcoin::Network::Signet,
            reserves_script,
            (vault, sats),
            None,
        )
        .expect("the plan rebuilds");
        let rungs: Vec<String> = plan
            .rungs
            .iter()
            .map(|t| t.compute_txid().to_string())
            .collect();
        assert_eq!(serde_json::json!(rungs), r["rungs"]);
        assert!(plan.active_set.contains(&state.operator_key));
        assert!(!ended_by_custody_change(qb, &ledger.state));
    }

    /// A QuorumBegin seen in memory replaces one read from disk earlier, and still stands once it
    /// ages out of the in-memory window: its unexecuted rotation keeps being completed.
    #[test]
    fn a_newer_quorum_begin_outlives_the_in_memory_window() {
        let mut cache = std::collections::HashMap::new();
        let seq = |k: Option<Option<deposits_core::types::SignedLedgerUpdate>>| {
            k.map(|u| u.map(|u| u.sequence_number))
        };
        assert_eq!(seq(known_quorum_begin(&mut cache, "l", None)), None);
        cache.insert("l".to_string(), Some(upd(5))); // read from disk at start
        assert_eq!(
            seq(known_quorum_begin(&mut cache, "l", None)),
            Some(Some(5))
        );
        assert_eq!(
            seq(known_quorum_begin(&mut cache, "l", Some(upd(9)))),
            Some(Some(9))
        );
        assert_eq!(
            seq(known_quorum_begin(&mut cache, "l", None)),
            Some(Some(9))
        );
    }
}
