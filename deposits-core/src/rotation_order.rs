//! DEP-03 §"Rotation ordering": a cosigner of a rotating `QuorumBegin` verifies the
//! signed rotation the request carries, in place of an on-chain outpoint check.

use bitcoin::hashes::Hash;
use bitcoin::{Amount, Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid, Witness};
use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::tlv::TlvDecode;
use deposits_protocol::types::SignedLedgerUpdate;

use crate::custody::Custody;
use crate::tapscript_reserves::{
    build_rotation_ladder, RotationTxParams, TapscriptReservesBuilder, VoterSet,
    CONFISCATION_DEFAULT_FEERATE_SAT_VB, ROTATION_RUNGS,
};

/// The sequence of the `QuorumBegin` whose vault the next `QuorumBegin` rotates:
/// the latest one with no `DisputeAcquire` after it (an acquisition's first
/// `QuorumBegin` is funded by the lottery claim, not rotated).
/// DEP-20 §3: every output of a rotation must relay — a standard type at or above its dust
/// floor — or one bad exit makes the whole rotation unbroadcastable.
pub fn check_relayable(tx: &Transaction) -> Result<(), String> {
    for (i, o) in tx.output.iter().enumerate() {
        // DEP-03: the anchor, a zero-value OP_RETURN, last (standard: one 32-byte push)
        if i + 1 == tx.output.len() && crate::tapscript_reserves::anchor_of(tx).is_some() {
            continue;
        }
        if !deposits_protocol::types::standard_output(o.script_pubkey.as_bytes(), o.value.to_sat())
        {
            return Err(format!(
                "rotation output {} ({} sats) would not relay: not a standard type at or above its dust floor",
                i,
                o.value.to_sat()
            ));
        }
    }
    Ok(())
}

pub fn rotating_quorum_begin_seq(history: &[SignedLedgerUpdate]) -> Option<u64> {
    let mut ordered: Vec<&SignedLedgerUpdate> = history.iter().collect();
    ordered.sort_by_key(|u| u.sequence_number);
    let mut seq = None;
    for u in ordered {
        match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::QuorumBegin { .. }) => seq = Some(u.sequence_number),
            Ok(LedgerOperation::DisputeAcquire { .. }) => seq = None,
            _ => {}
        }
    }
    seq
}

/// DEP-03 §Rotation ordering, step 2: `rungs` (unsigned, rung order) are, byte for byte, the
/// fee ladder the rotating `QuorumBegin` `op` (extending the update whose chain hash is
/// `anchor`) records, of the vault `history`'s governing `QuorumBegin` created: their txids are
/// `op`'s `rotation_rungs` (rung 0's its new outpoint), every output relays, and rung 0's new
/// vault is worth `op`'s amounts. `vault` is the vault's outpoint and sats when a higher rung of
/// the governing ladder confirmed (default: its rung 0 at its recorded amounts). Nothing is signed
/// yet, so there is no witness to check. Mirrors cl-deposits' `check-rotation-rungs`.
#[allow(clippy::too_many_arguments)]
pub fn verify_rotation_rungs(
    history: &[SignedLedgerUpdate],
    state: &crate::types::LedgerState,
    height: u32,
    op: &LedgerOperation,
    rungs: &[Transaction],
    network: Network,
    splice_prevout: Option<TxOut>,
    vault: Option<(OutPoint, u64)>,
    anchor: [u8; 32],
) -> Result<(), String> {
    let LedgerOperation::QuorumBegin {
        spending_txid,
        new_outpoint_txid,
        new_outpoint_vout,
        amount,
        collateral_amount,
        exit_cutoff_height,
        ..
    } = op
    else {
        return Err("not a QuorumBegin".into());
    };
    let rung0 = rungs
        .first()
        .ok_or("a rotating QuorumBegin must carry rotation_rungs_tx")?;
    if rung0.compute_txid().to_byte_array() != *new_outpoint_txid
        || *new_outpoint_vout != 0
        || spending_txid != new_outpoint_txid
    {
        return Err("rung 0 is not the QuorumBegin's new outpoint".into());
    }
    let lock_time = rung0.lock_time.to_consensus_u32();
    let RecordedLadder {
        rungs: ours,
        params,
        ..
    } = recorded_rotation_ladder(
        history,
        state,
        height,
        op,
        lock_time,
        network,
        splice_prevout,
        vault,
        anchor,
    )?;
    let vault_sats = params.vault_sats;
    let splice = params.splice_in;
    let strip = |t: &Transaction| {
        let mut t = t.clone();
        for i in &mut t.input {
            i.witness = Witness::new();
        }
        t
    };
    if ours.len() != rungs.len() || ours.iter().zip(rungs).any(|(a, b)| *a != strip(b)) {
        return Err(format!(
            "rotation_rungs_tx differ from the DEP-03 ladder we build: {}",
            ladder_difference(&ours, &rungs.iter().map(strip).collect::<Vec<_>>())
        ));
    }
    if !names_ladder(op, &ours) {
        return Err("rotation_rungs is not the ladder's txids".into());
    }
    for r in rungs {
        check_relayable(r)?;
    }
    let tx = rung0;
    let new_sats = tx.output[0].value.to_sat();
    if new_sats != (amount + collateral_amount) / 1000 {
        return Err("QuorumBegin amounts do not sum to the rotation's new vault".into());
    }
    let extras: u64 = tx.output[1..].iter().map(|o| o.value.to_sat()).sum();
    let added = splice.map_or(0, |(_, sats)| sats);
    let (_, exits_cost, dorm_cost) = settlement_outputs(state, height, *exit_cutoff_height);
    let fee = (vault_sats + added)
        .saturating_sub(extras)
        .saturating_sub(new_sats)
        .saturating_sub(exits_cost)
        .saturating_sub(dorm_cost);
    // DEP-20 §8.4: spin-outs' own costs come out of collateral; §8.3: so does the premium.
    let c = exit_cutoff_height
        .unwrap_or(height.saturating_sub(crate::types::EXIT_CUTOFF_MARGIN_BLOCKS));
    let c0 = rotation_collateral(state, vault_sats, fee)
        .saturating_sub((dorm_cost + migration_premium_sats(state, c, height)) * 1000);
    if *collateral_amount < c0 || *collateral_amount > c0 + added * 1000 {
        return Err("QuorumBegin collateral is not the DEP-20 §3-4 share".into());
    }
    Ok(())
}

/// The fee ladder a rotating `QuorumBegin` `op` names, rebuilt deterministically (DEP-03
/// §Rotation ordering, §Fee ladder): what [`verify_rotation_rungs`] compares against. `history`
/// and `state` are the ledger before the `QuorumBegin`, `height` its `block_height`, `lock_time`
/// its rungs' nLockTime (the spent tier's CLTV), `anchor` its `previous_hash`, `vault` the vault's
/// outpoint and sats when a higher rung of the governing ladder confirmed (default: its rung 0 at
/// its recorded amounts). Its txids must be `op`'s `rotation_rungs`, or the rebuild names a
/// different ladder. An operator that lost its plan (a restart) rebuilds the rungs it must have
/// signed from this.
#[derive(Clone, Debug)]
pub struct RecordedLadder {
    /// The unsigned rungs, rung order.
    pub rungs: Vec<Transaction>,
    /// The parameters they were built from (`anchor` set, `rung` 0).
    pub params: RotationTxParams,
    /// The ladder's length bound (1 with a migration output, else [`ROTATION_RUNGS`]).
    pub max_rungs: usize,
    /// The spent vault's script.
    pub vault_spk: ScriptBuf,
}

/// The ladder a final rotating `QuorumBegin` `op` recorded, rebuilt without its rungs: the
/// `QuorumBegin` names their txids but not their nLockTime (the CLTV of the spent vault's tier the
/// rotation was planned at), so every tier open at `height` is tried and the one whose ladder has
/// exactly the recorded txids is it. Returns that tier's index and the ladder. The other arguments
/// are [`recorded_rotation_ladder`]'s. An operator whose plan is gone (a restart) completes a
/// recorded rotation from this; nothing about it needs persisting.
#[allow(clippy::too_many_arguments)]
pub fn find_recorded_ladder(
    history: &[SignedLedgerUpdate],
    state: &crate::types::LedgerState,
    height: u32,
    op: &LedgerOperation,
    network: Network,
    splice_prevout: Option<TxOut>,
    vault: Option<(OutPoint, u64)>,
    anchor: [u8; 32],
) -> Result<(usize, RecordedLadder), String> {
    if crate::vault_spend::quorum_begin_rungs(op).is_empty()
        || !matches!(op, LedgerOperation::QuorumBegin { rotation_rungs, .. } if !rotation_rungs.is_empty())
    {
        return Err("the QuorumBegin records no rotation".into());
    }
    let gov = rotating_quorum_begin_seq(history).ok_or("no vault to rotate")?;
    // The vault's script holds the operator its quorum began under (DEP-06 §Phase 4).
    let operator = Custody::of(history).map(|c| c.operator_before(gov));
    let mut governing = None;
    for u in history {
        match LedgerOperation::tlv_decode(&u.message) {
            Ok(q @ LedgerOperation::QuorumBegin { .. }) if u.sequence_number == gov => {
                governing = Some(q)
            }
            _ => {}
        }
    }
    let (
        Some(operator),
        Some(LedgerOperation::QuorumBegin {
            quorum_expiry,
            quorum_members,
            protocol_version,
            ..
        }),
    ) = (operator, governing)
    else {
        return Err("governing QuorumBegin or LedgerOpen missing".into());
    };
    let rs = crate::ruleset::resolve_or_current(protocol_version.as_deref());
    let voters = VoterSet::new(operator, quorum_members.iter().map(|m| m.pubkey).collect());
    let config = (rs.tier_config_factory)(voters.total_count(), quorum_expiry);
    let mut last = format!("no tier of the spent vault is open at {height}");
    for (i, tier) in config.tiers.iter().enumerate() {
        if tier.timelock_blocks > height {
            continue;
        }
        match recorded_rotation_ladder(
            history,
            state,
            height,
            op,
            tier.timelock_blocks,
            network,
            splice_prevout.clone(),
            vault,
            anchor,
        ) {
            Ok(l) if names_ladder(op, &l.rungs) => return Ok((i, l)),
            Ok(_) => last = format!("tier {i}: the ladder built is not the recorded one"),
            Err(e) => last = format!("tier {i}: {e}"),
        }
    }
    Err(last)
}

/// `op`'s `rotation_rungs` are exactly `ladder`'s txids, in rung order.
pub fn names_ladder(op: &LedgerOperation, ladder: &[Transaction]) -> bool {
    let txids: Vec<[u8; 32]> = ladder
        .iter()
        .map(|t| t.compute_txid().to_byte_array())
        .collect();
    txids == crate::vault_spend::quorum_begin_rungs(op)
}

#[allow(clippy::too_many_arguments)]
pub fn recorded_rotation_ladder(
    history: &[SignedLedgerUpdate],
    state: &crate::types::LedgerState,
    height: u32,
    op: &LedgerOperation,
    lock_time: u32,
    network: Network,
    splice_prevout: Option<TxOut>,
    vault: Option<(OutPoint, u64)>,
    anchor: [u8; 32],
) -> Result<RecordedLadder, String> {
    let LedgerOperation::QuorumBegin {
        reserves_id,
        collateral_amount,
        exit_cutoff_height,
        splice_in_outpoint,
        splice_in_amount,
        migration_manifest,
        ..
    } = op
    else {
        return Err("not a QuorumBegin".into());
    };
    let gov = rotating_quorum_begin_seq(history).ok_or("no vault to rotate")?;
    // The vault's script holds the operator its quorum began under (DEP-06 §Phase 4).
    let operator = Custody::of(history).map(|c| c.operator_before(gov));
    let mut governing = None;
    for u in history {
        match LedgerOperation::tlv_decode(&u.message) {
            Ok(q @ LedgerOperation::QuorumBegin { .. }) if u.sequence_number == gov => {
                governing = Some(q)
            }
            _ => {}
        }
    }
    let (
        Some(operator),
        Some(LedgerOperation::QuorumBegin {
            new_outpoint_txid: vtxid,
            new_outpoint_vout: vvout,
            amount: vamount,
            collateral_amount: vcoll,
            quorum_expiry,
            ledger_hash,
            quorum_members,
            protocol_version,
            ..
        }),
    ) = (operator, governing)
    else {
        return Err("governing QuorumBegin or LedgerOpen missing".into());
    };
    let rs = crate::ruleset::resolve_or_current(protocol_version.as_deref());
    let voters = VoterSet::new(operator, quorum_members.iter().map(|m| m.pubkey).collect());
    let n_voters = voters.total_count();
    let config = (rs.tier_config_factory)(n_voters, quorum_expiry);
    if lock_time > height || !config.tiers.iter().any(|t| t.timelock_blocks == lock_time) {
        return Err(format!(
            "nLockTime {} names no tier open at {}",
            lock_time, height
        ));
    }
    let vault_spk = TapscriptReservesBuilder::new(voters, config, network, ledger_hash)
        .build()
        .map_err(|e| e.to_string())?
        .script_pubkey();
    let (vault_outpoint, vault_sats) = vault.unwrap_or((
        OutPoint::new(Txid::from_byte_array(vtxid), vvout),
        (vamount + vcoll) / 1000,
    ));
    // DEP-20 §4: a splice-in is input 1; its prevout (looked up by the caller).
    let splice = match (splice_in_outpoint, splice_prevout) {
        (None, _) => None,
        (Some(_), None) => return Err("splice-in outpoint not found".into()),
        (Some((stxid, svout)), Some(sp)) => {
            if *splice_in_amount != Some(sp.value.to_sat() * 1000) {
                return Err("splice_in_amount_msats is not the outpoint's value".into());
            }
            Some((OutPoint::new(Txid::from_byte_array(*stxid), *svout), sp))
        }
    };
    let splice_vault = splice
        .as_ref()
        .is_some_and(|(_, sp)| sp.script_pubkey == vault_spk);
    let new_vault_spk: ScriptBuf = reserves_id
        .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
        .map_err(|e| format!("reserves_id: {e}"))?
        .require_network(network)
        .map_err(|e| format!("reserves_id: {e}"))?
        .script_pubkey();
    let max_rungs = if migration_manifest.is_empty() {
        ROTATION_RUNGS
    } else {
        1
    };
    let params = RotationTxParams {
        vault: vault_outpoint,
        vault_sats,
        voters: n_voters,
        feerate_sat_vb: state.rotation_feerate(),
        lock_time,
        new_vault_spk,
        splice_in: splice.as_ref().map(|(o, sp)| (*o, sp.value.to_sat())),
        splice_vault,
        extra_outputs: settlement_outputs(state, height, *exit_cutoff_height).0,
        anchor,
        rung: 0,
    };
    let ours = build_rotation_ladder(&params, *collateral_amount, max_rungs)
        .ok_or("the DEP-03 rotation leaves the vault below dust")?;
    Ok(RecordedLadder {
        rungs: ours,
        params,
        max_rungs,
        vault_spk,
    })
}

/// Verify input `i`'s witness when it spends a P2TR key path or a P2WPKH output (a splice-in,
/// DEP-20 §4): a recorded rotation must be broadcastable.
pub fn verify_simple_input(tx: &Transaction, i: usize, prevouts: &[TxOut]) -> Result<(), String> {
    use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, XOnlyPublicKey};
    use bitcoin::sighash::{Prevouts, SighashCache};
    let secp = Secp256k1::verification_only();
    let spk = &prevouts[i].script_pubkey;
    let wit = &tx.input[i].witness;
    let mut cache = SighashCache::new(tx);
    if spk.is_p2tr() {
        let key = XOnlyPublicKey::from_slice(&spk.as_bytes()[2..34]).map_err(|e| e.to_string())?;
        let sig = wit.nth(0).ok_or("splice input has no witness")?;
        let sig = bitcoin::taproot::Signature::from_slice(sig).map_err(|e| e.to_string())?;
        let h = cache
            .taproot_key_spend_signature_hash(i, &Prevouts::All(prevouts), sig.sighash_type)
            .map_err(|e| e.to_string())?;
        secp.verify_schnorr(
            &sig.signature,
            &Message::from_digest(h.to_byte_array()),
            &key,
        )
        .map_err(|_| "splice input key-path signature does not verify".to_string())
    } else if spk.is_p2wpkh() {
        let (sig, pk) = (
            wit.nth(0).ok_or("no signature")?,
            wit.nth(1).ok_or("no pubkey")?,
        );
        let pk = PublicKey::from_slice(pk).map_err(|e| e.to_string())?;
        let ours = bitcoin::CompressedPublicKey(pk);
        if ScriptBuf::new_p2wpkh(&ours.wpubkey_hash()) != *spk {
            return Err("splice input pubkey does not match its P2WPKH".into());
        }
        let sig = bitcoin::ecdsa::Signature::from_slice(sig).map_err(|e| e.to_string())?;
        let h = cache
            .p2wpkh_signature_hash(i, spk, prevouts[i].value, sig.sighash_type)
            .map_err(|e| e.to_string())?;
        secp.verify_ecdsa(
            &Message::from_digest(h.to_byte_array()),
            &sig.signature,
            &pk,
        )
        .map_err(|_| "splice input signature does not verify".to_string())
    } else {
        Err("splice input must spend a P2TR key path or P2WPKH output".into())
    }
}

/// DEP-20 §3 due exits at `height` under `cutoff` (absent: height − margin) as the
/// rotation's extra outputs: (exit_address, floor(amount / 1000)) in due order.
pub fn due_exit_outputs(
    state: &crate::types::LedgerState,
    height: u32,
    cutoff: Option<u32>,
) -> Vec<(ScriptBuf, u64)> {
    let cutoff = cutoff.unwrap_or(height.saturating_sub(crate::types::EXIT_CUTOFF_MARGIN_BLOCKS));
    state
        .due_exits(height, cutoff)
        .into_iter()
        .map(|(_, e)| {
            let cost = state.exit_cost(&e.exit_address);
            (
                ScriptBuf::from_bytes(e.exit_address),
                e.amount / 1000 - cost,
            )
        })
        .collect()
}

/// The QuorumBegin `exit_outputs` entries for the due set (vout = i + 1).
pub fn due_exit_entries(
    state: &crate::types::LedgerState,
    height: u32,
    cutoff: u32,
) -> Vec<crate::messages::ExitOutput> {
    state
        .due_exits(height, cutoff)
        .into_iter()
        .enumerate()
        .map(|(i, (_, e))| crate::messages::ExitOutput {
            deposit_id: e.deposit_id,
            amount: e.amount,
            vout: i as u32 + 1,
        })
        .collect()
}

/// DEP-20 §3 exits' own share of the rotation fee: Σ exit_cost over the due set.
pub fn due_exits_cost(state: &crate::types::LedgerState, height: u32, cutoff: Option<u32>) -> u64 {
    let cutoff = cutoff.unwrap_or(height.saturating_sub(crate::types::EXIT_CUTOFF_MARGIN_BLOCKS));
    state
        .due_exits(height, cutoff)
        .iter()
        .map(|(_, e)| state.exit_cost(&e.exit_address))
        .sum()
}

/// DEP-20 §3 Amounts: collateral bears all of `fee_sats`, the vault's part of the rotation fee
/// (the fee less what the exits paid themselves), and whatever a higher rung of the last rotation
/// took (DEP-03 §Fee ladder): it is what the vault holds past the reserves,
/// 1000 × (V − F_v) − old_reserves. Reserves fall only by the exits paid out of them (DEP-05).
/// Zero where the vault no longer covers the reserves.
pub fn rotation_collateral(
    state: &crate::types::LedgerState,
    vault_sats: u64,
    fee_sats: u64,
) -> u64 {
    if state.reserves_amount as u128 + state.collateral_amount as u128 == 0 {
        return 0;
    }
    (1000 * vault_sats.saturating_sub(fee_sats) as u128)
        .saturating_sub(state.reserves_amount as u128) as u64
}

/// Of published rotation candidates (transaction hex, e.g. Kind 9107 contents), the one
/// whose txid is `new_outpoint_txid`: the rotation a recorded `QuorumBegin` names.
pub fn published_rotation(
    new_outpoint_txid: [u8; 32],
    candidates: &[String],
) -> Option<Transaction> {
    candidates.iter().find_map(|h| {
        let tx: Transaction = bitcoin::consensus::deserialize(&hex::decode(h).ok()?).ok()?;
        (tx.compute_txid().to_byte_array() == new_outpoint_txid).then_some(tx)
    })
}

/// The new outpoint txid of the `QuorumBegin` latest in `history`, if any.
pub fn latest_quorum_begin_txid(history: &[SignedLedgerUpdate]) -> Option<[u8; 32]> {
    history
        .iter()
        .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::QuorumBegin {
                new_outpoint_txid, ..
            }) => Some((u.sequence_number, new_outpoint_txid)),
            _ => None,
        })
        .max_by_key(|(seq, _)| *seq)
        .map(|(_, t)| t)
}

/// DEP-06 "What a yield must say": the verdict a yield builder's own judge gives the yield it
/// would sign ([`reentry_yield_verdict`]; deposits-node `yield_self_check`): it signs only on
/// `Valid`, never signs an `Invalid` one, and waits on a `Pending` one. (A yield binds only its
/// author, ruled 2026-11-24: no other member reads it, and a later `DisputeEnter` supersedes the
/// fork for scope whatever it says, [`dispute_scope`].)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReentryVerdict {
    Valid,
    Invalid,
    Pending,
}

/// A chain view for [`reentry_yield_verdict`]: a txid (internal byte order) to the height of the
/// block confirming it, `None` while unconfirmed or unknown.
pub type ChainView<'a> = &'a dyn Fn(&[u8; 32]) -> Option<u32>;

fn is_expiry_reason(reason: &str) -> bool {
    reason.replace('-', "_") == "quorum_expired"
}

/// The updates on the fork `enter` opens: its author's non-`DisputeEnter` updates chained (each
/// `previous_hash` the `chain_hash` of the one before) from it.
fn fork_from<'a>(
    updates: &'a [SignedLedgerUpdate],
    enter: &SignedLedgerUpdate,
) -> Vec<&'a SignedLedgerUpdate> {
    let mut hashes = vec![enter.chain_hash()];
    let mut out: Vec<&SignedLedgerUpdate> = Vec::new();
    loop {
        let before = out.len();
        for u in updates
            .iter()
            .filter(|u| u.operator_id == enter.operator_id)
        {
            if out.iter().any(|o| std::ptr::eq(*o, u)) || !hashes.contains(&u.previous_hash) {
                continue;
            }
            if matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::DisputeEnter { .. })
            ) {
                continue;
            }
            hashes.push(u.chain_hash());
            out.push(u);
        }
        if out.len() == before {
            return out;
        }
    }
}

/// DEP-06 "What a yield must say": the verdict on `yld`, the `DisputeYield` on the fork `enter`
/// opens, as its builder's own judge reads it before signing (deposits-node `yield_self_check`).
/// Mirrors cl's REENTRY-YIELD-VERDICT.
///
/// No reason: valid (a yield before yield-evidence-v9; the v9 fold refuses one). More than one:
/// invalid. `superseded_by` is judged from `updates` alone (chain-free): invalid if the fork armed
/// before the yield, pending until the named `DisputeEnter` is held, invalid if another
/// disputant's or ledger's or not later (a punitive one at or after the fork's own entry, any
/// other strictly after), pending until the operator's update it forks from is held, invalid if
/// it does not chain onto it. The others use `chain` (`None`: as published): `lost_to` and
/// `excluded_by` are pending until the named transaction confirms, invalid if it confirmed above
/// the yield's height; `reestablished` needs an expiry dispute and a `QuorumBegin` of the
/// operator's after the fork point, pending until it is held and its rotation confirmed.
pub fn reentry_yield_verdict(
    updates: &[SignedLedgerUpdate],
    enter: &SignedLedgerUpdate,
    yld: &SignedLedgerUpdate,
    chain: Option<ChainView<'_>>,
) -> ReentryVerdict {
    use ReentryVerdict::*;
    let Ok(LedgerOperation::DisputeEnter {
        last_valid_sequence: lvs,
        reason,
        ..
    }) = LedgerOperation::tlv_decode(&enter.message)
    else {
        return Invalid;
    };
    let Ok(LedgerOperation::DisputeYield {
        lost_to,
        reestablished,
        excluded_by,
        superseded_by,
    }) = LedgerOperation::tlv_decode(&yld.message)
    else {
        return Invalid;
    };
    let named = [lost_to, reestablished, excluded_by, superseded_by]
        .iter()
        .filter(|r| r.is_some())
        .count();
    if named == 0 {
        return Valid;
    }
    if named > 1 {
        return Invalid;
    }
    // The operator this fork disputes, and its chain: what answers a lapse, and what a superseding
    // entry forks from. A later custodian's QuorumBegin answers nothing of an earlier one's.
    let held = crate::custody::as_of_enter(updates, enter);
    let custody = Custody::of(&held);
    let operators = |u: &SignedLedgerUpdate| {
        custody
            .as_ref()
            .is_some_and(|c| c.on_chain(u) && (c.start() == 0 || u.sequence_number > c.start()))
    };
    let now = Custody::of(updates);
    let confirmed = |t: &[u8; 32]| -> Option<Option<u32>> { chain.map(|c| c(t)) };
    if let Some(t) = lost_to.or(excluded_by) {
        return match confirmed(&t) {
            None => Valid,
            Some(None) => Pending,
            Some(Some(h)) if h > yld.block_height => Invalid,
            Some(Some(_)) => Valid,
        };
    }
    if let Some(q) = reestablished {
        if !is_expiry_reason(&reason) {
            return Invalid;
        }
        let qb = updates.iter().find_map(|u| {
            if !operators(u) || u.content_hash != q {
                return None;
            }
            match LedgerOperation::tlv_decode(&u.message) {
                Ok(LedgerOperation::QuorumBegin {
                    new_outpoint_txid, ..
                }) => Some((u.sequence_number, new_outpoint_txid)),
                _ => None,
            }
        });
        let Some((qseq, rotation)) = qb else {
            return Pending;
        };
        if qseq <= lvs {
            return Invalid;
        }
        return match confirmed(&rotation) {
            Some(None) => Pending,
            _ => Valid,
        };
    }
    let Some(s) = superseded_by else {
        return Invalid;
    };
    let armed = fork_from(updates, enter).iter().any(|u| {
        u.sequence_number < yld.sequence_number
            && matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::DisputeArmed { .. })
            )
    });
    if armed {
        return Invalid;
    }
    let Some((n, n_lvs, n_reason)) = updates.iter().find_map(|u| {
        if u.content_hash != s {
            return None;
        }
        match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::DisputeEnter {
                last_valid_sequence,
                reason,
                ..
            }) => Some((u, last_valid_sequence, reason)),
            _ => None,
        }
    }) else {
        return Pending;
    };
    if n.operator_id != yld.operator_id {
        return Invalid;
    }
    if n.ledger_id != enter.ledger_id {
        return Invalid;
    }
    let later = if is_expiry_reason(&n_reason) {
        n.sequence_number > enter.sequence_number
    } else {
        n.sequence_number >= enter.sequence_number
    };
    if !later {
        return Invalid;
    }
    match updates
        .iter()
        .find(|u| u.sequence_number == n_lvs && now.as_ref().is_some_and(|c| c.on_chain(u)))
    {
        None => Pending,
        Some(base) if base.chain_hash() != n.previous_hash => Invalid,
        Some(_) => Valid,
    }
}

/// DEP-03 §"The dispute": the updates of a disputed ledger (its operator's and every
/// disputant's, as the relay or our forks hold them) reduced to the current dispute. A disputant
/// may hold an older `DisputeEnter` on a vault the ledger has since rotated away (a dispute that
/// went dormant, or was entered on a proof that did not verify); it is no part of this one. Let
/// Q be the sequence of the operator's latest `QuorumBegin` at or below the highest
/// `last_valid_sequence` any `DisputeEnter` names: the vault being confiscated. A disputant
/// counts only through its latest `DisputeEnter` whose `last_valid_sequence` is at or above Q,
/// and only its updates past that fork point; a disputant with none drops out. The operator's
/// updates are kept. Every builder, cosigner, watch and verifier judges the dispute through
/// this (fork point, arms, shape, obligations), so they cannot disagree on which disputes count
/// (signet soak, 2026-11-02: a stale DisputeEnter moved the watch's fork point, its anchor
/// missed the confiscation, and its challenge lapsed into contagion against honest members).
/// Vector `tests/vectors/dispute_scope.txt`.
///
/// Latest counts (ruled 2026-11-24, DEP-06 "A yield binds only its author"): a later
/// `DisputeEnter` supersedes the disputant's earlier fork for the scope whatever that fork's yield
/// says, or whether it yielded at all. Superseding ends no pledge (DEP-03 "When a pledge is live";
/// deposits-node `forks_hold`). Vector `enter_after_yield.txt`.
pub fn dispute_scope(updates: &[SignedLedgerUpdate]) -> Vec<SignedLedgerUpdate> {
    dispute_scope_of(updates, None)
}

/// [`dispute_scope`] of the `QuorumBegin` at sequence `q`: the entries it governs and no others, so
/// an entry naming a later sequence does not move the dispute to another one
/// ([`crate::manifest_scope`]).
pub fn dispute_scope_governed(updates: &[SignedLedgerUpdate], q: u64) -> Vec<SignedLedgerUpdate> {
    dispute_scope_of(updates, Some(q))
}

fn dispute_scope_of(updates: &[SignedLedgerUpdate], of: Option<u64>) -> Vec<SignedLedgerUpdate> {
    let updates = &*crate::custody::cosigned(updates, None);
    let Some(custody) = Custody::of(updates) else {
        return updates.to_vec();
    };
    // (index, sequence, last_valid_sequence, expiry reason)
    let enters: Vec<(usize, u64, u64, bool)> = updates
        .iter()
        .enumerate()
        .filter(|(_, u)| custody.disputant(u))
        .filter_map(|(i, u)| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::DisputeEnter {
                last_valid_sequence,
                reason,
                ..
            }) => Some((
                i,
                u.sequence_number,
                last_valid_sequence,
                is_expiry_reason(&reason),
            )),
            _ => None,
        })
        // a dispute from before the latest custody change is no part of this one
        .filter(|(_, _, lvs, _)| *lvs >= custody.start())
        .filter(|(_, _, lvs, _)| {
            of.is_none_or(|q| {
                custody
                    .quorum_begin_at(updates, *lvs)
                    .is_some_and(|u| u.sequence_number == q)
            })
        })
        .collect();
    let Some(top) = enters.iter().map(|e| e.2).max() else {
        if custody.changed() {
            return updates
                .iter()
                .filter(|u| custody.on_chain(u))
                .cloned()
                .collect();
        }
        return updates.to_vec();
    };
    // Between an acquire and the custodian's QuorumBegin there is none: the acquire stands for it.
    let q = custody
        .quorum_begin_at(updates, top)
        .map_or(custody.start(), |u| u.sequence_number);
    // Each disputant's counted DisputeEnter, a function of the SET of updates (never of their
    // order): its entries at or above Q in the canonical order (sequence; at one sequence a
    // punitive entry before a quorum_expired one; then content hash ascending), the first counted
    // and each later one at a higher sequence replacing it, unless the counted fork carries its
    // author's DisputeAcquire (in the whole set), which nothing supersedes (DEP-03 "The dispute").
    let mut by: Vec<([u8; 33], Vec<(usize, u64, u64, bool)>)> = Vec::new();
    for e in enters.iter().filter(|e| e.2 >= q) {
        let k = updates[e.0].operator_id.serialize();
        match by.iter_mut().find(|(o, _)| *o == k) {
            Some((_, v)) => v.push(*e),
            None => by.push((k, vec![*e])),
        }
    }
    let mut keep = vec![false; updates.len()];
    for (i, u) in updates.iter().enumerate() {
        keep[i] = custody.on_chain(u);
    }
    for (_, mut es) in by {
        es.sort_by(|a, b| {
            (a.1, a.3, updates[a.0].content_hash).cmp(&(b.1, b.3, updates[b.0].content_hash))
        });
        let mut cur = es[0];
        let mut fork = fork_members(updates, cur.0);
        // (`fork`: the counted fork's own updates, for the acquire block)
        for e in &es[1..] {
            let acquired = fork.iter().any(|&i| {
                matches!(
                    LedgerOperation::tlv_decode(&updates[i].message),
                    Ok(LedgerOperation::DisputeAcquire { .. })
                )
            });
            if acquired {
                break;
            }
            if e.1 > cur.1 {
                cur = *e;
                fork = fork_members(updates, cur.0);
            }
        }
        // A disputant takes part through its counted DisputeEnter and the updates on that entry's
        // chain past its fork point only (the chain it is on, from its first entry: a continuation
        // shares its fork's): any other entry it signed (below Q, superseded, not superseding)
        // names no fork point, and an update on another of its forks is no part of the dispute
        // (vectors rearm_round_agree.json, enter_after_yield.txt).
        let ch = updates[cur.0].content_hash;
        for (i, u) in updates.iter().enumerate() {
            if u.operator_id == updates[cur.0].operator_id
                && u.content_hash == ch
                && u.sequence_number == cur.1
            {
                keep[i] = true;
            }
        }
        for i in chain_members(updates, cur.0) {
            let enter = matches!(
                LedgerOperation::tlv_decode(&updates[i].message),
                Ok(LedgerOperation::DisputeEnter { .. })
            );
            if updates[i].sequence_number > cur.2 && !enter {
                keep[i] = true;
            }
        }
    }
    updates
        .iter()
        .zip(keep)
        .filter(|(_, k)| *k)
        .map(|(u, _)| u.clone())
        .collect()
}

/// The indices of the updates on the chain `updates[at]` is on: back by `previous_hash` through its
/// author's updates to the first, then every one of the author's updates chained from that one
/// (continuation entries included), found in one pass in sequence order.
fn chain_members(updates: &[SignedLedgerUpdate], at: usize) -> Vec<usize> {
    let author = updates[at].operator_id;
    let mut mine: Vec<usize> = (0..updates.len())
        .filter(|&i| updates[i].operator_id == author)
        .collect();
    mine.sort_by_key(|&i| updates[i].sequence_number);
    let mut root = at;
    while let Some(&p) = mine
        .iter()
        .find(|&&i| i != root && updates[i].chain_hash() == updates[root].previous_hash)
    {
        root = p;
    }
    let mut hashes = std::collections::HashSet::from([updates[root].chain_hash()]);
    let mut out = vec![root];
    for i in mine {
        if i != root && hashes.contains(&updates[i].previous_hash) {
            hashes.insert(updates[i].chain_hash());
            out.push(i);
        }
    }
    out
}

/// The indices of the updates on the fork the DisputeEnter `updates[enter]` opens: its author's
/// non-DisputeEnter updates chained from it (each `previous_hash` the `chain_hash` of one
/// already on it), found in one pass in sequence order.
fn fork_members(updates: &[SignedLedgerUpdate], enter: usize) -> Vec<usize> {
    let author = updates[enter].operator_id;
    let mut mine: Vec<usize> = (0..updates.len())
        .filter(|&i| i != enter && updates[i].operator_id == author)
        .collect();
    mine.sort_by_key(|&i| updates[i].sequence_number);
    let mut hashes = std::collections::HashSet::from([updates[enter].chain_hash()]);
    let mut out = Vec::new();
    for i in mine {
        let u = &updates[i];
        if hashes.contains(&u.previous_hash)
            && !matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::DisputeEnter { .. })
            )
        {
            hashes.insert(u.chain_hash());
            out.push(i);
        }
    }
    out
}

/// DEP-03 §When the set is final: `updates` without the `DisputeEnter`s signed above block
/// `confiscated_at`, the block the dispute's confiscation confirmed in (none dropped when it has
/// not confirmed). Such a DisputeEnter takes no part in the dispute, as an arm above that block
/// does not: it names no fork point, its grounds convict nobody (so neither `Accused(grounds)`
/// nor the recovery voters change), and it admits its author to no later re-arm round; its
/// author takes part through its latest DisputeEnter at or below the block, if any. On regtest
/// (12bc96d2, 2026-11-21) a contagion proof re-sent after the confiscation at 23996 made a member
/// enter at 34763 on a `NonConformingCosignature` convicting c30c1b29, which emptied round 2's
/// only window cut. Vector `rearm_round_agree.json`, `late_enter`.
pub fn without_enters_above(
    updates: &[SignedLedgerUpdate],
    confiscated_at: Option<u32>,
) -> Vec<SignedLedgerUpdate> {
    let Some(c) = confiscated_at else {
        return updates.to_vec();
    };
    updates
        .iter()
        .filter(|u| {
            u.block_height <= c
                || !matches!(
                    LedgerOperation::tlv_decode(&u.message),
                    Ok(LedgerOperation::DisputeEnter { .. })
                )
        })
        .cloned()
        .collect()
}

/// [`dispute_scope`] once the confiscation has confirmed in block `confiscated_at`: the current
/// dispute without the DisputeEnters signed above it ([`without_enters_above`]).
///
/// When every DisputeEnter was signed above it, no disputant takes part and only the original
/// operator's chain remains ([`dispute_scope`] alone keeps everything when there is no
/// DisputeEnter, which is right only for a ledger never disputed).
pub fn dispute_scope_final(
    updates: &[SignedLedgerUpdate],
    confiscated_at: Option<u32>,
) -> Vec<SignedLedgerUpdate> {
    let kept = without_enters_above(updates, confiscated_at);
    let is_enter = |u: &SignedLedgerUpdate| {
        matches!(
            LedgerOperation::tlv_decode(&u.message),
            Ok(LedgerOperation::DisputeEnter { .. })
        )
    };
    if kept.len() < updates.len() && !kept.iter().any(is_enter) {
        let custody = Custody::of(updates);
        return kept
            .into_iter()
            .filter(|u| custody.as_ref().is_some_and(|c| c.on_chain(u)))
            .collect();
    }
    dispute_scope(&kept)
}

/// DEP-06 recovery voters: the members, other than the original operator (author of sequence
/// 0), of the latest `QuorumBegin` the original operator authored at a sequence at or below the
/// dispute's fork point: the lowest `last_valid_sequence` among the DisputeEnters of the CURRENT
/// dispute (DEP-03 §"The dispute", [`dispute_scope`]), which is always Q, the QuorumBegin of the
/// vault being confiscated; with no `DisputeEnter`, every sequence. Sorted by x-only key;
/// threshold floor(r/2) + 1.
///
/// A stale `DisputeEnter` (below Q: a dispute of a vault since rotated, even one its author
/// yielded) names no fork point. Read over every `DisputeEnter`, it took the voters to the old
/// QuorumBegin: on regtest (2026-11-19/21) cld364's yielded expiry dispute at
/// last_valid_sequence 4 made ref6 derive QuorumBegin 4's voters for 8082521c, 34651658,
/// 0f8ead80, f6b7ab1a and 12bc96d2, so it never found their lotteries and refused 12bc96d2's
/// subset attestations "no pending lottery on chain". Vectors `lottery_recovery_voters.txt`
/// and `rearm_round_agree.json`.
pub fn lottery_recovery_voters(
    updates: &[SignedLedgerUpdate],
) -> Option<(Vec<bitcoin::secp256k1::XOnlyPublicKey>, usize)> {
    lottery_recovery_voters_every_enter(&dispute_scope(updates))
}

/// [`lottery_recovery_voters`] with the fork point read over every `DisputeEnter` in
/// `updates`, the reading before DEP-03 §"The dispute". On updates already reduced to the
/// current dispute the two agree; a judge uses this one only to excuse a confiscation built
/// under the old reading (DEP-06 §Authorised confiscation: that reading only excuses more).
pub fn lottery_recovery_voters_every_enter(
    updates: &[SignedLedgerUpdate],
) -> Option<(Vec<bitcoin::secp256k1::XOnlyPublicKey>, usize)> {
    let custody = Custody::of(updates)?;
    let operator = custody.operator();
    let fork_point = custody.fork_point(updates).unwrap_or(u64::MAX);
    let at = custody
        .quorum_begin_at(updates, fork_point)?
        .sequence_number;
    let qb = updates.iter().find(|u| {
        u.sequence_number == at
            && crate::vault_spend::op_is(&u.message, crate::vault_spend::QUORUM_BEGIN)
            && custody.on_chain(u)
    })?;
    let Ok(LedgerOperation::QuorumBegin {
        quorum_members: members,
        ..
    }) = LedgerOperation::tlv_decode(&qb.message)
    else {
        return None;
    };
    let members: Vec<bitcoin::secp256k1::PublicKey> = members.iter().map(|m| m.pubkey).collect();
    let mut voters: Vec<bitcoin::secp256k1::XOnlyPublicKey> = members
        .iter()
        .filter(|pk| **pk != operator)
        .map(|pk| pk.x_only_public_key().0)
        .collect();
    voters.sort_by_key(|k| k.serialize());
    voters.dedup();
    let t = voters.len() / 2 + 1;
    Some((voters, t))
}

/// DEP-03 §Fee ladder: output 0 of every rung of the `QuorumBegin` [`vault_at_fork`] finds (only
/// one can confirm), rung 0 first; empty with no `QuorumBegin`.
pub fn vault_rungs_at_fork(updates: &[SignedLedgerUpdate]) -> Vec<OutPoint> {
    let Some(v) = vault_at_fork(updates) else {
        return Vec::new();
    };
    updates
        .iter()
        .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(
                op @ LedgerOperation::QuorumBegin {
                    new_outpoint_txid, ..
                },
            ) if Txid::from_byte_array(new_outpoint_txid) == v.txid => Some(
                crate::vault_spend::quorum_begin_rungs(&op)
                    .into_iter()
                    .map(|t| OutPoint::new(Txid::from_byte_array(t), v.vout))
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        })
        .next()
        .unwrap_or_else(|| vec![v])
}

/// DEP-06: the vault a confiscation spends, the outpoint of the original operator's newest
/// `QuorumBegin` at or before the fork point. Never "a UTXO at the vault script": migration
/// outputs sit at that script too (DEP-20 §8.3).
pub fn vault_at_fork(updates: &[SignedLedgerUpdate]) -> Option<OutPoint> {
    let custody = Custody::of(updates)?;
    let fork_point = custody.fork_point(updates).unwrap_or(u64::MAX);
    let qb = custody.quorum_begin_at(updates, fork_point)?;
    match LedgerOperation::tlv_decode(&qb.message) {
        Ok(LedgerOperation::QuorumBegin {
            new_outpoint_txid,
            new_outpoint_vout,
            ..
        }) => Some(OutPoint::new(
            Txid::from_byte_array(new_outpoint_txid),
            new_outpoint_vout,
        )),
        _ => None,
    }
}

/// DEP-03 §On-Chain State Anchor: a confiscation's anchor from the update at the dispute's fork
/// point, `tagged_hash("deposits/fork-point", cosign_data)`: signatures are left out, so every
/// variant of the update (one cosignature set or another) gives the same anchor.
pub fn fork_point_anchor(update: &SignedLedgerUpdate) -> [u8; 32] {
    use bitcoin::hashes::{sha256, Hash as _};
    let tag = sha256::Hash::hash(b"deposits/fork-point").to_byte_array();
    let mut data = Vec::with_capacity(64 + 200);
    data.extend_from_slice(&tag);
    data.extend_from_slice(&tag);
    data.extend_from_slice(&update.cosign_data());
    sha256::Hash::hash(&data).to_byte_array()
}

/// A confiscation's anchor ([`fork_point_anchor`]) from the original operator's update at the
/// dispute's fork point (the lowest `last_valid_sequence` any `DisputeEnter` in `updates` names).
/// Mirrors cl-deposits' `dispute-anchor`.
pub fn dispute_anchor(updates: &[SignedLedgerUpdate]) -> Option<[u8; 32]> {
    let custody = Custody::of(updates)?;
    let lvs = custody.fork_point(updates)?;
    updates
        .iter()
        .find(|u| u.sequence_number == lvs && custody.on_chain(u))
        .map(fork_point_anchor)
}

/// Every DEP-20 output a rotation at `height` pays after the new vault: the due exits (each
/// less its own cost), then the dormancy spin-outs (full balance). (extras, exits' own cost,
/// spin-outs' cost paid from collateral).
pub fn settlement_outputs(
    state: &crate::types::LedgerState,
    height: u32,
    cutoff: Option<u32>,
) -> (Vec<(ScriptBuf, u64)>, u64, u64) {
    let mut extras = due_exit_outputs(state, height, cutoff);
    let exits_cost = due_exits_cost(state, height, cutoff);
    let c = cutoff.unwrap_or(height.saturating_sub(crate::types::EXIT_CUTOFF_MARGIN_BLOCKS));
    let spins = state.dormancy_spin_outs(c);
    let mut dorm_cost = spins.len() as u64 * state.dormancy_cost();
    extras.extend(spins.into_iter().map(|(_, bal, spk)| (spk, bal / 1000)));
    // DEP-20 §8.3: the migration output, after the spin-outs; its own cost is a fee like theirs.
    if let Some((_, spk, sats)) = state.dormancy_migration(c, height) {
        dorm_cost += state.exit_cost(&spk);
        extras.push((ScriptBuf::from_bytes(spk), sats));
    }
    (extras, exits_cost, dorm_cost)
}

/// DEP-20 §8.3: the premium (sats) the migration output carries; collateral pays it (not a fee).
pub fn migration_premium_sats(state: &crate::types::LedgerState, cutoff: u32, height: u32) -> u64 {
    match (state.dormancy_migration(cutoff, height), &state.migration) {
        (Some(_), Some(m)) => m.premium / 1000,
        _ => 0,
    }
}

/// DEP-20 §8.3: the QuorumBegin's migration fields at `cutoff` after `nexits` exits and
/// `nspins` spin-outs: (migration_manifest, migration_receiver, migration_vout).
pub fn migration_entries(
    state: &crate::types::LedgerState,
    cutoff: u32,
    height: u32,
    nexits: usize,
    nspins: usize,
) -> (
    Vec<crate::messages::ManifestEntry>,
    Option<bitcoin::secp256k1::PublicKey>,
    Option<u32>,
) {
    match state.dormancy_migration(cutoff, height) {
        Some((entries, _, _)) => (
            entries,
            state.migration.as_ref().map(|m| m.receiver),
            Some((nexits + nspins + 1) as u32),
        ),
        None => (Vec::new(), None, None),
    }
}

/// The QuorumBegin `dormancy_outputs` entries after `nexits` exit outputs.
pub fn dormancy_entries(
    state: &crate::types::LedgerState,
    cutoff: u32,
    nexits: usize,
) -> Vec<crate::messages::ExitOutput> {
    state
        .dormancy_spin_outs(cutoff)
        .into_iter()
        .enumerate()
        .map(|(j, (id, bal, _))| crate::messages::ExitOutput {
            deposit_id: id,
            amount: bal,
            vout: (nexits + j + 1) as u32,
        })
        .collect()
}

/// DEP-03 Reference feerate bounds for median m: [max(1, m/2), max(2, 2m)].
pub fn feerate_bounds(m: u64) -> (u64, u64) {
    ((m / 2).max(1), (2 * m).max(2))
}

/// The first place two rotation ladders differ, for the refusal message: a refused rotation
/// otherwise says nothing about which side built what.
pub fn ladder_difference(ours: &[Transaction], theirs: &[Transaction]) -> String {
    if ours.len() != theirs.len() {
        return format!("{} rungs, theirs {}", ours.len(), theirs.len());
    }
    for (i, (a, b)) in ours.iter().zip(theirs).enumerate() {
        if a == b {
            continue;
        }
        if a.version != b.version || a.lock_time != b.lock_time {
            return format!(
                "rung {i}: version/locktime {:?}/{} vs {:?}/{}",
                a.version, a.lock_time, b.version, b.lock_time
            );
        }
        if a.input.len() != b.input.len() {
            return format!("rung {i}: {} inputs vs {}", a.input.len(), b.input.len());
        }
        for (j, (x, y)) in a.input.iter().zip(&b.input).enumerate() {
            if x.previous_output != y.previous_output || x.sequence != y.sequence {
                return format!(
                    "rung {i} input {j}: {} seq {} vs {} seq {}",
                    x.previous_output, x.sequence, y.previous_output, y.sequence
                );
            }
        }
        if a.output.len() != b.output.len() {
            let fmt = |t: &Transaction| {
                t.output
                    .iter()
                    .map(|o| format!("{}:{}", o.value.to_sat(), o.script_pubkey.to_hex_string()))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            return format!("rung {i}: outputs [{}] vs [{}]", fmt(a), fmt(b));
        }
        for (j, (x, y)) in a.output.iter().zip(&b.output).enumerate() {
            if x != y {
                return format!(
                    "rung {i} output {j}: {} {} vs {} {}",
                    x.value.to_sat(),
                    x.script_pubkey.to_hex_string(),
                    y.value.to_sat(),
                    y.script_pubkey.to_hex_string()
                );
            }
        }
        return format!("rung {i}: differs elsewhere");
    }
    "no difference".into()
}
