//! DEP-05 §When a rotation takes effect, "Disputes" (`confirmed-vault-v10`): a dispute's vault is the
//! one in effect at its fork point, unless a rung of a rotation pending there confirmed and spent it.
//! Then the dispute's vault is that rung's output 0, and everything the confiscation is built from is
//! read as if that rotation had taken effect at the fork point.
//!
//! No update says so: the chain does, or the spend being judged, whose input names the rung. So that
//! every reader sees it in the updates it already reads, [`follow`] puts a statement of it among
//! them: a `RotationConfirm` by the operator that nobody signed, at the fork point. It exists only in
//! memory. No relay, log or peer ever holds one, since every way in wants a signature.
//! `deposits_protocol::fraud::effective_quorum` reads it, except that the ruleset the dispute is
//! judged under stays the fork point's. Mirrors cl-deposits' `follow-rung`; vector
//! `followed_rung.json`.

use crate::custody::Custody;
use crate::messages::LedgerOperation;
use crate::vault_spend::{op_is, quorum_begin_rungs, DISPUTE_ENTER, QUORUM_BEGIN};
use crate::{SignedLedgerUpdate, TlvDecode, TlvEncode};

pub use deposits_protocol::fraud::is_followed_rung;

/// The rotations pending at the highest fork point any `DisputeEnter` of `updates` names, newest
/// first, each with its rungs' txids. Empty when nothing is disputed, and under every earlier ruleset.
pub fn pending_at_dispute(
    updates: &[SignedLedgerUpdate],
) -> Vec<(SignedLedgerUpdate, Vec<[u8; 32]>)> {
    if !updates.iter().any(|u| op_is(&u.message, DISPUTE_ENTER)) {
        return Vec::new();
    }
    let plain = unfollowed(updates);
    let updates = plain.as_ref();
    let Some(custody) = Custody::of(updates) else {
        return Vec::new();
    };
    let Some(top) = updates
        .iter()
        .filter(|u| custody.disputant(u))
        .filter_map(|u| custody.dispute_enter(u))
        .max()
    else {
        return Vec::new();
    };
    let Some(effective) = custody.effective_at(updates, top).0 else {
        return Vec::new();
    };
    let mut out: Vec<(SignedLedgerUpdate, Vec<[u8; 32]>)> = updates
        .iter()
        .filter(|u| {
            u.sequence_number > effective
                && u.sequence_number <= top
                && op_is(&u.message, QUORUM_BEGIN)
                && custody.on_chain(u)
        })
        .filter_map(|u| {
            let op = LedgerOperation::tlv_decode(&u.message).ok()?;
            Some((u.clone(), quorum_begin_rungs(&op)))
        })
        .collect();
    out.sort_by_key(|(u, _)| std::cmp::Reverse(u.sequence_number));
    out.dedup_by_key(|(u, _)| u.sequence_number);
    out
}

/// `updates` read as if the rotation one of whose rungs is `rung` had taken effect at the dispute's
/// fork point, when it was pending there; else `updates` with nothing followed.
pub fn follow(updates: Vec<SignedLedgerUpdate>, rung: &[u8; 32]) -> Vec<SignedLedgerUpdate> {
    let pending = pending_at_dispute(&updates);
    let mut updates = unfollowed(&updates).into_owned();
    let Some((qb, _)) = pending.iter().find(|(_, rungs)| rungs.contains(rung)) else {
        return updates;
    };
    let at = updates
        .iter()
        .position(|u| u == qb)
        .expect("one of the updates");
    updates.insert(at + 1, statement(qb, qb, *rung));
    at_fork_point(updates)
}

/// `updates` without what [`follow`] added.
pub fn unfollowed(updates: &[SignedLedgerUpdate]) -> std::borrow::Cow<'_, [SignedLedgerUpdate]> {
    if updates.iter().any(is_followed_rung) {
        updates
            .iter()
            .filter(|u| !is_followed_rung(u))
            .cloned()
            .collect()
    } else {
        updates.into()
    }
}

/// What [`follow`] added to `updates`, moved to the fork point they name (the last sequence the
/// dispute reads the ledger at, so that a rotation recorded after the followed one still replays);
/// gone when no `DisputeEnter` is left.
pub(crate) fn at_fork_point(mut updates: Vec<SignedLedgerUpdate>) -> Vec<SignedLedgerUpdate> {
    let Some(i) = updates.iter().position(is_followed_rung) else {
        return updates;
    };
    let said = updates.remove(i);
    let Some(custody) = Custody::of(&updates) else {
        return updates;
    };
    let Ok(LedgerOperation::RotationConfirm {
        confirmed_quorum_begin,
        confirmed_rung_txid,
        ..
    }) = LedgerOperation::tlv_decode(&said.message)
    else {
        return updates;
    };
    // The fork point with the followed rotation's own sequence the dispute's Q: an entry that forks
    // below it disputes a vault since spent, and is no part of this dispute.
    let on = |u: &SignedLedgerUpdate| custody.on_chain(u);
    let Some(qb) = updates
        .iter()
        .find(|u| u.content_hash == confirmed_quorum_begin && on(u))
        .cloned()
    else {
        return updates;
    };
    let Some(lvs) = updates
        .iter()
        .filter_map(|u| custody.dispute_enter(u))
        .filter(|lvs| *lvs >= qb.sequence_number)
        .min()
    else {
        return updates;
    };
    // The fork point's own update, or (a list that lacks it) the last below it.
    let Some(at) = (0..updates.len())
        .filter(|&i| on(&updates[i]) && updates[i].sequence_number <= lvs)
        .max_by_key(|&i| (updates[i].sequence_number, std::cmp::Reverse(i)))
    else {
        return updates;
    };
    let mut said = statement(&qb, &updates[at], confirmed_rung_txid);
    said.sequence_number = lvs;
    said.content_hash = said.compute_hash();
    updates.insert(at + 1, said);
    updates
}

fn statement(
    qb: &SignedLedgerUpdate,
    after: &SignedLedgerUpdate,
    rung: [u8; 32],
) -> SignedLedgerUpdate {
    let op = LedgerOperation::RotationConfirm {
        confirmed_quorum_begin: qb.content_hash,
        confirmed_rung_txid: rung,
        confirmed_block_height: after.block_height,
        confirmed_block_hash: after.block_hash,
    };
    let mut u = SignedLedgerUpdate {
        message_type: op.message_type(),
        message: op.tlv_encode(),
        operator_signature: [0; 64],
        cosignatures: Vec::new(),
        previous_hash: after.chain_hash(),
        ..after.clone()
    };
    u.content_hash = u.compute_hash();
    u
}
