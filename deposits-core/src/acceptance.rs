//! What a replica asks of an update before it takes it: that it is authentic
//! ([`SignedLedgerUpdate::verify_authentic`]), that its author may write this ledger's next
//! update, and that the quorum cosigned it as DEP-05 §Lifecycle asks.
//!
//! A refusal accuses no one. An update short of its threshold changes nothing and is no
//! `NonConformingUpdate` unless it breaks a rule; one by a stranger is nobody's fault but the
//! stranger's. As cl-deposits' `accept-update`.

use crate::types::{DisputeState, LedgerState};
use crate::SignedLedgerUpdate;
use bitcoin::secp256k1::PublicKey;
use deposits_protocol::cosign_threshold::cosign_requirement;
use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::tlv::TlvDecode;

/// Whether `update` may come next on a ledger in `state`, whose last update was `after`'s (its
/// author; `None` before the genesis). The caller has checked that it is authentic and links.
pub fn may_follow(
    state: &LedgerState,
    after: Option<bitcoin::secp256k1::PublicKey>,
    update: &SignedLedgerUpdate,
) -> Result<(), String> {
    let seq = update.sequence_number;
    let op = LedgerOperation::tlv_decode(&update.message)
        .map_err(|e| format!("seq {seq}: does not decode: {e}"))?;
    authored(state, after, &op, update)?;
    cosigned(state, &op, update)
}

/// The current operator writes its ledger; a member of the quorum that may dispute it opens a
/// fork with a `DisputeEnter`, and writes that fork alone until a `DisputeAcquire` settles whose
/// the ledger is.
fn authored(
    state: &LedgerState,
    after: Option<bitcoin::secp256k1::PublicKey>,
    op: &LedgerOperation,
    update: &SignedLedgerUpdate,
) -> Result<(), String> {
    let by = update.operator_id;
    let (ok, whose) = match op {
        LedgerOperation::LedgerOpen { operator_id, .. } => (by == *operator_id, "its operator"),
        LedgerOperation::DisputeEnter { .. }
            if state.dispute_state == DisputeState::Normal || after != Some(by) =>
        {
            (
                state.disputing_quorum().iter().any(|m| m.pubkey == by),
                "a member that may dispute it",
            )
        }
        _ if state.dispute_state != DisputeState::Normal => {
            (after.is_none_or(|a| a == by), "its fork's author")
        }
        _ => (by == state.parent_pubkey, "its operator"),
    };
    if ok {
        return Ok(());
    }
    Err(format!(
        "seq {}: {} is not {whose}",
        update.sequence_number,
        &hex::encode(by.serialize())[..16]
    ))
}

/// The quorum in force (for a first `QuorumBegin`, the staged members) at its tier's threshold at
/// the update's `block_height`. A dispute fork is its author's alone until a custodian seats a
/// quorum, so a `DisputeEnter` and what follows it need none. The signatures themselves are
/// [`SignedLedgerUpdate::verify_authentic`]'s; this counts whose they are.
///
/// However many are needed, none too, every cosigner is one of that set (DEP-05 §"Only the
/// quorum's"), which is empty before a first `QuorumBegin` and on a dispute fork.
pub fn cosigned(
    state: &LedgerState,
    op: &LedgerOperation,
    update: &SignedLedgerUpdate,
) -> Result<(), String> {
    let seq = update.sequence_number;
    if state.dispute_state != DisputeState::Normal
        || matches!(op, LedgerOperation::DisputeEnter { .. })
    {
        return match update.cosignatures.first() {
            None => Ok(()),
            Some(c) => Err(outside(seq, &c.cosigner_pubkey)),
        };
    }
    let need = cosign_requirement(state, op, update.block_height);
    if !need.allowed {
        return Err(format!(
            "seq {seq}: no threshold cosigns it: {}",
            need.reason
        ));
    }
    let quorum = match op {
        _ if !state.quorum_members.is_empty() => &state.quorum_members[..],
        LedgerOperation::QuorumBegin { .. } => &state.next_quorum_members[..],
        _ => &[],
    };
    let mut signers: Vec<[u8; 33]> = Vec::new();
    for c in &update.cosignatures {
        let key = c.cosigner_pubkey.serialize();
        if !quorum.iter().any(|m| m.pubkey == c.cosigner_pubkey) {
            return Err(outside(seq, &c.cosigner_pubkey));
        }
        if !signers.contains(&key) {
            signers.push(key);
        }
    }
    if signers.len() < need.required_sigs {
        return Err(format!(
            "seq {seq}: {} of {} cosignatures",
            signers.len(),
            need.required_sigs
        ));
    }
    Ok(())
}

fn outside(seq: u64, key: &bitcoin::secp256k1::PublicKey) -> String {
    format!(
        "seq {seq}: cosigner {} is not in the quorum",
        &hex::encode(key.serialize())[..16]
    )
}

/// What a member says when asked to vouch for a chain whose update at `seq`, in its own log, the
/// ledger's quorum did not cosign.
pub fn not_vouched(ledger_id: &str, seq: u64) -> String {
    format!(
        "our log of {}... holds seq {seq} short of its cosignatures (DEP-05 §Lifecycle); we vouch \
         for nothing on it",
        &ledger_id[..16.min(ledger_id.len())]
    )
}

/// Whether an error is [`not_vouched`]'s.
pub fn is_not_vouched(e: &str) -> bool {
    e.contains("we vouch for nothing on it")
}

/// The first of `updates` that is not authentic, with why. Signatures need no state, so a long
/// history's are checked side by side.
pub fn first_unauthentic(updates: &[SignedLedgerUpdate]) -> Option<(usize, String)> {
    let scan = |base: usize, part: &[SignedLedgerUpdate]| {
        part.iter()
            .enumerate()
            .find_map(|(i, u)| u.verify_authentic().err().map(|e| (base + i, e)))
    };
    const ALONE: usize = 256;
    // A browser has no threads to give.
    if updates.len() <= ALONE || cfg!(target_arch = "wasm32") {
        return scan(0, updates);
    }
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
    let size = updates.len().div_ceil(threads);
    std::thread::scope(|s| {
        let parts: Vec<_> = updates
            .chunks(size)
            .enumerate()
            .map(|(i, part)| s.spawn(move || scan(i * size, part)))
            .collect();
        parts
            .into_iter()
            .filter_map(|p| p.join().expect("signature check panicked"))
            .next()
    })
}

/// Those of `encoded` that decode and are authentic, in their order; checked side by side.
pub fn decode_authentic_all<B: AsRef<[u8]> + Sync>(encoded: &[B]) -> Vec<SignedLedgerUpdate> {
    let of = |part: &[B]| -> Vec<SignedLedgerUpdate> {
        part.iter()
            .filter_map(|b| SignedLedgerUpdate::decode_authentic(b.as_ref()).ok())
            .collect()
    };
    const ALONE: usize = 64;
    if encoded.len() <= ALONE {
        return of(encoded);
    }
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(8));
    std::thread::scope(|s| {
        let parts: Vec<_> = encoded
            .chunks(encoded.len().div_ceil(threads))
            .map(|part| s.spawn(move || of(part)))
            .collect();
        let checked = parts.into_iter().map(|p| p.join().expect("signature check panicked"));
        checked.flatten().collect()
    })
}

/// Whether `update` names a key that is one of `known` but for its parity byte. That byte (of
/// `operator_id` and of each cosigner key) is in no hash and no signature covers it, so such an
/// update has the content hash and chain hash of the one its signers made and verifies like it,
/// yet its key is not the seated key: every rule that asks who signed refuses it. It is a copy
/// someone altered, never an update of its own, and whoever keeps updates by hash must not let
/// it stand in for the genuine one (found by review 2026-12-16; vector `reader_poison.json`).
pub fn parity_copy_among(known: &[PublicKey], update: &SignedLedgerUpdate) -> bool {
    let altered = |k: &PublicKey| {
        known
            .iter()
            .any(|s| s != k && s.x_only_public_key().0 == k.x_only_public_key().0)
    };
    altered(&update.operator_id)
        || update
            .cosignatures
            .iter()
            .any(|c| altered(&c.cosigner_pubkey))
}

/// The keys `state` seats: its operator and the members of its quorum and of the next one.
pub fn seated_keys(state: &LedgerState) -> Vec<PublicKey> {
    let mut keys = vec![state.operator_key, state.parent_pubkey];
    keys.extend(state.quorum_members.iter().map(|m| m.pubkey));
    keys.extend(state.next_quorum_members.iter().map(|m| m.pubkey));
    keys
}

/// [`parity_copy_among`] the keys `state` seats.
pub fn parity_copy(state: &LedgerState, update: &SignedLedgerUpdate) -> bool {
    parity_copy_among(&seated_keys(state), update)
}
