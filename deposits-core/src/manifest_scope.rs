//! DEP-03 §Arm manifests (2026-12-16): the dispute an arm manifest names. Each arm chains by
//! `previous_hash` to one `DisputeEnter` of its author's. With a manifest, those entries and no
//! others give the dispute's fork point, and so its governing `QuorumBegin`, its anchor, its
//! obligations and the chain that is replayed. An entry signed later, whatever height and
//! sequence its author gives it, moves nothing. Mirrors cl-deposits' `manifest-scope`; vector
//! `confiscation_entries.txt`.

use std::collections::HashSet;

use bitcoin::secp256k1::PublicKey;

use crate::custody::Custody;
use crate::messages::LedgerOperation;
use crate::rotation_order::{dispute_scope, dispute_scope_governed, without_enters_above};
use crate::types::SignedLedgerUpdate;
use crate::TlvDecode;

/// The arm a spend was built from, by armer, sequence and operator digest (`digest` in a Kind 9112
/// `arms` entry). Armer and sequence alone do not say which: a member can sign another arm at that
/// sequence after the spend. `None` in a manifest from before the digest.
pub type NamedArm<K = PublicKey> = (K, u64, Option<[u8; 32]>);

/// What [`manifest_scope`] reduces a ledger's updates to.
#[derive(Clone, Debug)]
pub struct ManifestScope {
    /// The ledger's own chain, and each named arm's chain from its `DisputeEnter` through the arm.
    pub named: Vec<SignedLedgerUpdate>,
    /// The dispute of that `QuorumBegin` as every entry gives it ([`dispute_scope`]): what the
    /// shape and the accused are read from. A manifest chooses its arms, never whose proofs count.
    pub counted: Vec<SignedLedgerUpdate>,
}

fn enter_lvs(u: &SignedLedgerUpdate) -> Option<u64> {
    match LedgerOperation::tlv_decode(&u.message) {
        Ok(LedgerOperation::DisputeEnter {
            last_valid_sequence,
            ..
        }) => Some(last_valid_sequence),
        _ => None,
    }
}

fn is_arm(u: &SignedLedgerUpdate) -> bool {
    matches!(
        LedgerOperation::tlv_decode(&u.message),
        Ok(LedgerOperation::DisputeArmed { .. })
    )
}

/// Back from `arm` by `previous_hash` through its author's updates, as far as `updates` hold them:
/// the arm first.
fn back_from<'a>(
    updates: &'a [SignedLedgerUpdate],
    arm: &'a SignedLedgerUpdate,
) -> Vec<&'a SignedLedgerUpdate> {
    let mut mine: Vec<&SignedLedgerUpdate> = updates
        .iter()
        .filter(|u| u.operator_id == arm.operator_id && u.sequence_number < arm.sequence_number)
        .collect();
    mine.sort_by_key(|u| std::cmp::Reverse(u.sequence_number));
    let mut out = vec![arm];
    for u in mine {
        let head = out.last().expect("holds the arm");
        if u.sequence_number < head.sequence_number && u.chain_hash() == head.previous_hash {
            out.push(u);
        }
    }
    out
}

/// The arm `named` names among `updates`. Without a digest: the one the dispute's counted entries
/// give, else the one with the lowest operator digest.
pub fn named_arm<'a>(
    updates: &'a [SignedLedgerUpdate],
    (armer, seq, digest): &NamedArm,
) -> Option<&'a SignedLedgerUpdate> {
    let mut at: Vec<&SignedLedgerUpdate> = updates
        .iter()
        .filter(|u| {
            u.sequence_number == *seq
                && crate::acceptance::same_party(&u.operator_id, armer)
                && is_arm(u)
                && digest.is_none_or(|d| d == u.operator_digest())
        })
        .collect();
    if at.len() > 1 {
        let counted: HashSet<[u8; 32]> = dispute_scope(updates)
            .iter()
            .map(|u| u.chain_hash())
            .collect();
        at.sort_by_key(|u| (!counted.contains(&u.chain_hash()), u.operator_digest()));
    }
    at.first().copied()
}

/// The arms on `arm`'s own chain past its entry's fork point, the arm last: what the four-arm bound
/// counts. `Err` when the chain held does not reach a `DisputeEnter`.
pub fn arm_chain<'a>(
    updates: &'a [SignedLedgerUpdate],
    arm: &'a SignedLedgerUpdate,
) -> Result<(u64, Vec<&'a SignedLedgerUpdate>), String> {
    let back = back_from(updates, arm);
    let (at, lvs) = back
        .iter()
        .enumerate()
        .find_map(|(i, u)| Some((i, enter_lvs(u)?)))
        .ok_or_else(|| {
            format!(
                "the arm at {} of {} reaches no DisputeEnter of its author's",
                arm.sequence_number, arm.operator_id
            )
        })?;
    let chain = back
        .iter()
        .enumerate()
        .filter(|(i, u)| *i == at || (u.sequence_number > lvs && enter_lvs(u).is_none()))
        .map(|(_, u)| *u)
        .rev()
        .collect();
    Ok((lvs, chain))
}

/// `updates` (a ledger's, every signer's) reduced to the dispute `manifest` names, as of the block
/// `closes` the spend confirmed in. `Err` when it names an arm not held, or one whose chain reaches
/// no entry, or arms whose entries fall under different `QuorumBegin`s.
pub fn manifest_scope(
    updates: &[SignedLedgerUpdate],
    manifest: &[NamedArm],
    closes: Option<u32>,
) -> Result<ManifestScope, String> {
    let updates = &*crate::custody::cosigned(updates, closes);
    let custody = Custody::of(updates).ok_or("no LedgerOpen for this ledger")?;
    if manifest.is_empty() {
        return Err("empty manifest".into());
    }
    let mut kept: HashSet<[u8; 32]> = HashSet::new();
    let mut governing: Option<u64> = None;
    let mut named = Vec::new();
    for m in manifest {
        let arm = named_arm(updates, m)
            .filter(|u| custody.disputant(u))
            .ok_or_else(|| format!("no arm {}/{}", m.0, m.1))?;
        let (lvs, chain) = arm_chain(updates, arm)?;
        if let Some(above) = chain
            .iter()
            .find(|u| enter_lvs(u).is_some() && closes.is_some_and(|c| u.block_height > c))
        {
            return Err(format!(
                "the entry of arm {}/{} is signed at {}, above the spend's block",
                m.0, m.1, above.block_height
            ));
        }
        let q = custody
            .quorum_begin_at(updates, lvs)
            .filter(|_| lvs >= custody.start())
            .map(|u| u.sequence_number)
            .ok_or_else(|| format!("no QuorumBegin governs the entry of arm {}/{}", m.0, m.1))?;
        if *governing.get_or_insert(q) != q {
            return Err("the named arms' entries fall under different QuorumBegins".into());
        }
        for u in chain {
            if kept.insert(u.chain_hash()) {
                named.push(u.clone());
            }
        }
    }
    let q = governing.expect("the manifest is not empty");
    let mut out: Vec<SignedLedgerUpdate> = updates
        .iter()
        .filter(|u| custody.on_chain(u))
        .cloned()
        .collect();
    out.extend(named);
    Ok(ManifestScope {
        named: out,
        counted: dispute_scope_governed(&without_enters_above(updates, closes), q),
    })
}
