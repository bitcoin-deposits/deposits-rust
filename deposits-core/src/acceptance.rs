//! What a replica asks of an update before it takes it: that it is authentic
//! ([`SignedLedgerUpdate::verify_authentic`]), that its author may write this ledger's next
//! update, and that the quorum cosigned it as DEP-05 §Lifecycle asks.
//!
//! A refusal accuses no one. An update short of its threshold changes nothing and is no
//! `NonConformingUpdate` unless it breaks a rule; one by a stranger is nobody's fault but the
//! stranger's. As cl-deposits' `accept-update`.

use crate::types::{DisputeState, LedgerState, QuorumMember};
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
/// the ledger is.  Under one vault nobody forks a ledger: a `DisputeEnter` is its operator's
/// statement of a proof it holds against a key elsewhere, on its own ledger (DEP-23 §5).
fn authored(
    state: &LedgerState,
    after: Option<bitcoin::secp256k1::PublicKey>,
    op: &LedgerOperation,
    update: &SignedLedgerUpdate,
) -> Result<(), String> {
    let by = update.operator_id;
    let (ok, whose) = match op {
        LedgerOperation::LedgerOpen { operator_id, .. } => (same_party(&by, operator_id), "its operator"),
        LedgerOperation::DisputeEnter { .. }
            if !state.is_one_vault()
                && (state.dispute_state == DisputeState::Normal || !after.is_some_and(|a| same_party(&a, &by))) =>
        {
            (
                state
                    .disputing_quorum()
                    .iter()
                    .any(|m| same_party(&m.pubkey, &by)),
                "a member that may dispute it",
            )
        }
        _ if state.dispute_state != DisputeState::Normal => {
            (
                after.is_none_or(|a| same_party(&a, &by)),
                "its fork's author",
            )
        }
        // DEP-23 §5, §8.4: a key of the vault records a QuorumRemoval or an OperatorSeat, and a
        // vacant ledger has no operator
        LedgerOperation::QuorumRemoval { .. } | LedgerOperation::OperatorSeat { .. }
            if state.is_one_vault() =>
        {
            (
                state.vault_keys().iter().any(|k| same_party(k, &by)),
                "a key of its vault",
            )
        }
        _ => (
            same_party(&by, &state.parent_pubkey) && !(state.is_one_vault() && state.vacant.is_some()),
            "its operator",
        ),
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
/// quorum, so a `DisputeEnter` and what follows it need none (under one vault it forks nothing and
/// is cosigned as any other update). The signatures themselves are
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
        || (matches!(op, LedgerOperation::DisputeEnter { .. }) && !state.is_one_vault())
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
    // DEP-23 §4: under one vault the set is the one the requirement names: a record's is the
    // vault's keys, standbys included
    let one_vault: Vec<QuorumMember>;
    let quorum = match op {
        _ if state.is_one_vault() && !state.quorum_members.is_empty() => {
            let set = state.cosign_requirement(op, update.block_height).signers;
            one_vault = (state.vault_key_members().into_iter())
                .filter(|m| set.contains(&m.pubkey))
                .cloned()
                .collect();
            &one_vault[..]
        }
        _ if !state.quorum_members.is_empty() => &state.quorum_members[..],
        LedgerOperation::QuorumBegin { .. } => &state.next_quorum_members[..],
        _ => &[],
    };
    // by party (DEP-02), and each party once: which form a header is restored to is what some member
    // named first, and decides nothing
    let mut signers: Vec<bitcoin::secp256k1::XOnlyPublicKey> = Vec::new();
    for c in &update.cosignatures {
        let key = c.cosigner_pubkey.x_only_public_key().0;
        if !quorum
            .iter()
            .any(|m| same_party(&m.pubkey, &c.cosigner_pubkey))
        {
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
        let checked = parts
            .into_iter()
            .map(|p| p.join().expect("signature check panicked"));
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
    keys.extend(state.quorum_standbys.iter().map(|m| m.pubkey));
    keys.extend(state.next_quorum_members.iter().map(|m| m.pubkey));
    keys
}

/// [`parity_copy_among`] the keys `state` seats.
pub fn parity_copy(state: &LedgerState, update: &SignedLedgerUpdate) -> bool {
    parity_copy_among(&seated_keys(state), update)
}

/// `u`, which comes next on `state`, with its header keys in the form `state` seats them: what the
/// chain itself cosigned, so neither a copy that came first nor what one member named elsewhere
/// ([`key_forms_from`]) shows on the chain a reader holds. `None` when it is so already.
pub(crate) fn as_seated(state: &LedgerState, u: &SignedLedgerUpdate) -> Option<SignedLedgerUpdate> {
    let mut seats = seated_keys(state);
    seats.extend(state.disputing_quorum().iter().map(|m| m.pubkey));
    let other = |k: &PublicKey| {
        let seat = seats.iter().find(|s| same_party(s, k));
        seat.is_some_and(|s| s != k)
    };
    if !other(&u.operator_id) && !u.cosignatures.iter().any(|c| other(&c.cosigner_pubkey)) {
        return None;
    }
    let mut forms = std::collections::HashMap::new();
    for k in seats {
        forms.entry(k.x_only_public_key().0).or_insert(k);
    }
    Some(restored_update(u.clone(), &forms, false))
}

/// Whether `a` and `b` are one party's key: the same x-coordinate, whatever their parity bytes
/// (DEP-02 "A hash does not name one update"). Every comparison of who signed goes through it.
pub fn same_party(a: &PublicKey, b: &PublicKey) -> bool {
    a.x_only_public_key().0 == b.x_only_public_key().0
}

/// The keys an operation seats or names as a party, in field order: a `LedgerOpen`'s or
/// `QuorumJoin`'s operator_id, a `QuorumAddMember`'s or `QuorumRemoveMember`'s quorum_member, a
/// `QuorumBegin`'s quorum_members and migration_receiver, a `DisputeAcquire`'s new_custodian (the
/// same fields as cl-deposits' `%seating-keys`).
fn seating_keys(o: &LedgerOperation) -> Vec<PublicKey> {
    match o {
        LedgerOperation::LedgerOpen { operator_id, .. }
        | LedgerOperation::QuorumJoin { operator_id, .. } => vec![*operator_id],
        LedgerOperation::QuorumAddMember { quorum_member, .. }
        | LedgerOperation::QuorumRemoveMember { quorum_member, .. } => vec![*quorum_member],
        LedgerOperation::QuorumBegin {
            quorum_members,
            quorum_standbys,
            migration_receiver,
            ..
        } => quorum_members
            .iter()
            .chain(quorum_standbys)
            .map(|m| m.pubkey)
            .chain(*migration_receiver)
            .collect(),
        LedgerOperation::DisputeAcquire { new_custodian, .. } => vec![*new_custodian],
        _ => Vec::new(),
    }
}

/// x-only key -> the form the ledger's own records give that party (DEP-02 "Keys are compared by
/// x"). The parties known are the operator of the `LedgerOpen` the ledger's id derives from and, as
/// far as that goes, every key an operation signed by a known party seats. Each x takes the form it
/// is first given in chain order (sequence, then encoding; the id's `LedgerOpen` first), never by
/// arrival. A stranger names nothing. Mirrors cl-deposits' `key-forms`.
pub fn key_forms(
    updates: &[SignedLedgerUpdate],
) -> std::collections::HashMap<bitcoin::secp256k1::XOnlyPublicKey, PublicKey> {
    key_forms_from(updates, &[])
}

/// The opener of the ledger `updates` belong to, in the form its `LedgerOpen` names, where the set
/// holds that `LedgerOpen` (or its parity copy); `None` for a part of a ledger read without it.
pub fn opener(updates: &[SignedLedgerUpdate]) -> Option<PublicKey> {
    use deposits_protocol::tlv::TlvDecode;
    crate::custody::origin_of(updates).or_else(|| {
        updates
            .iter()
            .filter(|u| u.sequence_number == 0)
            .find_map(|u| match LedgerOperation::tlv_decode(&u.message).ok()? {
                LedgerOperation::LedgerOpen { operator_id, .. }
                    if same_party(&operator_id, &u.operator_id) =>
                {
                    let mut c = u.clone();
                    c.operator_id = operator_id;
                    deposits_protocol::fraud::update_opens_ledger(&c, &c.ledger_id)
                        .then_some(operator_id)
                }
                _ => None,
            })
    })
}

/// [`key_forms`] for a read that need not hold the `LedgerOpen` (a window, a catch-up from a
/// mark): `seed`, the keys the reader's own state seats ([`seated_keys`]), are known first and keep
/// their forms; the window adds only what they and the id's `LedgerOpen`, where present, seat. A
/// whole read and a windowed one so restore alike.
pub fn key_forms_from(
    updates: &[SignedLedgerUpdate],
    seed: &[PublicKey],
) -> std::collections::HashMap<bitcoin::secp256k1::XOnlyPublicKey, PublicKey> {
    use std::collections::{HashMap, HashSet};
    let x = |k: &PublicKey| k.x_only_public_key().0;
    let mut forms: HashMap<bitcoin::secp256k1::XOnlyPublicKey, PublicKey> = HashMap::new();
    // the LedgerOpen whose fields derive the id, by its signer as a party: a copy with the header's
    // parity byte flipped is that LedgerOpen (a relay holding only the copy of a 03 opener's lost
    // the origin); its form is the operator_id inside the hash
    let open = opener(updates);
    let mut roots: Vec<PublicKey> = Vec::new();
    if let Some(o) = open {
        roots.push(o);
    }
    roots.extend(seed.iter().copied());
    if roots.is_empty() {
        return forms;
    }
    for k in seed {
        forms.entry(x(k)).or_insert(*k);
    }
    // the seating updates only, by signer
    let seating: Vec<(&SignedLedgerUpdate, Vec<PublicKey>)> = updates
        .iter()
        .filter_map(|u| {
            let ks = LedgerOperation::tlv_decode(&u.message)
                .ok()
                .map(|o| seating_keys(&o))?;
            (!ks.is_empty()).then_some((u, ks))
        })
        .collect();
    let mut by_signer: HashMap<_, Vec<&Vec<PublicKey>>> = HashMap::new();
    for (u, ks) in &seating {
        by_signer.entry(x(&u.operator_id)).or_default().push(ks);
    }
    let mut known: HashSet<_> = roots.iter().map(x).collect();
    let mut todo: Vec<_> = known.iter().copied().collect();
    while let Some(k) = todo.pop() {
        for ks in by_signer.get(&k).into_iter().flatten() {
            for m in ks.iter() {
                if known.insert(x(m)) {
                    todo.push(x(m));
                }
            }
        }
    }
    if let Some(o) = open {
        forms.entry(x(&o)).or_insert(o);
    }
    let mut ordered: Vec<(u64, Vec<u8>, &Vec<PublicKey>)> = seating
        .iter()
        .filter(|(u, _)| known.contains(&x(&u.operator_id)))
        .map(|(u, ks)| {
            (
                u.sequence_number,
                deposits_protocol::tlv::TlvEncode::tlv_encode(*u),
                ks,
            )
        })
        .collect();
    ordered.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    for (_, _, ks) in ordered {
        for k in ks.iter() {
            forms.entry(x(k)).or_insert(*k);
        }
    }
    forms
}

/// `u` with each header key in its party's one form: the form `forms` gives its x, else (`whole`)
/// the even one. The operator key is under no hash; a cosigner key only through the cosignatures' order, so
/// those are restored only where that order stays as it is. Mirrors cl-deposits' `restored-update`.
pub fn restored_update(
    u: SignedLedgerUpdate,
    forms: &std::collections::HashMap<bitcoin::secp256k1::XOnlyPublicKey, PublicKey>,
    whole: bool,
) -> SignedLedgerUpdate {
    // `whole`: the set the forms were read from holds its `LedgerOpen`. Only then is a key nobody
    // names even; in a part of a ledger (a window, a page, one update) it stays as it is written,
    // until a reading that holds the `LedgerOpen` restores it. Evened in a part, an odd-keyed
    // opener's updates 1.. were rewritten to a key the ledger does not seat and fell off its
    // custody (recorded ledger 2fea4c6b8c2082dc, 2026-12-23; cl-deposits `restored-update`
    // `:unnamed`).
    let form = |k: &PublicKey| {
        let x = k.x_only_public_key().0;
        forms.get(&x).copied().unwrap_or_else(|| {
            if whole {
                x.public_key(bitcoin::secp256k1::Parity::Even)
            } else {
                *k
            }
        })
    };
    let mut u = u;
    u.operator_id = form(&u.operator_id);
    let new: Vec<PublicKey> = u
        .cosignatures
        .iter()
        .map(|c| form(&c.cosigner_pubkey))
        .collect();
    let order = |ks: Vec<[u8; 33]>| {
        let mut idx: Vec<usize> = (0..ks.len()).collect();
        idx.sort_by(|&a, &b| ks[a].cmp(&ks[b]));
        idx
    };
    let same_order = order(
        u.cosignatures
            .iter()
            .map(|c| c.cosigner_pubkey.serialize())
            .collect(),
    ) == order(new.iter().map(|k| k.serialize()).collect());
    if same_order {
        for (c, k) in u.cosignatures.iter_mut().zip(new) {
            c.cosigner_pubkey = k;
        }
    }
    u
}

/// `updates` with every header key restored to its party's one form ([`key_forms`],
/// [`restored_update`]) and each update then once, in the order given: a parity copy is the update
/// it copies, byte for byte, so no reader can pick the copy and which copy came is of no account
/// (review 2026-12-23). The relay read and every judge's set go through this. Mirrors cl-deposits'
/// `one-per-update`.
pub fn one_per_update(updates: Vec<SignedLedgerUpdate>) -> Vec<SignedLedgerUpdate> {
    one_per_update_from(updates, &[])
}

/// [`one_per_update`] for a read that need not hold the `LedgerOpen`, with the keys the reader's
/// own state seats known first ([`key_forms_from`]).
pub fn one_per_update_from(
    updates: Vec<SignedLedgerUpdate>,
    seed: &[PublicKey],
) -> Vec<SignedLedgerUpdate> {
    let forms = key_forms_from(&updates, seed);
    let whole = opener(&updates).is_some();
    let mut seen = std::collections::HashSet::new();
    updates
        .into_iter()
        .map(|u| restored_update(u, &forms, whole))
        .filter(|u| seen.insert(deposits_protocol::tlv::TlvEncode::tlv_encode(u)))
        .collect()
}
