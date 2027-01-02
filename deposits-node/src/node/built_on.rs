//! DEP-06 §Acting on a proof, *Two updates at one sequence*: what stands of a ledger whose
//! operator signed two updates at one sequence, by all this node holds.
//!
//! A version counts when it was **built on**: it follows the ledger's update before it, is
//! cosigned to the ledger's requirement and conforms, and so does an update that follows it.
//! A member cosigns an update only onto the tip of its own copy, and a copy holds one update at
//! a sequence, so a version that was built on is one a majority of the members took.
//! (Cosignatures on the version itself do not say that: a member signs every draft that chains
//! onto its tip, and the operator may ask for two.) Exactly one version built on: its branch
//! stands, as far as it is cosigned and conforms. None, or two: the ledger continues from the
//! update before the fault, and with two, whoever cosigned on top of both is convicted with the
//! operator, by the `Equivocation` of the two updates that follow the versions.
//!
//! This node is a key of the vault that cosigns a `QuorumRemoval` and signs its move; it does
//! not record one. What it settles here is which update a removal it is asked to sign may
//! extend ([`View::anchor`]), and the branch its copy takes to get there. Mirrors cl-deposits'
//! `standing-chain`, `update-stands-on`, `versions-at`, `settle-equivocation` and
//! `adopt-removal-anchor`.

use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof};
use deposits_core::messages::LedgerOperation;
use deposits_core::types::{LedgerState, SignedLedgerUpdate};
use deposits_core::TlvDecode;

/// Updates kept beside one ledger, at most.
const BESIDE_LIMIT: usize = 512;
/// `Equivocation`s kept unread for one ledger, at most.
const UNREAD_LIMIT: usize = 16;
/// Sequences the relays are asked for, at most, to follow a branch that stands.
pub(crate) const STANDING_REACH: usize = 64;

/// What a node holds of a ledger beside its copy of it.
#[derive(Default, Clone)]
struct Evidence {
    /// Updates signed for the ledger that are no part of our copy: what a verified
    /// `Equivocation` showed, what our copy held and left, what the relays hold.
    beside: Vec<SignedLedgerUpdate>,
    /// The sequences at which a verified `Equivocation` shows the operator signed twice.
    twice: Vec<u64>,
    /// `Equivocation`s that did not verify on what we held: an update of theirs may follow one
    /// that another proof, not here yet, shows. The newest few.
    unread: Vec<crate::nostr::FraudProofEvent>,
}

fn store() -> &'static std::sync::Mutex<std::collections::HashMap<String, Evidence>> {
    static HELD: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, Evidence>>,
    > = std::sync::OnceLock::new();
    HELD.get_or_init(Default::default)
}

fn key(data_dir: &std::path::Path, ledger_id: &str) -> String {
    format!("{}|{ledger_id}", data_dir.display())
}

fn is_vault_record(u: &SignedLedgerUpdate) -> bool {
    matches!(
        LedgerOperation::tlv_decode(&u.message),
        Ok(LedgerOperation::QuorumRemoval { .. } | LedgerOperation::OperatorSeat { .. })
    )
}

/// Keep `updates` beside `ledger_id`, as evidence: each authentic, of that ledger, once.
pub(crate) fn keep_beside(
    data_dir: &std::path::Path,
    ledger_id: &str,
    updates: impl IntoIterator<Item = SignedLedgerUpdate>,
) {
    let mut held = store().lock().unwrap();
    let e = held.entry(key(data_dir, ledger_id)).or_default();
    for u in updates {
        if hex::encode(u.ledger_id) != ledger_id
            || is_vault_record(&u)
            || e.beside.iter().any(|h| h.chain_hash() == u.chain_hash())
            || u.verify_authentic().is_err()
        {
            continue;
        }
        e.beside.push(u);
    }
    if e.beside.len() > BESIDE_LIMIT {
        let over = e.beside.len() - BESIDE_LIMIT;
        e.beside.drain(..over);
    }
}

/// What we hold beside `ledger_id`.
pub(crate) fn beside(data_dir: &std::path::Path, ledger_id: &str) -> Vec<SignedLedgerUpdate> {
    let held = store().lock().unwrap();
    held.get(&key(data_dir, ledger_id))
        .map(|e| e.beside.clone())
        .unwrap_or_default()
}

/// The two updates of an `Equivocation`.
pub(crate) fn proof_updates(proof: &FraudProof) -> Option<[SignedLedgerUpdate; 2]> {
    let FraudEvidence::Equivocation {
        update_a_hex,
        update_b_hex,
        ..
    } = &proof.evidence
    else {
        return None;
    };
    let update = |h: &str| SignedLedgerUpdate::tlv_decode(&hex::decode(h).ok()?).ok();
    Some([update(update_a_hex)?, update(update_b_hex)?])
}

/// `proof`, an `Equivocation` we verified against `ledger_id`'s operator: what it shows the
/// operator signed is evidence, for what stands and for the proof read after it.
pub(crate) fn note_signed_twice(data_dir: &std::path::Path, ledger_id: &str, proof: &FraudProof) {
    let Some(updates) = proof_updates(proof) else {
        return;
    };
    let seq = updates[0].sequence_number;
    keep_beside(data_dir, ledger_id, updates);
    let mut held = store().lock().unwrap();
    let e = held.entry(key(data_dir, ledger_id)).or_default();
    if !e.twice.contains(&seq) {
        e.twice.push(seq);
    }
}

/// We hold two updates the operator of `ledger_id` signed at `seq` ([`keep_beside`] or our own
/// copy has them).
pub(crate) fn note_signed_twice_at(data_dir: &std::path::Path, ledger_id: &str, seq: u64) {
    let mut held = store().lock().unwrap();
    let e = held.entry(key(data_dir, ledger_id)).or_default();
    if !e.twice.contains(&seq) {
        e.twice.push(seq);
    }
}

/// The sequences at which we hold proof that `ledger_id`'s operator signed twice.
pub(crate) fn signed_twice(data_dir: &std::path::Path, ledger_id: &str) -> Vec<u64> {
    let held = store().lock().unwrap();
    held.get(&key(data_dir, ledger_id))
        .map(|e| e.twice.clone())
        .unwrap_or_default()
}

/// Keep `event`, an `Equivocation` we cannot read yet, to judge again when another verifies.
pub(crate) fn park_unread(
    data_dir: &std::path::Path,
    ledger_id: &str,
    event: &crate::nostr::FraudProofEvent,
) {
    let mut held = store().lock().unwrap();
    let e = held.entry(key(data_dir, ledger_id)).or_default();
    let hash = event.broadcast.proof.proof_hash();
    e.unread.retain(|b| b.broadcast.proof.proof_hash() != hash);
    e.unread.push(event.clone());
    if e.unread.len() > UNREAD_LIMIT {
        e.unread.remove(0);
    }
}

/// The `Equivocation`s kept unread for `ledger_id`, lowest sequence first; they are kept no more.
pub(crate) fn take_unread(
    data_dir: &std::path::Path,
    ledger_id: &str,
) -> Vec<crate::nostr::FraudProofEvent> {
    let mut held = store().lock().unwrap();
    let mut out = held
        .get_mut(&key(data_dir, ledger_id))
        .map(|e| std::mem::take(&mut e.unread))
        .unwrap_or_default();
    out.sort_by_key(|b| proof_order(&b.broadcast.proof));
    out
}

/// Drop what is held beside `ledger_id`: a removal was recorded, and evidence that arrives
/// after it moves nothing below it.
pub(crate) fn forget(data_dir: &std::path::Path, ledger_id: &str) {
    store().lock().unwrap().remove(&key(data_dir, ledger_id));
}

/// Where `proof` is read among a removal's: an `Equivocation` after everything else, the
/// lowest sequence first (DEP-06: "a removal carries it after the proof of the two versions,
/// which a verifier needs to read it").
pub(crate) fn proof_order(proof: &FraudProof) -> u64 {
    match &proof.evidence {
        FraudEvidence::Equivocation { sequence, .. } => sequence.saturating_add(1),
        _ => 0,
    }
}

/// `u` is the operator's next update on `state`, the ledger as it stood after `before`:
/// authentic, cosigned to the ledger's requirement, conforming. The ledger after it, or `None`.
pub(crate) fn stands_on(
    state: &LedgerState,
    before: &SignedLedgerUpdate,
    u: &SignedLedgerUpdate,
) -> Option<LedgerState> {
    let op = LedgerOperation::tlv_decode(&u.message).ok()?;
    let operator = state.seated_operator()?;
    if is_vault_record(u)
        || !deposits_core::acceptance::same_party(&u.operator_id, &operator)
        || u.sequence_number != before.sequence_number + 1
        || u.previous_hash != before.chain_hash()
        || u.verify_authentic().is_err()
    {
        return None;
    }
    let need = state.cosign_requirement(&op, u.block_height);
    if !need.allowed || need.required == 0 {
        return None;
    }
    deposits_core::acceptance::may_follow(state, Some(before.operator_id), u).ok()?;
    if deposits_core::fraud::header_violation(
        Some(before),
        u,
        deposits_core::fraud::signed_header_applies(Some(state), u),
    )
    .is_some()
    {
        return None;
    }
    state
        .apply_signed(u, &deposits_core::dep16::Dep16Authorizer::new())
        .ok()?;
    // the replay step, as the replica makes it
    let mut next = state.clone();
    next.apply_update_in_place(u).ok()?;
    Some(next)
}

/// Every update of `pool` at `seq` that follows the update whose chain hash is `before`, each
/// once, in `pool`'s order.
pub(crate) fn versions_at<'a>(
    pool: &'a [SignedLedgerUpdate],
    seq: u64,
    before: &[u8; 32],
) -> Vec<&'a SignedLedgerUpdate> {
    let mut out: Vec<&SignedLedgerUpdate> = Vec::new();
    for u in pool {
        if u.sequence_number == seq
            && u.previous_hash == *before
            && !out.iter().any(|v| v.chain_hash() == u.chain_hash())
        {
            out.push(u);
        }
    }
    out
}

/// What stands of a ledger past one of its updates.
#[derive(Clone)]
pub(crate) struct Standing {
    /// Oldest first: each update cosigned and conforming on the one before; where the operator
    /// signed two, the one that was built on, if exactly one was.
    pub chain: Vec<SignedLedgerUpdate>,
    /// When the chain ends at two versions that were both built on: each with the updates that
    /// follow it.
    pub double: Vec<(SignedLedgerUpdate, Vec<SignedLedgerUpdate>)>,
}

/// What stands past `before`, on `state` (the ledger as it stood after `before`), by the
/// updates of `pool`: our copy's first, then what we hold beside it.
pub(crate) fn standing_chain(
    before: &SignedLedgerUpdate,
    state: &LedgerState,
    pool: &[SignedLedgerUpdate],
) -> Standing {
    let mut before = before.clone();
    let mut state = state.clone();
    let mut chain = Vec::new();
    loop {
        let seq = before.sequence_number + 1;
        let versions = versions_at(pool, seq, &before.chain_hash());
        let standing: Vec<(&SignedLedgerUpdate, LedgerState)> = versions
            .iter()
            .filter_map(|v| stands_on(&state, &before, v).map(|l| (*v, l)))
            .collect();
        // two statements of the operator's here, whether or not both stand
        let mut digests: Vec<[u8; 32]> = versions.iter().map(|v| v.operator_digest()).collect();
        digests.sort_unstable();
        digests.dedup();
        let two = digests.len() > 1;
        if standing.is_empty() {
            return Standing {
                chain,
                double: Vec::new(),
            };
        }
        let (taken, after) = if !two {
            standing.into_iter().next().expect("one stands")
        } else {
            let mut built: Vec<(&SignedLedgerUpdate, LedgerState, Vec<SignedLedgerUpdate>)> =
                Vec::new();
            for (v, l) in standing {
                let kids: Vec<SignedLedgerUpdate> = versions_at(pool, seq + 1, &v.chain_hash())
                    .into_iter()
                    .filter(|c| stands_on(&l, v, c).is_some())
                    .cloned()
                    .collect();
                if !kids.is_empty() {
                    built.push((v, l, kids));
                }
            }
            if built.len() != 1 {
                let double = if built.len() > 1 {
                    built
                        .into_iter()
                        .map(|(v, _, kids)| (v.clone(), kids))
                        .collect()
                } else {
                    Vec::new()
                };
                return Standing { chain, double };
            }
            let (v, l, _) = built.pop().expect("one built on");
            (v, l)
        };
        chain.push(taken.clone());
        before = taken.clone();
        state = after;
    }
}

/// The `Equivocation` of `a` and `b` against `operator`, in one order whoever builds it.
pub(crate) fn pair_proof(
    ledger_id: &str,
    operator: &bitcoin::secp256k1::PublicKey,
    a: &SignedLedgerUpdate,
    b: &SignedLedgerUpdate,
) -> FraudProof {
    use deposits_core::TlvEncode;
    let (mut ha, mut hb) = (hex::encode(a.tlv_encode()), hex::encode(b.tlv_encode()));
    if ha > hb {
        std::mem::swap(&mut ha, &mut hb);
    }
    FraudProof {
        proof_type: deposits_core::fraud::FraudProofType::Equivocation,
        accused: hex::encode(operator.serialize()),
        ledger_id: ledger_id.to_string(),
        evidence: FraudEvidence::Equivocation {
            sequence: a.sequence_number,
            update_a_hex: ha,
            update_b_hex: hb,
        },
    }
}

/// The proofs of two versions that were both built on (`double`, from [`standing_chain`]):
/// of each two versions, and of the updates that follow them, which convicts whoever cosigned
/// both. The proof of the versions first: a verifier needs it to read the other.
pub(crate) fn double_proofs(
    ledger_id: &str,
    operator: &bitcoin::secp256k1::PublicKey,
    double: &[(SignedLedgerUpdate, Vec<SignedLedgerUpdate>)],
) -> Vec<FraudProof> {
    let mut out = Vec::new();
    for (i, x) in double.iter().enumerate() {
        for y in &double[i + 1..] {
            out.push(pair_proof(ledger_id, operator, &x.0, &y.0));
            out.push(pair_proof(ledger_id, operator, &x.1[0], &y.1[0]));
        }
    }
    out
}

/// The sequence nothing steps a ledger back below: the record that made its vault, or seated
/// its operator (DEP-06 "It is never below the record that made the ledger's current vault or
/// the `OperatorSeat` that seated its operator"). The current vault is the one on chain: the
/// records from `unsent` on, whose moves were never sent, made none ([`super::unsent`]).
pub(crate) fn record_floor(
    history: &[SignedLedgerUpdate],
    unsent: Option<&super::unsent::Unsent>,
) -> u64 {
    history
        .iter()
        .rev()
        .filter(|u| unsent.is_none_or(|v| u.sequence_number < v.seq))
        .find(|u| {
            matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::QuorumBegin { .. }
                    | LedgerOperation::QuorumRemoval { .. }
                    | LedgerOperation::OperatorSeat { .. })
            )
        })
        .map_or(0, |u| u.sequence_number)
}

/// The sequences a removal may extend, `low..=high`, for a copy whose tip is `tip` and was
/// `held_tip` when it first held grounds, where the operator signed twice at `n` (the lowest
/// such sequence above the floor) and `standing`, read from sequence `from` on, is what
/// stands; `ours` tells whether our copy holds a given update.
///
/// A copy that is on the standing branch through the tip it held applies nothing more that
/// the operator signs, "except the updates up to the one a removal it is asked to sign
/// extends": anything of the branch from that tip on. A copy that was off it, or short of the
/// fault, takes the branch to its end.
pub(crate) fn window(
    standing: &Standing,
    from: u64,
    n: u64,
    held_tip: u64,
    ours: impl Fn(&SignedLedgerUpdate) -> bool,
) -> (u64, u64, u64) {
    let end = standing
        .chain
        .last()
        .map_or(from.saturating_sub(1), |u| u.sequence_number);
    // the first sequence at which our copy is not what stands
    let d = standing
        .chain
        .iter()
        .find(|u| !ours(u))
        .map_or(end + 1, |u| u.sequence_number);
    if held_tip < n || d <= held_tip {
        (end, end, d)
    } else {
        (held_tip.min(end), end, d)
    }
}

/// What a node finds of a ledger by all it holds: the last conforming update, as the range of
/// sequences a removal may extend, and the branch that leads there.
pub(crate) struct View {
    /// Nothing is stepped back below it.
    pub floor: u64,
    /// Our copy's tip.
    pub tip: u64,
    /// The sequences a removal may extend.
    pub low: u64,
    pub high: u64,
    /// The sequence the standing chain was read from, and that chain, where the operator
    /// signed twice above the floor.
    pub from: u64,
    pub standing: Option<Standing>,
    /// The first sequence at which our copy is not what stands.
    pub off_at: u64,
    /// The lowest sequence at which the operator signed twice, above the floor.
    pub twice_at: Option<u64>,
}

impl View {
    /// Whether a removal may extend the update at `seq` whose chain hash is `hash`, by what we
    /// hold. `Ok(Some(path))`: it may, and our copy first takes `path`, the standing branch
    /// from [`Self::off_at`] to that update. `Ok(None)`: it may, on our copy as it is.
    pub(crate) fn anchor(
        &self,
        seq: u64,
        hash: &[u8; 32],
    ) -> Result<Option<Vec<SignedLedgerUpdate>>, String> {
        if seq < self.floor {
            return Err(format!(
                "it extends seq {seq}, below the record at seq {} that made the vault or seated \
                 the operator",
                self.floor
            ));
        }
        if seq < self.low || seq > self.high {
            let why = match (&self.standing, self.twice_at) {
                (Some(s), Some(n)) if !s.double.is_empty() => {
                    format!(": two versions at seq {} were both built on", self.high + 1)
                        + &format!(" (the operator signed twice from seq {n})")
                }
                (Some(_), Some(n)) if self.high + 1 == n.max(self.from) => {
                    format!(": the operator signed twice at seq {n} and no version was built on")
                }
                (Some(_), Some(n)) => format!(
                    ": the operator signed twice at seq {n}, and the version that was built on \
                     stands to seq {}",
                    self.high
                ),
                _ => String::new(),
            };
            return Err(format!(
                "it extends seq {seq}; the last conforming update by what we hold is seq {}{why}",
                if self.low == self.high {
                    self.high.to_string()
                } else {
                    format!("{} to {}", self.low, self.high)
                },
            ));
        }
        let Some(standing) = self.standing.as_ref().filter(|_| seq >= self.from) else {
            return Ok(None);
        };
        let at = standing
            .chain
            .iter()
            .find(|u| u.sequence_number == seq)
            .ok_or("it extends an update past what stands")?;
        if at.chain_hash() != *hash {
            return Err(format!(
                "it extends another update at seq {seq} than the one that stands ({} against {})",
                hex::encode(&hash[..8]),
                hex::encode(&at.chain_hash()[..8]),
            ));
        }
        if seq < self.off_at {
            return Ok(None);
        }
        Ok(Some(
            standing
                .chain
                .iter()
                .filter(|u| u.sequence_number >= self.off_at && u.sequence_number <= seq)
                .cloned()
                .collect(),
        ))
    }
}

/// Whether our copy of `ledger_id` took the faulty update a proof shows: one it holds at that
/// sequence with the same operator digest. A faulty update no copy took (one signed onto an
/// old update or over a gap, provable with no cosignature) undoes nothing (DEP-06 "What a
/// removal extends").
pub(crate) fn took_fault(
    handler: &crate::handler::DepositsHandler,
    ledger_id: &str,
    fault_update_hex: &str,
) -> bool {
    let Some(fault) = hex::decode(fault_update_hex)
        .ok()
        .and_then(|b| SignedLedgerUpdate::tlv_decode(&b).ok())
    else {
        return false;
    };
    let Some(arc) = handler.ledgers.lock().unwrap().get(ledger_id).cloned() else {
        return false;
    };
    let l = arc.read().unwrap();
    deposits_core::ledger::updates_at_seq(&l.history, fault.sequence_number)
        .iter()
        .any(|u| u.operator_digest() == fault.operator_digest())
}

/// The updates the event store holds that follow, link by link, the update whose chain hash is
/// `root`: what the relays delivered of the operator's, on our copy's branch and off it.
fn delivered_past(
    handler: &crate::handler::DepositsHandler,
    ledger_id: &[u8; 32],
    operator: &bitcoin::secp256k1::PublicKey,
    root: [u8; 32],
) -> Vec<SignedLedgerUpdate> {
    let store = handler.event_store.lock().unwrap();
    let mut out: Vec<SignedLedgerUpdate> = Vec::new();
    let mut seen = std::collections::HashSet::from([root]);
    let mut todo = vec![root];
    while let Some(at) = todo.pop() {
        for u in store.following(ledger_id, operator, at) {
            let h = u.chain_hash();
            if seen.insert(h) {
                out.push(u.clone());
                todo.push(h);
            }
            if out.len() >= BESIDE_LIMIT {
                return out;
            }
        }
    }
    out
}

/// [`View`] of `ledger_id` by what this node holds now: its copy, what is beside it
/// ([`keep_beside`]), and what the relays delivered. `took`: the lowest sequence of a faulty
/// update, shown by a proof, that our copy took. `over`: the records a removal passes over, for
/// their moves were never sent; it then extends the update before them, at most.
pub(crate) fn view(
    handler: &crate::handler::DepositsHandler,
    ledger_id: &str,
    took: Option<u64>,
    over: Option<&super::unsent::Unsent>,
) -> Result<View, String> {
    let arc = (handler.ledgers.lock().unwrap().get(ledger_id).cloned())
        .ok_or("ledger not locally held")?;
    let (tip, floor, live_from): (u64, u64, Vec<SignedLedgerUpdate>) = {
        let l = arc.read().unwrap();
        let tip = l.history.last().map_or(0, |u| u.sequence_number);
        (tip, record_floor(&l.history, over), l.history.clone())
    };
    let held_tip = super::one_vault::removal_grounds(handler.node_dir(), ledger_id)
        .map_or(tip, |g| g.held_tip.min(tip));
    let took = [took, handler.first_non_conforming(ledger_id)]
        .into_iter()
        .flatten()
        .filter(|f| *f > floor)
        .min();
    let twice_at = signed_twice(handler.node_dir(), ledger_id)
        .into_iter()
        .filter(|n| *n > floor)
        .min();
    let passing = |low: u64, high: u64| match over {
        Some(u) => (low.min(u.seq - 1), high.min(u.seq - 1)),
        None => (low, high),
    };
    let Some(n) = twice_at else {
        let (low, high) = match took {
            Some(f) if f <= tip => (f - 1, f - 1),
            _ => (held_tip, tip),
        };
        let (low, high) = passing(low, high);
        return Ok(View {
            floor,
            tip,
            low: low.max(floor),
            high: high.max(floor),
            from: tip + 1,
            standing: None,
            off_at: tip + 1,
            twice_at: None,
        });
    };
    let from = (floor + 1).max(n.min(tip + 1));
    let (below, state) = super::one_vault::replica_before(handler, ledger_id, from)?;
    let before = below.last().ok_or("empty replica")?.clone();
    let mut pool: Vec<SignedLedgerUpdate> = live_from
        .into_iter()
        .filter(|u| u.sequence_number >= from)
        .collect();
    let ours: std::collections::HashSet<[u8; 32]> = pool.iter().map(|u| u.chain_hash()).collect();
    pool.extend(beside(handler.node_dir(), ledger_id));
    if let Some(operator) = state.seated_operator() {
        pool.extend(delivered_past(
            handler,
            &before.ledger_id,
            &operator,
            before.chain_hash(),
        ));
    }
    let standing = standing_chain(&before, &state, &pool);
    let (mut low, mut high, off_at) =
        window(&standing, from, n, held_tip, |u| ours.contains(&u.chain_hash()));
    // a faulty update our copy took, on the branch that stands, ends it there
    if let Some(f) = took.filter(|f| *f < off_at && *f <= high) {
        high = f - 1;
        low = low.min(high);
    }
    let (low, high) = passing(low, high);
    Ok(View {
        floor,
        tip,
        low: low.max(floor),
        high: high.max(floor),
        from,
        standing: Some(standing),
        off_at,
        twice_at,
    })
}

/// Our copy of `ledger_id` takes `path`, the standing branch from the sequence where it left
/// what stands: what it held from there on is kept beside it, as evidence. Returns the tip it
/// ends on.
pub(crate) fn take_branch(
    handler: &crate::handler::DepositsHandler,
    ledger_id: &str,
    path: &[SignedLedgerUpdate],
) -> Result<u64, String> {
    let Some(first) = path.first() else {
        return Err("no branch to take".into());
    };
    let off_at = first.sequence_number;
    let arc = (handler.ledgers.lock().unwrap().get(ledger_id).cloned())
        .ok_or("ledger not locally held")?;
    let tip_before = arc.read().unwrap().state.chain_tip_hash;
    let (mut branch, mut state) = super::one_vault::replica_before(handler, ledger_id, off_at)?;
    let mut before = branch.last().ok_or("empty replica")?.clone();
    for u in path {
        state = stands_on(&state, &before, u).ok_or_else(|| {
            format!(
                "the update at seq {} of the branch does not stand on the one before it",
                u.sequence_number
            )
        })?;
        branch.push(u.clone());
        before = u.clone();
    }
    let left = handler.replica_takes(ledger_id, off_at, tip_before, branch, state)?;
    keep_beside(handler.node_dir(), ledger_id, left);
    tracing::warn!(
        "Ledger {}…: the operator signed twice; our copy takes the branch that stands from seq \
         {off_at} to seq {}",
        &ledger_id[..16.min(ledger_id.len())],
        before.sequence_number
    );
    Ok(before.sequence_number)
}

/// A published `QuorumRemoval` extends an update we do not hold where it would be. The branch
/// that leads to it from an update of our copy (never below the floor), each update cosigned
/// and conforming on the one before, by what we hold beside our copy and what the relays
/// delivered: our copy as it would stand at that update, for the caller to judge the removal
/// on. Mirrors cl-deposits' `adopt-removal-anchor`.
pub(crate) fn branch_to(
    handler: &crate::handler::DepositsHandler,
    ledger_id: &str,
    removal: &SignedLedgerUpdate,
) -> Result<(Vec<SignedLedgerUpdate>, LedgerState), String> {
    let arc = (handler.ledgers.lock().unwrap().get(ledger_id).cloned())
        .ok_or("ledger not locally held")?;
    let (own, history, operator): (std::collections::HashMap<[u8; 32], u64>, Vec<_>, _) = {
        let l = arc.read().unwrap();
        (
            (l.history.iter())
                .map(|u| (u.chain_hash(), u.sequence_number))
                .collect(),
            l.history.clone(),
            l.state.seated_operator(),
        )
    };
    // §4, §5: below the vault on chain, never; what the removal passes over above it, our
    // caller holds to our chain
    let unsent = super::unsent::unsent_in(handler, ledger_id, Some(removal)).ok().flatten();
    let floor = record_floor(&history, unsent.as_ref().filter(|u| u.seq >= removal.sequence_number));
    let mut pool = beside(handler.node_dir(), ledger_id);
    if let Some(operator) = operator {
        // from the floor: the branch may leave our copy anywhere above it
        let root = (own.iter().find(|(_, s)| **s == floor)).map(|(h, _)| *h);
        if let Some(root) = root {
            pool.extend(delivered_past(handler, &removal.ledger_id, &operator, root));
        }
    }
    let mut path: Vec<SignedLedgerUpdate> = Vec::new();
    let mut hash = removal.previous_hash;
    let root = loop {
        if let Some(at) = own.get(&hash) {
            break *at;
        }
        let p = (pool.iter().find(|u| u.chain_hash() == hash))
            .ok_or("we hold no branch that leads to the update it extends")?;
        hash = p.previous_hash;
        path.push(p.clone());
        if path.len() > BESIDE_LIMIT {
            return Err("the branch it extends is too long to take".into());
        }
    };
    path.reverse();
    if root < floor || path.first().is_none_or(|u| u.sequence_number != root + 1) {
        return Err("the branch it extends leaves our copy below the vault's record".into());
    }
    let (mut branch, mut state) = super::one_vault::replica_before(handler, ledger_id, root + 1)?;
    let mut before = branch.last().ok_or("empty replica")?.clone();
    for u in &path {
        state = stands_on(&state, &before, u).ok_or_else(|| {
            format!(
                "the update at seq {} of the branch it extends does not stand",
                u.sequence_number
            )
        })?;
        branch.push(u.clone());
        before = u.clone();
    }
    Ok((branch, state))
}

impl super::Node {
    /// Read what the relays hold under the operator's name at `seq` of `ledger_id` (a whole
    /// read, DEP-04 "A read that must be whole is by name") and keep it beside our copy.
    /// `Err` when the relays did not show it whole: that is no answer.
    async fn read_signed_at(
        &self,
        ledger_id: &str,
        operator: &bitcoin::secp256k1::PublicKey,
        seq: u64,
    ) -> Result<usize, String> {
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            crate::nostr::updates_at_seq_by(
                self.nostr.fetch_client(),
                ledger_id,
                seq,
                Some(operator.x_only_public_key().0),
                2_000,
                32 << 20,
            ),
        )
        .await
        .map_err(|_| "it took too long".to_string())
        .and_then(|r| r.map_err(|e| e.to_string()));
        let (updates, all) = read.map_err(|e| {
            format!("not yet: the relays did not show what the operator signed at seq {seq} ({e})")
        })?;
        if !all {
            return Err(format!(
                "not yet: the relays hold more at seq {seq} than we read"
            ));
        }
        let n = updates.len();
        let (handler, id) = (std::sync::Arc::clone(&self.handler), ledger_id.to_string());
        // signatures are checked as each is kept: off the async threads
        tokio::task::spawn_blocking(move || keep_beside(handler.node_dir(), &id, updates))
            .await
            .map_err(|e| e.to_string())?;
        Ok(n)
    }

    /// [`view`] of `ledger_id` after reading from the relays what the operator signed where it
    /// matters: at each sequence it signed twice and the one after, and past the end of what
    /// stands for as long as that grows ([`STANDING_REACH`] sequences at most).
    pub(crate) async fn view_with_relays(
        &self,
        ledger_id: &str,
        took: Option<u64>,
        over: Option<&super::unsent::Unsent>,
    ) -> Result<View, String> {
        let mut read: std::collections::BTreeSet<u64> = Default::default();
        loop {
            let (handler, id) = (std::sync::Arc::clone(&self.handler), ledger_id.to_string());
            let passed = over.cloned();
            let v = tokio::task::spawn_blocking(move || view(&handler, &id, took, passed.as_ref()))
                .await
                .map_err(|e| e.to_string())??;
            if v.standing.is_none() {
                return Ok(v);
            }
            let end = v.standing.as_ref().and_then(|s| s.chain.last()).map_or(
                v.from.saturating_sub(1),
                |u| u.sequence_number,
            );
            let mut want: Vec<u64> = signed_twice(&self.data_dir, ledger_id)
                .into_iter()
                .filter(|n| *n > v.floor)
                .flat_map(|n| [n, n + 1])
                .chain([end + 1, end + 2])
                .filter(|s| !read.contains(s))
                .collect();
            want.sort_unstable();
            want.dedup();
            if want.is_empty() || read.len() >= STANDING_REACH {
                return Ok(v);
            }
            let operator = {
                let ledgers = self.handler.ledgers.lock().unwrap();
                let arc = ledgers.get(ledger_id).ok_or("ledger not locally held")?;
                let l = arc.read().unwrap();
                l.state.operator_key
            };
            for seq in want {
                self.read_signed_at(ledger_id, &operator, seq).await?;
                read.insert(seq);
            }
        }
    }

    /// A removal that `recorder` asks us to sign extends the update at `seq` whose chain hash
    /// is `hash`. Whether that is the ledger's last conforming update by what we hold, the
    /// relays read; and when our copy is not on the branch that leads there, it takes it.
    pub(crate) async fn settle_removal_anchor(
        &self,
        ledger_id: &str,
        seq: u64,
        hash: [u8; 32],
        took: Option<u64>,
        over: Option<&super::unsent::Unsent>,
    ) -> Result<(), String> {
        let v = self.view_with_relays(ledger_id, took, over).await?;
        if let Some(s) = v.standing.as_ref().filter(|s| !s.double.is_empty()) {
            self.note_double(ledger_id, &s.double);
        }
        let Some(path) = v.anchor(seq, &hash)? else {
            return Ok(());
        };
        if path.is_empty() {
            return Ok(());
        }
        let (handler, id) = (std::sync::Arc::clone(&self.handler), ledger_id.to_string());
        tokio::task::spawn_blocking(move || take_branch(&handler, &id, &path))
            .await
            .map_err(|e| e.to_string())??;
        Ok(())
    }

    /// Two versions were both built on: the proof of the updates that follow them convicts
    /// whoever cosigned both. Kept with our grounds, where a removal we record or sign reads
    /// it; said aloud.
    pub(crate) fn note_double(
        &self,
        ledger_id: &str,
        double: &[(SignedLedgerUpdate, Vec<SignedLedgerUpdate>)],
    ) {
        let Some(operator) = (self.handler.ledgers.lock().unwrap().get(ledger_id))
            .map(|a| a.read().unwrap().state.operator_key)
        else {
            return;
        };
        for proof in double_proofs(ledger_id, &operator, double) {
            let fault = proof.same_fault();
            let known = super::one_vault::removal_grounds(&self.data_dir, ledger_id)
                .is_some_and(|g| g.proofs.contains(&fault));
            if known {
                continue;
            }
            let convicted: Vec<String> = (proof.accused_keys().iter())
                .map(|k| hex::encode(&k.serialize()[..8]))
                .collect();
            tracing::warn!(
                "Ledger {}…: two versions were both built on; the Equivocation at seq {} \
                 convicts {:?}",
                &ledger_id[..16.min(ledger_id.len())],
                proof_order(&proof).saturating_sub(1),
                convicted
            );
            super::inbound::remember_broadcast(&FraudBroadcast {
                proof,
                embedding: None,
                causal_chain: Vec::new(),
            });
            let high = self.handler.ledgers.lock().unwrap().get(ledger_id).map_or(0, |a| {
                a.read().unwrap().next_sequence().saturating_sub(1)
            });
            self.note_removal_grounds(ledger_id, high, Some(fault), Some("equivocation"));
        }
    }
}
