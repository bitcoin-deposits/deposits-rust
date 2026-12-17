//! Which of the updates published under a ledger's tag are the ledger: the chain from the
//! `LedgerOpen` its id derives from, each update judged as a replica judges it on arrival
//! ([`crate::acceptance`]). A node rebuilds a replica with this and a wallet reads a ledger with
//! it ([`verified_ledger`]); what it leaves out is, to both, absent.

/// The `LedgerOpen` fields of the genesis of `ledger_id` among `updates`. Anyone can sign a
/// `LedgerOpen` of its own and publish it under this ledger's tag: the one that opens this ledger
/// is the one the id is derived from.
///
/// `None` also says that a fetch does not reach genesis, and a view must not be dropped to rebuild
/// from it: on a ledger deeper than the fetch's page cap (240k of a 337k-update ledger, signet
/// 2026-11-18) the custody-transfer branch dropped the local view, the rebuild failed, and every
/// later gap-fill pass refetched the whole window from `local_tip_seq=0`.
pub fn ledger_open_of(
    updates: &[crate::SignedLedgerUpdate],
    ledger_id: &str,
) -> Option<(bitcoin::secp256k1::PublicKey, String, u32)> {
    use crate::messages::LedgerOperation;
    use crate::types::LedgerState;
    use crate::TlvDecode;
    updates.iter().filter(|u| u.sequence_number == 0).find_map(
        |u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::LedgerOpen {
                operator_id,
                reserves_id,
                genesis_block,
                ..
            }) if hex::encode(LedgerState::compute_ledger_id(
                &operator_id,
                &reserves_id,
                genesis_block,
            )) == ledger_id =>
            {
                Some((operator_id, reserves_id, genesis_block))
            }
            _ => None,
        },
    )
}

/// Whether `child` may follow `parent` on a chain (operator continuity, DEP-02/DEP-06): signed
/// by the parent's operator, or a `DisputeEnter` (the ONE exception: a dispute fork's first
/// update, signed by the disputant; after it the fork's own operator continues), or by the
/// custodian a `DisputeAcquire` parent names (in practice the fork's own author, so the
/// first rule already holds). With no parent (`genesis_operator`) the child is the genesis and
/// must be signed by the LedgerOpen's operator when one is given.
///
/// Without this a child was linked on `previous_hash` alone, so a deeper branch validly
/// self-signed by a STRANGER key chained off an honest update was walked, failed validation and
/// cost one exclusion; 17 such branches exhausted the 16 a walk then allowed, and the reimport
/// failed every cycle (red team, check-invalid-branch.sh).
///
/// A stranger branch that starts with its OWN `DisputeEnter` is still linked here; its state
/// refuses the author (`crate::acceptance`), at the cost of one exclusion.
fn continues_chain(
    parent: Option<&crate::SignedLedgerUpdate>,
    child: &crate::SignedLedgerUpdate,
    genesis_operator: Option<&bitcoin::secp256k1::PublicKey>,
) -> bool {
    use crate::messages::LedgerOperation;
    use crate::TlvDecode;
    let Some(parent) = parent else {
        return genesis_operator.is_none_or(|op| child.operator_id == *op);
    };
    if child.operator_id == parent.operator_id {
        return true;
    }
    if matches!(
        LedgerOperation::tlv_decode(&child.message),
        Ok(LedgerOperation::DisputeEnter { .. })
    ) {
        return true;
    }
    matches!(
        LedgerOperation::tlv_decode(&parent.message),
        Ok(LedgerOperation::DisputeAcquire { new_custodian, .. }) if new_custodian == child.operator_id
    )
}

/// The chain from genesis a full reimport adopts, over `updates` less the ones whose chain hash
/// is in `banned`: at each fork the branch carrying a `DisputeAcquire` anywhere on it, else the
/// deeper branch. A child is a candidate only if it [`continues_chain`] from its parent; the
/// genesis must be signed by `genesis_operator` (the LedgerOpen's operator) when given.
pub fn best_chain_from_genesis(
    updates: &[crate::SignedLedgerUpdate],
    banned: &std::collections::HashSet<[u8; 32]>,
    genesis_operator: Option<&bitcoin::secp256k1::PublicKey>,
) -> Vec<crate::SignedLedgerUpdate> {
    use crate::messages::LedgerOperation;
    use crate::TlvDecode;
    type U = crate::SignedLedgerUpdate;
    let updates: Vec<&U> = updates
        .iter()
        .filter(|u| !banned.contains(&u.chain_hash()))
        .collect();
    let by_prev: std::collections::HashMap<[u8; 32], Vec<&U>> = {
        let mut map = std::collections::HashMap::new();
        for u in updates.iter().copied() {
            map.entry(u.previous_hash).or_insert_with(Vec::new).push(u);
        }
        map
    };
    // The children of `parent` (the genesis candidates when None) that continue its chain.
    let children_of = |parent: Option<&U>| -> Vec<&U> {
        let key = parent.map_or([0u8; 32], |p| p.chain_hash());
        by_prev
            .get(&key)
            .map(|cs| {
                cs.iter()
                    .copied()
                    .filter(|c| continues_chain(parent, c, genesis_operator))
                    .collect()
            })
            .unwrap_or_default()
    };
    let is_acquire = |u: &U| {
        LedgerOperation::tlv_decode(&u.message)
            .map(|op| matches!(op, LedgerOperation::DisputeAcquire { .. }))
            .unwrap_or(false)
    };

    // What the branch from `child` holds: whether a `DisputeAcquire` lies anywhere on it, and how
    // far it goes, by every continuing update on it. The acquire sits several updates past the
    // fork point. Followed by the first child alone, one `DisputeEnter` that anyone can publish on
    // the winner's chain below its acquire hid that acquire, and a reader with no replica went on
    // with the deposed operator's branch.
    let mut known: std::collections::HashMap<*const U, (bool, usize)> =
        std::collections::HashMap::new();
    let mut reach = |child: &U| -> (bool, usize) {
        let mut todo = vec![(child as *const U, child, false)];
        while let Some((key, u, below_known)) = todo.pop() {
            if known.contains_key(&key) {
                continue;
            }
            let next = children_of(Some(u));
            if below_known {
                let below = next
                    .iter()
                    .filter_map(|c| known.get(&(*c as *const U)).copied())
                    .fold((false, 0), |a, b| (a.0 || b.0, a.1.max(b.1)));
                known.insert(key, (is_acquire(u) || below.0, below.1 + 1));
            } else {
                todo.push((key, u, true));
                todo.extend(next.into_iter().map(|c| (c as *const U, c, false)));
            }
        }
        known[&(child as *const U)]
    };

    // Walk links parent→child on the parent's `chain_hash()`
    // (= SHA256(content_hash || operator_signature)) — the value
    // held in each `previous_hash` and keyed in `by_prev`. Stepping
    // via `content_hash` (an older copy of this walk in
    // `auto_import_joined_ledgers`) stopped at seq 0 under the unified
    // dispute-recovery chaining convention.
    let mut chain: Vec<&U> = Vec::new();
    loop {
        let children = children_of(chain.last().copied());
        let next = match children.len() {
            0 => break,
            1 => children[0],
            _ => {
                let mut best: Option<(&U, (bool, usize))> = None;
                for &child in &children {
                    let reach = reach(child);
                    if best.is_none_or(|(_, b)| reach > b) {
                        best = Some((child, reach));
                    }
                }
                match best {
                    Some((c, _)) => c,
                    None => break,
                }
            }
        };
        chain.push(next);
    }
    chain.into_iter().cloned().collect()
}

/// By chain hash, the updates of `updates` that share it with another that is not the same
/// update: copies that differ only in the parity bytes of their keys, which no hash covers
/// (`crate::acceptance::parity_copy_among`). Empty unless someone made such a copy.
pub fn parity_copies(
    updates: &[crate::SignedLedgerUpdate],
) -> std::collections::HashMap<[u8; 32], Vec<crate::SignedLedgerUpdate>> {
    let mut by_hash: std::collections::HashMap<[u8; 32], Vec<&crate::SignedLedgerUpdate>> =
        std::collections::HashMap::new();
    for u in updates {
        let group = by_hash.entry(u.chain_hash()).or_default();
        if !group.contains(&u) {
            group.push(u);
        }
    }
    by_hash
        .into_iter()
        .filter(|(_, group)| group.len() > 1)
        .map(|(hash, group)| (hash, group.into_iter().cloned().collect()))
        .collect()
}

/// The best chain from genesis that VALIDATES, over `updates` less the ones whose chain hash is in
/// `banned`: at each fork the branch that carries a `DisputeAcquire`, else the longer, of those
/// [`valid_steps`] can take.
pub fn valid_chain_from_genesis(
    updates: &[crate::SignedLedgerUpdate],
    banned: std::collections::HashSet<[u8; 32]>,
    operator_id: bitcoin::secp256k1::PublicKey,
    reserves_id: &str,
    genesis_block: u32,
) -> Vec<crate::SignedLedgerUpdate> {
    valid_steps(updates, &banned, operator_id, reserves_id, genesis_block, false).chain
}

/// What [`valid_steps`] found.
struct Walked {
    chain: Vec<crate::SignedLedgerUpdate>,
    end: Option<Box<crate::ledger::Ledger>>,
}

/// Every branch is folded from genesis, each update judged once on the state below it: by whoever
/// may write it there, cosigned at its tier ([`crate::acceptance`]), taken by its dispute state, and
/// applying; with `rules`, breaking none. One refused is absent, with what stands on it, so it
/// neither counts towards a branch's length nor lends it an acquire, and any number of them cost
/// one look each. The state at the chain's end comes with it, unless an update that did not apply
/// was tried on it. (Until 2026-12 the walk chose first and validated after, and gave up past 64
/// refusals with what came before the next one: 65 forged custody changes, by anybody at a fork
/// point or by the deposed operator on its own branch, left a reader with the deposed operator.)
fn valid_steps(
    updates: &[crate::SignedLedgerUpdate],
    banned: &std::collections::HashSet<[u8; 32]>,
    operator_id: bitcoin::secp256k1::PublicKey,
    reserves_id: &str,
    genesis_block: u32,
    rules: bool,
) -> Walked {
    use crate::ledger::{Ledger, LedgerRole};
    use crate::messages::LedgerOperation;
    use crate::TlvDecode;
    type U = crate::SignedLedgerUpdate;
    struct Step<'a> {
        /// `None`: below the genesis.
        u: Option<&'a U>,
        below: usize,
        /// The state after `u`, until the last branch on it takes it over.
        ledger: Option<Box<Ledger>>,
        todo: std::vec::IntoIter<(usize, &'a U)>,
        acquires: bool,
        /// The best branch on `u`: whether it carries an acquire and its length; its first step
        /// and its last.
        best: Option<((bool, usize), usize, usize)>,
        /// Its place among the updates given that stand beside it: the first wins a tie.
        place: usize,
    }
    let mut by_prev: std::collections::HashMap<[u8; 32], Vec<(&U, [u8; 32])>> =
        std::collections::HashMap::new();
    for u in updates {
        let hash = u.chain_hash();
        if !banned.contains(&hash) {
            by_prev.entry(u.previous_hash).or_default().push((u, hash));
        }
    }
    let id = hex::encode(crate::types::LedgerState::compute_ledger_id(
        &operator_id,
        reserves_id,
        genesis_block,
    ));
    // How many updates stand on each, refused or not.  The branch with the most goes last and takes
    // the state over, so of n updates at most log2(n) states are kept at a time: a member can
    // enter a dispute at every update of a long ledger, and each would have kept one.
    let on = standing_on(updates, &by_prev);
    // What may come next, of each chain hash one: the copies of an update that differ in parity
    // bytes share theirs, and the one the state takes is the update (`parity_copies`).
    let next = |ledger: &Ledger, u: Option<&U>, hash: &[u8; 32]| -> std::vec::IntoIter<(usize, &U)> {
        let mut took: Vec<(usize, &U)> = Vec::new();
        let mut seen: std::collections::HashSet<[u8; 32]> = Default::default();
        for (place, (c, h)) in by_prev.get(hash).into_iter().flatten().enumerate() {
            let may = || match u {
                None => {
                    c.operator_id == operator_id
                        && ledger_open_of(std::slice::from_ref(*c), &id).is_some()
                }
                Some(u) => {
                    c.sequence_number == u.sequence_number + 1
                        && crate::acceptance::may_follow(&ledger.state, Some(u.operator_id), c)
                            .is_ok()
                        && LedgerOperation::tlv_decode(&c.message)
                            .is_ok_and(|op| ledger.dispute_state_allows(&op))
                }
            };
            if !seen.contains(h) && may() {
                seen.insert(*h);
                took.push((place, *c));
            }
        }
        if took.len() > 1 {
            took.sort_by_key(|(_, c)| on.get(&c.chain_hash()).copied().unwrap_or(0));
        }
        took.into_iter()
    };
    let genesis = Box::new(Ledger::new(
        operator_id,
        reserves_id.to_string(),
        LedgerRole::Partner,
        Vec::new(),
        genesis_block,
    ));
    let mut steps = vec![Step {
        u: None,
        below: 0,
        todo: next(&genesis, None, &[0; 32]),
        ledger: Some(genesis),
        acquires: false,
        best: None,
        place: 0,
    }];
    let mut at = 0;
    loop {
        let step = &mut steps[at];
        if let Some((place, u)) = step.todo.next() {
            let ledger = if step.todo.len() == 0 {
                step.ledger.take()
            } else {
                step.ledger.clone()
            };
            let Some(mut ledger) = ledger else { continue };
            let op = match take_step(&mut ledger, u, rules) {
                Ok(op) => op,
                Err(why) => {
                    tracing::info!(
                        "ledger {}...: seq {} ({}) is refused, with what stands on it: {why}",
                        &id[..16],
                        u.sequence_number,
                        &hex::encode(u.chain_hash())[..12],
                    );
                    continue;
                }
            };
            steps.push(Step {
                u: Some(u),
                below: at,
                todo: next(&ledger, Some(u), &u.chain_hash()),
                ledger: Some(ledger),
                acquires: matches!(op, LedgerOperation::DisputeAcquire { .. }),
                best: None,
                place,
            });
            at = steps.len() - 1;
            continue;
        }
        if at == 0 {
            break;
        }
        let ((acquires, length), _, end) = step.best.unwrap_or(((false, 0), at, at));
        let reach = (acquires || step.acquires, length + 1);
        let (child, below, place) = (at, step.below, step.place);
        // the state at the end of the branch that loses is not kept
        match steps[below].best {
            Some((r, rival, _)) if reach < r || reach == r && steps[rival].place < place => {
                steps[end].ledger = None
            }
            lost => {
                if let Some((_, _, end)) = lost {
                    steps[end].ledger = None;
                }
                steps[below].best = Some((reach, child, end));
            }
        }
        at = below;
    }
    let mut chain = Vec::new();
    let mut at = 0;
    while let Some((_, next, _)) = steps[at].best {
        chain.extend(steps[next].u.cloned());
        at = next;
    }
    let end = steps[at].ledger.take();
    Walked { chain, end }
}

/// How many of `updates` stand on each chain hash, itself included.
fn standing_on(
    updates: &[crate::SignedLedgerUpdate],
    by_prev: &std::collections::HashMap<[u8; 32], Vec<(&crate::SignedLedgerUpdate, [u8; 32])>>,
) -> std::collections::HashMap<[u8; 32], usize> {
    let mut on: std::collections::HashMap<[u8; 32], usize> = Default::default();
    // only a ledger that forks has anything to weigh
    if by_prev.values().all(|next| next.len() < 2) {
        return on;
    }
    // the last written first: an update's hash covers the one below it, and its sequence is one more
    let mut order: Vec<(u64, [u8; 32], [u8; 32])> = updates
        .iter()
        .map(|u| (u.sequence_number, u.chain_hash(), u.previous_hash))
        .collect();
    order.sort_unstable();
    order.dedup();
    for (_, hash, below) in order.into_iter().rev() {
        let n = on.get(&hash).copied().unwrap_or(0) + 1;
        on.insert(hash, n);
        *on.entry(below).or_default() += n;
    }
    on
}

/// Fold `u` onto `ledger` (its history is not kept); an error leaves it spoiled.
fn take_step(
    ledger: &mut crate::ledger::Ledger,
    u: &crate::SignedLedgerUpdate,
    rules: bool,
) -> Result<crate::messages::LedgerOperation, String> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    use deposits_protocol::types::{with_apply_ctx, ApplyCtx};
    let op = LedgerOperation::tlv_decode(&u.message).map_err(|e| format!("does not decode: {e:?}"))?;
    let ctx = ApplyCtx {
        height: u.block_height,
        seq: u.sequence_number,
        hash: u.chain_hash(),
    };
    if rules {
        let authorizer = crate::dep16::Dep16Authorizer::new();
        let (next, violations) = with_apply_ctx(ctx, || {
            ledger
                .state
                .apply_with_verifier(&op, &authorizer, u.block_height)
        })
        .map_err(|e| e.to_string())?;
        if let Some(v) = violations
            .iter()
            .find(|v| deposits_protocol::fraud::proves_non_conformance(v))
        {
            return Err(format!("it breaks a rule ({v})"));
        }
        ledger.state = next;
    } else {
        with_apply_ctx(ctx, || ledger.apply_state_changes(&op)).map_err(|e| e.to_string())?;
    }
    ledger.state.sequence = u.sequence_number;
    ledger.state.chain_tip_hash = u.chain_hash();
    if matches!(op, LedgerOperation::QuorumBegin { .. }) {
        ledger
            .state
            .note_quorum_begin(u.block_height, u.sequence_number, u.content_hash);
    }
    Ok(op)
}

/// The update to exclude from a reimport's chain, given how its validation went: the one at the
/// sequence that its state refused, or that its author or cosigners could not write. `None` when it validated or failed otherwise.
pub fn invalid_update_to_exclude(
    chain: &[crate::SignedLedgerUpdate],
    outcome: Option<crate::validation::ValidationError>,
) -> Option<&crate::SignedLedgerUpdate> {
    match outcome? {
        crate::validation::ValidationError::StateTransitionFailed { sequence, .. }
        | crate::validation::ValidationError::SignatureInvalid { sequence, .. } => {
            chain.iter().find(|u| u.sequence_number == sequence)
        }
        _ => None,
    }
}

/// The ledger `ledger_id` as `updates` (whatever a relay returned under its tag) prove it: the
/// state and history of the best valid chain from the `LedgerOpen` the id derives from. Every
/// update on it is authentic, written by whoever could write it, cosigned at its tier's
/// threshold, and applies. `Err` says what is missing; nothing in `updates` is then proven to be
/// the ledger's, though an update may still be shown to be signed by the key it names.
pub fn verified_ledger(
    updates: &[crate::SignedLedgerUpdate],
    ledger_id: &str,
) -> Result<crate::ledger::Ledger, String> {
    let authentic: Vec<crate::SignedLedgerUpdate> = updates
        .iter()
        .filter(|u| u.verify_authentic().is_ok())
        .cloned()
        .collect();
    ledger_of_authentic(&authentic, ledger_id)
}

/// [`verified_ledger`] for a caller that has already checked each of `authentic`
/// ([`crate::SignedLedgerUpdate::verify_authentic`]) and keeps them where no one else writes.
///
/// A reader acts on what it reads (it reveals a preimage against a lock), so its chain also
/// holds no update that breaks a rule: one that does, though its operator signed it and its
/// quorum cosigned it, is evidence against them (DEP-06), and it and what follows it are absent.
pub fn ledger_of_authentic(
    authentic: &[crate::SignedLedgerUpdate],
    ledger_id: &str,
) -> Result<crate::ledger::Ledger, String> {
    walked(authentic, ledger_id)
}

/// What a wallet's explorer knows of a transaction: it and whether it is in a block. `Ok(None)`: it
/// has no such transaction. `Err`: it did not answer.
pub type Explorer<'a> = dyn Fn(&bitcoin::Txid) -> Result<Option<(bitcoin::Transaction, bool)>, String> + 'a;

/// The most acquires of one ledger an explorer is asked about in one reading.
const MAX_ACQUIRES_ASKED: usize = 16;

/// PROPOSED (decision 22): [`ledger_of_authentic`] for a reader that is no node. Whose a ledger is
/// after a `DisputeAcquire` is for the bitcoin chain to say, so without an `explorer`, or while it
/// does not answer, a ledger whose standing chain has one is unverified. Only an acquire its signer
/// could write stands there (a member of the quorum it disputes, armed): a stranger's blocks nobody.
///
/// With one, each acquire is judged as a node judges it ([`judge_own_acquire`]). One that cannot bind
/// is dropped and the ledger read again without it. What the explorer says is believed only as far as
/// it must be: a transaction has to hash to the id asked for, and where a verdict against an acquire
/// rests on what that id does not cover (whether it is in a block, its witness), the ledger is
/// unverified unless another acquire binds for the same vault, since only one can. So an explorer that
/// lies can keep the wallet from using a ledger and cannot send it back to a deposed operator; with
/// a member of the disputed quorum it can pass that member off as the custodian.
///
/// [`judge_own_acquire`]: crate::acquire_binding::judge_own_acquire
pub fn custody_checked_ledger(
    authentic: &[crate::SignedLedgerUpdate],
    ledger_id: &str,
    explorer: Option<&Explorer>,
) -> Result<crate::ledger::Ledger, String> {
    use crate::acquire_binding::{self as judge, AcquireVerdict, NamedClaim};
    use crate::messages::LedgerOperation;
    use crate::vault_spend::{op_is, quorum_begin_rungs, DISPUTE_ACQUIRE, QUORUM_BEGIN};
    use crate::TlvDecode;
    use bitcoin::{hashes::Hash, OutPoint, Txid};

    let mut left = authentic.to_vec();
    // vaults an acquire was dropped for without proof that it cannot bind
    let mut doubted: Vec<(Vec<OutPoint>, String)> = Vec::new();
    let mut asked = 0;
    loop {
        let ledger = walked(&left, ledger_id)?;
        let mut bound: Vec<Vec<OutPoint>> = Vec::new();
        let mut drop = None;
        for (i, u) in ledger.history.iter().enumerate() {
            if !op_is(&u.message, DISPUTE_ACQUIRE) {
                continue;
            }
            let at = u.sequence_number;
            let Some(explorer) = explorer else {
                return Err(format!(
                    "its custody changed at seq {at}, and only the bitcoin chain says whether that holds: set an explorer"
                ));
            };
            let Ok(LedgerOperation::DisputeAcquire { claim_txid, new_custodian, .. }) =
                LedgerOperation::tlv_decode(&u.message)
            else {
                return Err(format!("seq {at} does not decode"));
            };
            let before = &ledger.history[..i];
            let vault: Vec<OutPoint> = before
                .iter()
                .rev()
                .filter(|q| q.operator_id != u.operator_id && op_is(&q.message, QUORUM_BEGIN))
                .find_map(|q| LedgerOperation::tlv_decode(&q.message).ok())
                .map(|op| {
                    let vout = match &op {
                        LedgerOperation::QuorumBegin { new_outpoint_vout, .. } => *new_outpoint_vout,
                        _ => 0,
                    };
                    let rungs = quorum_begin_rungs(&op);
                    rungs.into_iter().map(|t| OutPoint::new(Txid::from_byte_array(t), vout)).collect()
                })
                .unwrap_or_default();
            asked += 1;
            if asked > MAX_ACQUIRES_ASKED {
                return Err(format!("more than {MAX_ACQUIRES_ASKED} updates claim its custody"));
            }
            let claim = NamedClaim {
                txid: claim_txid,
                author: u.operator_id,
                custodian: new_custodian,
            };
            let silent = std::cell::RefCell::new(None);
            let look = |t: &Txid| match explorer(t) {
                Ok(Some((tx, confirmed))) if tx.compute_txid() == *t => Some((tx, confirmed)),
                Ok(Some(_)) => {
                    *silent.borrow_mut() = Some("the explorer gave another transaction than asked for".to_string());
                    None
                }
                Ok(None) => None,
                Err(e) => {
                    *silent.borrow_mut() = Some(format!("the explorer did not answer: {e}"));
                    None
                }
            };
            let (verdict, round) = judge::judge_own_acquire(look, &vault, &claim);
            // The same with everything taken to be in a block: what the transactions' ids alone say.
            let in_blocks = |t: &Txid| look(t).map(|(tx, _)| (tx, true));
            let txid = Txid::from_byte_array(claim_txid);
            let (by_ids, _) = judge::judge_acquire_round(in_blocks, &vault, &txid);
            if let Some(why) = silent.take() {
                return Err(format!("its custody changed at seq {at}; {why}"));
            }
            let below: Vec<&crate::SignedLedgerUpdate> = before.iter().collect();
            if verdict == AcquireVerdict::Binds && round >= judge::min_round_for(&below, u) {
                bound.push(vault);
                continue;
            }
            let proven = verdict == AcquireVerdict::Binds
                || matches!(by_ids, AcquireVerdict::NotThisLottery | AcquireVerdict::NotAClaim);
            if !proven {
                doubted.push((vault, format!("the acquire at seq {at} is {} by the explorer", verdict.reason())));
            }
            drop = Some(u.clone());
            break;
        }
        let Some(u) = drop else {
            if let Some((_, why)) = doubted.iter().find(|(v, _)| !bound.contains(v)) {
                return Err(why.clone());
            }
            return Ok(ledger);
        };
        left.retain(|x| *x != u);
    }
}

fn walked(
    authentic: &[crate::SignedLedgerUpdate],
    ledger_id: &str,
) -> Result<crate::ledger::Ledger, String> {
    let mut id = [0u8; 32];
    hex::decode_to_slice(ledger_id, &mut id).map_err(|_| "not a ledger id".to_string())?;
    let of_it: Vec<crate::SignedLedgerUpdate> = authentic
        .iter()
        .filter(|u| u.ledger_id == id)
        .cloned()
        .collect();
    let (operator, reserves, genesis_block) =
        ledger_open_of(&of_it, ledger_id).ok_or_else(|| {
            format!(
                "no LedgerOpen that derives this ledger's id among the {} authentic updates read",
                of_it.len()
            )
        })?;
    let none = Default::default();
    let walked = valid_steps(&of_it, &none, operator, &reserves, genesis_block, true);
    let ledger = match walked.end {
        Some(mut ledger) => {
            ledger.history = walked.chain;
            *ledger
        }
        None => conforming_until(operator, &reserves, genesis_block, &walked.chain)?.0,
    };
    Ok(ledger)
}

/// The first update of `history` (a chain from its `LedgerOpen`) that breaks a rule, as
/// `(sequence, the rule)`; `None` when none does, `Err` when the history does not replay.
pub fn first_rule_break(
    history: &[crate::SignedLedgerUpdate],
) -> Result<Option<(u64, String)>, String> {
    let Some((operator, reserves, genesis_block)) = history
        .first()
        .and_then(|u| ledger_open_of(std::slice::from_ref(u), &hex::encode(u.ledger_id)))
    else {
        return Err("does not start with the LedgerOpen that derives its id".into());
    };
    let (_, broke) = conforming_until(operator, &reserves, genesis_block, history)?;
    Ok(broke.map(|(_, seq, rule)| (seq, rule)))
}

type Broke = ([u8; 32], u64, String);

/// `chain` replayed, each update applied and judged against the rules (as a cosigner judges it
/// before it signs): the ledger up to the first that breaks one, and that one.
fn conforming_until(
    operator: bitcoin::secp256k1::PublicKey,
    reserves: &str,
    genesis_block: u32,
    chain: &[crate::SignedLedgerUpdate],
) -> Result<(crate::ledger::Ledger, Option<Broke>), String> {
    use crate::ledger::{Ledger, LedgerRole};
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    let authorizer = crate::dep16::Dep16Authorizer::new();
    let mut ledger = Ledger::new(
        operator,
        reserves.to_string(),
        LedgerRole::Partner,
        Vec::new(),
        genesis_block,
    );
    for update in chain {
        let seq = update.sequence_number;
        let op = LedgerOperation::tlv_decode(&update.message)
            .map_err(|e| format!("seq {seq}: does not decode: {e:?}"))?;
        let ctx = deposits_protocol::types::ApplyCtx {
            height: update.block_height,
            seq,
            hash: update.chain_hash(),
        };
        let (next, violations) = deposits_protocol::types::with_apply_ctx(ctx, || {
            ledger
                .state
                .apply_with_verifier(&op, &authorizer, update.block_height)
        })
        .map_err(|e| format!("seq {seq}: the chain does not replay: {e}"))?;
        if let Some(v) = violations
            .iter()
            .find(|v| deposits_protocol::fraud::proves_non_conformance(v))
        {
            tracing::warn!(
                "ledger {}...: seq {seq} breaks a rule ({v}); it and what follows are not read",
                &hex::encode(update.ledger_id)[..16]
            );
            return Ok((ledger, Some((update.chain_hash(), seq, v.to_string()))));
        }
        ledger.state = next;
        ledger.state.sequence = seq;
        ledger.state.chain_tip_hash = update.chain_hash();
        if matches!(op, LedgerOperation::QuorumBegin { .. }) {
            ledger
                .state
                .note_quorum_begin(update.block_height, seq, update.content_hash);
        }
        ledger.history.push(update.clone());
    }
    Ok((ledger, None))
}
