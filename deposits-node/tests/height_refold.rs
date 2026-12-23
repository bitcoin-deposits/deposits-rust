//! A re-stage folds the same message at a later header height (DEP-03, decision 57 (f)).
//! For every update of the recorded ledgers of `RELAY` (directories of a file of events per
//! ledger, `:`-separated), fold its message on the state before it at its own height and at the
//! other heights a re-stage pair could carry, from the height of the update before it up (that
//! one, h+1, h+6, h+144, and either side of each edge the state holds: the quorum's
//! expiry and its tiers at +720/+4032/+8064, every pending lock's timeout, every pending
//! exit's expiry, the dormancy deadlines), and compare every field of the resulting states.
//! The update's own header fields and the stamps its height is recorded as are named below
//! (`BOOKKEEPING`); any other difference is printed.  The operator refills the commitments
//! of a re-stage at its height: whether that refill changes the message is printed too.

use base64::Engine;
use deposits_core::messages::LedgerOperation;
use deposits_core::tlv::{TlvDecode, TlvEncode};
use deposits_core::types::{LedgerState, SignedLedgerUpdate};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The header and the stamps a height is recorded as, not a balance, obligation or commitment.
const BOOKKEEPING: &[&str] = &[
    "sequence",
    "chain_tip_hash",
    "quorum_begin_block",
    "quorum_begin_hash",
    "deposit.opened_at_block",
    "deposit.last_fee_assessment",
];

fn kind(op: &LedgerOperation) -> String {
    let d = format!("{op:?}");
    d.split([' ', '(', '{']).next().unwrap().to_string()
}

/// Every field that differs between `a` and `b`, by name.
fn diff(a: &LedgerState, b: &LedgerState) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    macro_rules! f {
        ($($n:ident),*) => { $( if a.$n != b.$n { out.insert(stringify!($n).to_string()); } )* };
    }
    f!(
        ledger_id, genesis_block, operator_key, reserves_key, reserves_outpoint, reserves_amount,
        collateral_amount, quorum_state, quorum_members, next_quorum_members, quorum_expiry,
        max_op_expiry_blocks, quorum_begin_block, quorum_begin_sequence, quorum_begin_hash,
        active_ruleset_name, pending_transfers, open_invoice_locks, pending_withdrawals,
        credited_payments, total_deposit_balance, fees_accumulated, sequence, chain_tip_hash,
        joined_quorums, dispute_state, arm_round, parent_pubkey, quorum_at_fork,
        custody_fork_sequence, custody_acquired_sequence, dispute_fork_sequence, pending_exits,
        vault_current, reference_feerate, dormancy_blocks, dormancy_notice_blocks,
        dormancy_notice, migration, dormancy_accept, notice_id, confiscation_txid
    );
    let ids: BTreeSet<_> = a.deposits.keys().chain(b.deposits.keys()).collect();
    for id in ids {
        match (a.deposits.get(id), b.deposits.get(id)) {
            (Some(x), Some(y)) => {
                macro_rules! g {
                    ($($n:ident),*) => { $( if x.$n != y.$n { out.insert(format!("deposit.{}", stringify!($n))); } )* };
                }
                g!(
                    descriptor, balance, locked_balance, invoices, fees, last_fee_assessment,
                    transfer_fees, receive_requires_sig, fee_change_after_blocks,
                    fee_change_notice_blocks, fee_change_limit_bps, opened_at_block,
                    last_signed_activity, pending_fee_change, seen_nonces
                );
            }
            _ => {
                out.insert("deposits (an id on one side only)".into());
            }
        }
    }
    if out.is_empty() && a != b {
        out.insert("(a field this list misses)".into());
    }
    out
}

/// The other heights a re-stage pair with the update at `h` could carry: from the height of the
/// update before it (`prev`, no draft is dated lower) up.
fn probes(s: &LedgerState, h: u32, prev: u32) -> BTreeSet<u32> {
    let mut edges: Vec<u32> = vec![prev, h + 1, h + 6, h + 144];
    if let Some(e) = s.quorum_expiry {
        for t in [0, 720, 4032, 8064] {
            edges.push(e + t);
        }
    }
    edges.extend(s.pending_transfers.values().map(|t| t.timeout_height));
    edges.extend(s.open_invoice_locks.values().filter_map(|l| l.timeout_height));
    edges.extend(s.pending_exits.values().filter_map(|e| e.expires_at));
    if let Some((at, r)) = s.dormancy_notice {
        edges.extend([at, r]);
    }
    if let Some(a) = &s.dormancy_accept {
        edges.push(a.expires);
    }
    for d in s.deposits.values() {
        edges.push(d.last_signed_activity.saturating_add(s.dormancy_blocks));
        if let Some((_, at)) = &d.pending_fee_change {
            edges.push(*at);
        }
    }
    edges
        .into_iter()
        .flat_map(|e| [e.saturating_sub(1), e, e.saturating_add(1)])
        .filter(|p| *p > 0 && *p >= prev && *p != h)
        .collect()
}

/// The canonical chain of one ledger's events: from seq 0, each next update the one whose
/// previous hash is the tip's chain hash (the first such, when there are more).
fn chains(events: &[serde_json::Value]) -> Vec<Vec<SignedLedgerUpdate>> {
    let mut by: HashMap<[u8; 32], BTreeMap<u64, Vec<SignedLedgerUpdate>>> = HashMap::new();
    for e in events {
        let Some(c) = e.get("content").and_then(|c| c.as_str()) else { continue };
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(c) else { continue };
        let Ok(u) = SignedLedgerUpdate::tlv_decode(&raw) else { continue };
        let at = by.entry(u.ledger_id).or_default().entry(u.sequence_number).or_default();
        if !at.iter().any(|v| v.chain_hash() == u.chain_hash()) {
            at.push(u);
        }
    }
    let mut out = Vec::new();
    for (_, seqs) in by {
        let mut chain: Vec<SignedLedgerUpdate> = Vec::new();
        let Some(g) = seqs.get(&0).and_then(|v| v.first()) else { continue };
        chain.push(g.clone());
        loop {
            let tip = chain.last().unwrap();
            let next = seqs
                .get(&(tip.sequence_number + 1))
                .and_then(|v| v.iter().find(|u| u.previous_hash == tip.chain_hash()));
            match next {
                Some(n) => chain.push(n.clone()),
                None => break,
            }
        }
        out.push(chain);
    }
    out
}

#[test]
#[ignore = "reads the recorded relay events of RELAY"]
fn a_message_folded_later_differs_only_in_its_bookkeeping() {
    let dirs = std::env::var("RELAY").expect("RELAY=dir[:dir...]");
    let mut folds: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new(); // kind -> (updates, probes, refused)
    let mut found: BTreeMap<(String, String), (u64, String)> = BTreeMap::new();
    let mut remessaged: BTreeMap<String, (u64, String)> = BTreeMap::new();
    // kind -> (later heights asking another number of cosignatures, later heights it is not cosignable at)
    let mut tiers: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut ledgers = 0u64;
    for dir in dirs.split(':') {
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
            .collect();
        files.sort();
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap();
            let events: Vec<serde_json::Value> =
                text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
            for chain in chains(&events) {
                ledgers += 1;
                let Ok(mut state) = deposits_core::fraud::genesis_state(&chain[0]) else { continue };
                let mut prev = 0u32;
                for u in &chain {
                    let before = state.clone();
                    let prev_h = std::mem::replace(&mut prev, u.block_height);
                    let op = match state.apply_update_in_place(u) {
                        Ok(op) => op,
                        Err(e) => {
                            println!("STOP {} seq {}: {e}", hex::encode(&u.ledger_id[..8]), u.sequence_number);
                            break;
                        }
                    };
                    let k = kind(&op);
                    let entry = folds.entry(k.clone()).or_default();
                    entry.0 += 1;
                    let at = |p: u32| {
                        let mut v = u.clone();
                        v.block_height = p;
                        v.block_hash = [p as u8; 32];
                        v
                    };
                    let here = {
                        let mut s = before.clone();
                        s.apply_update_in_place(&at(u.block_height)).ok().map(|_| s)
                    };
                    let Some(here) = here else { continue };
                    let ask = |q: u32| {
                        let r = deposits_core::cosign_threshold::cosign_requirement(&before, &op, q);
                        (r.allowed, r.required_sigs)
                    };
                    for p in probes(&before, u.block_height, prev_h) {
                        entry.1 += 1;
                        let (was, now) = (ask(u.block_height), ask(p));
                        if was != now {
                            println!("TIERAT {k} {} seq {} {} -> {}: {:?} -> {:?} state {:?} members {}", hex::encode(&u.ledger_id[..8]), u.sequence_number, u.block_height, p, was, now, before.dispute_state, before.quorum_members.len());
                            let t = tiers.entry(k.clone()).or_default();
                            if was.0 && !now.0 {
                                t.1 += 1;
                            } else {
                                t.0 += 1;
                            }
                        }
                        let mut s = before.clone();
                        let where_ = format!(
                            "{} seq {} h {} -> {}",
                            hex::encode(&u.ledger_id[..8]),
                            u.sequence_number,
                            u.block_height,
                            p
                        );
                        if let Err(e) = s.apply_update_in_place(&at(p)) {
                            entry.2 += 1;
                            println!("REFUSED {k} {where_}: {e}");
                            continue;
                        }
                        for d in diff(&here, &s) {
                            if !BOOKKEEPING.contains(&d.as_str()) {
                                let e = found.entry((k.clone(), d)).or_insert((0, where_.clone()));
                                e.0 += 1;
                            }
                        }
                        let refill = |q: u32| {
                            deposits_core::types::with_apply_ctx(
                                deposits_core::types::ApplyCtx {
                                    height: q,
                                    seq: u.sequence_number,
                                    hash: at(q).chain_hash(),
                                },
                                || before.fill_balance_commitments_at(op.clone(), q),
                            )
                            .tlv_encode()
                        };
                        // the operator's own refill at the draft's height is the message it drafted
                        if refill(p) != refill(u.block_height) {
                            let e = remessaged.entry(k.clone()).or_insert((0, where_.clone()));
                            e.0 += 1;
                        }
                    }
                }
            }
        }
    }
    println!("{ledgers} ledgers");
    for (k, (n, p, r)) in &folds {
        println!("FOLD {k}: {n} updates, {p} later heights, {r} refused there");
    }
    for ((k, d), (n, w)) in &found {
        println!("DIFF {k} {d}: {n} (first {w})");
    }
    for (k, (n, w)) in &remessaged {
        println!("REMESSAGE {k}: {n} (first {w})");
    }
    for (k, (n, m)) in &tiers {
        println!("TIER {k}: {n} later heights ask another number of cosignatures, {m} not cosignable");
    }
    println!("{} differences beyond the bookkeeping", found.len());
}
