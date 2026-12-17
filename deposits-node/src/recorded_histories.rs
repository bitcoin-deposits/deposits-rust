//! Judge recorded ledger logs as a replica judges an update when it arrives. Read-only, and only
//! when asked:
//! `RECORDED=dir:dir cargo test --release -p deposits-node --lib recorded_histories -- --ignored --nocapture`

use super::*;
use deposits_core::acceptance::may_follow;
use deposits_core::types::LedgerState;
use std::collections::BTreeMap;

#[derive(Default)]
struct Seen {
    files: usize,
    rows: usize,
    folded: usize,
    cosigned: usize,
    no_genesis: usize,
    /// Why, to how often and the first few places.
    refused: BTreeMap<String, (usize, Vec<String>)>,
}

impl Seen {
    fn refuse(&mut self, why: String, at: String) {
        let e = self.refused.entry(why).or_default();
        e.0 += 1;
        if e.1.len() < 6 {
            e.1.push(at);
        }
    }
    fn add(&mut self, o: Seen) {
        self.files += o.files;
        self.rows += o.rows;
        self.folded += o.folded;
        self.cosigned += o.cosigned;
        self.no_genesis += o.no_genesis;
        for (k, (n, at)) in o.refused {
            let e = self.refused.entry(k).or_default();
            e.0 += n;
            e.1.extend(at);
            e.1.truncate(6);
        }
    }
}

fn judge(path: &std::path::Path) -> Seen {
    let id = path.file_stem().unwrap().to_string_lossy().into_owned();
    let mut seen = Seen {
        files: 1,
        ..Default::default()
    };
    let Some(l) = DepositsHandler::load_ledger_log(&id, path, false) else {
        seen.refuse("not loaded".into(), id);
        return seen;
    };
    let place = |u: &SignedLedgerUpdate| {
        let name = deposits_core::messages::LedgerOperation::tlv_decode(&u.message)
            .map_or("?".into(), |o| format!("op {}", o.discriminant()));
        format!(
            "{} seq {} {name}",
            &id[..id.len().min(90)],
            u.sequence_number
        )
    };
    use deposits_core::tlv::TlvDecode;
    seen.rows = l.history.len();
    let mut state = match l.history.first() {
        Some(u) if u.sequence_number == 0 => {
            match deposits_core::messages::LedgerOperation::tlv_decode(&u.message) {
                Ok(deposits_core::messages::LedgerOperation::LedgerOpen {
                    operator_id,
                    reserves_id,
                    genesis_block,
                    ..
                }) => Some(LedgerState::new(operator_id, reserves_id, genesis_block)),
                _ => None,
            }
        }
        _ => None,
    };
    seen.no_genesis = usize::from(state.is_none());
    // signatures need no state, so a deep log's are checked side by side
    let signed: Vec<Result<(), String>> = std::thread::scope(|s| {
        let parts: Vec<_> = l
            .history
            .chunks(l.history.len().div_ceil(12).max(1))
            .map(|c| s.spawn(move || c.iter().map(|u| u.verify_authentic()).collect::<Vec<_>>()))
            .collect();
        parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
    });
    let mut after = None;
    for (u, signed) in l.history.iter().zip(signed) {
        seen.cosigned += usize::from(!u.cosignatures.is_empty());
        let verdict = match &state {
            Some(s) => signed.and_then(|()| may_follow(s, after, u)),
            None => signed,
        };
        if let Err(e) = verdict {
            println!(
                "REFUSED {} height {} expiry {:?} {e}",
                place(u),
                u.block_height,
                state.as_ref().and_then(|s| s.quorum_expiry)
            );
            // without the numbers and keys, so alike ones are counted together
            let why = e.split_once(": ").map_or(e.as_str(), |x| x.1);
            let why: String = why
                .chars()
                .filter(|c| !c.is_ascii_digit())
                .take(60)
                .collect();
            seen.refuse(why, place(u));
        }
        after = Some(u.operator_id);
        if let Some(s) = state.as_mut() {
            if let Err(e) = s.apply_update_in_place(u) {
                seen.refuse(
                    format!("does not apply: {e}").chars().take(60).collect(),
                    place(u),
                );
                state = None;
            } else {
                seen.folded += 1;
            }
        }
    }
    seen
}

#[test]
#[ignore = "reads the ledger directories named by RECORDED"]
fn recorded_histories() {
    for dir in std::env::var("RECORDED").unwrap().split(':') {
        let mut paths: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|f| f.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
            .collect();
        paths.sort_by_key(|p| std::cmp::Reverse(p.metadata().map_or(0, |m| m.len())));
        let queue = std::sync::Mutex::new(paths.into_iter());
        let total = std::sync::Mutex::new(Seen::default());
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| loop {
                    let Some(p) = queue.lock().unwrap().next() else {
                        return;
                    };
                    let seen = judge(&p);
                    total.lock().unwrap().add(seen);
                });
            }
        });
        let t = total.into_inner().unwrap();
        println!(
            "{dir}: {} logs, {} updates ({} cosigned, {} judged on their state, {} logs without genesis), {} refused",
            t.files, t.rows, t.cosigned, t.folded, t.no_genesis,
            t.refused.values().map(|r| r.0).sum::<usize>(),
        );
        for (why, (n, at)) in &t.refused {
            println!("  {n} {why}");
            for a in at {
                println!("      {a}");
            }
        }
    }
}

/// `v` with its arrays sorted: some are sets, written in an order of their own each time.
fn in_order(v: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::Array(a) => {
            let mut a: Vec<Value> = a.into_iter().map(in_order).collect();
            a.sort_by_cached_key(|v| v.to_string());
            Value::Array(a)
        }
        Value::Object(o) => o.into_iter().map(|(k, v)| (k, in_order(v))).collect(),
        v => v,
    }
}

/// What each log of `RECORDED` loads to, one line per log, to compare two builds: how many updates,
/// a digest of their chain hashes, and one of the state they replay to.
#[test]
#[ignore = "reads the ledger directories named by RECORDED"]
fn loaded_histories() {
    use bitcoin::hashes::{sha256, Hash};
    for dir in std::env::var("RECORDED").unwrap().split(':') {
        let mut paths: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|f| f.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
            .collect();
        paths.sort_by_key(|p| std::cmp::Reverse(p.metadata().map_or(0, |m| m.len())));
        let queue = std::sync::Mutex::new(paths.into_iter());
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| loop {
                    let Some(p) = queue.lock().unwrap().next() else {
                        return;
                    };
                    let id = p.file_stem().unwrap().to_string_lossy().into_owned();
                    let Some(l) = DepositsHandler::load_ledger_log(&id, &p, false) else {
                        println!("LOADED {id} nothing");
                        continue;
                    };
                    let chain: Vec<u8> = l.history.iter().flat_map(|u| u.chain_hash()).collect();
                    let state = in_order(serde_json::to_value(&l.state).unwrap()).to_string();
                    println!(
                        "LOADED {id} {} {} {}",
                        l.history.len(),
                        sha256::Hash::hash(&chain),
                        sha256::Hash::hash(state.as_bytes())
                    );
                });
            }
        });
    }
}

/// Which recorded logs hold an update that breaks a rule (`deposits_core::chain::first_rule_break`):
/// a replica that refuses such an update, where today it applies it, would stop there.
/// `RECORDED=dir:dir cargo test --release -p deposits-node --lib recorded_rule_breaks -- --ignored --nocapture`
#[test]
#[ignore = "reads the ledger directories named by RECORDED"]
fn recorded_rule_breaks() {
    for dir in std::env::var("RECORDED").unwrap().split(':') {
        let mut paths: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|f| f.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
            .collect();
        paths.sort_by_key(|p| std::cmp::Reverse(p.metadata().map_or(0, |m| m.len())));
        let queue = std::sync::Mutex::new(paths.into_iter());
        let out = std::sync::Mutex::new((0usize, 0usize, 0usize, Vec::<String>::new()));
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| loop {
                    let Some(p) = queue.lock().unwrap().next() else {
                        return;
                    };
                    let id = p.file_stem().unwrap().to_string_lossy().into_owned();
                    let l = DepositsHandler::load_ledger_log(&id, &p, false);
                    let verdict = l.as_ref().map(|l| {
                        let whole = deposits_core::chain::first_rule_break(&l.history);
                        // A fork's log starts from a snapshot: judge it behind its parent's
                        // history up to the update it forks from.
                        let joined = match (&whole, id.split_once('_'), l.history.first()) {
                            (Err(_), Some((parent, _)), Some(first)) => {
                                let at = p.with_file_name(format!("{parent}.jsonl"));
                                DepositsHandler::load_ledger_log(parent, &at, false).and_then(|pl| {
                                    let cut = pl
                                        .history
                                        .iter()
                                        .position(|u| u.chain_hash() == first.previous_hash)?;
                                    let mut all = pl.history[..=cut].to_vec();
                                    all.extend(l.history.iter().cloned());
                                    Some(deposits_core::chain::first_rule_break(&all).map(|b| {
                                        b.map(|(seq, rule)| (seq, format!("{rule} [fork joined at {}]", cut + 1)))
                                    }))
                                })
                            }
                            _ => None,
                        };
                        (l.history.len(), joined.unwrap_or(whole))
                    });
                    let mut o = out.lock().unwrap();
                    o.0 += 1;
                    match verdict {
                        None => o.3.push(format!("NOTLOADED {id}")),
                        Some((n, Ok(None))) => o.1 += n,
                        Some((n, Ok(Some((seq, rule))))) => {
                            o.1 += n;
                            o.2 += 1;
                            o.3.push(format!("RULEBREAK {id} seq {seq} of {n}: {rule}"));
                        }
                        Some((n, Err(e))) => o.3.push(format!("NOREPLAY {id} ({n} updates): {e}")),
                    }
                });
            }
        });
        let (files, updates, broken, mut lines) = out.into_inner().unwrap();
        lines.sort();
        println!("{dir}: {files} logs, {updates} updates replayed, {broken} logs with a rule break");
        for l in lines {
            println!("  {l}");
        }
    }
}

/// Whether any recorded ledger names one key with both parity bytes, as an update's operator or
/// cosigner. A replica now drops, at the door, an update that names a seated key with the other
/// parity byte (`deposits_core::acceptance::parity_copy_among`): this says whether that would
/// have dropped anything ever recorded. Logs are grouped by ledger (a fork's with its parent's).
/// `RECORDED=dir:dir cargo test --release -p deposits-node --lib recorded_parity -- --ignored --nocapture`
#[test]
#[ignore = "reads the ledger directories named by RECORDED"]
fn recorded_parity() {
    use std::collections::{HashMap, HashSet};
    for dir in std::env::var("RECORDED").unwrap().split(':') {
        let mut paths: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|f| f.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
            .collect();
        paths.sort_by_key(|p| std::cmp::Reverse(p.metadata().map_or(0, |m| m.len())));
        let queue = std::sync::Mutex::new(paths.into_iter());
        // ledger -> x-only key -> the parity bytes seen with it
        type Keys = HashMap<String, HashMap<[u8; 32], HashSet<u8>>>;
        let out = std::sync::Mutex::new((0usize, 0usize, Keys::new()));
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| loop {
                    let Some(p) = queue.lock().unwrap().next() else {
                        return;
                    };
                    let id = p.file_stem().unwrap().to_string_lossy().into_owned();
                    let Some(l) = DepositsHandler::load_ledger_log(&id, &p, false) else {
                        continue;
                    };
                    let mut seen: HashMap<[u8; 32], HashSet<u8>> = HashMap::new();
                    for u in &l.history {
                        let keys = std::iter::once(u.operator_id)
                            .chain(u.cosignatures.iter().map(|c| c.cosigner_pubkey));
                        for k in keys {
                            let b = k.serialize();
                            seen.entry(b[1..].try_into().unwrap()).or_default().insert(b[0]);
                        }
                    }
                    let mut o = out.lock().unwrap();
                    o.0 += 1;
                    o.1 += l.history.len();
                    let of = o.2.entry(id.chars().take(64).collect()).or_default();
                    for (x, parities) in seen {
                        of.entry(x).or_default().extend(parities);
                    }
                });
            }
        });
        let (logs, updates, keys) = out.into_inner().unwrap();
        let both: Vec<String> = keys
            .iter()
            .flat_map(|(id, ks)| {
                ks.iter()
                    .filter(|(_, p)| p.len() > 1)
                    .map(move |(x, _)| format!("{}:{}", &id[..16], hex::encode(&x[..8])))
            })
            .collect();
        println!(
            "{dir}: {logs} logs, {updates} updates, {} keys, {} named with both parity bytes {both:?}",
            keys.values().map(|k| k.len()).sum::<usize>(),
            both.len()
        );
    }
}

/// Whether the judge of a confiscation reads any recorded dispute differently since its chain is
/// found back from the dispute's `DisputeEnter` (`confiscation_rebuild::dispute_view`) and its
/// fork point from the seated members' entries (`Custody::fork_point`). For every recorded
/// ledger with a dispute, over every update this node holds of it (its log and its forks'), in
/// the dispute's scope: the view and the fork point as they were (forward from the `LedgerOpen`
/// until the chain forks; the lowest entry of anyone) against what they are now. Where both are
/// equal the rebuild has the same inputs, so the verdict on any spend is the same.
/// `RECORDED=dir:dir cargo test --release -p deposits-node --lib recorded_dispute_views -- --ignored --nocapture`
#[test]
#[ignore = "reads the ledger directories named by RECORDED"]
fn recorded_dispute_views() {
    use crate::node::confiscation_rebuild::dispute_view;
    use deposits_core::custody::Custody;
    use deposits_core::messages::LedgerOperation;
    use deposits_core::TlvDecode;
    use std::collections::{BTreeMap, HashSet};
    let is_enter = |u: &SignedLedgerUpdate| {
        matches!(
            LedgerOperation::tlv_decode(&u.message),
            Ok(LedgerOperation::DisputeEnter { .. })
        )
    };
    // as it was before
    let forward = |id: &[u8; 32], updates: &[SignedLedgerUpdate]| {
        let open = updates
            .iter()
            .find(|u| deposits_core::fraud::update_opens_ledger(u, id))?;
        let custody = Custody::of(updates)?;
        let mut at: std::collections::HashMap<u64, Vec<&SignedLedgerUpdate>> = Default::default();
        for u in updates.iter().filter(|u| custody.on_chain(u)) {
            at.entry(u.sequence_number).or_default().push(u);
        }
        let mut out = vec![open.clone()];
        loop {
            let tip = out.last().unwrap();
            let link = tip.chain_hash();
            let mut next: Vec<&SignedLedgerUpdate> = at
                .get(&(tip.sequence_number + 1))
                .into_iter()
                .flatten()
                .copied()
                .filter(|u| u.previous_hash == link)
                .collect();
            next.sort_by_key(|u| u.chain_hash());
            next.dedup_by_key(|u| u.chain_hash());
            if next.len() != 1 {
                break;
            }
            out.push(next[0].clone());
        }
        let mut disputants: Vec<_> = updates
            .iter()
            .filter(|u| custody.disputant(u) && is_enter(u))
            .map(|u| u.operator_id)
            .collect();
        disputants.sort_by_key(|k| k.serialize());
        disputants.dedup();
        for d in disputants {
            let mut mine: Vec<SignedLedgerUpdate> = updates
                .iter()
                .filter(|u| u.operator_id == d && custody.disputant(u))
                .cloned()
                .collect();
            mine.sort_by_key(|u| u.sequence_number);
            mine.dedup_by_key(|u| u.chain_hash());
            out.extend(mine);
        }
        let fork = Custody::of(&out)
            .and_then(|c| out.iter().filter_map(|u| c.dispute_enter(u)).min());
        Some((out, fork))
    };
    for dir in std::env::var("RECORDED").unwrap().split(':') {
        let mut by_ledger: BTreeMap<String, Vec<std::path::PathBuf>> = BTreeMap::new();
        for p in std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path()) {
            if p.extension().is_some_and(|e| e == "jsonl") {
                let stem = p.file_stem().unwrap().to_string_lossy().into_owned();
                by_ledger
                    .entry(stem.chars().take(64).collect())
                    .or_default()
                    .push(p);
            }
        }
        let (mut ledgers, mut disputed, mut same, mut forked) = (0, 0, 0, 0);
        let mut differ = Vec::new();
        let mut spread: Vec<String> = Vec::new();
        for (id, paths) in by_ledger {
            if paths.len() < 2 {
                ledgers += 1;
                continue; // no fork recorded: no dispute this node took part in or followed
            }
            let Ok(id32) = <[u8; 32]>::try_from(hex::decode(&id).unwrap_or_default()) else {
                continue;
            };
            let mut seen = HashSet::new();
            let mut updates = Vec::new();
            for p in &paths {
                let stem = p.file_stem().unwrap().to_string_lossy().into_owned();
                if let Some(l) = DepositsHandler::load_ledger_log(&stem, p, false) {
                    for u in l.history {
                        if seen.insert((u.operator_id.serialize(), u.chain_hash())) {
                            updates.push(u);
                        }
                    }
                }
            }
            ledgers += 1;
            if !updates.iter().any(is_enter) {
                continue;
            }
            disputed += 1;
            let scoped = deposits_core::rotation_order::dispute_scope(&updates);
            // entries of the current dispute naming different sequences: there "the lowest" (as
            // deposits-rust reads the fork point) and "the last" (DEP-06, cl-deposits) differ
            if let Some(c) = Custody::of(&scoped) {
                let lvs: HashSet<u64> = scoped.iter().filter_map(|u| c.dispute_enter(u)).collect();
                if lvs.len() > 1 {
                    spread.push(format!("{} {:?}", &id[..16], {
                        let mut v: Vec<_> = lvs.into_iter().collect();
                        v.sort();
                        v
                    }));
                }
            }
            for set in [&scoped, &updates] {
                let was = forward(&id32, set);
                let now = dispute_view(&id32, set).map(|v| {
                    let f = crate::node::armers::dispute_last_valid_sequence(&v);
                    (v, f)
                });
                if let Some(c) = Custody::of(set) {
                    let mut at: BTreeMap<u64, HashSet<[u8; 32]>> = BTreeMap::new();
                    for u in set.iter().filter(|u| c.on_chain(u)) {
                        at.entry(u.sequence_number).or_default().insert(u.chain_hash());
                    }
                    if at.values().any(|h| h.len() > 1) {
                        forked += 1;
                    }
                }
                if was == now {
                    same += 1;
                } else {
                    if let Some(c) = Custody::of(set) {
                        let mut on: Vec<&SignedLedgerUpdate> =
                            set.iter().filter(|u| c.on_chain(u)).collect();
                        on.sort_by_key(|u| u.sequence_number);
                        for w in on.windows(2) {
                            if w[0].sequence_number == w[1].sequence_number {
                                for u in w {
                                    println!(
                                        "    {} seq {} op {} height {} cosigs {} hash {} prev {} content {} cosigners {:?}",
                                        &id[..8],
                                        u.sequence_number,
                                        LedgerOperation::tlv_decode(&u.message)
                                            .map_or(0, |o| o.discriminant()),
                                        u.block_height,
                                        u.cosignatures.len(),
                                        hex::encode(&u.chain_hash()[..4]),
                                        hex::encode(&u.previous_hash[..4]),
                                        hex::encode(&u.content_hash[..4]),
                                        u.cosignatures
                                            .iter()
                                            .map(|c| hex::encode(&c.cosigner_pubkey.serialize()[..3]))
                                            .collect::<Vec<_>>(),
                                    );
                                }
                            }
                        }
                        for u in set.iter().filter(|u| is_enter(u)) {
                            println!(
                                "    {} enter by {} seq {} height {} prev {} lvs {:?}",
                                &id[..8],
                                hex::encode(&u.operator_id.serialize()[..4]),
                                u.sequence_number,
                                u.block_height,
                                hex::encode(&u.previous_hash[..4]),
                                c.dispute_enter(u),
                            );
                        }
                    }
                    differ.push(format!(
                        "{} ({}): was {:?} updates, fork point {:?}; now {:?}, {:?}",
                        &id[..16],
                        if std::ptr::eq(set, &scoped) { "scope" } else { "every enter" },
                        was.as_ref().map(|w| w.0.len()),
                        was.as_ref().and_then(|w| w.1),
                        now.as_ref().map(|n| n.0.len()),
                        now.as_ref().and_then(|n| n.1),
                    ));
                }
            }
        }
        println!(
            "{dir}: {ledgers} ledgers, {disputed} with a dispute; of {} readings (the scope's and every entry's) {same} are the same as before, {} differ; {forked} readings hold two updates of the chain at one sequence",
            2 * disputed,
            differ.len()
        );
        for d in differ {
            println!("  DIFFERS {d}");
        }
        println!(
            "  {} disputes whose entries name different sequences{}",
            spread.len(),
            spread.iter().take(12).fold(String::new(), |a, s| a + "; " + s)
        );
    }
}

/// How long a member takes to read a long log: whole, and its custody rows.
/// `RECORDED_LOG=<dir>/ledgers/<id>.jsonl cargo test --release -p deposits-node --lib recorded_log_read -- --ignored --nocapture`
#[test]
#[ignore]
fn recorded_log_read() {
    let path = std::path::PathBuf::from(std::env::var("RECORDED_LOG").unwrap());
    let id = path.file_stem().unwrap().to_string_lossy().into_owned();
    let dir = path.parent().unwrap().parent().unwrap();
    for round in 0..2 {
        let t = std::time::Instant::now();
        let rows = DepositsHandler::read_persisted_custody_rows_at(dir, &id, u64::MAX).unwrap();
        println!("round {round}: {} custody rows in {:?}", rows.len(), t.elapsed());
        let t = std::time::Instant::now();
        let all = DepositsHandler::read_persisted_history_prefix_at(dir, &id, u64::MAX).unwrap();
        println!("round {round}: all {} rows in {:?}", all.len(), t.elapsed());
    }
}

/// What DEP-03 §"Where a dispute starts" changes for the recorded disputes. For every recorded
/// dispute, over every update this node holds of the ledger as it stood before custody left the
/// custodian disputed (as a judge rewinds it): the reading a builder, a voter and a judge take first
/// now, against the lowest sequence named, which was the only one. Where the
/// fork point and the members that may win are the same in both, a confiscation is the same bytes.
/// A judge also excuses by the old reading, so no verdict turns against a spend either way. Also
/// the arms that do not lead back to a `DisputeEnter` of their author's, which no reading counts.
/// `RECORDED=dir:dir cargo test -p deposits-node --lib recorded_fork_points -- --ignored --nocapture`
#[test]
#[ignore = "reads the ledger directories named by RECORDED"]
fn recorded_fork_points() {
    use deposits_core::fork_support::{dispute_readings, Reading};
    use deposits_core::messages::LedgerOperation;
    use deposits_core::TlvDecode;
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
    let op = |u: &SignedLedgerUpdate| LedgerOperation::tlv_decode(&u.message).ok();
    let is_enter =
        |u: &SignedLedgerUpdate| matches!(op(u), Some(LedgerOperation::DisputeEnter { .. }));
    let short = |h: &[u8]| hex::encode(&h[..4]);
    for dir in std::env::var("RECORDED").unwrap().split(':') {
        let mut by_ledger: BTreeMap<String, Vec<std::path::PathBuf>> = BTreeMap::new();
        for p in std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path()) {
            if p.extension().is_some_and(|e| e == "jsonl") {
                let stem = p.file_stem().unwrap().to_string_lossy().into_owned();
                let id = stem.chars().take(64).collect();
                by_ledger.entry(id).or_default().push(p);
            }
        }
        let (mut disputed, mut same, mut none, mut arms) = (0, 0, 0, 0);
        for (id, paths) in by_ledger.into_iter().filter(|(_, p)| p.len() > 1) {
            let mut seen = HashSet::new();
            let mut updates = Vec::new();
            for p in &paths {
                let stem = p.file_stem().unwrap().to_string_lossy().into_owned();
                let l = DepositsHandler::load_ledger_log(&stem, p, false);
                for u in l.map(|l| l.history).unwrap_or_default() {
                    if seen.insert((u.operator_id.serialize(), u.chain_hash())) {
                        updates.push(u);
                    }
                }
            }
            // as a judge: nothing whose signatures fail (DEP-06)
            updates.retain(|u| u.verify_authentic().is_ok());
            if !updates.iter().any(is_enter) {
                continue;
            }
            let by_hash: HashMap<[u8; 32], &SignedLedgerUpdate> =
                updates.iter().map(|u| (u.chain_hash(), u)).collect();
            for arm in &updates {
                if !matches!(op(arm), Some(LedgerOperation::DisputeArmed { .. })) {
                    continue;
                }
                arms += 1;
                let mut at = arm;
                while !is_enter(at) {
                    match by_hash.get(&at.previous_hash) {
                        Some(p) if p.operator_id == arm.operator_id => at = p,
                        p => {
                            println!(
                                "  {} arm of {} at {} stops at {} {:?}, before it {}",
                                &id[..16],
                                short(&arm.operator_id.serialize()),
                                arm.sequence_number,
                                at.sequence_number,
                                op(at).map(|o| o.discriminant()),
                                p.map_or("nothing held".into(), |p| format!(
                                    "an update of {} at {}",
                                    short(&p.operator_id.serialize()),
                                    p.sequence_number
                                )),
                            );
                            break;
                        }
                    }
                }
            }
            let who = |r: &Reading| -> BTreeSet<String> {
                let enters = r.updates.iter().filter(|u| is_enter(u));
                enters.map(|u| short(&u.operator_id.serialize())).collect()
            };
            let mut judged = HashSet::new();
            for enter in updates.iter().filter(|u| is_enter(u)) {
                let then = deposits_core::custody::as_of_enter(&updates, enter);
                let mut key: Vec<[u8; 32]> = then.iter().map(|u| u.chain_hash()).collect();
                key.sort();
                if !judged.insert(key) {
                    continue;
                }
                disputed += 1;
                // both readings start from here: what it drops would show in neither
                let kept = deposits_core::custody::cosigned(&then, None);
                if kept.len() != then.len() {
                    let gone: Vec<String> = then
                        .iter()
                        .filter(|u| !kept.iter().any(|k| k.chain_hash() == u.chain_hash()))
                        .map(|u| {
                            format!(
                                "{} at {} type {:?} by {} cosigned by {}",
                                short(&u.chain_hash()),
                                u.sequence_number,
                                op(u).map(|o| o.discriminant()),
                                short(&u.operator_id.serialize()),
                                u.cosignatures.len()
                            )
                        })
                        .collect();
                    println!("  {} DROPPED {}: {:#?}", &id[..16], gone.len(), gone);
                    let on = deposits_core::custody::Custody::of(&then).unwrap();
                    let quorum = |u: &SignedLedgerUpdate| match op(u) {
                        Some(LedgerOperation::QuorumBegin { quorum_members, quorum_expiry, .. }) => {
                            println!("    QB {} expiry {quorum_expiry} members {:?}", u.sequence_number,
                                quorum_members.iter().map(|m| short(&m.pubkey.serialize())).collect::<Vec<_>>());
                        }
                        _ => (),
                    };
                    then.iter().for_each(quorum);
                    // what a judge of a spend of each QuorumBegin's vault keeps
                    for u in then.iter() {
                        let Some(o @ LedgerOperation::QuorumBegin { new_outpoint_vout, .. }) = &op(u) else { continue };
                        use bitcoin::hashes::Hash;
                        let spend = bitcoin::Transaction {
                            version: bitcoin::transaction::Version::TWO,
                            lock_time: bitcoin::absolute::LockTime::ZERO,
                            input: vec![bitcoin::TxIn {
                                previous_output: bitcoin::OutPoint {
                                    txid: bitcoin::Txid::from_byte_array(deposits_core::vault_spend::quorum_begin_rungs(o)[0]),
                                    vout: *new_outpoint_vout,
                                },
                                ..Default::default()
                            }],
                            output: vec![],
                        };
                        let judged = deposits_core::custody::of_spent_vault(&then, &spend, None);
                        let dispute = deposits_core::rotation_order::dispute_scope(&judged);
                        let c = deposits_core::custody::Custody::of(&dispute).unwrap();
                        println!("    SPENDS the vault of {} {}: kept {}, governing there {:?}, entries {:?}", u.sequence_number, hex::encode(spend.input[0].previous_output.txid.to_byte_array().iter().rev().copied().collect::<Vec<u8>>()),
                            judged.iter().any(|k| k.chain_hash() == u.chain_hash()),
                            c.quorum_begin_at(&dispute, u.sequence_number).map(|q| q.sequence_number),
                            dispute.iter().filter(|u| is_enter(u)).map(|u| u.sequence_number).collect::<Vec<_>>());
                    }
                    for u in then.iter().filter(|u| !kept.iter().any(|k| k.chain_hash() == u.chain_hash()) && on.on_chain(u) || u.sequence_number == 8) {
                        println!("    COS {} at {} prev {} by {:?} authentic {:?}", short(&u.chain_hash()), u.sequence_number, short(&u.previous_hash),
                            u.cosignatures.iter().map(|c| short(&c.cosigner_pubkey.serialize())).collect::<Vec<_>>(), u.verify_authentic());
                    }
                    for u in then.iter().filter(|u| is_enter(u)) {
                        println!("    ENTER {} at {} prev {}", short(&u.chain_hash()), u.sequence_number, short(&u.previous_hash));
                    }
                    for u in then.iter().filter(|u| is_enter(u) || on.on_chain(u)) {
                        println!(
                            "    {} at {} {} {:?} by {} cosigned by {} height {} {}",
                            short(&u.chain_hash()),
                            u.sequence_number,
                            if on.on_chain(u) { "chain" } else { "fork" },
                            op(u).map(|o| format!("{o:?}").chars().take(60).collect::<String>()),
                            short(&u.operator_id.serialize()),
                            u.cosignatures.len(),
                            u.block_height,
                            if kept.iter().any(|k| k.chain_hash() == u.chain_hash()) { "" } else { "DROPPED" },
                        );
                    }
                }
                let readings = match dispute_readings(&then, None, None, None) {
                    Ok(r) => r,
                    Err(e) => {
                        println!("  {} {e}", &id[..16]);
                        Vec::new()
                    }
                };
                let was = readings.iter().find(|r| !r.supported);
                let (Some(now), Some(was)) = (readings.first(), was) else {
                    none += 1;
                    continue;
                };
                if now.fork == was.fork && who(now) == who(was) {
                    same += 1;
                    continue;
                }
                println!(
                    "  {} was {} {} {:?}; now {} {} {:?} supported {} ({} readings)",
                    &id[..16],
                    was.fork.0,
                    short(&was.fork.1),
                    who(was),
                    now.fork.0,
                    short(&now.fork.1),
                    who(now),
                    now.supported,
                    readings.len()
                );
            }
        }
        println!("{dir}: {disputed} disputed, {same} the same, {none} with no reading, {arms} arms");
    }
}
