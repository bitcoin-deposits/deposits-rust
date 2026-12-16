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
