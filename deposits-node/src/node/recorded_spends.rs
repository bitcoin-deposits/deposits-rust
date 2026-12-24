//! Every spend of a disputed ledger's vault on a recorded chain, judged as a node judges one: from a
//! relay that holds what the recorded relay held of the ledger, with the recorded blocks. Read-only,
//! and only when asked. Two versions of the code are compared by comparing what they print: a spend
//! that was `excused` and is not any more is an honest signer convicted.
//! gates-next/drivers/recorded-verdicts.sh prepares the inputs and runs it.
//!
//! `RELAY=dir` (a file of events per ledger, and needs.txt: each disputed ledger and those its
//! proofs rest on), `TXS=file` ("block height hash" and "height txid hex" lines), `CHAIN=regtest|signet`, `ONLY=prefix,prefix` of ledger ids.
//!
//! `RECORDED_AT=first` (the default) judges as a judge that reads it all now, at the recorded tip: a
//! lapsed challenge among a confiscation's grounds leaves its signers their window from this judge's
//! first sight, so that confiscation is no verdict yet. `RECORDED_AT=settled` judges again, the same
//! judge, once those windows have passed: at the recorded tip + `SETTLE` blocks (default 1008),
//! everything else as it was. Either way a spend whose judge noted such a window prints a line
//! `WINDOWED <ledger> <txid> at <h>: first <verdict> [settled <verdict>] until <block>`. As
//! cl-deposits' `inspect/recorded-spends.lisp`.

use super::confiscation_rebuild::Asker;
use super::test_net::TestNet;
use bitcoin::hashes::Hash;
use bitcoin::{OutPoint, Transaction, Txid};
use deposits_core::messages::LedgerOperation;
use deposits_core::TlvDecode;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

#[tokio::test(flavor = "multi_thread", worker_threads = 16)]
#[ignore = "reads the relay's events of RELAY and the chain of TXS"]
async fn recorded_spends() {
    let var = |k: &str| std::env::var(k).ok();
    let mut spends: HashMap<OutPoint, (Transaction, u32)> = HashMap::new();
    let net = TestNet::new(0).await;
    let mut tip = 0;
    for line in std::fs::read_to_string(var("TXS").unwrap())
        .unwrap()
        .lines()
    {
        let w: Vec<&str> = line.split(' ').collect();
        if w[0] == "block" {
            let (h, hash) = (w[1].parse().unwrap(), hex::decode(w[2]).unwrap());
            net.chain
                .recorded
                .lock()
                .unwrap()
                .insert(h, hash.try_into().unwrap());
            tip = tip.max(h);
            continue;
        }
        let tx: Transaction = bitcoin::consensus::deserialize(&hex::decode(w[2]).unwrap()).unwrap();
        let at: u32 = w[0].parse().unwrap();
        for i in &tx.input {
            spends.insert(i.previous_output, (tx.clone(), at));
            let id = tx.compute_txid();
            net.chain
                .spends
                .lock()
                .unwrap()
                .insert(i.previous_output, id);
        }
        net.chain.confirm_at(tx, at);
    }
    net.chain.skip(tip);
    let only: Vec<String> =
        var("ONLY").map_or(Vec::new(), |o| o.split(',').map(String::from).collect());
    // each disputed ledger, then the ledgers the proofs its entries carry rest on
    let relay = std::path::PathBuf::from(var("RELAY").unwrap());
    let ledgers: Vec<Vec<std::path::PathBuf>> = std::fs::read_to_string(relay.join("needs.txt"))
        .unwrap()
        .lines()
        .filter(|l| only.is_empty() || only.iter().any(|o| l.starts_with(o)))
        .map(|l| {
            l.split(' ')
                .map(|id| relay.join(format!("{id}.jsonl")))
                .collect()
        })
        .collect();
    let settled = var("RECORDED_AT").as_deref() == Some("settled");
    let settle: u32 = var("SETTLE").map_or(1008, |s| s.parse().unwrap());
    let (net, spends) = (Arc::new(net), Arc::new(spends));
    let turns = Arc::new(tokio::sync::Semaphore::new(16));
    let mut judges = tokio::task::JoinSet::new();
    for files in ledgers {
        let (net, spends, turns) = (net.clone(), spends.clone(), turns.clone());
        judges.spawn(async move {
            let _turn = turns.acquire().await.unwrap();
            let mut events: Vec<nostr_sdk::Event> = Vec::new();
            for f in files {
                let text = std::fs::read_to_string(&f).unwrap();
                events.extend(
                    text.lines()
                        .map(|l| serde_json::from_str::<nostr_sdk::Event>(l).unwrap()),
                );
            }
            let id = events.iter().find_map(|e| {
                use base64::Engine;
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(&e.content)
                    .ok()?;
                let u = deposits_core::SignedLedgerUpdate::tlv_decode(&raw).ok()?;
                Some(hex::encode(u.ledger_id))
            });
            let Some(id) = id else { return (Vec::new(), None) };
            // SHUFFLE=<seed>: the relay set (after its ledger is known: the first file's) in another order (a judge MUST give the same verdicts in
            // any order: DEP-02; review 2026-12-22). A xorshift Fisher-Yates, as cl's harness.
            if let Some(seed) = var("SHUFFLE").map(|s| s.parse::<u64>().unwrap()) {
                let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
                for i in (1..events.len()).rev() {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    events.swap(i, (x % (i as u64 + 1)) as usize);
                }
            }
            let here = net.beside(events).await;
            super::test_net::uncap(&here.relay);
            let judge = here.node(77).await;
            let mut vaults: HashSet<OutPoint> = HashSet::new();
            let updates = judge.node.judge_updates(&id).await;
            for u in &updates {
                if let Ok(
                    o @ LedgerOperation::QuorumBegin {
                        new_outpoint_vout, ..
                    },
                ) = &LedgerOperation::tlv_decode(&u.message)
                {
                    for t in deposits_core::vault_spend::quorum_begin_rungs(o) {
                        vaults.insert(OutPoint::new(Txid::from_byte_array(t), *new_outpoint_vout));
                    }
                }
            }
            let mut found: Vec<&(Transaction, u32)> =
                vaults.iter().filter_map(|v| spends.get(v)).collect();
            found.sort_by_key(|(t, h)| (*h, t.compute_txid()));
            found.dedup_by_key(|(t, _)| t.compute_txid());
            let found: Vec<(Transaction, u32)> = found.into_iter().cloned().collect();
            let mut out = Vec::new();
            for (tx, h) in &found {
                // no verdict while the outcomes of unjudged grounds are being tried: ask again after
                let mut ok = judge
                    .node
                    .confiscation_verdict(&id, tx, Some(*h), Asker::Watch)
                    .await;
                for _ in 0..3 {
                    if ok.is_none() {
                        super::confiscation_rebuild::outcomes_judged().await;
                        ok = judge
                            .node
                            .confiscation_verdict(&id, tx, Some(*h), Asker::Watch)
                            .await;
                    }
                }
                out.push(ok);
            }
            // the windows this judge's first sight opened (decision 45's "from when the judge published it")
            let until = judge.node.with_answer_by(|held| (held.values().max().copied(), false));
            // only a judge that settled mode judges again is kept
            let keep = (settled && until.is_some()).then_some((here, judge));
            (out, Some((id, found, until, keep)))
        });
    }
    let said = |ok: Option<bool>| match ok {
        Some(true) => "excused",
        Some(false) => "no confiscation",
        None => "no verdict",
    };
    let mut passes = judges.join_all().await;
    let tip = net.chain.tip();
    let windowed = passes.iter().any(|(_, j)| j.as_ref().is_some_and(|j| j.2.is_some()));
    if settled && windowed {
        let open = (passes.iter().filter_map(|(_, j)| j.as_ref()?.2)).filter(|u| *u >= tip + settle).max();
        if let Some(u) = open {
            println!("UNSETTLED a window runs to {u}, past the recorded tip {tip} + SETTLE {settle}");
        }
        let nodes: Vec<&super::test_net::TestNode> = (passes.iter())
            .filter_map(|(_, j)| j.as_ref()?.3.as_ref().map(|k| &k.1))
            .collect();
        net.mine(settle, &nodes);
    }
    let mut verdicts: Vec<Vec<Option<bool>>> = Vec::new();
    for (first, judged) in passes.iter_mut() {
        let Some((id, found, until, keep)) = judged else {
            verdicts.push(first.clone());
            continue;
        };
        let mut now = first.clone();
        for (i, (tx, h)) in found.iter().enumerate() {
            if let Some((_, judge)) = keep.as_ref() {
                let mut ok = judge.node.confiscation_verdict(id, tx, Some(*h), Asker::Watch).await;
                for _ in 0..3 {
                    if ok.is_none() {
                        super::confiscation_rebuild::outcomes_judged().await;
                        ok = judge.node.confiscation_verdict(id, tx, Some(*h), Asker::Watch).await;
                    }
                }
                now[i] = ok;
            }
            println!("SPEND {} {} at {h}: {}", &id[..16], tx.compute_txid(), said(now[i]));
            if let Some(u) = until {
                let later = if settled { format!(" settled {}", said(now[i])) } else { String::new() };
                println!(
                    "WINDOWED {} {} at {h}: first {}{later} until {u}",
                    &id[..16],
                    tx.compute_txid(),
                    said(first[i])
                );
            }
        }
        verdicts.push(now);
    }
    println!(
        "{} disputed ledgers, {} spends of their vaults, {} confiscations excused",
        verdicts.len(),
        verdicts.iter().map(Vec::len).sum::<usize>(),
        verdicts
            .iter()
            .flatten()
            .filter(|v| **v == Some(true))
            .count()
    );
}
