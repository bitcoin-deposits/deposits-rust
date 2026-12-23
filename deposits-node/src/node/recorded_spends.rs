//! Every spend of a disputed ledger's vault on a recorded chain, judged as a node judges one: from a
//! relay that holds what the recorded relay held of the ledger, with the recorded blocks. Read-only,
//! and only when asked. Two versions of the code are compared by comparing what they print: a spend
//! that was `excused` and is not any more is an honest signer convicted.
//! gates-next/drivers/recorded-verdicts.sh prepares the inputs and runs it.
//!
//! `RELAY=dir` (a file of events per ledger, and needs.txt: each disputed ledger and those its
//! proofs rest on), `TXS=file` ("block height hash" and "height txid hex" lines), `CHAIN=regtest|signet`, `ONLY=prefix,prefix` of ledger ids.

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
            let Some(id) = id else { return Vec::new() };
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
            // as real relays do: with all at once, a judge that accused honest signers of six of ten passed
            super::test_net::cap(&here.relay, 500);
            let judge = here.node(77).await;
            let mut vaults: HashSet<OutPoint> = HashSet::new();
            let updates = judge.node.judge_updates(&id).await.0;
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
            let mut out = Vec::new();
            for (tx, h) in found {
                // no verdict while the outcomes of unjudged grounds are being tried, or a long ledger is
                // not read to its fork point: ask again after
                let mut ok = judge.node.confiscation_verdict(&id, tx, Some(*h), Asker::Watch).await;
                for _ in 0..40 {
                    if ok.is_none() {
                        super::confiscation_rebuild::outcomes_judged().await;
                        ok = judge
                            .node
                            .confiscation_verdict(&id, tx, Some(*h), Asker::Watch)
                            .await;
                    }
                }
                println!(
                    "SPEND {} {} at {h}: {}",
                    &id[..16],
                    tx.compute_txid(),
                    match ok {
                        Some(true) => "excused",
                        Some(false) => "no confiscation",
                        None => "no verdict",
                    }
                );
                out.push(ok);
            }
            out
        });
    }
    let verdicts: Vec<Vec<Option<bool>>> = judges.join_all().await;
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

/// What a member that holds a recorded ledger takes for it, in time and memory: to judge each spend of
/// its vaults, and to read the dispute as its confiscation's builder and each voter do. `ONLY` names one
/// ledger; the relay gives 500 events at a time, and the member keeps in memory what a node keeps.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "reads the relay's events of RELAY and the chain of TXS"]
async fn a_member_of_a_recorded_ledger() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::SignedLedgerUpdate;
    let var = |k: &str| std::env::var(k).unwrap();
    let began = std::time::Instant::now();
    let said = |what: &str| {
        let rss = std::fs::read_to_string("/proc/self/status").unwrap();
        let of = |k: &str| rss.lines().find(|l| l.starts_with(k)).unwrap().to_string();
        println!("MEMBER {:?} {what}; {} {}", began.elapsed(), of("VmRSS"), of("VmHWM"));
    };
    let net = TestNet::new(0).await;
    let (mut tip, mut spends) = (0, HashMap::new());
    for line in std::fs::read_to_string(var("TXS")).unwrap().lines() {
        let w: Vec<&str> = line.split(' ').collect();
        if w[0] == "block" {
            let (h, hash) = (w[1].parse().unwrap(), hex::decode(w[2]).unwrap());
            net.chain.recorded.lock().unwrap().insert(h, hash.try_into().unwrap());
            tip = tip.max(h);
            continue;
        }
        let tx: Transaction = bitcoin::consensus::deserialize(&hex::decode(w[2]).unwrap()).unwrap();
        let at: u32 = w[0].parse().unwrap();
        for i in &tx.input {
            spends.insert(i.previous_output, (tx.clone(), at));
            let id = tx.compute_txid();
            net.chain.spends.lock().unwrap().insert(i.previous_output, id);
        }
        net.chain.confirm_at(tx, at);
    }
    net.chain.skip(tip);
    // its events, and those of the ledgers its proofs rest on (needs.txt)
    let needs = std::fs::read_to_string(format!("{}/needs.txt", var("RELAY"))).unwrap();
    // run beside `recorded_spends`, whose ONLY may name many ledgers or none: then there is none to hold
    let only = std::env::var("ONLY").unwrap_or_default();
    let Some(line) = (!only.is_empty() && !only.contains(','))
        .then(|| needs.lines().find(|l| l.starts_with(&only)))
        .flatten()
        .map(String::from)
    else {
        println!("MEMBER: ONLY names no one recorded ledger ({only:?}); nothing to hold");
        return;
    };
    let mut events: Vec<nostr_sdk::Event> = Vec::new();
    for of in line.split(' ') {
        let text = std::fs::read_to_string(format!("{}/{of}.jsonl", var("RELAY"))).unwrap();
        events.extend(text.lines().map(|l| serde_json::from_str::<nostr_sdk::Event>(l).unwrap()));
    }
    said(&format!("{} events read, of {line}", events.len()));
    let decoded = |e: &nostr_sdk::Event| {
        SignedLedgerUpdate::tlv_decode(&STANDARD.decode(&e.content).ok()?).ok()
    };
    let all: Vec<SignedLedgerUpdate> = (events.iter().filter_map(decoded))
        .filter(|u| hex::encode(u.ledger_id).starts_with(&only))
        .collect();
    // the chain its last operator stands on
    let custody = deposits_core::custody::Custody::of(&all).unwrap();
    let by_hash: HashMap<[u8; 32], &SignedLedgerUpdate> =
        all.iter().map(|u| (u.chain_hash(), u)).collect();
    // the newest of its updates that chains back to the genesis: what the relay recorded may lack links
    let mut tips: Vec<&SignedLedgerUpdate> = all.iter().filter(|u| custody.on_chain(u)).collect();
    tips.sort_by_key(|u| std::cmp::Reverse(u.sequence_number));
    let mut walked = HashMap::<[u8; 32], bool>::new();
    let mut chain = Vec::new();
    for (tried, tip) in tips.iter().enumerate() {
        let mut at = *tip;
        let mut path = vec![at.clone()];
        let whole = loop {
            if at.sequence_number == 0 {
                break true;
            }
            match by_hash.get(&at.previous_hash) {
                Some(u) => {
                    at = u;
                    path.push(at.clone());
                }
                None => break false,
            }
            if walked.get(&at.chain_hash()) == Some(&false) {
                break false;
            }
        };
        for u in &path {
            walked.insert(u.chain_hash(), whole);
        }
        if whole {
            said(&format!("the chain to {} (custody's tip {}; {tried} tried before)", tip.sequence_number, tips[0].sequence_number));
            path.reverse();
            chain = path;
            break;
        }
    }
    assert!(!chain.is_empty(), "no update chains back to the genesis");
    let mut vaults: Vec<OutPoint> = Vec::new();
    for u in &all {
        if let Ok(o @ LedgerOperation::QuorumBegin { new_outpoint_vout, .. }) =
            &LedgerOperation::tlv_decode(&u.message)
        {
            for t in deposits_core::vault_spend::quorum_begin_rungs(o) {
                vaults.push(OutPoint::new(Txid::from_byte_array(t), *new_outpoint_vout));
            }
        }
    }
    let held = super::test_net::Chain {
        id: chain[0].ledger_id,
        opener: chain[0].operator_id,
        reserves: String::new(),
        updates: chain,
    };
    drop(by_hash);
    drop(all);
    let id = hex::encode(held.id);
    let here = net.beside(events).await;
    super::test_net::cap(&here.relay, 500);
    let judge = here.node(77).await;
    said("ready; now it takes in the ledger");
    judge.hold(&held);
    judge.keep_the_newest(&id, 50_000);
    said(&format!("holds {} updates, the newest 50,000 in memory", held.updates.len()));
    drop(held);
    let mut found: Vec<&(Transaction, u32)> = vaults.iter().filter_map(|v| spends.get(v)).collect();
    found.sort_by_key(|(t, h)| (*h, t.compute_txid()));
    found.dedup_by_key(|(t, _)| t.compute_txid());
    for (tx, h) in found {
        let one = std::time::Instant::now();
        let mut calls = 1;
        let ask = || judge.node.confiscation_verdict(&id, tx, Some(*h), Asker::Watch);
        let mut ok = ask().await;
        while ok.is_none() && calls < 40 {
            super::confiscation_rebuild::outcomes_judged().await;
            ok = ask().await;
            calls += 1;
        }
        let it = tx.compute_txid();
        said(&format!("SPEND {it} at {h}: {ok:?}, {calls} calls, {:?}", one.elapsed()));
    }
    let one = std::time::Instant::now();
    let whole = judge.node.fetch_dispute_whole(&id).await;
    said(&format!("the dispute read: {:?}, {:?}", whole.as_ref().map(Vec::len), one.elapsed()));
    if let Ok(whole) = whole {
        let ups = judge.node.with_held(&id, whole);
        said(&format!("{} updates with its own, {:?}", ups.len(), one.elapsed()));
        let built = judge.node.dispute_to_confiscate(&ups).await;
        let arms = built.map(|b| b.2.len());
        said(&format!("what a builder makes, and a voter checks, of it: {arms:?} arms, {:?}", one.elapsed()));
    }
}
