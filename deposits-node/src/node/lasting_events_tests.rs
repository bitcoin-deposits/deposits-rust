//! What a relay refuses or loses once must convict nobody (DEP-04 §What is sent once).

use super::named_dispute_tests::{convicts, enter_lower_late, judged, resigned, Spread};
use super::test_net::{balk, balked, lose, spawn_relay_ruled, Chain, Rule, TestNet};
use bitcoin::hashes::Hash;
use nostr_sdk::Event;
use deposits_core::messages::LedgerOperation;
use deposits_core::{SignedLedgerUpdate, TlvDecode};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn chain(mut updates: Vec<SignedLedgerUpdate>) -> Chain {
    let opener = updates.iter().find(|u| u.sequence_number == 0).unwrap().operator_id;
    updates.retain(|u| u.operator_id == opener);
    updates.sort_by_key(|u| u.sequence_number);
    updates.dedup_by_key(|u| u.sequence_number);
    Chain { id: updates[0].ledger_id, opener, reserves: String::new(), updates }
}

/// A member saw a fraud and entered the dispute in time. The relay refused its `DisputeEnter`, once.
/// Nobody else has it, and who entered no dispute is proven derelict: its own vault is confiscated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_the_relay_refused_once_convicts_nobody() {
    let text = include_str!("../../../deposits-core/tests/vectors/dereliction.json");
    let v: serde_json::Value = serde_json::from_str(text).unwrap();
    let updates = |x: &serde_json::Value| -> Vec<SignedLedgerUpdate> {
        (x.as_array().unwrap().iter())
            .map(|u| SignedLedgerUpdate::tlv_decode(&hex::decode(u.as_str().unwrap()).unwrap()))
            .map(Result::unwrap)
            .collect()
    };
    let name = "rebutted: the accused disputed within its window";
    let case = v["cases"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap();
    let proof: deposits_core::fraud::FraudProof =
        serde_json::from_value(case["proof"].clone()).unwrap();
    let all = updates(&v["defrauded_updates"]);
    let acted = |u: &&SignedLedgerUpdate| {
        use LedgerOperation::*;
        let op = LedgerOperation::tlv_decode(&u.message).unwrap();
        hex::encode(u.operator_id.serialize()) == proof.accused
            && matches!(op, DisputeEnter { .. } | DisputeArmed { .. })
    };
    let entries = all.iter().filter(acted).count();
    let mut net = TestNet::new(1100).await;
    let refused = Arc::new(Mutex::new(std::collections::HashSet::new()));
    let (told, accused) = (refused.clone(), proof.accused.clone());
    let stored = Arc::new(Mutex::new(Vec::new()));
    net.relay = spawn_relay_ruled(stored.clone(), move |e| {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let u = STANDARD.decode(&e.content).ok().and_then(|b| SignedLedgerUpdate::tlv_decode(&b).ok());
        let by_accused = u.is_some_and(|u| hex::encode(u.operator_id.serialize()) == accused);
        if by_accused && told.lock().unwrap().insert(e.id) { Rule::Refuse } else { Rule::Take }
    })
    .await;
    // the accused's node (any key: the entry's own signature is its author's)
    let key = bitcoin::secp256k1::SecretKey::from_slice(&[0x5b; 32]).unwrap();
    let build = crate::nostr::NostrTransportBuilder::new(key).relay(&net.relay).build();
    let nostr = build.await.unwrap();
    for u in &all {
        nostr.broadcast_ledger_update(u).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(8)).await;
    println!("{entries} entries, {} refused, the relay has {} of {}", refused.lock().unwrap().len(), stored.lock().unwrap().len(), all.len());
    let judge = net.node(10).await;
    judge.hold(&chain(all.clone()));
    judge.hold(&chain(updates(&case["member_ledger"])));
    let b = deposits_core::fraud::FraudBroadcast { embedding: None, causal_chain: vec![], proof };
    let verdict = judge.node.verify_fraud_grounds(&b, u64::MAX).await;
    assert!(verdict.is_err(), "an honest member is convicted: {verdict:?}");
}

async fn transport(url: &str, seed: u8) -> crate::nostr::NostrTransport {
    let key = bitcoin::secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap();
    crate::nostr::NostrTransportBuilder::new(key).relay(url).build().await.unwrap()
}

/// `n` events of each kind that is sent once, from where a node sends them.
async fn send_each(t: &crate::nostr::NostrTransport, n: usize) {
    let text = include_str!("../../../deposits-core/tests/vectors/dereliction.json");
    let v: serde_json::Value = serde_json::from_str(text).unwrap();
    let proof: deposits_core::fraud::FraudProof =
        serde_json::from_value(v["cases"][0]["proof"].clone()).unwrap();
    let signer = deposits_signer_api::LocalSigner::random();
    for i in 0..n {
        let ledger = format!("{i:064x}");
        let mut proof = proof.clone();
        proof.ledger_id = ledger.clone();
        let b = deposits_core::fraud::FraudBroadcast { embedding: None, causal_chain: vec![], proof };
        t.broadcast_fraud_proof(&b).await.unwrap();
        t.publish_dispute(&ledger, "equivocation", "", [0; 32], 1, None, &signer).await.unwrap();
        t.publish_signed_custody_lottery_reveal(&ledger, &[1; 20], "02", &[0; 64]).await.unwrap();
        t.publish_rotation_tx(&ledger, 1, 0, "00").await.unwrap();
        for kind in [deposits_nostr::KIND_SPEND_CHALLENGE, deposits_nostr::KIND_CHALLENGE_ANSWER] {
            t.publish_spend_challenge_event(kind, &ledger, "aa", "bb", &["x".into()]).await.unwrap();
        }
    }
}

const KINDS: [u16; 6] = [9101, 9103, 9106, 9107, 9111, 9112];
fn counts(stored: &Mutex<Vec<Event>>) -> Vec<usize> {
    let stored = stored.lock().unwrap();
    KINDS.iter().map(|k| stored.iter().filter(|e| e.kind.as_u16() == *k).count()).collect()
}
async fn until(seconds: u64, done: impl Fn() -> bool) -> bool {
    for _ in 0..seconds * 10 {
        if done() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// The relay refuses 20 of 120 of every kind and loses 20 without a word. It has them all in the end,
/// each once, and what it has confirmed is not sent it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_relay_refuses_or_loses_of_any_kind_comes_to_it() {
    const N: usize = 120;
    let stored = Arc::new(Mutex::new(Vec::new()));
    let came: Arc<Mutex<std::collections::HashMap<String, usize>>> = Default::default();
    let seen = came.clone();
    let url = spawn_relay_ruled(stored.clone(), move |e| {
        let mut seen = seen.lock().unwrap();
        let of_kind = seen.keys().filter(|k| k.starts_with(&e.kind.as_u16().to_string())).count();
        let times = seen.entry(format!("{}:{}", e.kind.as_u16(), e.id)).or_insert(0);
        *times += 1;
        match of_kind % 6 {
            0 if *times == 1 => Rule::Refuse,
            3 if *times == 1 => Rule::Lose,
            _ => Rule::Take,
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let t = transport(&url, 0x61).await;
    t.keep_outbox(dir.path()).await;
    send_each(&t, N).await;
    let files = || std::fs::read_dir(dir.path().join("outbox")).unwrap().count();
    assert!(until(60, || counts(&stored) == [N; 6]).await, "{:?}", counts(&stored));
    assert!(until(5, || files() == 0).await, "{}", files());
    let sent = || came.lock().unwrap().values().copied().collect::<Vec<_>>();
    let before: usize = sent().iter().sum();
    // (one is sent again after 5 s, also where a busy machine took longer to confirm it)
    let again = sent().iter().filter(|n| **n > 1).count();
    assert!(sent().len() == N * 6 && again >= 40 * 6, "{again} sent again");
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(sent().iter().sum::<usize>(), before, "sent again after it was confirmed");
}

/// The relay takes nothing while the node runs. The node that starts again goes on sending.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_waits_for_a_relay_outlasts_a_restart() {
    let stored = Arc::new(Mutex::new(Vec::new()));
    let takes = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let open = takes.clone();
    let url = spawn_relay_ruled(stored.clone(), move |_| {
        if open.load(std::sync::atomic::Ordering::Relaxed) { Rule::Take } else { Rule::Refuse }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let t = transport(&url, 0x62).await;
    t.keep_outbox(dir.path()).await;
    send_each(&t, 2).await;
    assert_eq!(t.unconfirmed(&url), 12);
    drop(t);
    takes.store(true, std::sync::atomic::Ordering::Relaxed);
    let t = transport(&url, 0x62).await;
    t.keep_outbox(dir.path()).await;
    assert!(until(20, || counts(&stored) == [2; 6]).await, "{:?}", counts(&stored));
    assert!(until(5, || t.unconfirmed(&url) == 0).await);
}

/// An honest confiscation only its manifest explains, and the relay has lost that. Its signer is
/// challenged and answers; the relay refuses the answer once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signer_whose_first_answer_is_refused_is_not_convicted() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    s.mine(1);
    let (tx, h) = s.confiscate(0).await;
    let judge = s.net.node(77).await;
    let ups = judge.node.fetch_settled_updates(&s.id).await;
    enter_lower_late(&s, &ups).await;
    let answer = |e: &Event| e.kind.as_u16() == deposits_nostr::KIND_CHALLENGE_ANSWER;
    tokio::time::sleep(Duration::from_millis(500)).await;
    lose(&s.net.relay, answer);
    balk(&s.net.relay, answer);
    assert_eq!(judged(&s, &judge, &tx, h).await, (false, false));
    let anchor = deposits_core::tapscript_reserves::anchor_of(&tx).unwrap();
    let txid = hex::encode(tx.compute_txid().to_byte_array());
    let kind = deposits_nostr::KIND_SPEND_CHALLENGE;
    let by = &judge.node.nostr;
    by.publish_spend_challenge_event(kind, &s.id, &txid, &hex::encode(anchor), &[]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let signer = s.ms.iter().find(|m| !m.node.kept_manifests.lock().unwrap().is_empty()).unwrap();
    signer.node.answer_spend_challenges().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(balked(&s.net.relay) > 0, "its answer was refused");
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert!(!convicts(&s, &judge, &tx, h, signer).await);
}

/// The judge reads two relays, and one is gone. It convicts nobody of having said nothing until that
/// one has been gone for half the time it has itself, and then it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_is_convicted_of_silence_while_a_relay_is_gone_and_a_thief_is_later() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    let (tx, h) = s.confiscate(0).await;
    let theft = resigned(&s, &tx);
    s.net.chain.swap(&tx, &theft);
    let (_hold, gone) = dead_port();
    let mut config = s.net.config(77);
    config.relays.push(format!("ws://{gone}"));
    let judge = s.net.node_of(config).await;
    judge.node.note_relays_gone().await;
    // (CONVICTS mines 80 blocks; the judge sees them when it reads the chain again)
    assert!(!convicts(&s, &judge, &theft, h, &s.ms[0]).await);
    let why = judge.node.unheard("v").await.unwrap();
    assert!(why.contains(&gone.to_string()) && why.contains("72 blocks at most"), "{why}");
    let tip = judge.node.wallet.fetch_block_info().unwrap().0;
    assert!(judge.node.unheard("v").await.is_none(), "{tip}");
    assert!(convicts(&s, &judge, &theft, h, &s.ms[0]).await);
    // and a judge that started again remembers since when
    let held = super::relays_gone::load(&s.net.config(77).data_dir);
    assert_eq!(serde_json::to_value(&held).unwrap()["gone"].as_object().unwrap().len(), 1);
}

/// A port nobody listens on, and nobody else can take while `.0` is held: bound, not listening, so a
/// connection to it is refused. Dropping a listener to free a port let another test's relay take it
/// (a full run, 2026-12-22: the relay "not there at the start" was there).
fn dead_port() -> (tokio::net::TcpSocket, std::net::SocketAddr) {
    let s = tokio::net::TcpSocket::new_v4().unwrap();
    s.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let at = s.local_addr().unwrap();
    (s, at)
}

#[test]
fn a_dead_port_is_refused_and_nobody_else_takes_it() {
    let (_held, at) = dead_port();
    assert!(std::net::TcpStream::connect(at).is_err(), "refused");
    assert!(std::net::TcpListener::bind(at).is_err(), "nobody else can listen on it");
}

/// Node and relay come up together after a power cut, the relay last: it is tried again, and has what
/// was sent meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_was_not_there_at_the_start_is_tried_again() {
    let stored = Arc::new(Mutex::new(Vec::new()));
    let real = spawn_relay_ruled(stored.clone(), |_| Rule::Take).await;
    let (hold, port) = dead_port();
    let url = format!("ws://{port}");
    let t = transport(&url, 0x63).await;
    assert_eq!(t.relays_gone().await.len(), 1);
    let dir = tempfile::tempdir().unwrap();
    t.keep_outbox(dir.path()).await;
    send_each(&t, 1).await;
    let to = real.trim_start_matches("ws://").to_string();
    // the port we have held, not one bound again: another test's relay may have it by now
    let front = hold.listen(128).unwrap();
    tokio::spawn(async move {
        while let Ok((mut a, _)) = front.accept().await {
            let mut b = tokio::net::TcpStream::connect(&to).await.unwrap();
            tokio::spawn(async move { tokio::io::copy_bidirectional(&mut a, &mut b).await });
        }
    });
    assert!(until(90, || counts(&stored) == [1; 6]).await, "{:?}", counts(&stored));
    assert!(t.relays_gone().await.is_empty());
}
