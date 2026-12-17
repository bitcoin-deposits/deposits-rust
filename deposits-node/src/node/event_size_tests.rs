//! Events larger than the Nostr library takes by default (70 KiB), and relays that refuse large
//! ones: a challenge answer carries a run of the ledger's updates and may be either.

use super::test_net::{spawn_relay_taking, TestNet};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use deposits_nostr::KIND_CHALLENGE_ANSWER;

const LEDGER: [u8; 32] = [0x6d; 32];

/// `n` pieces of a ledger as an answer holds them, 1,000 bytes each.
fn updates(n: usize) -> Vec<String> {
    (0..n).map(|i| BASE64.encode([&(i as u32).to_be_bytes()[..], &[7u8; 996]].concat())).collect()
}

/// What a reader finds of the answers to the spend: every update, sorted.
async fn read(net: &TestNet, seed: u8) -> Vec<String> {
    let reader = net.node(seed).await;
    let got = reader.node.nostr.fetch_challenge_answers(&hex::encode(LEDGER), &[], None).await.unwrap();
    let mut all: Vec<String> = got
        .iter()
        .flat_map(|(_, a)| a["updates"].as_array().cloned().unwrap_or_default())
        .map(|u| u.as_str().unwrap().to_string())
        .collect();
    all.sort();
    all
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

/// Another implementation sends an answer as one event. Regtest has them up to 98 KB.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_over_70_kb_is_read() {
    use nostr_sdk::{Client, EventBuilder, JsonUtil, Keys, Kind, Tag};
    let net = TestNet::new(100).await;
    let lid = hex::encode(LEDGER);
    let all = updates(74);
    let keys = Keys::generate();
    let event = EventBuilder::new(
        Kind::Custom(KIND_CHALLENGE_ANSWER),
        serde_json::json!({"challenged_ledger_id": lid, "txid": "20".repeat(32),
            "anchor": "e7".repeat(32), "updates": all})
        .to_string(),
    )
    .tag(Tag::parse(["l", &lid]).unwrap())
    .sign_with_keys(&keys)
    .unwrap();
    let size = event.as_json().len();
    assert!(size > 98_000 && size < 110_000, "{size}");
    let client = Client::new(keys);
    client.add_relay(&net.relay).await.unwrap();
    client.connect().await;
    client.send_event(event).await.unwrap();
    assert!(read(&net, 3).await == sorted(all), "every update is read");
}

/// Ours goes out in pieces that every reader sees, and in smaller ones where a relay insists.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_a_relay_refuses_for_its_size_is_sent_in_pieces() {
    for takes in [65_536, 10_000] {
        let mut net = TestNet::new(100).await;
        net.relay = spawn_relay_taking(takes).await;
        let all = updates(90);
        let us = net.node(3).await;
        us.node
            .nostr
            .publish_spend_challenge_event(KIND_CHALLENGE_ANSWER, &hex::encode(LEDGER), &"20".repeat(32), &"e7".repeat(32), &all)
            .await
            .unwrap_or_else(|e| panic!("takes {takes}: {e}"));
        assert!(read(&net, 4).await == sorted(all), "takes {takes}");
    }
}

/// A disputant that signs thousands of updates does not push the others' out of an answer: the start
/// of every chain goes first, and an answer never takes more events than a judge reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disputants_flood_cuts_only_its_own_end_of_an_answer() {
    use super::{acquisition_tests::kp, test_net::Chain};
    use deposits_core::{messages::LedgerOperation, TlvEncode};
    let mut c = Chain::open(&kp(1), "bcrt1qflood", 0, 0);
    let mut by = |k: u8, n: usize| -> Vec<deposits_core::SignedLedgerUpdate> {
        let from = c.updates.len();
        for _ in 0..n {
            c.push(&kp(k), LedgerOperation::LedgerClose, 100, &[]);
        }
        c.updates[from..].to_vec()
    };
    let (flood, a, b) = (by(2, 40_000), by(3, 12), by(4, 12));
    let all: Vec<_> = flood.iter().chain(&a).chain(&b).collect();
    let answer: Vec<String> = super::vault_watch::heads_first(&all)
        .into_iter()
        .map(|u| BASE64.encode(u))
        .collect();
    assert_eq!(answer.len(), all.len());
    let net = TestNet::new(100).await;
    let us = net.node(3).await;
    us.node
        .nostr
        .publish_spend_challenge_event(KIND_CHALLENGE_ANSWER, &hex::encode(LEDGER), &"20".repeat(32), &"e7".repeat(32), &answer)
        .await
        .unwrap();
    let judge = net.node(4).await;
    let me = us.node.node_id.x_only_public_key().0.serialize();
    let got = judge
        .node
        .nostr
        .fetch_challenge_answers(&hex::encode(LEDGER), &[me], Some(&"20".repeat(32)))
        .await
        .unwrap();
    let got: std::collections::HashSet<String> = got
        .iter()
        .flat_map(|(_, a)| a["updates"].as_array().cloned().unwrap_or_default())
        .map(|u| u.as_str().unwrap().to_string())
        .collect();
    assert!(got.len() < all.len(), "the flood does not fit");
    for u in a.iter().chain(&b).chain(&flood[..12]) {
        assert!(got.contains(&BASE64.encode(u.tlv_encode())), "seq {}", u.sequence_number);
    }
}

/// An update no relay takes is said to be undelivered, so the challenge is not counted answered;
/// the rest of the answer is out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_that_cannot_be_delivered_is_no_answer() {
    let mut net = TestNet::new(100).await;
    net.relay = spawn_relay_taking(10_000).await;
    let mut all = updates(6);
    all.push(BASE64.encode(vec![9u8; 12_000]));
    let us = net.node(3).await;
    let sent = us
        .node
        .nostr
        .publish_spend_challenge_event(KIND_CHALLENGE_ANSWER, &hex::encode(LEDGER), &"20".repeat(32), &"e7".repeat(32), &all)
        .await;
    assert!(sent.is_err(), "{sent:?}");
    all.pop();
    assert!(read(&net, 4).await == sorted(all), "the rest is read");
}

/// The wallet's, the CLI's and the bridge's client reads what the library's own drops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_client_of_ours_reads_a_large_event() {
    let keys = nostr_sdk::Keys::generate();
    let event = nostr_sdk::EventBuilder::new(nostr_sdk::Kind::Custom(9100), "x".repeat(100_000))
        .sign_with_keys(&keys)
        .unwrap();
    let relay = super::test_net::spawn_relay_with(vec![event.clone()]).await;
    let read = |client: nostr_sdk::Client| {
        let (relay, id) = (relay.clone(), event.id);
        async move {
            client.add_relay(relay).await.unwrap();
            client.connect().await;
            let filter = nostr_sdk::Filter::new().id(id);
            let wait = Some(std::time::Duration::from_secs(3));
            client.fetch_events(vec![filter], wait).await.unwrap().len()
        }
    };
    assert_eq!(read(crate::nostr::client(keys.clone())).await, 1);
    assert_eq!(read(nostr_sdk::Client::new(keys)).await, 0, "the library's limit");
}

/// A ledger id is hex. One cut inside a longer character was a panic in eight handlers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_for_no_ledger_is_dropped() {
    let net = TestNet::new(100).await;
    let m = net.node(10).await;
    let who = nostr_sdk::Keys::generate();
    let ask = |l: &str| {
        nostr_sdk::EventBuilder::new(nostr_sdk::Kind::Custom(20101), "{}")
            .tag(nostr_sdk::Tag::parse(["l", l]).unwrap())
            .tag(nostr_sdk::Tag::parse(["action", "consent_request"]).unwrap())
            .sign_with_keys(&who)
            .unwrap()
    };
    let read = |l: &str| m.node.nostr.process_ledger_request(&ask(l)).is_ok();
    assert!(read(&"ab".repeat(32)));
    assert!(!read(&format!("{}€{}", "a".repeat(15), "b".repeat(46))));
}
