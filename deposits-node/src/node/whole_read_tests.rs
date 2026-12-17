//! Reads that decide whether someone is accused, or whether we sign, over a relay of limited speed
//! that holds what anyone can publish.

use super::test_net::{spawn_slow_relay, Chain, TestNet};
use nostr_sdk::{Event, EventBuilder, Filter, Keys, Kind, Tag};

/// 120 kB a second, and nearly the 70 KiB an event may have: a page of twenty takes ten seconds.
const RATE: u64 = 120_000;
const LARGE: usize = 60_000;

fn dated(keys: &Keys, kind: u16, l: &str, n: u64, at: u64, content: String) -> Event {
    EventBuilder::new(Kind::Custom(kind), content)
        .tag(Tag::parse(["l", l]).unwrap())
        .tag(Tag::parse(["d", &l[..16]]).unwrap())
        .tag(Tag::parse(["n", &n.to_string()]).unwrap())
        .custom_created_at(at.into())
        .sign_with_keys(keys)
        .unwrap()
}

/// Anyone can publish large answers under a ledger's tag, and so can the thief, who sat on it. An
/// honest signer's small one is read all the same: a judge that misses it accuses the signer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_answers_hide_no_members_answer() {
    let l = "ab".repeat(32);
    let (honest, thief, stranger) = (Keys::generate(), Keys::generate(), Keys::generate());
    let answer = |n: usize| {
        serde_json::json!({"challenged_ledger_id": l, "updates": ["x".repeat(n)]}).to_string()
    };
    let mut held = Vec::new();
    for i in 0..32 {
        held.push(dated(&stranger, 9112, &l, 0, 5_000 + i, answer(LARGE)));
    }
    for i in 0..40 {
        // half of them in one second
        held.push(dated(&thief, 9112, &l, 0, 4_000 + (i / 20) * i, answer(LARGE)));
    }
    held.push(dated(&honest, 9112, &l, 0, 1_000, answer(10)));
    let mut net = TestNet::new(100).await;
    net.relay = spawn_slow_relay(held, RATE).await;
    let m = net.node(10).await;
    let seats = [&thief, &honest].map(|k| k.public_key().to_bytes());
    let got = m.node.nostr.fetch_challenge_answers(&l, &seats).await.unwrap();
    assert!(
        got.iter().any(|(who, _)| *who == honest.public_key()),
        "{} answers, none the signer's",
        got.len()
    );
}

/// Where the answers cannot be read, the arm manifests among them are not "none published": the
/// judge is told. So it is where we know nobody to ask for by name and there is more than we read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manifests_that_cannot_be_read_are_not_none() {
    let l = "ab".repeat(32);
    let stranger = Keys::generate();
    let body = serde_json::json!({"challenged_ledger_id": l, "updates": ["x".repeat(LARGE)]});
    let held = (0..8).map(|i| dated(&stranger, 9112, &l, 0, 5_000 + i, body.to_string()));
    let mut net = TestNet::new(100).await;
    net.relay = spawn_slow_relay(held.collect(), 1_000).await;
    let m = net.node(10).await;
    assert!(m.node.arm_manifests(&l, 1, &[]).await.is_empty());
    assert_eq!(m.node.handler.answers_unread(&l), 1);
}

/// What we signed at a sequence is found below what a stranger published there, by the node and by
/// the recovery commands, and neither signs when it cannot tell.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_we_signed_is_found_below_a_flood_or_nothing_is_signed() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::TlvEncode;
    let mut net = TestNet::new(100).await;
    let me = net.node(10).await.kp;
    let mut c = Chain::open(&me, "bcrt1qsignonce", 0, 0);
    c.push(&me, deposits_core::messages::LedgerOperation::LedgerClose, 100, &[]);
    let ours = c.updates[1].clone();
    let l = hex::encode(c.id);
    let stranger = Keys::generate();
    let mut held: Vec<_> = (0..40)
        .map(|i| dated(&stranger, 9100, &l, 1, 5_000 + i, "x".repeat(LARGE)))
        .collect();
    held.push(dated(&stranger, 9100, &l, 1, 1_000, STANDARD.encode(ours.tlv_encode())));
    net.relay = spawn_slow_relay(held, RATE).await;
    let m = net.node(11).await;
    let found = m.node.nostr.fetch_ledger_updates_at_seq(&l, 1).await.unwrap();
    assert_eq!(found, [ours.clone()]);

    let mut draft = ours.clone();
    draft.block_height += 1;
    let client = nostr_sdk::Client::new(Keys::generate());
    client.add_relay(&net.relay).await.unwrap();
    client.connect().await;
    let guard = crate::node_cli::recovery::not_signed_on_relay;
    let no = guard(&client, &l, &draft).await.unwrap_err();
    assert!(no.contains("we already signed seq 1"), "{no}");
    // elsewhere we may
    draft.sequence_number = 2;
    draft.previous_hash = [9; 32];
    guard(&client, &l, &draft).await.unwrap();
    // no relay to ask
    client.disconnect().await.unwrap();
    let no = guard(&client, &l, &draft).await.unwrap_err();
    assert!(no.contains("cannot tell"), "{no}");
    m.node.nostr.fetch_client().disconnect().await.unwrap();
    assert!(m.node.nostr.fetch_ledger_updates_at_seq(&l, 1).await.is_err());
}

/// The bounds are said when they end a read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bounded_read_says_so() {
    let (l, who) = ("ab".repeat(32), Keys::generate());
    let held = (0..40).map(|i| dated(&who, 9100, &l, 1, 5_000 + i, "x".into())).collect();
    let mut net = TestNet::new(100).await;
    net.relay = super::test_net::spawn_relay_with(held).await;
    let m = net.node(10).await;
    let f = Filter::new().kind(Kind::Custom(9100));
    let read = |n, bytes| crate::nostr::read_whole(m.node.nostr.fetch_client(), &f, n, bytes);
    let all = read(5_000, 1 << 20).await.unwrap();
    assert!(all.finished && all.events.len() == 40);
    assert!(!read(10, 1 << 20).await.unwrap().finished);
    assert!(!read(5_000, 10).await.unwrap().finished);
}
