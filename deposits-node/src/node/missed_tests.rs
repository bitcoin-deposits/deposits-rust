//! Members that were not listening while the others acted on a dispute (missed.rs), by whole nodes.

use super::missed::{walk_events, Walk};
use super::named_dispute_tests::{convicts, Spread};
use super::repeat_proof_tests::{proof, signed};
use super::test_net::{cap, give, mute, spawn_relay_that, spawn_relay_with, stall, Chain, TestNet};
use super::verified_inbound_tests::{kp as vkp, ledger, publish_old, publisher};
use super::*;
use deposits_core::messages::LedgerOperation;
use deposits_core::TlvDecode;
use nostr_sdk::{Client, EventBuilder, Filter, Keys, Kind, Tag, Timestamp};
use std::time::Duration;

fn note(keys: &Keys, n: u64, at: u64) -> nostr_sdk::Event {
    EventBuilder::new(Kind::Custom(9100), format!("{n}"))
        .tag(Tag::parse(["d", "0011223344556677"]).unwrap())
        .custom_created_at(Timestamp::from(at))
        .sign_with_keys(keys)
        .unwrap()
}

async fn client(urls: &[&str]) -> Client {
    let c = Client::default();
    for u in urls {
        c.add_relay(*u).await.unwrap();
    }
    c.connect_with_timeout(Duration::from_secs(5)).await;
    c
}

async fn walked(c: &Client, pages: u32) -> (Walk, usize) {
    let mut n = 0;
    let end = walk_events(
        c,
        &Filter::new().kind(Kind::Custom(9100)),
        pages,
        Duration::from_secs(2),
        |_| n += 1,
    )
    .await;
    (end, n)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_walk_says_whether_it_finished() {
    let keys = Keys::generate();
    let events: Vec<_> = (0..1200).map(|n| note(&keys, n, 1_000 + n / 2)).collect();
    let whole = spawn_relay_with(events.clone()).await;
    let (mute, _) = spawn_relay_that(events.clone(), |nth, _| nth < 1).await;
    let c = client(&[&whole]).await;
    assert_eq!(walked(&c, 50).await, (Walk::Done, 1200));
    assert_eq!(walked(&c, 2).await.0, Walk::More);
    // it answers the first page and no other: the pool's own fetch calls that Ok
    assert_eq!(walked(&client(&[&mute]).await, 50).await.0, Walk::Cut);
    // one that finishes does not answer for one that does not
    assert_eq!(
        walked(&client(&[&whole, &mute]).await, 50).await.0,
        Walk::Cut
    );
    assert_eq!(
        walked(&client(&["ws://127.0.0.1:9/"]).await, 50).await,
        (Walk::Cut, 0)
    );
}

/// Events too large for a full page to arrive in time cut every read there was, and a quorum that must
/// read its dispute whole confiscated nothing. Fewer are asked for at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_that_cannot_arrive_is_asked_for_in_parts() {
    let keys = Keys::generate();
    let events: Vec<_> = (0..40).map(|n| note(&keys, n, 1_000 + n)).collect();
    let (few, _) = spawn_relay_that(events, |_, f| f[0].limit.is_some_and(|n| n <= 8)).await;
    assert_eq!(walked(&client(&[&few]).await, 50).await, (Walk::Done, 40));
}

/// Anyone can date as many events as it likes into another's second. Up to what the relay gives at once
/// all are seen; past it the walk goes on below, and does not say it saw everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_that_fills_a_page_is_read_or_owned_up_to() {
    let keys = Keys::generate();
    for (crowd, end, seen) in [(300, Walk::Done, 301), (700, Walk::Crowded, 501)] {
        let mut events: Vec<_> = (0..crowd).map(|n| note(&keys, n, 1_000)).collect();
        events.push(note(&keys, 9_999, 5));
        let relay = spawn_relay_with(events).await;
        assert_eq!(walked(&client(&[&relay]).await, 50).await, (end, seen));
    }
}

/// Paged by the oldest event of any relay's answer, what lay between was never asked of the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_relay_is_walked_by_itself() {
    let keys = Keys::generate();
    let deep: Vec<_> = (0..1200).map(|n| note(&keys, n, 10_000 + n)).collect();
    let old = vec![note(&keys, 9_999, 5)];
    let (a, b) = (spawn_relay_with(deep).await, spawn_relay_with(old).await);
    assert_eq!(
        walked(&client(&[&a, &b]).await, 50).await,
        (Walk::Done, 1201)
    );
}

/// A proof published while a member was down has it act once it reads what it missed, and once only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proof_sent_while_it_was_down_has_a_member_enter() {
    let net = TestNet::new(100).await;
    let m = net.node(10).await;
    let members = [m.kp, vkp(11), vkp(12)];
    let c = ledger(&net, &members, 3);
    m.hold(&c);
    let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
    let joined = LedgerOperation::QuorumJoin {
        operator_id: c.opener,
        ledger_id: hex::encode(c.id),
        membership_expires: 90_000,
    };
    own.push(&m.kp, joined, 20, &[]);
    m.hold(&own);
    net.chain.fund(m.script(), 1_000_000_000);
    // every update of it on the relay, as its operator published them
    let p = publisher(&net).await;
    for u in &c.updates {
        p.broadcast_ledger_update(u).await.unwrap();
    }
    p.broadcast_fraud_proof(&proof(&c, c.updates.len() - 1, 1))
        .await
        .unwrap();
    // under DEP-23 it enters nothing: it holds the proof as grounds for a removal (§5), once
    let held = || {
        crate::node::one_vault::removal_grounds(&m.node.data_dir, &hex::encode(c.id))
            .map_or(0, |g| g.proofs.len())
    };
    assert_eq!(held(), 0);
    mute(&net.relay, true);
    assert!(!m.node.read_missed_proofs().await);
    assert!(
        !m.node.data_dir.join("read_through").exists(),
        "no mark past what was not read"
    );
    mute(&net.relay, false);
    assert!(m.node.read_missed_proofs().await);
    assert_eq!(held(), 1);
    assert!(m.node.read_missed_proofs().await);
    assert_eq!(held(), 1);
}

/// What stands between a node and its relay: cut, it drops the connections and takes no new one.
struct Wire {
    url: String,
    cut: tokio::sync::watch::Sender<bool>,
}

async fn wire(relay: &str) -> Wire {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let to = relay.trim_start_matches("ws://").to_string();
    let (cut, is_cut) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        while let Ok((mut near, _)) = listener.accept().await {
            let (to, mut is_cut) = (to.clone(), is_cut.clone());
            tokio::spawn(async move {
                if *is_cut.borrow() {
                    return;
                }
                let Ok(mut far) = tokio::net::TcpStream::connect(to).await else {
                    return;
                };
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut near, &mut far) => {}
                    _ = is_cut.wait_for(|c| *c) => {}
                }
            });
        }
    });
    Wire { url, cut }
}

impl Wire {
    /// Every client of `m` reaches its relay over this wire.
    async fn carry(&self, m: &super::test_net::TestNode, relay: &str) {
        for c in [m.node.nostr.client(), m.node.nostr.fetch_client()] {
            c.remove_relay(relay).await.unwrap();
            c.add_relay(self.url.as_str()).await.unwrap();
            c.connect_with_timeout(Duration::from_secs(5)).await;
        }
        m.node.nostr.refresh_global_subscription().await.unwrap();
    }

    /// Wait until `m`'s clients are connected, or not; nothing here connects them.
    async fn settled(&self, m: &super::test_net::TestNode, up: bool) {
        for _ in 0..1200 {
            let mut now = Vec::new();
            for c in [m.node.nostr.client(), m.node.nostr.fetch_client()] {
                now.push(c.relays().await.values().all(|r| r.is_connected()));
            }
            if now.iter().all(|n| *n == up) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("its relay is not {}", if up { "back" } else { "gone" });
    }
}

/// An update published while a member's relay was away is asked for once it is back: nothing newer
/// need come to show the gap, as behind an operator gone silent nothing does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_sent_while_the_relay_was_away_is_fetched_when_it_is_back() {
    let net = TestNet::new(100).await;
    let m = net.node(10).await;
    let c = ledger(&net, &[m.kp, vkp(11), vkp(12)], 3);
    let (last, earlier) = c.updates.split_last().unwrap();
    let mut known = c.clone();
    known.updates = earlier.to_vec();
    m.hold(&known);
    let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
    let joined = LedgerOperation::QuorumJoin {
        operator_id: c.opener,
        ledger_id: hex::encode(c.id),
        membership_expires: 90_000,
    };
    own.push(&m.kp, joined, 20, &[]);
    m.hold(&own);
    publish_old(&net, earlier).await;
    let wire = wire(&net.relay).await;
    wire.carry(&m, &net.relay).await;
    m.node.start().await.unwrap();
    let tip = || m.ledger(&hex::encode(c.id)).history.last().unwrap().sequence_number;
    let checks = async {
        // what the start asks for has been asked for
        for _ in 0..300 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if m.node.stale_joined_ledgers.lock().unwrap().is_empty() {
                break;
            }
        }
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(tip(), earlier.last().unwrap().sequence_number);
        wire.cut.send(true).unwrap();
        wire.settled(&m, false).await;
        publish_old(&net, std::slice::from_ref(last)).await;
        wire.cut.send(false).unwrap();
        wire.settled(&m, true).await;
        for _ in 0..600 {
            if tip() == last.sequence_number {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("still at {} of {}", tip(), last.sequence_number);
    };
    tokio::select! {
        r = m.node.run() => panic!("the run loop ended: {r:?}"),
        _ = checks => {}
    }
}
