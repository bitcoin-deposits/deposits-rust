//! Members that were not listening while the others acted on a dispute (missed.rs), by whole nodes.

use super::missed::{walk_events, Walk};
use super::named_dispute_tests::Spread;
use super::repeat_proof_tests::{proof, signed};
use super::test_net::{mute, spawn_relay_that, spawn_relay_with, stall, Chain, TestNet};
use super::verified_inbound_tests::{kp as vkp, ledger, publisher};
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

/// A member that restarts after the others armed holds none of their entries: it reads them before it
/// builds, and its confiscation is over all of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_was_down_confiscates_with_everyone() {
    let s = Spread::new().await;
    // what the first member published for the world is on the relay before it goes
    for _ in 0..50 {
        if s.ms[1].node.fetch_dispute_whole(&s.id).await.unwrap().len() == s.chain.updates.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    s.ms[0].node.nostr.client().disconnect().await.unwrap();
    for i in [1, 2] {
        s.dispute(i, s.tip).await;
    }
    s.ms[0]
        .node
        .nostr
        .client()
        .connect_with_timeout(Duration::from_secs(5))
        .await;
    // as its main loop does on a reconnection
    s.ms[0]
        .node
        .nostr
        .refresh_global_subscription()
        .await
        .unwrap();
    s.dispute(0, s.tip).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    s.mine(1);
    let ups = s.ms[0].node.fetch_dispute_whole(&s.id).await.unwrap();
    let armed: std::collections::HashSet<_> = ups
        .iter()
        .filter(|u| {
            matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::DisputeArmed { .. })
            )
        })
        .map(|u| u.operator_id)
        .collect();
    assert_eq!(armed.len(), 3, "it reads every member's arm");
    let (tx, h) = s.confiscate(0).await;
    for m in &s.ms {
        assert!(s.excused(m, &tx, h).await);
    }
    let named = s.ms[0].node.arm_manifests(&s.id, 1, &ups).await;
    assert!(named.iter().all(|m| m.len() == 3), "{named:?}");
    assert!(!named.is_empty());
}

/// With a relay that does not finish answering, a builder builds nothing and a voter signs nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_the_relay_did_not_finish_confiscates_nothing() {
    let s = Spread::new().await;
    for i in [0, 1, 2] {
        s.dispute(i, s.tip).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    s.mine(1);
    // what it gives leaves out the arms the others signed: half a dispute passed for the whole
    stall(
        &s.net.relay,
        Some(|e| e.tags.iter().any(|t| t.as_slice() == ["t", "57"])),
        false,
    );
    let why = s.ms[0].node.fetch_dispute_whole(&s.id).await.unwrap_err();
    assert!(why.contains("waiting since 20"), "{why}");
    let waits = |i: usize| {
        let w = s.ms[i].node.dispute_waits.lock().unwrap();
        w.contains_key(&s.id)
    };
    assert!(waits(0));
    let pending = || s.ms[0].node.pending_confiscations.lock().unwrap().len();
    // nor one that gives everything and never says so
    for withheld in [
        (|e| e.tags.iter().any(|t| t.as_slice() == ["t", "57"])) as fn(&nostr_sdk::Event) -> bool,
        |_| false,
    ] {
        stall(&s.net.relay, Some(withheld), false);
        s.ms[0].node.initiate_confiscations().await;
        assert_eq!(pending(), 0);
    }
    // the builder read it whole; the voters it asks can not
    stall(&s.net.relay, Some(|_| false), true);
    s.ms[0].node.initiate_confiscations().await;
    assert_eq!(pending(), 1);
    for _ in 0..60 {
        if waits(1) && waits(2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(waits(1) && waits(2), "both were asked");
    tokio::time::sleep(Duration::from_secs(2)).await;
    s.ms[0].node.collect_confiscation_signatures().await;
    assert!(s.net.chain.spender(s.vault).is_none(), "nobody signed");
    stall(&s.net.relay, None, false);
    s.ms[0].node.pending_confiscations.lock().unwrap().clear();
    assert!(s.ms[0].node.fetch_dispute_whole(&s.id).await.is_ok());
    assert!(!waits(0));
    let (tx, h) = s.confiscate(0).await;
    assert!(s.excused(&s.ms[1], &tx, h).await);
}

/// A proof published while a member was down has it enter once it reads what it missed, and once only.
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
    assert_eq!(signed(&net, &m, &c).await.0, 0);
    mute(&net.relay, true);
    assert!(!m.node.read_missed_proofs().await);
    assert!(
        !m.node.data_dir.join("read_through").exists(),
        "no mark past what was not read"
    );
    mute(&net.relay, false);
    assert!(m.node.read_missed_proofs().await);
    assert_eq!(signed(&net, &m, &c).await.0, 1);
    assert!(m.node.read_missed_proofs().await);
    assert_eq!(signed(&net, &m, &c).await.0, 1);
}
