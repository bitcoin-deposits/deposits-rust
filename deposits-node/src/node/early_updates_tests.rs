//! A member behind its operator, over whole nodes (test_net.rs).

use super::super::request_handlers::cosign::CosignRelayCatchUp;
use super::super::test_net::{Chain, TestNet, TestNode};
use super::*;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use deposits_core::messages::LedgerOperation;
use deposits_core::types::CosignEntry;
use std::time::{Duration, Instant};

fn kp(seed: u8) -> Keypair {
    Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[seed; 32]).unwrap(),
    )
}

/// `op`'s ledger `name` with `n` updates, before its first quorum.
fn chain(op: &Keypair, name: &str, n: usize) -> Chain {
    let mut c = Chain::open(op, name, 0, 0);
    while c.updates.len() < n {
        let quorum_member = kp(100 + c.updates.len() as u8).public_key();
        let o = LedgerOperation::QuorumRemoveMember {
            quorum_member,
            operator_signature: [0; 64],
        };
        c.push(op, o, 20, &[]); // no quorum is seated
    }
    c
}

/// `c` as it stood after its first `n` updates.
fn first(c: &Chain, n: usize) -> Chain {
    let mut c = c.clone();
    c.updates.truncate(n);
    c
}

/// `m` is a member of each of `of`.
fn join(m: &TestNode, of: &[&Chain]) {
    let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
    for c in of {
        let o = LedgerOperation::QuorumJoin {
            operator_id: c.opener,
            ledger_id: hex::encode(c.id),
            membership_expires: 90_000,
        };
        own.push(&m.kp, o, 20, &[]);
    }
    m.hold(&own);
}

fn next(m: &TestNode, c: &Chain) -> u64 {
    m.ledger(&hex::encode(c.id)).next_sequence()
}

async fn until(secs: u64, f: impl Fn() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    f()
}

async fn publisher(net: &TestNet) -> crate::nostr::NostrTransport {
    crate::nostr::NostrTransport::new(kp(77).secret_key(), vec![net.relay.clone()])
        .await
        .unwrap()
}

/// `u` published an hour ago: a relay has it, a live subscription does not deliver it.
async fn publish_old(p: &crate::nostr::NostrTransport, u: &SignedLedgerUpdate) {
    let hour_ago = nostr_sdk::Timestamp::now().as_u64() - 3600;
    p.broadcast_ledger_update_at(u, Some(hour_ago))
        .await
        .unwrap();
}

fn arrived(u: &SignedLedgerUpdate) -> InboundLedgerUpdate {
    InboundLedgerUpdate {
        ledger_id: u.ledger_id_hex(),
        update: u.clone(),
        timestamp: 0,
        event_id: String::new(),
    }
}

/// What a stranger can publish in the operator's name: `c`'s update at `seq`, unsigned.
fn forged(c: &Chain, seq: u64) -> SignedLedgerUpdate {
    let mut u = c.updates.last().unwrap().clone();
    u.sequence_number = seq;
    u.previous_hash = [seq as u8; 32];
    u.operator_signature = [7; 64];
    u.content_hash = u.compute_hash();
    u
}

/// ref7 on cf8070915574e70a, 2026-12-16 04:48:08: the committed update arrives one early, the
/// cosign path then fetches the one before it, and nothing more is ever published. No background
/// fill runs here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_that_came_early_is_applied_when_the_cosign_path_closes_the_gap() {
    let net = TestNet::new(100).await;
    let mut m = net.node(10).await;
    let c = chain(&kp(1), "bcrt1qlive", 6);
    let id = hex::encode(c.id);
    join(&m, &[&c]);
    m.hold(&first(&c, 4));
    m.start().await;
    let p = publisher(&net).await;

    p.broadcast_ledger_update(&c.updates[5]).await.unwrap();
    let hash = c.updates[5].content_hash;
    let came = || {
        let store = m.node.handler.event_store.lock().unwrap();
        store.get(&hash).is_some()
    };
    assert!(until(10, came).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(next(&m, &c), 4);

    publish_old(&p, &c.updates[4]).await;
    let closed = CosignRelayCatchUp::Fetched { caught_up: true };
    // Again while the fetch client is still connecting.
    for _ in 0..4 {
        if m.node.cosign_catch_up_from_relay(&id, 5).await == closed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2100)).await;
    }
    assert!(next(&m, &c) >= 5, "the cosign path closed the gap");
    assert!(
        until(10, || next(&m, &c) == 6).await,
        "still one update behind"
    );
    // The fetch may bring both updates, so the last can be applied before the run loop lets its
    // held copy go.
    let let_go = || m.node.early_updates.lock().unwrap().by_ledger.is_empty();
    assert!(until(10, let_go).await, "still held after it was applied");
}

/// The cosign request handler hands waiting updates straight to the ledger actors: one it finds
/// early is kept too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_early_update_drained_before_a_cosign_is_kept() {
    let net = TestNet::new(100).await;
    let m = net.node(10).await;
    let c = chain(&kp(1), "bcrt1qlive", 6);
    let id = hex::encode(c.id);
    join(&m, &[&c]);
    m.hold(&first(&c, 4));
    m.node.start().await.unwrap();
    let p = publisher(&net).await;
    p.broadcast_ledger_update(&c.updates[5]).await.unwrap();
    for _ in 0..40 {
        let _ = m.node.nostr.process_events_with_timeout(20).await;
    }
    let now = nostr_sdk::Timestamp::now().as_u64();
    let request = crate::nostr::LedgerRequest {
        action: "cosign_update".into(),
        ledger_id: id.clone(),
        params: serde_json::json!({}),
        event_id: "e1".into(),
        sender: kp(77).x_only_public_key().0.to_string(),
        timestamp: now,
        gift_wrap_sender: None,
        subkey_account: None,
        subkey_attestation: None,
        addressee: None,
    };
    m.node.handle_ledger_request(request).await;
    assert!(m.node.nostr.try_recv_ledger_update().is_none(), "drained");
    assert_eq!(m.node.live_gaps(), HashSet::from([id]));

    m.node.handle_ledger_update(arrived(&c.updates[4])).await;
    assert!(until(5, || next(&m, &c) == 5).await);
    m.node.replay_early_updates().await;
    assert!(until(5, || next(&m, &c) == 6).await);
}

/// The whole run loop: a member restarts among many ledgers, one of which is really behind, while
/// a stranger publishes updates ahead of all of them. One routine refresh a cycle (2 s here) would
/// take minutes to reach it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_gap_is_repaired_before_the_routine_refreshes_whatever_strangers_publish() {
    let net = TestNet::new(100).await;
    let m = net.node(10).await;
    let op = kp(1);
    let live = chain(&op, "bcrt1qlive", 6);
    // Their operator signs past an update no relay has.
    let holes: Vec<Chain> = (0..20)
        .map(|i| chain(&op, &format!("bcrt1qhole{i}"), 6))
        .collect();
    let routine: Vec<Chain> = (0..120)
        .map(|i| chain(&op, &format!("bcrt1qroutine{i}"), 4))
        .collect();
    let mut all: Vec<&Chain> = routine.iter().chain(&holes).collect();
    all.push(&live);
    join(&m, &all);
    for c in &all {
        m.hold(&first(c, 4));
    }
    let p = publisher(&net).await;
    publish_old(&p, &live.updates[4]).await;
    m.node.start().await.unwrap();

    let id = |c: &Chain| hex::encode(c.id);
    let fetched = |of: &[Chain]| {
        let times = m.node.last_relay_fetch_times.lock().unwrap();
        of.iter().filter(|c| times.contains_key(&id(c))).count()
    };
    let checks = async {
        for c in &all {
            for seq in [9, 10] {
                p.broadcast_ledger_update(&forged(c, seq)).await.unwrap();
            }
        }
        p.broadcast_ledger_update(&live.updates[5]).await.unwrap();
        assert!(
            until(12, || next(&m, &live) == 6).await,
            "still behind, after {} routine refreshes",
            fetched(&routine)
        );
        assert!(m.node.live_gaps().is_empty(), "a stranger's is no evidence");

        // Gaps nothing can fill do not take the routine refreshes' turns.
        for c in &holes {
            p.broadcast_ledger_update(&c.updates[5]).await.unwrap();
        }
        assert!(until(5, || m.node.live_gaps().len() == holes.len()).await);
        let before = (fetched(&routine), fetched(&holes));
        tokio::time::sleep(Duration::from_secs(12)).await;
        let after = (fetched(&routine), fetched(&holes));
        assert!(after.0 >= before.0 + 4, "{before:?} {after:?}");
        assert!(after.1 >= before.1 + 4, "{before:?} {after:?}");
    };
    tokio::select! {
        r = m.node.run() => panic!("the run loop ended: {r:?}"),
        _ = checks => {}
    }
}

/// Only what the operator signed is held, whole and unaltered, and only so many, nearest first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_buffer_is_the_operators_alone_and_bounded() {
    let net = TestNet::new(100).await;
    let m = net.node(10).await;
    let c = chain(&kp(1), "bcrt1qlive", 40);
    let other = chain(&kp(1), "bcrt1qother", 6);
    let id = hex::encode(c.id);
    join(&m, &[&c]);
    m.hold(&first(&c, 4));
    m.hold(&first(&other, 4));
    let held = || -> Vec<u64> {
        let early = m.node.early_updates.lock().unwrap();
        early.by_ledger.get(&id).map_or(Vec::new(), |h| {
            h.iter().map(|u| u.update.sequence_number).collect()
        })
    };

    let mut junk: Vec<_> = (5..300).map(|s| forged(&c, s)).collect();
    // Copies of an update the operator signed with two cosignatures, altered where its signature
    // does not reach.
    let mut cosigned = first(&c, 5);
    let op = LedgerOperation::QuorumRemoveMember {
        quorum_member: kp(200).public_key(),
        operator_signature: [0; 64],
    };
    cosigned.push(&kp(1), op, 20, &[&kp(31), &kp(32)]);
    let cosigned = cosigned.updates.pop().unwrap();
    assert!(cosigned.verify_authentic().is_ok());
    for i in 1..=40 {
        let mut u = cosigned.clone();
        u.cosignatures[0].member_ledger_hash = [i; 32];
        u.content_hash = u.compute_hash();
        assert!(u.verify_operator_signature().is_ok());
        junk.push(u);
        let mut u = cosigned.clone();
        u.content_hash = [i; 32];
        junk.push(u);
        let mut u = cosigned.clone();
        u.cosignatures.push(CosignEntry {
            cosigner_pubkey: kp(33).public_key(),
            cosign_signature: [i; 64],
            member_ledger_hash: [0; 32],
        });
        u.content_hash = u.compute_hash();
        junk.push(u);
    }
    for u in &junk {
        m.node.handle_ledger_update(arrived(u)).await;
    }
    assert!(held().is_empty());
    assert!(m.node.live_gaps().is_empty());
    assert!(m.node.stale_joined_ledgers.lock().unwrap().is_empty());
    // A ledger we are no member of.
    let u = arrived(&other.updates[5]);
    m.node.handle_ledger_update(u.clone()).await;
    assert!(!m.node.hold_early_update(&u));

    for u in c.updates[5..].iter().rev() {
        m.node.handle_ledger_update(arrived(u)).await;
        m.node.handle_ledger_update(arrived(u)).await;
    }
    let nearest: Vec<u64> = (5..5 + EARLY_CAP_PER_LEDGER as u64).collect();
    assert_eq!(held(), nearest);

    // And they all apply, once the one missing arrives.
    m.node.handle_ledger_update(arrived(&c.updates[4])).await;
    for _ in 0..400 {
        m.node.replay_early_updates().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        if held().is_empty() {
            break;
        }
    }
    let reached = 5 + EARLY_CAP_PER_LEDGER as u64;
    assert!(until(5, || next(&m, &c) == reached).await);
}

/// A ledger disputed while an update waits: the update is let go, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disputed_ledger_holds_nothing() {
    let net = TestNet::new(100).await;
    let m = net.node(10).await;
    let c = chain(&kp(1), "bcrt1qlive", 6);
    let id = hex::encode(c.id);
    join(&m, &[&c]);
    m.hold(&first(&c, 4));
    m.node.handle_ledger_update(arrived(&c.updates[5])).await;
    assert_eq!(m.node.live_gaps().len(), 1);
    let ledger = m.node.handler.ledgers.lock().unwrap()[&id].clone();
    ledger.write().unwrap().state.dispute_state = DisputeState::Disputed;
    assert!(m.node.live_gaps().is_empty());
    m.node.replay_early_updates().await;
    assert!(m.node.early_updates.lock().unwrap().by_ledger.is_empty());
}

/// Updates in order are applied as they come; none is held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn updates_in_order_are_never_held() {
    let net = TestNet::new(100).await;
    let m = net.node(10).await;
    let c = chain(&kp(1), "bcrt1qlive", 12);
    join(&m, &[&c]);
    m.hold(&first(&c, 4));
    for (i, u) in c.updates.iter().enumerate().skip(4) {
        m.node.handle_ledger_update(arrived(u)).await;
        assert!(m.node.early_updates.lock().unwrap().by_ledger.is_empty());
        assert!(until(5, || next(&m, &c) == i as u64 + 1).await);
    }
    assert!(m.node.stale_joined_ledgers.lock().unwrap().is_empty());
    // The tip: another test caps this process's in-memory histories.
    let ledger = m.ledger(&hex::encode(c.id));
    assert_eq!(ledger.history.last(), c.updates.last());
}

#[test]
fn a_live_gap_goes_first_and_the_least_recently_fetched_of_them() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let mut ids = s(&["routine", "failing", "live-again", "live-new"]);
    let live: HashSet<String> = s(&["live-again", "live-new"]).into_iter().collect();
    let failures = HashMap::from([("failing".into(), 3), ("live-new".into(), 1)]);
    let fetched = HashMap::from([("live-again".into(), Instant::now())]);
    fill_order(&mut ids, &live, &failures, &fetched);
    assert_eq!(ids, s(&["live-new", "live-again", "routine", "failing"]));
}
