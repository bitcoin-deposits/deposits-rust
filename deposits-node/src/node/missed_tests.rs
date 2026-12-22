//! Members that were not listening while the others acted on a dispute (missed.rs), by whole nodes.

use super::missed::{walk_events, Walk};
use super::named_dispute_tests::{convicts, Spread};
use super::repeat_proof_tests::{proof, signed};
use super::test_net::{cap, give, mute, spawn_relay_that, spawn_relay_with, stall, Chain, TestNet};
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

impl Spread {
    /// All three enter and arm; then the third puts 3,000 junk events under its own key and the
    /// ledger's tag, at a relay that gives 500 at a time.
    async fn flood_by_the_third(&self) {
        let s = self;
        for i in 0..3 {
            s.dispute(i, s.tip).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let keys = Keys::new(s.ms[2].kp.secret_key().into());
        let now = Timestamp::now().as_u64();
        let junk = |n: u64| {
            EventBuilder::new(Kind::Custom(9100), format!("{n}"))
                .tag(Tag::parse(["d", &s.id[..16]]).unwrap())
                .tag(Tag::parse(["t", "57"]).unwrap())
                .custom_created_at(Timestamp::from(now + 10 + n / 600))
                .sign_with_keys(&keys)
                .unwrap()
        };
        give(&s.net.relay, (0..3_000).map(junk).collect());
        // a page is what a relay gives, not what is asked for
        cap(&s.net.relay, 500);
        s.mine(1);
    }
}

/// A member that publishes without end under its own key kept every read of the dispute unfinished, and
/// nobody confiscated. Past a limit its arm counts for nothing, for builder and voters alike; its entry
/// still does, and what the others confiscate a judge excuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_floods_the_dispute_loses_its_arm_and_stops_nobody() {
    let s = Spread::new().await;
    s.flood_by_the_third().await;
    let armed = |ups: &[deposits_core::SignedLedgerUpdate]| {
        let mut who: Vec<_> = ups
            .iter()
            .filter(|u| deposits_core::vault_spend::op_is(&u.message, 57))
            .map(|u| u.operator_id)
            .collect();
        who.sort();
        who
    };
    let mut honest = vec![s.ms[0].pk(), s.ms[1].pk()];
    honest.sort();
    for m in &s.ms {
        let ups = m.node.fetch_dispute_whole(&s.id).await.unwrap();
        assert_eq!(armed(&ups), honest, "one reading for all");
    }
    // what a ruleset whose entries need no grounds asks for
    let found = s.ms[1].node.fetch_quorum_expired_inline_evidence(&s.id);
    assert!(found.await.is_some());
    let (tx, h) = s.confiscate(0).await;
    // the spend, judged on the dispute read whole
    let judge = s.net.node(77).await;
    judge.hold(&s.chain);
    let whole = judge.node.fetch_dispute_whole(&s.id).await.unwrap();
    let ups = judge.node.with_held(&s.id, whole);
    let manifests = judge.node.arm_manifests(&s.id, 1, &ups, None).await.unwrap();
    assert!(!manifests.is_empty(), "the spend's manifest is published");
    let named = judge.node.named_disputes(&ups, &manifests, Some(h)).await;
    super::confiscation_rebuild::rebuild_matching_manifest(
        &*judge.node.wallet.chain_backend(),
        &s.chain.id,
        bitcoin::Network::Regtest,
        &tx,
        Some(h),
        &named,
    )
    .unwrap();
}

/// And a judge that holds no replica reads past the flood by itself: it used to stop there, and to
/// hold an honest confiscation against its signers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_judge_without_a_replica_reads_past_a_members_flood() {
    let s = Spread::new().await;
    s.flood_by_the_third().await;
    let (tx, h) = s.confiscate(0).await;
    let judge = s.net.node(77).await;
    assert!(s.excused(&judge, &tx, h).await);
}

/// The limit on one member's events counts what that key published. Who signed the update inside is
/// another matter: anyone can publish an honest member's arm again and again, and it keeps its arm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copies_a_stranger_publishes_count_against_nobody() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    s.mine(6); // the arm window closes
    let arms = |ups: &[deposits_core::SignedLedgerUpdate]| {
        let arm = |u: &&deposits_core::SignedLedgerUpdate| {
            deposits_core::vault_spend::op_is(&u.message, 57)
        };
        ups.iter().filter(arm).cloned().collect::<Vec<_>>()
    };
    let arm = arms(&s.ms[0].node.fetch_dispute_whole(&s.id).await.unwrap())
        .into_iter()
        .find(|u| u.operator_id == s.ms[2].pk())
        .unwrap();
    use base64::Engine;
    let content = base64::engine::general_purpose::STANDARD
        .encode(deposits_core::TlvEncode::tlv_encode(&arm));
    let (stranger, now) = (Keys::generate(), Timestamp::now().as_u64());
    let copy = |n: u64| {
        EventBuilder::new(Kind::Custom(9100), content.clone())
            .tag(Tag::parse(["d", &s.id[..16]]).unwrap())
            .tag(Tag::parse(["t", "57"]).unwrap())
            .tag(Tag::parse(["x", &n.to_string()]).unwrap())
            .custom_created_at(Timestamp::from(now + 10 + n / 600))
            .sign_with_keys(&stranger)
            .unwrap()
    };
    // more than one key may publish; so many that each member is asked for by name
    give(&s.net.relay, (0..26_000).map(copy).collect());
    for m in &s.ms {
        let ups = m.node.fetch_dispute_whole(&s.id).await.unwrap();
        assert_eq!(arms(&ups).len(), 3);
    }
}

/// A judge's read of a ledger stops after four pages with nothing of it in them, so on a relay that gives
/// 500 at a time a flood hides a whole dispute. What excuses the honest signers then is what they answered
/// to the challenge, which the same flood, of updates and of answers, must not hide. As cl-deposits' gate
/// "a flood that hides the dispute from a judge convicts nobody who answered".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_that_hides_the_dispute_convicts_nobody_who_answered() {
    flooded_judge(true).await;
}

/// Nor one whose answer nobody published: the judge reads the members' updates by their own keys,
/// to the end. And where the relay does not finish those, there is no verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_that_hides_the_dispute_convicts_nobody_unanswered() {
    flooded_judge(false).await;
}

async fn flooded_judge(answered: bool) {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    s.mine(6); // the arm window closes
    let (tx, h) = s.confiscate(0).await;
    let judge = s.net.node(77).await;
    judge.hold(&s.chain);
    use bitcoin::hashes::Hash;
    let anchor = deposits_core::tapscript_reserves::anchor_of(&tx).unwrap();
    if answered {
        judge
            .node
            .nostr
            .publish_spend_challenge_event(
                deposits_nostr::KIND_SPEND_CHALLENGE,
                &s.id,
                &hex::encode(tx.compute_txid().to_byte_array()),
                &hex::encode(anchor),
                &[],
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        s.ms[1].node.answer_spend_challenges().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let member = Keys::new(s.ms[2].kp.secret_key().into());
    let (stranger, now) = (Keys::generate(), Timestamp::now().as_u64());
    let junk = |kind: u16, n: u64, by: &Keys| {
        EventBuilder::new(Kind::Custom(kind), format!("{{\"junk\":{n}}}"))
            .tag(Tag::parse(["d", &s.id[..16]]).unwrap())
            .tag(Tag::parse(["t", "57"]).unwrap())
            .custom_created_at(Timestamp::from(now + 10 + n / 600))
            .sign_with_keys(by)
            .unwrap()
    };
    give(
        &s.net.relay,
        (0..3_000)
            .flat_map(|n| {
                let by = if n % 2 == 0 { &member } else { &stranger };
                // a member's own crowd hides its own arm, which its answer still shows
                let of = if answered { &member } else { &stranger };
                [junk(9100, n, of), junk(9112, n, by)]
            })
            .collect(),
    );
    // A relay that seems to hold nothing of the ledger is no place to judge by, so the flood leaves
    // one update of its chain in sight.
    use base64::Engine;
    let open = base64::engine::general_purpose::STANDARD
        .encode(deposits_core::TlvEncode::tlv_encode(&s.chain.updates[0]));
    let seen = EventBuilder::new(Kind::Custom(9100), open)
        .tag(Tag::parse(["d", &s.id[..16]]).unwrap())
        .custom_created_at(Timestamp::from(now + 60))
        .sign_with_keys(&stranger)
        .unwrap();
    give(&s.net.relay, vec![seen]);
    cap(&s.net.relay, 500);
    judge
        .node
        .nostr
        .client()
        .connect_with_timeout(Duration::from_secs(5))
        .await;
    let read = judge.node.fetch_all_ledger_updates_paginated(&s.id).await;
    let armed = |u: &&deposits_core::SignedLedgerUpdate| {
        deposits_core::vault_spend::op_is(&u.message, 57)
    };
    assert_eq!(read.iter().filter(armed).count(), 3, "every paged read finds them by name");
    let convicted = convicts(&s, &judge, &tx, h, &s.ms[0]).await;
    assert!(!convicted, "an honest signer");
    let verdict = |tx: bitcoin::Transaction| {
        let (n, id) = (judge.node.clone(), s.id.clone());
        async move {
            n.confiscation_verdict(&id, &tx, Some(h), super::confiscation_rebuild::Asker::Watch)
                .await
        }
    };
    // a spend that is no confiscation of it, so that nothing excuses it
    let mut other = tx.clone();
    other.output[0].value = bitcoin::Amount::from_sat(1_000);
    assert_eq!(verdict(other.clone()).await, Some(false), "read to the end");
    super::test_net::mute(&s.net.relay, true);
    assert_eq!(
        verdict(other).await,
        None,
        "a relay that does not finish found nothing out"
    );
    super::test_net::mute(&s.net.relay, false);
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
    let named = s.ms[0].node.arm_manifests(&s.id, 1, &ups, None).await.unwrap();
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
    s.mine(6); // the arm window closes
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
    for _ in 0..120 {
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
    // one that takes longer than a pass gives it is read again
    let mut passes = 0;
    while !m.node.read_missed_proofs().await {
        passes += 1;
        assert!(passes < 10, "never read through");
    }
    assert_eq!(signed(&net, &m, &c).await.0, 1);
    assert!(m.node.read_missed_proofs().await);
    assert_eq!(signed(&net, &m, &c).await.0, 1);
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

/// A member's connection drops while the others enter and arm, and comes back by itself, with no
/// restart: cut off it does nothing, and then it confiscates with everyone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_connection_that_comes_back_misses_nobody() {
    let s = Spread::new().await;
    let m = &s.ms[0];
    for _ in 0..50 {
        if s.ms[1].node.fetch_dispute_whole(&s.id).await.unwrap().len() == s.chain.updates.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let w = wire(&s.net.relay).await;
    w.carry(m, &s.net.relay).await;
    s.dispute(0, s.tip).await;
    assert!(m.node.read_missed_proofs().await);
    let mark = || std::fs::read_to_string(m.node.data_dir.join("read_through")).unwrap();
    std::fs::write(m.node.data_dir.join("read_through"), "1700000000").unwrap();

    w.cut.send(true).unwrap();
    w.settled(m, false).await;
    for i in [1, 2] {
        s.dispute(i, s.tip).await;
    }
    // a send does not wait for the relay to have it
    let armed = |u: &deposits_core::SignedLedgerUpdate| {
        deposits_core::vault_spend::op_is(&u.message, 57)
    };
    for n in 0.. {
        let ups = s.ms[1].node.fetch_dispute_whole(&s.id).await.unwrap();
        if ups.into_iter().filter(armed).count() == 3 {
            break;
        }
        assert!(n < 100, "the relay never had the three arms");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    s.mine(1);
    assert!(m.node.fetch_dispute_whole(&s.id).await.is_err());
    assert!(!m.node.read_missed_proofs().await);
    assert_eq!(mark(), "1700000000", "the mark waits");
    m.node.initiate_confiscations().await;
    assert!(m.node.pending_confiscations.lock().unwrap().is_empty());

    w.cut.send(false).unwrap();
    w.settled(m, true).await;
    assert!(m.node.read_missed_proofs().await);
    assert_ne!(mark(), "1700000000");
    let (tx, h) = s.confiscate(0).await;
    let ups = m.node.fetch_dispute_whole(&s.id).await.unwrap();
    let named = m.node.arm_manifests(&s.id, 1, &ups, None).await.unwrap();
    assert!(
        !named.is_empty() && named.iter().all(|a| a.len() == 3),
        "{named:?}"
    );
    for j in &s.ms {
        assert!(s.excused(j, &tx, h).await);
    }
}

/// A proof without a verdict waits in memory: the mark on disk, from which a restart reads on, waits too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_mark_stays_while_a_proof_waits_for_a_verdict() {
    let net = TestNet::new(100).await;
    let m = net.node(10).await;
    let c = ledger(&net, &[m.kp, vkp(11), vkp(12)], 3);
    m.hold(&c);
    let mark = || std::fs::read_to_string(m.node.data_dir.join("read_through")).ok();
    let (lid, broadcast) = (hex::encode(c.id), proof(&c, c.updates.len() - 1, 1));
    let hash = broadcast.proof.proof_hash();
    let waits = deposits_nostr::FraudProofEvent {
        broadcast,
        event_id: String::new(),
        sender: String::new(),
    };
    let now = std::time::Instant::now();
    let parked = || m.node.parked_fraud_proofs.lock().unwrap();
    parked().park(&lid, hash, vec![(lid.clone(), 10_000)], waits, now, &|_| Some(1));
    assert!(m.node.read_missed_proofs().await);
    assert_eq!(mark(), None, "one waits");
    parked().take_ready(now, &|_| Some(10_000), false);
    assert_eq!(parked().len(), 0);
    assert!(m.node.read_missed_proofs().await);
    assert!(mark().is_some(), "none waits");
}
