//! An advertisement's retraction (`advertise_retract`, NIP-09) and what the node says became of it.
//! cl-deposits' devnet relay refused every deletion (cl 4a475ac); the admin reply said
//! `"advertised": false` all the same, and a wallet still saw the operator (the reviewer, 2026-12-23).

use std::sync::{Arc, Mutex};

use super::acquisition_tests::kp;
use super::test_net::{spawn_relay_ruled, Rule, TestNet};

async fn advertised(net: &TestNet, seed: u8, lid: &str) -> crate::nostr::NostrTransport {
    let op = kp(seed);
    let t = crate::nostr::NostrTransport::new(op.secret_key(), vec![net.relay.clone()]).await.unwrap();
    let ad = crate::nostr::LedgerAdvertisement::new(
        lid.to_string(),
        op.public_key().to_string(),
        String::new(),
        "regtest".into(),
    );
    t.publish_ledger_advertisement(&ad).await.unwrap();
    t
}

fn adverts(stored: &Arc<Mutex<Vec<nostr_sdk::Event>>>) -> usize {
    stored.lock().unwrap().iter().filter(|e| e.kind.as_u16() == 39100).count()
}

/// A relay that refuses the deletion: the advert stays, and the reply says so, naming the relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retraction_a_relay_refuses_is_not_reported_as_done() {
    let base = TestNet::new(100).await;
    let stored: Arc<Mutex<Vec<nostr_sdk::Event>>> = Default::default();
    let refuses = |e: &nostr_sdk::Event| if e.kind.as_u16() == 5 { Rule::Refuse } else { Rule::Take };
    let net = base.on(spawn_relay_ruled(stored.clone(), refuses).await);
    let lid = "ab".repeat(32);
    let t = advertised(&net, 1, &lid).await;
    for _ in 0..100 {
        if adverts(&stored) == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(adverts(&stored), 1, "the advert is on the relay");
    let r = t.delete_ledger_advertisement(&lid).await.unwrap();
    let reply = r.reply(&lid);
    println!("RETRACT refused: {reply}");
    assert_eq!(adverts(&stored), 1, "the relay refused: the advert is still served");
    assert_eq!(reply["advertised"], true, "{reply}");
    assert_eq!(reply["relays"][0]["taken"], false, "{reply}");
    assert!(reply["relays"][0]["why"].as_str().unwrap().contains("blocked"), "{reply}");
    assert_eq!(reply["still_served"], true, "{reply}");
}

/// A relay that takes it: the advert is gone, and only then is the ledger not advertised.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retraction_every_relay_took_is_reported_as_done() {
    let base = TestNet::new(100).await;
    let stored: Arc<Mutex<Vec<nostr_sdk::Event>>> = Default::default();
    let net = base.on(spawn_relay_ruled(stored.clone(), |_| Rule::Take).await);
    let lid = "cd".repeat(32);
    let t = advertised(&net, 2, &lid).await;
    for _ in 0..100 {
        if adverts(&stored) == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(adverts(&stored), 1, "the advert is on the relay");
    let r = t.delete_ledger_advertisement(&lid).await.unwrap();
    let reply = r.reply(&lid);
    println!("RETRACT taken: {reply}");
    assert_eq!(adverts(&stored), 0, "the advert is gone");
    assert_eq!(reply["advertised"], false, "{reply}");
    assert_eq!(reply["relays"][0]["taken"], true, "{reply}");
    // the deletion as cl-deposits' relay checks it: the advert's id, its coordinate, its kind
    let deletion = (stored.lock().unwrap().iter()).find(|e| e.kind.as_u16() == 5).cloned().unwrap();
    let tags: Vec<Vec<String>> = deletion.tags.iter().map(|t| t.as_slice().to_vec()).collect();
    println!("RETRACT deletion {}", serde_json::to_string(&tags).unwrap());
    assert!(tags.iter().any(|t| t[0] == "e"));
    assert!(tags.iter().any(|t| t[0] == "a" && t[1] == format!("39100:{}:{lid}", deletion.pubkey.to_hex())));
    assert!(tags.iter().any(|t| t[0] == "k" && t[1] == "39100"));
    assert!(tags.iter().all(|t| ["e", "a", "k"].contains(&t[0].as_str())), "{tags:?}");
}

/// The reviewer's break of fe1f5fa (2026-12-23, their test, with what it must say): one relay of
/// three takes the deletion; no relay is reachable; a relay takes the deletion, keeps the advert and
/// does not finish the read-back. None of them is "retracted".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_retraction_edges() {
    let base = TestNet::new(100).await;
    let refuses = |e: &nostr_sdk::Event| if e.kind.as_u16() == 5 { Rule::Refuse } else { Rule::Take };
    // one of three takes it
    let s1: Arc<Mutex<Vec<nostr_sdk::Event>>> = Default::default();
    let (r1, r2, r3) = (
        spawn_relay_ruled(s1.clone(), |_| Rule::Take).await,
        spawn_relay_ruled(Default::default(), refuses).await,
        spawn_relay_ruled(Default::default(), refuses).await,
    );
    let op = kp(3);
    let t = crate::nostr::NostrTransport::new(op.secret_key(), vec![r1, r2, r3]).await.unwrap();
    let lid = "a1".repeat(32);
    let ad = crate::nostr::LedgerAdvertisement::new(lid.clone(), op.public_key().to_string(), String::new(), "regtest".into());
    t.publish_ledger_advertisement(&ad).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let r = t.delete_ledger_advertisement(&lid).await.unwrap();
    println!("REVIEW one of three: advertised={} {}", r.advertised(), r.reply(&lid));
    let reply = r.reply(&lid);
    assert!(r.advertised(), "two relays refused: {reply}");
    let said = reply["relays"].as_array().unwrap();
    assert_eq!(said.len(), 3, "{reply}");
    assert_eq!(said.iter().filter(|x| x["taken"] == true).count(), 1, "{reply}");
    assert_eq!(said.iter().filter(|x| x["still_served"] == false).count(), 1, "the one that took it shows it gone: {reply}");
    // all unreachable
    let dead = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("ws://{}", l.local_addr().unwrap())
    };
    let t = crate::nostr::NostrTransport::new(kp(4).secret_key(), vec![dead(), dead()]).await.unwrap();
    let r = t.delete_ledger_advertisement(&"a2".repeat(32)).await;
    println!("REVIEW all unreachable: {:?}", r.as_ref().map(|r| (r.advertised(), r.reply("x"))));
    assert!(r.as_ref().map_or(true, |r| r.advertised()), "nothing was reached: nothing is shown gone");
    if let Ok(r) = &r {
        let reply = r.reply("x");
        assert!(reply["relays"].as_array().unwrap().iter().all(|x| x["taken"] == false && x["still_served"].is_null()), "{reply}");
    }
    // takes the deletion (OK true), keeps the advert, never finishes a REQ
    let s4: Arc<Mutex<Vec<nostr_sdk::Event>>> = Default::default();
    let r4 = spawn_relay_ruled(s4.clone(), |_| Rule::Take).await;
    let op = kp(5);
    let t = crate::nostr::NostrTransport::new(op.secret_key(), vec![r4.clone()]).await.unwrap();
    let lid = "a3".repeat(32);
    let ad = crate::nostr::LedgerAdvertisement::new(lid.clone(), op.public_key().to_string(), String::new(), "regtest".into());
    t.publish_ledger_advertisement(&ad).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    super::test_net::mute(&r4, true);
    let r = t.delete_ledger_advertisement(&lid).await.unwrap();
    println!("REVIEW keeps + unfinished read: adverts held={} advertised={} {}", adverts(&s4), r.advertised(), r.reply(&lid));
    assert_eq!(adverts(&s4), 1, "the relay kept it");
    assert!(r.advertised(), "a read-back that did not finish shows nothing gone: {}", r.reply(&lid));
    assert!(r.reply(&lid)["relays"][0]["still_served"].is_null(), "{}", r.reply(&lid));
    super::test_net::mute(&r4, false);
}

/// The `deposits-hub` binary beside this test's own, if it has been built (`cargo test --workspace`
/// and `cargo build --bins` build it; `cargo test -p deposits-node` alone does not).
fn hub_binary() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let bin = exe.parent()?.parent()?.join("deposits-hub");
    bin.exists().then_some(bin)
}

/// The operator's own command, the binary itself: `deposits-hub advertise retract` against a node
/// whose relays all refuse the deletion, of which one in three takes it, which all take it, and
/// with no relay reachable. Until 2026-12-23 it printed "advertisement retracted" and exited 0 in
/// every one of them (the reviewer's read of fe1f5fa).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hub_says_retracted_only_when_every_relay_shows_the_advert_gone() {
    let Some(hub) = hub_binary() else {
        eprintln!("SKIPPED: no deposits-hub binary beside the tests (build the workspace binaries)");
        return;
    };
    let base = TestNet::new(100).await;
    let scratch = tempfile::tempdir().unwrap();
    let refuses = |e: &nostr_sdk::Event| if e.kind.as_u16() == 5 { Rule::Refuse } else { Rule::Take };
    let run = |relay: String, data: std::path::PathBuf| {
        let hub = hub.clone();
        async move {
            let out = tokio::process::Command::new(hub)
                .args(["advertise", "retract", "--node", "n", "--data-dir"])
                .arg(&data)
                .args(["--relay", &relay])
                .output()
                .await
                .unwrap();
            (out.status.code(), String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string())
        }
    };
    for (case, seed, takers, want_ok) in
        [("all refuse", 41u8, 0usize, false), ("one of three takes", 42, 1, false), ("all take", 43, 3, true)]
    {
        let mut relays = Vec::new();
        for i in 0..3 {
            relays.push(if i < takers {
                spawn_relay_ruled(Default::default(), |_| Rule::Take).await
            } else {
                spawn_relay_ruled(Default::default(), refuses).await
            });
        }
        let net = base.on(relays[0].clone());
        let mut config = net.config(seed);
        config.relays = relays.clone();
        let mut n = net.node_of(config).await;
        let chain = super::test_net::Chain::open(&n.kp, "bcrt1qopen", 1_000_000, 1_500_000);
        n.hold(&chain);
        n.start().await;
        let lid = hex::encode(chain.id);
        let ad = crate::nostr::LedgerAdvertisement::new(lid.clone(), n.pk().to_string(), String::new(), "regtest".into());
        n.node.nostr.publish_ledger_advertisement(&ad).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        // the hub's data: its key (the operator's own here, which the node takes an admin request from),
        // and which node and ledger the name stands for
        let data = scratch.path().join(format!("hub-{seed}"));
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("hub-nostr-secret"), hex::encode(n.kp.secret_bytes())).unwrap();
        let state = serde_json::json!({"node_ids": {"n": n.pk().to_string()}, "ledgers": {"n": lid}});
        std::fs::write(data.join("bootstrap-state.json"), state.to_string()).unwrap();
        // (asked over the last relay: it takes requests in every case, and refuses only deletions)
        let (code, out, err) = run(relays[2].clone(), data).await;
        println!("HUB {case}: exit {code:?}\n{out}{err}");
        if want_ok {
            assert_eq!(code, Some(0), "{out}{err}");
            assert!(out.contains("advertisement retracted on n"), "{out}");
            assert_eq!(out.matches("the advertisement is gone").count(), 3, "{out}");
        } else {
            assert_ne!(code, Some(0), "{case}: nothing shows the advert gone everywhere\n{out}{err}");
            assert!(out.contains("NOT retracted") && !out.contains("advertisement retracted on"), "{out}");
            assert_eq!(out.matches("REFUSED the deletion").count(), 3 - takers, "{out}");
            assert_eq!(out.matches("the advertisement is gone").count(), takers, "{out}");
        }
    }
    // no relay reachable: the hub reaches nobody, and says so
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("ws://{}", l.local_addr().unwrap())
    };
    let data = scratch.path().join("hub-dead");
    std::fs::create_dir_all(&data).unwrap();
    let k = kp(44);
    std::fs::write(data.join("hub-nostr-secret"), hex::encode(k.secret_bytes())).unwrap();
    let state = serde_json::json!({"node_ids": {"n": k.public_key().to_string()}, "ledgers": {"n": "a4".repeat(32)}});
    std::fs::write(data.join("bootstrap-state.json"), state.to_string()).unwrap();
    let (code, out, err) = run(dead, data).await;
    println!("HUB no relay reachable: exit {code:?}\n{out}{err}");
    assert_ne!(code, Some(0), "{out}{err}");
    assert!(!out.contains("advertisement retracted on"), "{out}");
}

/// The durable (slow) relays hold the advert too, and one that refuses the deletion keeps serving
/// it: they are in the reply, each with its own word (the reviewer's read of fe1f5fa: the deletion
/// went to them through the background mirror, after the reply, its outcome never reported).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_durable_relay_that_refuses_the_retraction_is_in_the_reply() {
    let _base = TestNet::new(100).await;
    let refuses = |e: &nostr_sdk::Event| if e.kind.as_u16() == 5 { Rule::Refuse } else { Rule::Take };
    let (fast_store, slow_store): (Arc<Mutex<Vec<nostr_sdk::Event>>>, Arc<Mutex<Vec<nostr_sdk::Event>>>) = Default::default();
    let fast = spawn_relay_ruled(fast_store.clone(), |_| Rule::Take).await;
    let slow = spawn_relay_ruled(slow_store.clone(), refuses).await;
    let op = kp(6);
    let t = crate::nostr::NostrTransportBuilder::new(op.secret_key()).relay(&fast).slow_relay(&slow).build().await.unwrap();
    let lid = "a5".repeat(32);
    let ad = crate::nostr::LedgerAdvertisement::new(lid.clone(), op.public_key().to_string(), String::new(), "regtest".into());
    t.publish_ledger_advertisement(&ad).await.unwrap();
    for _ in 0..100 {
        if adverts(&slow_store) == 1 && adverts(&fast_store) == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!((adverts(&fast_store), adverts(&slow_store)), (1, 1), "the advert is copied to the durable relay");
    let r = t.delete_ledger_advertisement(&lid).await.unwrap();
    let reply = r.reply(&lid);
    println!("RETRACT durable refuses: {reply}");
    assert_eq!((adverts(&fast_store), adverts(&slow_store)), (0, 1), "the durable relay keeps serving it");
    assert_eq!(reply["advertised"], true, "{reply}");
    let said = reply["relays"].as_array().unwrap();
    assert_eq!(said.len(), 2, "{reply}");
    let durable = said.iter().find(|x| x["relay"].as_str().is_some_and(|u| slow.contains(u.trim_end_matches('/')) || u.contains(&slow))).expect("named");
    assert_eq!((durable["taken"].clone(), durable["still_served"].clone()), (false.into(), true.into()), "{reply}");
}

