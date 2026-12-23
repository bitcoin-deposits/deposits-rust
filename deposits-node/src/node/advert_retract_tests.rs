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
