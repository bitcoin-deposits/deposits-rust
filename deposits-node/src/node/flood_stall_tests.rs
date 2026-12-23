//! What a few thousand events under a ledger's tag may not stop, whoever sends them: the vote on a
//! confiscation, the winner's claim, and the round after a lottery nobody claimed. By whole nodes.
//!
//! The events need a ledger's `d` tag (the first 16 digits of its id), kind 9100, the `t` tag of an
//! operation a dispute is read from, and a later `created_at` than the dispute's own. Nothing has to be
//! in them, and any key will do.

use super::named_dispute_tests::{unclaimed, Spread};
use super::test_net::{cap, give};
use super::*;
use nostr_sdk::{EventBuilder, Keys, Kind, Tag, Timestamp};
use std::time::{Duration, Instant};

/// `n` events of `by` about the dispute, on a relay that gives `page` at most to a request.
fn flood(s: &Spread, by: &Keys, n: u64, page: usize) {
    let now = Timestamp::now().as_u64();
    let junk = |i: u64| {
        EventBuilder::new(Kind::Custom(9100), format!("{i}"))
            .tag(Tag::parse(["d", &s.id[..16]]).unwrap())
            .tag(Tag::parse(["t", "57"]).unwrap())
            .custom_created_at(Timestamp::from(now + 10 + i / (page as u64 / 2)))
            .sign_with_keys(by)
            .unwrap()
    };
    give(&s.net.relay, (0..n).map(junk).collect());
    cap(&s.net.relay, page);
}

/// A stranger, or member `i`.
fn who(s: &Spread, i: Option<usize>) -> Keys {
    match i {
        Some(i) => Keys::new(s.ms[i].kp.secret_key().into()),
        None => Keys::generate(),
    }
}

/// More than the fifty pages a read goes back, before anyone votes: the voters hold the ledger, and
/// need no relay for its chain.
async fn the_vote(by_a_member: bool) {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    tokio::time::sleep(Duration::from_millis(500)).await;
    s.mine(6);
    flood(&s, &who(&s, by_a_member.then_some(2)), 3_300, 60);
    let until = Instant::now() + Duration::from_secs(400);
    while s.net.chain.spender(s.vault).is_none() && Instant::now() < until {
        s.ms[0].node.initiate_confiscations().await;
        s.ms[0].node.collect_confiscation_signatures().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(s.net.chain.spender(s.vault).is_some(), "confiscated");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_flood_stops_no_vote() {
    the_vote(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_members_flood_stops_no_vote() {
    the_vote(true).await;
}

/// Eight pages, once the vault is confiscated: the winner claims.
async fn the_claim(by_a_member: bool) {
    let s = Spread::new().await;
    let (w, tx, _) = unclaimed(&s).await;
    let lottery = bitcoin::OutPoint::new(tx.compute_txid(), 0);
    flood(&s, &who(&s, by_a_member.then_some((w + 1) % 3)), 800, 100);
    let until = Instant::now() + Duration::from_secs(120);
    while s.net.chain.spender(lottery).is_none() && Instant::now() < until {
        s.ms[w].node.auto_lottery_claim_or_yield().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        s.mine(1);
    }
    assert!(s.net.chain.spender(lottery).is_some(), "claimed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_flood_stops_no_claim() {
    the_claim(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_members_flood_stops_no_claim() {
    the_claim(true).await;
}

/// The same, and the winner never claims: the others arm round 2 and draw it.
async fn the_next_round(by_a_member: bool) {
    let s = Spread::new().await;
    let (w, tx, h) = unclaimed(&s).await;
    let lottery = bitcoin::OutPoint::new(tx.compute_txid(), 0);
    flood(&s, &who(&s, by_a_member.then_some(w)), 800, 100);
    s.mine(h + 145 - s.net.chain.tip());
    let until = Instant::now() + Duration::from_secs(200);
    while s.net.chain.spender(lottery).is_none() && Instant::now() < until {
        for i in (0..3).filter(|i| *i != w) {
            let _ = s.ms[i].node.drive_rearm(&s.id).await;
            s.ms[i].node.rearm.forget_proposed();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        s.mine(1);
    }
    assert!(s.net.chain.spender(lottery).is_some(), "drawn again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_flood_stops_no_later_round() {
    the_next_round(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_members_flood_stops_no_later_round() {
    the_next_round(true).await;
}

/// Every event the relay holds that `keep` says so of.
fn held_events(s: &Spread, keep: impl Fn(&nostr_sdk::Event) -> bool) -> Vec<nostr_sdk::Event> {
    let got = std::sync::Mutex::new(Vec::new());
    super::test_net::lose(&s.net.relay, |e| {
        if keep(e) {
            got.lock().unwrap().push(e.clone());
        }
        false
    });
    got.into_inner().unwrap()
}

/// Three entered and armed, the arm window closed, and a stranger's flood past what a read of everyone
/// takes: a dispute is read by its members' keys.
async fn armed_and_flooded() -> Spread {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    tokio::time::sleep(Duration::from_millis(500)).await;
    s.mine(6);
    s
}

fn author_of(s: &Spread, i: usize) -> nostr_sdk::PublicKey {
    nostr_sdk::PublicKey::from_slice(&s.ms[i].kp.x_only_public_key().0.serialize()).unwrap()
}

/// Member `i`'s dispute updates, as the relay holds them under its own key.
fn own_dispute_updates(s: &Spread, i: usize) -> Vec<SignedLedgerUpdate> {
    let k = author_of(s, i);
    held_events(s, |e| e.pubkey == k)
        .iter()
        .filter_map(|e| BASE64.decode(&e.content).ok())
        .filter_map(|t| SignedLedgerUpdate::decode_authentic(&t).ok())
        .filter(|u| {
            deposits_core::vault_spend::op_is(&u.message, 54)
                || deposits_core::vault_spend::op_is(&u.message, 57)
        })
        .collect()
}

fn arm_of(all: &[SignedLedgerUpdate], s: &Spread, i: usize) -> bool {
    all.iter().any(|u| {
        deposits_core::vault_spend::op_is(&u.message, 57) && u.operator_id == s.ms[i].kp.public_key()
    })
}

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use deposits_core::{SignedLedgerUpdate, TlvEncode};

/// arms-attached x flood-stalls (review 2026-12-22), 1: member 1 re-sends member 2's entry and arm
/// under its own key, and member 2's own events are gone. A reader that falls back to the members by
/// name takes them under member 1's key, as member 2's: by the key that signed the update.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_arm_resent_under_another_key_is_its_authors() {
    let s = armed_and_flooded().await;
    let theirs = own_dispute_updates(&s, 2);
    assert!(theirs.iter().any(|u| deposits_core::vault_spend::op_is(&u.message, 57)), "member 2 armed");
    for u in &theirs {
        s.ms[1].node.nostr.broadcast_update_of_another(u).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (k1, k2) = (author_of(&s, 1), author_of(&s, 2));
    assert!(held_events(&s, |e| e.pubkey == k1).len() >= theirs.len(), "re-sent under member 1's key");
    super::test_net::lose(&s.net.relay, |e| e.pubkey == k2);
    flood(&s, &who(&s, None), 3_300, 60);
    // the reader holds member 2's arm itself: forget it, to read it only from the relay
    let all = s.ms[0].node.fetch_dispute_whole(&s.id).await.expect("read whole");
    assert!(arm_of(&all, &s, 2), "member 2's arm, read under member 1's key, is member 2's");
    assert!(arm_of(&all, &s, 1), "and member 1 keeps its own");
    // the control: without member 1's copies, the reader has no arm of member 2's
    let resent: std::collections::HashSet<String> = theirs.iter().map(|u| BASE64.encode(u.tlv_encode())).collect();
    super::test_net::lose(&s.net.relay, |e| e.pubkey == k1 && resent.contains(&e.content));
    let all = s.ms[0].node.fetch_dispute_whole(&s.id).await.expect("read whole");
    assert!(!arm_of(&all, &s, 2), "read only from member 1's copies");
}

/// 2: what a member re-sends is labelled apart (review 2026-12-22): it counts against its re-sends,
/// never against its own acts. And it re-sends each update once ([`Node::publish_named_chains`]):
/// asked again, or after a restart, it sends nothing more that the relays hold of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_member_resends_counts_against_its_resends_alone() {
    let s = armed_and_flooded().await;
    let theirs = own_dispute_updates(&s, 2);
    let arm = theirs.iter().filter(|u| deposits_core::vault_spend::op_is(&u.message, 57)).last().unwrap().clone();
    let named: deposits_core::manifest_scope::NamedArm = (arm.operator_id, arm.sequence_number, None);
    let k1 = author_of(&s, 1);
    let before = held_events(&s, |e| e.pubkey == k1).len();
    for i in 0..20 {
        if i % 5 == 4 {
            // a restart forgets what it published
            s.ms[1].node.arms_exchange.lock().unwrap().published.clear();
        }
        s.ms[1].node.publish_named_chains(&s.id, &theirs, &[named], &[named]).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let resent: Vec<nostr_sdk::Event> = held_events(&s, |e| e.pubkey == k1).into_iter().skip(before).collect();
    let sent = held_events(&s, |e| e.pubkey == k1).len() - before;
    assert!(sent >= 1 && sent <= theirs.len(), "twenty asks and four restarts, each update once: {sent} of {}", theirs.len());
    let label = |e: &nostr_sdk::Event| e.tags.iter().find(|t| t.as_slice()[0] == "t").map(|t| t.as_slice()[1].clone());
    assert!(resent.iter().all(|e| label(e).is_some_and(|t| t.starts_with(crate::nostr::RESENT))), "labelled re-sent");
    // the same updates, re-sent as often as it takes, dated apart: past the limit of its re-sends
    let one = held_events(&s, |e| e.pubkey == k1).into_iter().last().unwrap();
    let keys = who(&s, Some(1));
    let copies: Vec<nostr_sdk::Event> = (0..2_100u64)
        .map(|i| {
            EventBuilder::new(one.kind, one.content.clone())
                .tags(one.tags.clone().to_vec())
                .custom_created_at(Timestamp::from(one.created_at.as_u64() + 1 + i))
                .sign_with_keys(&keys)
                .unwrap()
        })
        .collect();
    give(&s.net.relay, copies);
    flood(&s, &who(&s, None), 3_300, 60);
    let all = s.ms[0].node.fetch_dispute_whole(&s.id).await.expect("read whole");
    assert!(arm_of(&all, &s, 1), "member 1's own arm counts: its re-sends are read apart");
    assert!(arm_of(&all, &s, 2), "the arm it re-sent is still its author's");
}

/// 3: a hostile member re-sends, under its own key, thousands of copies of an honest member's entry
/// and arm. They count against the hostile member's read alone: the honest one's arm stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copies_of_anothers_arm_push_out_only_the_sender() {
    let s = armed_and_flooded().await;
    let theirs = own_dispute_updates(&s, 2);
    let keys = who(&s, Some(1));
    let now = Timestamp::now().as_u64();
    let mut copies = Vec::new();
    for (j, u) in theirs.iter().enumerate() {
        let tlv = BASE64.encode(u.tlv_encode());
        for i in 0..1_200u64 {
            copies.push(
                EventBuilder::new(Kind::Custom(9100), tlv.clone())
                    .tag(Tag::parse(["d", &s.id[..16]]).unwrap())
                    .tag(Tag::parse(["t", if deposits_core::vault_spend::op_is(&u.message, 57) { "57" } else { "54" }]).unwrap())
                    .custom_created_at(Timestamp::from(now + 20 + i + 1_200 * j as u64))
                    .sign_with_keys(&keys)
                    .unwrap(),
            );
        }
    }
    give(&s.net.relay, copies);
    flood(&s, &who(&s, None), 3_300, 60);
    let all = s.ms[0].node.fetch_dispute_whole(&s.id).await.expect("read whole");
    assert!(arm_of(&all, &s, 2), "the honest member's arm stands");
    assert!(!arm_of(&all, &s, 1), "the sender's own counts for nothing");
}
