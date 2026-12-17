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
            super::rearm::rearm_done().lock().unwrap().clear();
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
