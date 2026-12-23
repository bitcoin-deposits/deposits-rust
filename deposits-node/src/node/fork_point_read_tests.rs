//! What a lottery is rebuilt from is read by operation, so a long ledger costs a lottery pass no more
//! than a short one; and nobody's DisputeEnter or DisputeArmed makes it cost more.

use super::acquisition_tests::kp;
use super::lottery_recovery::lottery_updates_complete;
use super::offer_evidence_tests::World;
use super::test_net::{spawn_small_relay, Chain, TestNode};
use deposits_core::messages::LedgerOperation;
use deposits_core::{SignedLedgerUpdate, TlvEncode};
use nostr_sdk::{Event, EventBuilder, Keys, Kind, Tag};

pub(super) fn published(u: &SignedLedgerUpdate, keys: &Keys, at: u64) -> Event {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let op = deposits_core::TlvDecode::tlv_decode(&u.message).unwrap();
    let t = LedgerOperation::discriminant(&op).to_string();
    EventBuilder::new(Kind::Custom(9100), STANDARD.encode(u.tlv_encode()))
        .tag(Tag::parse(["d", &hex::encode(u.ledger_id)[..16]]).unwrap())
        .tag(Tag::parse(["n", &u.sequence_number.to_string()]).unwrap())
        .tag(Tag::parse(["t", &t]).unwrap())
        .custom_created_at(at.into())
        .sign_with_keys(keys)
        .unwrap()
}

pub(super) fn enter(last_valid_sequence: u64) -> LedgerOperation {
    LedgerOperation::DisputeEnter {
        last_valid_sequence,
        reason: "quorum_expired".into(),
        anchor_block_hash: None,
        anchor_block_height: None,
        fraud_proof_hash: None,
        fraud_proof: None,
    }
}

pub(super) fn arm() -> LedgerOperation {
    LedgerOperation::DisputeArmed {
        armed_block: 200,
        commitment_hash: [1; 20],
        target_reserves: "bcrt1qown".into(),
        replacement_collateral: None,
        rearm_round: None,
    }
}

/// `long` updates of an honest ledger, then a member's entry and arm; what `strangers` sign comes last.
/// A node reads them off a relay that gives `page` at a time: one that holds the ledger, as whoever
/// armed does, or (`holds` false) one that does not.
async fn disputed(
    long: u32,
    page: usize,
    holds: bool,
    strangers: impl Fn(&Chain) -> Vec<SignedLedgerUpdate>,
) -> (TestNode, Chain, usize) {
    let mut w = World::new().await;
    for i in 0..long {
        let op = LedgerOperation::QuorumJoin {
            operator_id: kp(1).public_key(),
            ledger_id: format!("{i}"),
            membership_expires: 5000,
        };
        w.chain.push(&kp(1), op, 180, &[&kp(11), &kp(12)]);
    }
    let mut fork = w.chain.clone();
    fork.push(&kp(11), enter(w.chain.updates.last().unwrap().sequence_number), 190, &[]);
    fork.push(&kp(11), arm(), 200, &[]);
    let keys = Keys::generate();
    let all: Vec<_> = fork.updates.iter().cloned().chain(strangers(&w.chain)).collect();
    let held: Vec<_> = (0u64..).zip(&all).map(|(i, u)| published(u, &keys, 1_000 + i)).collect();
    w.net.relay = spawn_small_relay(held, u64::MAX, page).await;
    let m = w.net.node(30).await;
    if holds {
        m.hold(&w.chain);
    }
    (m, fork, all.len())
}

/// `ops` signed by `by` after an update at `at` that nobody signed.
pub(super) fn off_nothing(chain: &Chain, by: u8, at: u64, ops: &[LedgerOperation]) -> Vec<SignedLedgerUpdate> {
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
    let mut key = [by; 32];
    key[24..].copy_from_slice(&at.to_be_bytes());
    let key = Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&key).unwrap());
    let mut c = chain.clone();
    let mut last = c.updates[5].clone();
    last.sequence_number = at;
    c.updates = vec![last];
    for op in ops {
        c.push(&key, op.clone(), 200, &[]);
    }
    c.updates.split_off(1)
}

/// What a lottery pass reads of `fork`: complete, with the member's entry, its arm and the update it
/// entered on.
async fn pass(m: &TestNode, fork: &Chain, published: usize) -> usize {
    let from = std::time::Instant::now();
    let got = m.node.fetch_lottery_updates(&hex::encode(fork.id)).await;
    let (n, took) = (got.len(), from.elapsed());
    println!("{n} of {published} updates read in {took:?}, complete: {}", lottery_updates_complete(&got));
    assert!(lottery_updates_complete(&got), "the LedgerOpen is among them");
    let last = &fork.updates[fork.updates.len() - 3..];
    assert!(last.iter().all(|u| got.contains(u)), "the member's entry, its arm, what it entered on");
    n
}

fn long() -> u32 {
    std::env::var("LONG").map_or(1200, |n| n.parse().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobodys_entry_makes_a_lottery_pass_read_the_whole_ledger() {
    let (m, fork, n) = disputed(long(), 500, true, |_| vec![]).await;
    assert!(pass(&m, &fork, n).await < 20);
    // an entry on an update that does not exist, one on another's, an arm with no entry
    let mut read = Vec::new();
    for (at, ops) in [
        (9_999_999, vec![enter(9_999_999)]),
        (40, vec![enter(40), arm()]),
        (70, vec![arm()]),
    ] {
        let (m, fork, n) = disputed(long(), 500, true, |c| off_nothing(c, 50, at, &ops)).await;
        read.push(pass(&m, &fork, n).await);
    }
    assert!(read.iter().all(|n| *n < 20), "{read:?}");
}

/// What the member entered on is asked for by name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nor_does_a_node_that_lacks_the_ledger() {
    let (m, fork, n) = disputed(long(), 500, false, |_| vec![]).await;
    assert!(pass(&m, &fork, n).await < 20);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nor_do_a_thousand_of_them() {
    let crowd = |c: &Chain| {
        (0..1000).flat_map(|i| off_nothing(c, 50, 100_000 + i, &[enter(100_000 + i)])).collect()
    };
    for holds in [true, false] {
        let (m, fork, n) = disputed(long(), 500, holds, crowd).await;
        let from = std::time::Instant::now();
        assert!(pass(&m, &fork, n).await < 1020);
        // a pass is cut off after ten
        assert!(from.elapsed().as_secs() < 8, "{:?}", from.elapsed());
    }
}

/// A read of everything ends after 50 pages, newest first. On a ledger longer than that it has no
/// LedgerOpen, and the winner's claim ended in "No LedgerOpen found".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_whole_read_cut_short_takes_nothing_from_what_was_read() {
    let nobody = |c: &Chain| off_nothing(c, 50, 9_999_999, &[enter(9_999_999)]);
    let (m, fork, n) = disputed(1200, 20, true, nobody).await;
    let id = hex::encode(fork.id);
    // (merge9 cut this read short after 50 pages; embed-limits reads past them, by operation and by
    // name, so it may come whole: the pass below must take nothing from it either way)
    let _whole = m.node.fetch_all_ledger_updates_paginated(&id).await;
    pass(&m, &fork, n).await;
    // Where everything is read all the same, for want of an arm: beside what was read, not instead.
    let mut w = World::new().await;
    for i in 0..1200 {
        let op = LedgerOperation::QuorumJoin {
            operator_id: kp(1).public_key(),
            ledger_id: format!("{i}"),
            membership_expires: 5000,
        };
        w.chain.push(&kp(1), op, 180, &[&kp(11), &kp(12)]);
    }
    let keys = Keys::generate();
    let held = (0u64..).zip(&w.chain.updates).map(|(i, u)| published(u, &keys, 1_000 + i));
    w.net.relay = spawn_small_relay(held.collect(), u64::MAX, 20).await;
    let m = w.net.node(30).await;
    let got = m.node.fetch_lottery_updates(&hex::encode(w.chain.id)).await;
    assert!(got.iter().any(|u| u.sequence_number == 0), "the LedgerOpen was read and lost");
}

/// Between its entry and its arm a member's fork has had ten QuorumAddMembers. Where a read by
/// operation leaves them out, the arm chains to nothing: they are asked for together.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_lies_between_an_entry_and_its_arm_is_found() {
    let (mut w, n) = (World::new().await, 12);
    let mut fork = w.chain.clone();
    let at = fork.updates.last().unwrap().sequence_number;
    fork.push(&kp(11), enter(at), 190, &[]);
    for i in 0..n {
        let op = LedgerOperation::QuorumJoin {
            operator_id: kp(1).public_key(),
            ledger_id: format!("{i}"),
            membership_expires: 5000,
        };
        fork.push(&kp(11), op, 190, &[]);
    }
    fork.push(&kp(11), arm(), 200, &[]);
    let keys = Keys::generate();
    // and a stranger's at each of those sequences
    let beside = (0..n).flat_map(|i| off_nothing(&w.chain, 50, at + 1 + i, &[enter(at + 1 + i)]));
    let held = (0u64..).zip(fork.updates.iter().cloned().chain(beside));
    let held = held.map(|(i, u)| published(&u, &keys, 1_000 + i)).collect();
    w.net.relay = spawn_small_relay(held, u64::MAX, 500).await;
    let m = w.net.node(30).await;
    let between = |u: &SignedLedgerUpdate| u.sequence_number > at + 1 && u.sequence_number < at + 2 + n;
    let some: Vec<_> = fork.updates.iter().filter(|u| !between(u)).cloned().collect();
    let found = m.node.fetch_missing_links(&hex::encode(fork.id), &some).await;
    assert_eq!(found.len() as u64, n);
    assert!(fork.updates.iter().filter(|u| between(u)).all(|u| found.contains(u)));
}
