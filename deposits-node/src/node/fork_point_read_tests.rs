//! What a lottery is rebuilt from is read by operation, so a long ledger costs a lottery pass no more
//! than a short one; and nobody's DisputeEnter or DisputeArmed makes it cost more.

use super::acquisition_tests::kp;
use super::offer_evidence_tests::World;
use super::test_net::{spawn_small_relay, Chain, TestNode};
use deposits_core::messages::LedgerOperation;
use deposits_core::{SignedLedgerUpdate, TlvEncode};
use nostr_sdk::{Event, EventBuilder, Keys, Kind, Tag};

fn published(u: &SignedLedgerUpdate, keys: &Keys, at: u64) -> Event {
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

fn enter(last_valid_sequence: u64) -> LedgerOperation {
    LedgerOperation::DisputeEnter {
        last_valid_sequence,
        reason: "quorum_expired".into(),
        anchor_block_hash: None,
        anchor_block_height: None,
        fraud_proof_hash: None,
        fraud_proof: None,
    }
}

fn arm() -> LedgerOperation {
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
fn off_nothing(chain: &Chain, by: u8, at: u64, ops: &[LedgerOperation]) -> Vec<SignedLedgerUpdate> {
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

fn long() -> u32 {
    std::env::var("LONG").map_or(1200, |n| n.parse().unwrap())
}

