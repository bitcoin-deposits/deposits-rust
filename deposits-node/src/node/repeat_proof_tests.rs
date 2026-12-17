//! DEP-06 §Enter: a member enters on a proof at most once, however often anyone sends it, before
//! and after a restart, and once for every fault older than the `QuorumBegin` in effect together.
//! (cl-deposits entered and armed again for every copy: signet 5effb9e8, 2026-11-20. Its gate is
//! `inspect/repeat-proof-test.lisp`.)

use super::acquisition_rules::VaultSpec;
use super::acquisition_tests::{add, begin};
use super::test_net::{Chain, TestNet, TestNode};
use super::verified_inbound_tests::{id, kp, ledger, publisher, until, OP};
use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
use deposits_core::messages::{LedgerOperation, QuorumMemberRef};
use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};

/// The proof that the operator signed another update beside `c`'s at `seq`; `n` tells one other
/// from the next.
pub(super) fn proof(c: &Chain, seq: usize, n: u8) -> FraudBroadcast {
    let mut other = c.clone();
    other.updates.truncate(seq);
    let op = add(&other, &kp(OP), &kp(90 + n), &"ef".repeat(32), None);
    other.push(&kp(OP), op, c.updates[seq].block_height, &[]);
    let hexed = |u: &SignedLedgerUpdate| hex::encode(u.tlv_encode());
    FraudBroadcast {
        proof: FraudProof {
            proof_type: FraudProofType::Equivocation,
            accused: hex::encode(kp(OP).public_key().serialize()),
            ledger_id: id(c),
            evidence: FraudEvidence::Equivocation {
                sequence: seq as u64,
                update_a_hex: hexed(&c.updates[seq]),
                update_b_hex: hexed(&other.updates[seq]),
            },
        },
        embedding: None,
        causal_chain: vec![],
    }
}

/// A chain that added three members to its next quorum, then began it (a second `QuorumBegin`).
pub(super) fn rotated(
    net: &TestNet,
    c: &mut Chain,
    members: &[bitcoin::secp256k1::Keypair],
    h: u32,
) {
    let signers: Vec<_> = members.iter().collect();
    let lid = |k| hex::encode(Chain::open(k, "bcrt1qown", 0, 0).id);
    for m in members {
        let op = add(c, &kp(OP), m, &lid(m), None);
        c.push(&kp(OP), op, h, &signers);
    }
    let spec = VaultSpec {
        members: members.iter().map(|m| m.public_key().to_string()).collect(),
        quorum_expiry: 2000,
        ledger_hash: hex::encode(c.tip()),
        protocol_version: deposits_core::ruleset::CURRENT.into(),
    };
    let out = spec
        .output(&kp(OP).public_key(), bitcoin::Network::Regtest)
        .unwrap();
    let vault = net.chain.fund(out.script_pubkey(), 50_000);
    let refs = members
        .iter()
        .map(|m| QuorumMemberRef::new(m.public_key(), lid(m)))
        .collect();
    let op = begin(
        out.address.to_string(),
        vault,
        &spec,
        refs,
        20_000_000,
        30_000_000,
    );
    c.push(&kp(OP), op, h + 1, &signers);
}

/// How many different DisputeEnters and DisputeArmeds of `m` the relay holds.
pub(super) async fn signed(net: &TestNet, m: &TestNode, c: &Chain) -> (usize, usize) {
    let us = publisher(net)
        .await
        .fetch_ledger_updates(&id(c))
        .await
        .unwrap();
    let mut seen = std::collections::HashSet::new();
    let (mut enters, mut arms) = (0, 0);
    for u in us.iter().filter(|u| u.operator_id == m.pk()) {
        if seen.insert(u.chain_hash()) {
            match LedgerOperation::tlv_decode(&u.message) {
                Ok(LedgerOperation::DisputeEnter { .. }) => enters += 1,
                Ok(LedgerOperation::DisputeArmed { .. }) => arms += 1,
                _ => {}
            }
        }
    }
    (enters, arms)
}

/// A stranger publishes `proof`; `m` takes it off the relay as its main loop does.
async fn from_a_stranger(net: &TestNet, m: &TestNode, proof: &FraudBroadcast, seed: u8) {
    let p = crate::nostr::NostrTransport::new(kp(seed).secret_key(), vec![net.relay.clone()])
        .await
        .unwrap();
    p.broadcast_fraud_proof(proof).await.unwrap();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        if let Some(fp) = m.node.nostr.try_recv_fraud_proof() {
            assert_eq!(fp.broadcast.proof.proof_hash(), proof.proof.proof_hash());
            return m.node.handle_fraud_proof(fp).await;
        }
        assert!(std::time::Instant::now() < end, "the proof never arrived");
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

/// Another copy, a block later.
async fn again(net: &TestNet, m: &TestNode, proof: &FraudBroadcast) {
    net.mine(1, &[m]);
    m.node
        .handle_fraud_proof(crate::nostr::FraudProofEvent {
            broadcast: proof.clone(),
            event_id: "0".repeat(64),
            sender: "0".repeat(64),
        })
        .await;
    m.node.auto_rearm_disputes().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proof_sent_again_draws_no_second_entry() {
    let net = TestNet::new(100).await;
    let mut m = net.node(10).await;
    let members = [m.kp, kp(11), kp(12)];
    let mut c = ledger(&net, &members, 3);
    let faults = [c.updates.len() - 2, c.updates.len() - 1];
    rotated(&net, &mut c, &members, 40);
    m.hold(&c);
    let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
    let joined = LedgerOperation::QuorumJoin {
        operator_id: c.opener,
        ledger_id: id(&c),
        membership_expires: 90_000,
    };
    own.push(&m.kp, joined, 20, &[]);
    m.hold(&own);
    net.chain.fund(m.script(), 1_000_000_000);
    assert_eq!(
        m.ledger(&id(&c)).state.active_ruleset_name,
        "yield-evidence-v9"
    );
    let (one, same, two) = (
        proof(&c, faults[0], 0),
        proof(&c, faults[0], 1),
        proof(&c, faults[1], 0),
    );
    assert_ne!(one.proof.proof_hash(), same.proof.proof_hash());

    m.start().await;
    from_a_stranger(&net, &m, &one, 81).await;
    assert_eq!(signed(&net, &m, &c).await, (1, 1), "the first copy");
    from_a_stranger(&net, &m, &one, 82).await;
    for _ in 0..4 {
        again(&net, &m, &one).await;
    }
    assert_eq!(signed(&net, &m, &c).await, (1, 1), "copies");
    for p in [&same, &two, &one, &two, &same] {
        again(&net, &m, p).await;
    }
    assert_eq!(
        signed(&net, &m, &c).await,
        (1, 1),
        "another proof of the same fault, and one of another fault as old"
    );

    drop(m);
    let mut m = net.node(10).await;
    m.start().await;
    assert!(until(5, || m.node.is_quorum_member_of_ledger(&id(&c))).await);
    for p in [&one, &same, &two, &one] {
        again(&net, &m, p).await;
    }
    assert_eq!(signed(&net, &m, &c).await, (1, 1), "after a restart");

    // That fork is from the tip of a cosigned chain, under the vault in effect, so it answers what
    // the operator signs twice under the same vault too.
    let op = add(&c, &kp(OP), &kp(60), &"ab".repeat(32), None);
    c.push(&kp(OP), op, 42, &members.iter().collect::<Vec<_>>());
    m.node
        .deliver_update(&id(&c), c.updates.last().unwrap().clone());
    let len = c.updates.len();
    assert!(until(5, || m.ledger(&id(&c)).history.len() == len).await);
    let three = proof(&c, len - 1, 0);
    again(&net, &m, &three).await;
    assert_eq!(signed(&net, &m, &c).await, (1, 1), "under the same QuorumBegin");

    // Under another QuorumBegin it does not.
    let from = c.updates.len();
    rotated(&net, &mut c, &members, 43);
    let op = add(&c, &kp(OP), &kp(61), &"ab".repeat(32), None);
    c.push(&kp(OP), op, 45, &members.iter().collect::<Vec<_>>());
    for u in &c.updates[from..] {
        m.node.deliver_update(&id(&c), u.clone());
    }
    let len = c.updates.len();
    assert!(until(5, || m.ledger(&id(&c)).history.len() == len).await);
    let four = proof(&c, len - 1, 0);
    again(&net, &m, &four).await;
    let after = signed(&net, &m, &c).await;
    assert_eq!(after.0, 2, "a new fault");
    for p in [&one, &three, &four, &two, &four, &same] {
        again(&net, &m, p).await;
    }
    assert_eq!(signed(&net, &m, &c).await, after, "all in turn");
}
