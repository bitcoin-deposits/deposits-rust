//! DEP-06 §Enter: a member enters on a proof at most once, however often anyone sends it, before
//! and after a restart, and once for every fault older than the `QuorumBegin` in effect together.
//! (cl-deposits entered and armed again for every copy: signet 5effb9e8, 2026-11-20. Its gate is
//! `inspect/repeat-proof-test.lisp`.)

use super::acquisition_tests::VaultSpec;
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
    super::acquisition_tests::stage_standbys(c, &kp(OP), members.len(), h, &signers);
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

/// `p` with its accused named by the other parity byte (`accused`), its carried updates as
/// operator-flipped parity copies (`carried`), or both: the same proof of the same fault against
/// the same party, for every purpose except its hash (DEP-06 "The accused is a party, not 33 bytes").
fn in_form(p: &FraudBroadcast, accused: bool, carried: bool) -> FraudBroadcast {
    let other = |k: &str| {
        let mut b = hex::decode(k).unwrap();
        b[0] ^= 1;
        hex::encode(b)
    };
    let copy = |h: &str| {
        let mut u = SignedLedgerUpdate::tlv_decode(&hex::decode(h).unwrap()).unwrap();
        let mut k = u.operator_id.serialize();
        k[0] ^= 1;
        u.operator_id = bitcoin::secp256k1::PublicKey::from_slice(&k).unwrap();
        assert!(u.verify_authentic().is_ok());
        hex::encode(u.tlv_encode())
    };
    let mut q = p.clone();
    if accused {
        q.proof.accused = other(&q.proof.accused);
    }
    if carried {
        if let FraudEvidence::Equivocation { update_a_hex, update_b_hex, .. } = &mut q.proof.evidence {
            *update_a_hex = copy(update_a_hex);
            *update_b_hex = copy(update_b_hex);
        }
    }
    q
}

