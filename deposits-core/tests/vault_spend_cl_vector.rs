//! Unauthorised vault spend (DEP-06, discriminant 10): a proof and spend that
//! cl-deposits built and signed (3-of-4 on tier 0 of its reserves), checked
//! here. The proof hash must match cl's byte for byte, and the witness must
//! verify against the reserves tree this crate builds from the same keys.
//! The vector is cl-deposits' `inspect/rotation-test.lisp` setup: keys
//! `1000000007 + i * 987654321`, ledger hash sha256(0xaa), expiry 5000.

mod common;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use common::Held;
use deposits_core::vault_spend::verify_unauthorized_vault_spend;
use deposits_protocol::fraud::{
    verify_fraud_evidence, FraudEvidence, FraudProof, FraudProofType, LedgerProvider,
};
use deposits_protocol::messages::{LedgerOperation, QuorumMemberRef};
use deposits_protocol::tlv::TlvEncode;
use deposits_protocol::types::SignedLedgerUpdate;

const CL_PROOF_HASH: &str = "53b34dbf1df8701b5ce43b0216ec4c2967a7cf989bfadfbed950df5978bb2485";

fn pubkey(i: u64) -> PublicKey {
    let k = 1_000_000_007u64 + i * 987_654_321;
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&k.to_be_bytes());
    PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&b).unwrap())
}

fn sha(b: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(b).to_byte_array()
}

fn proof() -> FraudProof {
    serde_json::from_str(include_str!("vectors/vault_spend_cl.json")).unwrap()
}

fn update(seq: u64, op: &LedgerOperation) -> SignedLedgerUpdate {
    SignedLedgerUpdate {
        message: op.tlv_encode(),
        message_type: op.message_type(),
        operator_id: pubkey(1),
        ledger_id: sha(&[2]),
        sequence_number: seq,
        previous_hash: [0; 32],
        content_hash: [0; 32],
        block_height: 100,
        block_hash: [0; 32],
        operator_signature: [0; 64],
        cosignatures: Vec::new(),
    }
}

fn qb(spending_txid: [u8; 32], expiry: u32, version: &str) -> LedgerOperation {
    LedgerOperation::QuorumBegin {
        exit_cutoff_height: None,
        exit_outputs: Vec::new(),
        splice_in_outpoint: None,
        splice_in_amount: None,
        reference_feerate: None,
        dormancy_outputs: Vec::new(),
        migration_manifest: Vec::new(),
        migration_receiver: None,
        migration_vout: None,
        consumed_notice: None,
        rotation_rungs: vec![],
        max_op_expiry_blocks: None,
        reserves_id: String::new(),
        spending_txid,
        new_outpoint_txid: sha(&[0xf0, 0x0d]),
        new_outpoint_vout: 0,
        amount: 39_000_000_000,
        quorum_expiry: expiry,
        ledger_hash: sha(&[0xaa]),
        quorum_members: (2..=4)
            .map(|i| QuorumMemberRef {
                pubkey: pubkey(i),
                member_ledger_id: String::new(),
            })
            .collect(),
        collateral_amount: 0,
        protocol_version: Some(version.into()),
        collateral_return: None,
        quorum_standbys: Vec::new(),
    }
}

fn history(spending_txid: [u8; 32]) -> Vec<SignedLedgerUpdate> {
    vec![
        update(
            0,
            &LedgerOperation::LedgerOpen {
                operator_id: pubkey(1),
                reserves_id: String::new(),
                genesis_block: 0,
                reserves_amount: 0,
                collateral_amount: 0,
                protocol_version: None,
            },
        ),
        update(1, &qb(spending_txid, 5000, "anchor-ladder-v5")),
    ]
}

#[test]
fn proof_hash_matches_cl() {
    let p = proof();
    assert_eq!(p.proof_type.discriminant(), 10);
    assert!(!p.proof_type.requires_embedding());
    assert_eq!(hex::encode(p.proof_hash()), CL_PROOF_HASH);
}

#[test]
fn cl_signed_theft_verifies() {
    // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
    deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
    verify_unauthorized_vault_spend(
        &proof(),
        &history([9; 32]),
        &Held(|_: &[u8; 32]| Some(1000)),
        &|_, _, _| false,
    )
    .unwrap();
}

#[test]
fn a_vault_under_cltv_offset_v2_is_not_provable() {
    // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
    deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
    // DEP-18: proof 10 is a rule of anchor-ladder-v5, judged under the vault's own ruleset.
    let mut h = history([9; 32]);
    h[1] = update(1, &qb([9; 32], 5000, "cltv-offset-v2"));
    let err = verify_unauthorized_vault_spend(
        &proof(),
        &h,
        &Held(|_: &[u8; 32]| Some(1000)),
        &|_, _, _| false,
    )
    .unwrap_err();
    assert!(err.contains("has no UnauthorizedVaultSpend"), "{err}");
}

#[test]
fn the_non_signer_is_not_accused() {
    // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
    deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut p = proof();
    p.accused = hex::encode(pubkey(4).serialize());
    let err = verify_unauthorized_vault_spend(
        &p,
        &history([9; 32]),
        &Held(|_: &[u8; 32]| Some(1000)),
        &|_, _, _| false,
    )
    .unwrap_err();
    assert!(err.contains("not among the verified signers"), "{err}");
}

#[test]
fn an_unanchored_spend_is_theft_even_if_a_quorum_begin_names_it() {
    // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
    deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
    // DEP-06: every authorised spend carries an anchor; one without is proven on its witness.
    let p = proof();
    let FraudEvidence::UnauthorizedVaultSpend { spend_tx_hex, .. } = &p.evidence else {
        panic!()
    };
    let tx: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&hex::decode(spend_tx_hex).unwrap()).unwrap();
    let txid = tx.compute_txid().to_byte_array();
    verify_unauthorized_vault_spend(
        &p,
        &history(txid),
        &Held(|_: &[u8; 32]| Some(1000)),
        &|_, _, _| true,
    )
    .unwrap();
    // and a spend block the verifier does not know is no verdict
    assert!(verify_unauthorized_vault_spend(
        &p,
        &history(txid),
        &Held(|_: &[u8; 32]| None),
        &|_, _, _| false
    )
    .is_err());
}

#[test]
fn reserves_must_match_the_governing_quorum_begin() {
    let mut h = history([9; 32]);
    h[1] = update(1, &qb([9; 32], 5001, "anchor-ladder-v5"));
    assert!(verify_unauthorized_vault_spend(
        &proof(),
        &h,
        &Held(|_: &[u8; 32]| Some(1000)),
        &|_, _, _| false
    )
    .is_err());
    let mut p = proof();
    let FraudEvidence::UnauthorizedVaultSpend {
        governing_quorumbegin_seq,
        ..
    } = &mut p.evidence
    else {
        panic!()
    };
    *governing_quorumbegin_seq = 5;
    let err = verify_unauthorized_vault_spend(
        &p,
        &history([9; 32]),
        &Held(|_: &[u8; 32]| Some(1000)),
        &|_, _, _| false,
    )
    .unwrap_err();
    assert!(err.contains("no such QuorumBegin"), "{err}");
}

#[test]
fn a_tampered_spend_does_not_verify() {
    let mut p = proof();
    let FraudEvidence::UnauthorizedVaultSpend { spend_tx_hex, .. } = &mut p.evidence else {
        panic!()
    };
    // Flip a bit in the last output's script: the signatures no longer cover it.
    let mut bytes = hex::decode(&*spend_tx_hex).unwrap();
    let at = bytes.len() - 20;
    bytes[at] ^= 1;
    *spend_tx_hex = hex::encode(bytes);
    assert!(verify_unauthorized_vault_spend(
        &p,
        &history([9; 32]),
        &Held(|_: &[u8; 32]| Some(1000)),
        &|_, _, _| false
    )
    .is_err());
}

struct Ledgers(Vec<SignedLedgerUpdate>);
impl LedgerProvider for Ledgers {
    fn ledger_history(&self, id: &str) -> Option<Vec<SignedLedgerUpdate>> {
        (id == hex::encode(sha(&[2])) && !self.0.is_empty()).then(|| self.0.clone())
    }
}

#[test]
fn dispatch_needs_the_spent_ledger_and_the_block() {
    let p = proof();
    assert!(matches!(
        p.proof_type,
        FraudProofType::UnauthorizedVaultSpend
    ));
    let auth = deposits_core::dep16::Dep16Authorizer::new();
    let known = |_: &[u8; 32]| Some(1u32);
    let unknown = |_: &[u8; 32]| None;
    verify_fraud_evidence(&p, &Ledgers(history([9; 32])), &known, &auth).unwrap();
    assert!(verify_fraud_evidence(&p, &Ledgers(history([9; 32])), &unknown, &auth).is_err());
    assert!(verify_fraud_evidence(&p, &Ledgers(vec![]), &known, &auth).is_err());
}
