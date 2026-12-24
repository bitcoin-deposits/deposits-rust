//! Unit coverage for `verify_non_conforming_update` — the verifier that
//! grounds a `NonConformingUpdate` confiscation. The accusation: the operator
//! BIP-340-signed an update on their own ledger that fails to chain onto the
//! canonical tip (wrong `previous_hash`) or carries a bad `content_hash`.
//!
//! Only the operator's key can produce the signature, and an honest operator
//! never signs an update that doesn't extend its canonical chain — so this is
//! unilateral operator fraud with no false-positive surface against honest
//! operators. These tests pin: the positive verdict (chain break + bad hash),
//! and every fail-closed guard (conforming update, bad signature, accused
//! mismatch, seq redundancy, missing predecessor).

use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use deposits_protocol::fraud::{
    verify_non_conforming_update, FraudEvidence, FraudProof, FraudProofType,
};
use deposits_protocol::messages::{LedgerOperation, QuorumMemberRef};
use deposits_protocol::tlv::{TlvDecode, TlvEncode};
// This crate has no descriptor evaluator, so these verifier calls pass
// `AllowAll`: witnesses are not judged here. Nodes pass deposits-core's
// `Dep16Authorizer`; the witness cases are tested in
// deposits-core/tests/fraud_proof_witness.rs.
use deposits_protocol::types::{AllowAll, SignedLedgerUpdate};
use sha2::{Digest, Sha256};

/// Build an operator-signed update at `seq` with `previous_hash = prev`,
/// signed by the key derived from `op_seed`. `content_hash` is set to the
/// correct `compute_hash()` unless `break_content_hash` is true.
fn signed_update(
    seq: u64,
    ledger_id: [u8; 32],
    prev: [u8; 32],
    op_seed: u8,
    msg: &[u8],
    break_content_hash: bool,
) -> SignedLedgerUpdate {
    let secp = Secp256k1::new();
    let secret = SecretKey::from_slice(&[op_seed; 32]).unwrap();
    let kp = Keypair::from_secret_key(&secp, &secret);

    let mut u = SignedLedgerUpdate {
        message: msg.to_vec(),
        message_type: 1,
        operator_id: kp.public_key(),
        ledger_id,
        sequence_number: seq,
        previous_hash: prev,
        content_hash: [0u8; 32],
        block_height: 0,
        block_hash: [0x5b; 32],
        operator_signature: [0u8; 64],
        cosignatures: Vec::new(),
    };
    u.content_hash = if break_content_hash {
        [0x77; 32] // deliberately not compute_hash()
    } else {
        u.compute_hash()
    };
    let digest = u.operator_digest();
    u.operator_signature = secp
        .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &kp)
        .serialize();
    u
}

/// The ledger's id as its genesis derives it: the verifier only accepts a
/// history whose seq 0 opens the ledger the proof names.
fn ledger() -> [u8; 32] {
    deposits_protocol::types::LedgerState::compute_ledger_id(&pubkey(OP), "bcrt1qreserves", 0)
}

fn genesis_op() -> LedgerOperation {
    LedgerOperation::LedgerOpen {
        operator_id: pubkey(OP),
        reserves_id: "bcrt1qreserves".to_string(),
        genesis_block: 0,
        reserves_amount: RESERVES,
        collateral_amount: COLLATERAL,
        protocol_version: None,
    }
}
const OP: u8 = 7;

/// A clean 3-update canonical chain by operator `OP`: a real LedgerOpen, then
/// two byte-string "operations" (enough for the structural checks, which
/// never replay; a verdict that needs a replay fails closed on them).
fn canonical_chain() -> Vec<SignedLedgerUpdate> {
    let g = signed_update(
        0,
        ledger(),
        [0u8; 32],
        OP,
        &genesis_op().tlv_encode(),
        false,
    );
    let one = signed_update(1, ledger(), g.chain_hash(), OP, b"one", false);
    let two = signed_update(2, ledger(), one.chain_hash(), OP, b"two", false);
    vec![g, one, two]
}

fn proof_for(update: &SignedLedgerUpdate) -> FraudProof {
    FraudProof {
        proof_type: FraudProofType::NonConformingUpdate,
        accused: hex::encode(update.operator_id.serialize()),
        ledger_id: hex::encode(update.ledger_id),
        evidence: FraudEvidence::NonConformingUpdate {
            fault_sequence: update.sequence_number,
            fault_update_hex: hex::encode(update.tlv_encode()),
        },
    }
}

#[test]
fn broken_previous_hash_is_non_conforming() {
    let history = canonical_chain();
    // Operator signs a seq-2 update that does NOT chain onto seq 1.
    let bad = signed_update(
        2,
        ledger(),
        canonical_chain()[0].chain_hash(),
        OP,
        b"orphan",
        false,
    );
    let proof = proof_for(&bad);
    assert!(
        verify_non_conforming_update(&proof, &history, &AllowAll).is_ok(),
        "an operator-signed update with a wrong previous_hash must verify as fraud"
    );
}

// NOTE: a content_hash break is deliberately NOT tested end-to-end because it
// is unrepresentable over the wire — the TLV format re-derives content_hash on
// decode (SignedLedgerUpdate::tlv_decode), so a hand-corrupted content_hash is
// normalized away by the encode→decode round-trip every FraudProof performs.
// The verifier keeps a defensive content_hash check, but the load-bearing
// structural signal for an over-the-wire fault is the previous_hash link,
// covered by `broken_previous_hash_is_non_conforming`.

#[test]
fn conforming_update_is_rejected() {
    let history = canonical_chain();
    // history[2] is a perfectly good seq-2 update — NOT fraud. (It chains, so
    // the verifier replays; these byte-string "operations" do not decode, so
    // it fails closed. `chained_conforming_update_is_rejected` covers the
    // same verdict on real operations.)
    let proof = proof_for(&history[2]);
    assert!(
        verify_non_conforming_update(&proof, &history, &AllowAll).is_err(),
        "a conforming update must NOT be judged fraudulent (fail closed)"
    );
}

#[test]
fn same_seq_fork_with_valid_prev_is_not_this_fault() {
    // An update at seq 2 that DOES chain onto seq 1 but differs in content
    // from the canonical seq 2 is an Equivocation, not a NonConformingUpdate.
    // verify_non_conforming_update must decline it (fail closed).
    let history = canonical_chain();
    let fork = signed_update(
        2,
        ledger(),
        history[1].chain_hash(),
        OP,
        b"different",
        false,
    );
    let proof = proof_for(&fork);
    assert!(
        verify_non_conforming_update(&proof, &history, &AllowAll).is_err(),
        "a valid-prev same-seq fork is Equivocation's domain, not NonConformingUpdate"
    );
}

#[test]
fn tampered_operator_signature_is_rejected() {
    let history = canonical_chain();
    let mut bad = signed_update(
        2,
        ledger(),
        canonical_chain()[0].chain_hash(),
        OP,
        b"orphan",
        false,
    );
    bad.operator_signature = [0x00; 64]; // invalidate
    let proof = proof_for(&bad);
    assert!(
        verify_non_conforming_update(&proof, &history, &AllowAll).is_err(),
        "an update whose operator_signature doesn't verify must be rejected"
    );
}

#[test]
fn accused_mismatch_is_rejected() {
    let history = canonical_chain();
    let bad = signed_update(
        2,
        ledger(),
        canonical_chain()[0].chain_hash(),
        OP,
        b"orphan",
        false,
    );
    let mut proof = proof_for(&bad);
    // Point the accusation at a different pubkey than the signer.
    let other = {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[9u8; 32]).unwrap();
        Keypair::from_secret_key(&secp, &sk).public_key()
    };
    proof.accused = hex::encode(other.serialize());
    assert!(
        verify_non_conforming_update(&proof, &history, &AllowAll).is_err(),
        "accused must be the operator that signed the fault update"
    );
}

#[test]
fn sequence_redundancy_mismatch_is_rejected() {
    let history = canonical_chain();
    let bad = signed_update(
        2,
        ledger(),
        canonical_chain()[0].chain_hash(),
        OP,
        b"orphan",
        false,
    );
    let mut proof = proof_for(&bad);
    if let FraudEvidence::NonConformingUpdate { fault_sequence, .. } = &mut proof.evidence {
        *fault_sequence = 5; // lie about the sequence
    }
    assert!(
        verify_non_conforming_update(&proof, &history, &AllowAll).is_err(),
        "evidence.fault_sequence must match the inline update's sequence_number"
    );
}

#[test]
fn missing_predecessor_is_inconclusive() {
    // Only genesis is in history; the seq-2 update follows seq 1, which isn't,
    // so it can't be judged (or even bound to this ledger) → fail closed.
    let full = canonical_chain();
    let history = vec![full[0].clone()];
    let bad = signed_update(2, ledger(), full[1].chain_hash(), OP, b"orphan", false);
    let proof = proof_for(&bad);
    assert!(
        verify_non_conforming_update(&proof, &history, &AllowAll).is_err(),
        "absent a reconstructable canonical predecessor, the verifier must fail closed"
    );
}

#[test]
fn seq_zero_with_nonzero_prev_is_non_conforming() {
    // A seq-0 open must link to the all-zero hash; anything else is fraud.
    let bad = signed_update(
        0,
        ledger(),
        [0x11; 32],
        OP,
        &genesis_op().tlv_encode(),
        false,
    );
    let proof = proof_for(&bad);
    assert!(
        verify_non_conforming_update(&proof, &[], &AllowAll).is_ok(),
        "a seq-0 update not linking to the zero hash must verify as fraud"
    );
    // A seq-0 update that doesn't open this ledger isn't bound to it.
    let other = signed_update(0, ledger(), [0x11; 32], OP, b"bad-genesis", false);
    assert!(verify_non_conforming_update(&proof_for(&other), &[], &AllowAll).is_err());
}

// ---------------------------------------------------------------------------
// Broadcast-level: NonConformingUpdate is self-evident (DEP-06), so the
// broadcast verifies on its evidence alone, with no embedding or causal
// chain. The evidence check is never skipped.
// ---------------------------------------------------------------------------

use deposits_protocol::fraud::{verify_fraud_broadcast, FraudBroadcast, ProofEmbedding};

fn accused_history(id: &str) -> Option<Vec<SignedLedgerUpdate>> {
    (id == hex::encode(ledger())).then(canonical_chain)
}

fn no_blocks(_: &[u8; 32]) -> Option<u32> {
    None
}

/// cl-deposits' transitional placeholder embedding (fraud.lisp
/// `broadcast->json`): the accused ledger, seq 0, empty hash, "inline".
fn cl_placeholder(ledger_id: &str) -> ProofEmbedding {
    ProofEmbedding {
        ledger_id: ledger_id.to_string(),
        sequence: 0,
        update_hash: String::new(),
        field: "inline".into(),
    }
}

#[test]
fn ncu_broadcast_without_embedding_verifies() {
    let bad = signed_update(
        2,
        ledger(),
        canonical_chain()[0].chain_hash(),
        OP,
        b"orphan",
        false,
    );
    let b = FraudBroadcast {
        proof: proof_for(&bad),
        embedding: None,
        causal_chain: vec![],
    };
    b.verify_chain_structure().unwrap();
    verify_fraud_broadcast(&b, &accused_history, &no_blocks, &AllowAll).unwrap();
}

#[test]
fn ncu_broadcast_with_cl_placeholder_verifies() {
    let bad = signed_update(
        2,
        ledger(),
        canonical_chain()[0].chain_hash(),
        OP,
        b"orphan",
        false,
    );
    let proof = proof_for(&bad);
    let b = FraudBroadcast {
        embedding: Some(cl_placeholder(&proof.ledger_id)),
        proof,
        causal_chain: vec![],
    };
    verify_fraud_broadcast(&b, &accused_history, &no_blocks, &AllowAll).unwrap();
}

#[test]
fn ncu_broadcast_with_bogus_evidence_still_rejected() {
    // A conforming update dressed up as fraud: no embedding needed, but the
    // evidence check still runs and refuses it.
    // (Ledger C's honest credit: real operations, so the verifier replays
    // them and finds the credit applies cleanly.)
    let honest = ledger_c_prefix()[3].clone();
    let b = FraudBroadcast {
        proof: proof_for(&honest),
        embedding: None,
        causal_chain: vec![],
    };
    let ledger_c = |id: &str| (id == hex::encode(ledger())).then(ledger_c_prefix);
    let err = verify_fraud_broadcast(&b, &ledger_c, &no_blocks, &AllowAll).unwrap_err();
    assert!(err.contains("conforming"), "wrong error: {}", err);

    // A non-conforming update not signed by the accused: impersonation.
    let bad = signed_update(
        2,
        ledger(),
        canonical_chain()[0].chain_hash(),
        OP,
        b"orphan",
        false,
    );
    let mut proof = proof_for(&bad);
    proof.accused = hex::encode(
        Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[9; 32]).unwrap())
            .public_key()
            .serialize(),
    );
    let b = FraudBroadcast {
        embedding: Some(cl_placeholder(&proof.ledger_id)),
        proof,
        causal_chain: vec![],
    };
    assert!(verify_fraud_broadcast(&b, &accused_history, &no_blocks, &AllowAll).is_err());

    // The accused ledger unavailable: fail closed, not skip.
    let bad = signed_update(
        2,
        ledger(),
        canonical_chain()[0].chain_hash(),
        OP,
        b"orphan",
        false,
    );
    let b = FraudBroadcast {
        proof: proof_for(&bad),
        embedding: None,
        causal_chain: vec![],
    };
    let nothing = |_: &str| -> Option<Vec<SignedLedgerUpdate>> { None };
    assert!(verify_fraud_broadcast(&b, &nothing, &no_blocks, &AllowAll).is_err());
}

/// cl's JSON, as `broadcast->json` / `proof->json` emit it today (with the
/// placeholder), and the embedding-less shapes it can move to.
#[test]
fn cl_shaped_json_round_trip() {
    let bad = signed_update(
        2,
        ledger(),
        canonical_chain()[0].chain_hash(),
        OP,
        b"orphan",
        false,
    );
    let accused = hex::encode(bad.operator_id.serialize());
    let ledger = hex::encode(ledger());
    let fault_hex = hex::encode(bad.tlv_encode());
    let proof_json = format!(
        r#"{{"proof_type":"NonConformingUpdate","accused":"{accused}","ledger_id":"{ledger}","evidence":{{"NonConformingUpdate":{{"fault_sequence":2,"fault_update_hex":"{fault_hex}"}}}}}}"#
    );
    let with_placeholder = format!(
        r#"{{"proof":{proof_json},"embedding":{{"ledger_id":"{ledger}","sequence":0,"update_hash":"","field":"inline"}},"causal_chain":[]}}"#
    );
    let key_absent = format!(r#"{{"proof":{proof_json},"causal_chain":[]}}"#);
    let null_embedding = format!(r#"{{"proof":{proof_json},"embedding":null,"causal_chain":[]}}"#);
    let bare = format!(r#"{{"proof":{proof_json}}}"#);

    let expected_hash = proof_for(&bad).proof_hash();
    for (name, json) in [
        ("placeholder", &with_placeholder),
        ("key absent", &key_absent),
        ("null", &null_embedding),
        ("no causal_chain", &bare),
    ] {
        let b: FraudBroadcast =
            serde_json::from_str(json).unwrap_or_else(|e| panic!("{name}: parse: {e}"));
        assert_eq!(b.proof.proof_hash(), expected_hash, "{name}: proof hash");
        verify_fraud_broadcast(&b, &accused_history, &no_blocks, &AllowAll)
            .unwrap_or_else(|e| panic!("{name}: verify: {e}"));
        // Round trip through the reference's serializer.
        let again: FraudBroadcast =
            serde_json::from_str(&serde_json::to_string(&b).unwrap()).unwrap();
        assert_eq!(
            again.proof.proof_hash(),
            expected_hash,
            "{name}: round trip"
        );
        assert_eq!(
            again.embedding.is_some(),
            b.embedding.is_some(),
            "{name}: embedding"
        );
    }

    // The reference omits the key (not `null`) when it has no embedding.
    let b: FraudBroadcast = serde_json::from_str(&key_absent).unwrap();
    let out: serde_json::Value = serde_json::to_value(&b).unwrap();
    assert!(
        out.get("embedding").is_none(),
        "embedding key must be omitted: {out}"
    );
    assert_eq!(out["causal_chain"], serde_json::json!([]));
}

// ---------------------------------------------------------------------------
// A fault that chains but breaks a rule: the verifier replays the canonical
// history to the fault's predecessor and applies the fault. Modelled on the
// devnet's ledger C (2026-09-28): reserves 20,000,000,000 msat, collateral
// 30,000,000,000, obligations 480,000,000, then a 40,000,000,000 credit
// signed by the operator onto the canonical tip (seq 17,840 there, 4 here).
// ---------------------------------------------------------------------------

use deposits_protocol::fraud::find_non_conforming_update;

const RESERVES: u64 = 20_000_000_000;
const COLLATERAL: u64 = 30_000_000_000;
const HONEST: u64 = 480_000_000;
const FRAUD: u64 = 40_000_000_000;
const DEPOSIT: [u8; 16] = [0xAB; 16];

fn pubkey(seed: u8) -> bitcoin::secp256k1::PublicKey {
    let secp = Secp256k1::new();
    Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[seed; 32]).unwrap()).public_key()
}

fn credit(n: u8, amount: u64) -> LedgerOperation {
    LedgerOperation::OnchainCredit {
        txid: [n; 32],
        vout: 0,
        deposit_id: DEPOSIT,
        amount,
        funding_address: "bcrt1qfund".to_string(),
        commitment: None,
    }
}

/// seq 0 LedgerOpen, 1 QuorumBegin, 2 DepositOpen, 3 the honest credit. Each
/// update is a real operation, signed by `OP`, chained onto the one before.
fn ledger_c_prefix() -> Vec<SignedLedgerUpdate> {
    let ops = [
        genesis_op(),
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
            reserves_id: "bcrt1qreserves".to_string(),
            spending_txid: [0; 32],
            new_outpoint_txid: [1; 32],
            new_outpoint_vout: 0,
            amount: RESERVES,
            quorum_expiry: 1_000_000,
            ledger_hash: [0; 32],
            quorum_members: vec![QuorumMemberRef::pubkey_only(pubkey(2))],
            collateral_amount: COLLATERAL,
            protocol_version: Some("cltv-offset-v2".to_string()),
            collateral_return: None,
            quorum_standbys: Vec::new(),
        },
        LedgerOperation::DepositOpen {
            deposit_id: DEPOSIT,
            descriptor: "wpkh(deadbeef)".to_string(),
            fees: None,
            transfer_fees: None,
            payment_hash: None,
            invoice: None,
            cosigner_guarantee_signature: None,
            receive_requires_sig: false,
            fee_change_after_blocks: None,
            fee_change_notice_blocks: None,
            fee_change_limit_bps: None,
            commitment: None,
        },
        credit(1, HONEST),
    ];
    let mut chain: Vec<SignedLedgerUpdate> = Vec::new();
    for (seq, op) in ops.iter().enumerate() {
        let prev = chain.last().map(|u| u.chain_hash()).unwrap_or([0u8; 32]);
        chain.push(signed_update(
            seq as u64,
            ledger(),
            prev,
            OP,
            &op.tlv_encode(),
            false,
        ));
    }
    chain
}

/// The fraudulent 40,000,000,000 credit at seq 4, chained onto seq 3.
fn ledger_c_fraud(prefix: &[SignedLedgerUpdate], seed: u8) -> SignedLedgerUpdate {
    signed_update(
        4,
        ledger(),
        prefix[3].chain_hash(),
        seed,
        &credit(2, FRAUD).tlv_encode(),
        false,
    )
}

#[test]
fn chained_credit_over_reserves_verifies() {
    let prefix = ledger_c_prefix();
    let fraud = ledger_c_fraud(&prefix, OP);
    assert_eq!(fraud.previous_hash, prefix[3].chain_hash(), "it chains");
    // With and without the fault itself in the history (on the devnet it is
    // on the relay; a reporter may also send it only inline).
    let mut with_fault = prefix.clone();
    with_fault.push(fraud.clone());
    for history in [&prefix, &with_fault] {
        verify_non_conforming_update(&proof_for(&fraud), history, &AllowAll)
            .expect("a chained credit past reserves and collateral is non-conforming");
    }
}

#[test]
fn chained_credit_over_reserves_verifies_as_a_broadcast() {
    let prefix = ledger_c_prefix();
    let fraud = ledger_c_fraud(&prefix, OP);
    let mut history = prefix.clone();
    history.push(fraud.clone());
    let provider = move |id: &str| (id == hex::encode(ledger())).then(|| history.clone());
    let b = FraudBroadcast {
        proof: proof_for(&fraud),
        embedding: None,
        causal_chain: vec![],
    };
    verify_fraud_broadcast(&b, &provider, &no_blocks, &AllowAll).unwrap();
}

#[test]
fn chained_conforming_update_is_rejected() {
    let prefix = ledger_c_prefix();
    // The honest 480,000,000 credit: chains, applies, no violation.
    let err = verify_non_conforming_update(&proof_for(&prefix[3]), &prefix, &AllowAll).unwrap_err();
    assert!(err.contains("applies cleanly"), "{}", err);
    // And a second honest credit that stays under reserves and collateral.
    let ok_credit = signed_update(
        4,
        ledger(),
        prefix[3].chain_hash(),
        OP,
        &credit(3, 1_000_000_000).tlv_encode(),
        false,
    );
    let err = verify_non_conforming_update(&proof_for(&ok_credit), &prefix, &AllowAll).unwrap_err();
    assert!(err.contains("applies cleanly"), "{}", err);
}

#[test]
fn chained_fault_signed_by_someone_else_is_rejected() {
    let prefix = ledger_c_prefix();
    // Signed and claimed by another key, accused as the operator.
    let foreign = ledger_c_fraud(&prefix, 9);
    let mut proof = proof_for(&foreign);
    proof.accused = hex::encode(pubkey(OP).serialize());
    assert!(verify_non_conforming_update(&proof, &prefix, &AllowAll).is_err());
    // Claims the operator's key, but the signature is another key's.
    let mut forged = ledger_c_fraud(&prefix, OP);
    forged.operator_signature = foreign.operator_signature;
    assert!(verify_non_conforming_update(&proof_for(&forged), &prefix, &AllowAll).is_err());
}

#[test]
fn chain_break_on_a_real_ledger_still_verifies() {
    let prefix = ledger_c_prefix();
    // A perfectly conforming credit at seq 4 that follows seq 1: a rewind.
    let orphan = signed_update(
        4,
        ledger(),
        prefix[1].chain_hash(),
        OP,
        &credit(3, 1_000_000_000).tlv_encode(),
        false,
    );
    verify_non_conforming_update(&proof_for(&orphan), &prefix, &AllowAll).unwrap();
}

#[test]
fn a_forged_predecessor_does_not_frame_an_honest_update() {
    // A history with an unsigned impostor at seq 3 ahead of the real one: the
    // canonical chain adopts only signed links, so the honest seq-3 credit
    // stays canonical and the honest seq-4 credit chains onto it.
    let prefix = ledger_c_prefix();
    let mut impostor = prefix[3].clone();
    impostor.message = credit(7, 5).tlv_encode();
    impostor.content_hash = impostor.compute_hash();
    let honest4 = signed_update(
        4,
        ledger(),
        prefix[3].chain_hash(),
        OP,
        &credit(3, 1_000_000_000).tlv_encode(),
        false,
    );
    let history = vec![
        prefix[0].clone(),
        prefix[1].clone(),
        prefix[2].clone(),
        impostor,
        prefix[3].clone(),
        honest4.clone(),
    ];
    assert!(verify_non_conforming_update(&proof_for(&honest4), &history, &AllowAll).is_err());
    assert_eq!(
        find_non_conforming_update(&history, &pubkey(OP), &AllowAll),
        None
    );
}

#[test]
fn find_locates_the_chained_fault_once() {
    let prefix = ledger_c_prefix();
    assert_eq!(
        find_non_conforming_update(&prefix, &pubkey(OP), &AllowAll),
        None
    );
    let mut history = prefix.clone();
    history.push(ledger_c_fraud(&prefix, OP));
    let (seq, reason) = find_non_conforming_update(&history, &pubkey(OP), &AllowAll).unwrap();
    assert_eq!(seq, 4);
    assert!(reason.contains("InsufficientReserves"), "{}", reason);
}

#[test]
fn find_locates_a_chain_break() {
    let mut history = ledger_c_prefix();
    let skip_from = history[2].chain_hash();
    history.push(signed_update(
        4,
        ledger(),
        skip_from,
        OP,
        &credit(3, 1).tlv_encode(),
        false,
    ));
    assert_eq!(
        find_non_conforming_update(&history, &pubkey(OP), &AllowAll).map(|f| f.0),
        Some(4)
    );
}

fn lock(amount: u64, expiry: u32) -> LedgerOperation {
    LedgerOperation::OnchainLock {
        deposit_id: DEPOSIT,
        amount,
        fee_sats: 0,
        destination_address: "bcrt1qdest".to_string(),
        withdrawal_id: [5; 32],
        nonce: 1,
        expiry,
        witness: deposits_protocol::types::DescriptorWitness { stack: vec![] },
        commitment: None,
    }
}

#[test]
fn a_rewritten_block_height_does_not_frame_an_honest_update() {
    // Anyone relaying an honest lock can raise its block_height past the
    // lock's expiry. block_height is signed (DEP-02 v2), so the re-dated copy
    // no longer carries the operator's signature and is not proof.
    let prefix = ledger_c_prefix();
    let mut honest = signed_update(
        4,
        ledger(),
        prefix[3].chain_hash(),
        OP,
        &lock(1_000, 500).tlv_encode(),
        false,
    );
    assert!(verify_non_conforming_update(&proof_for(&honest), &prefix, &AllowAll).is_err());
    honest.block_height = 10_000;
    assert!(honest.verify_operator_signature().is_err());
    assert!(verify_non_conforming_update(&proof_for(&honest), &prefix, &AllowAll).is_err());

    // A rule that does not depend on heights still proves: a zero-amount lock.
    let zero = signed_update(
        4,
        ledger(),
        prefix[3].chain_hash(),
        OP,
        &lock(0, 500).tlv_encode(),
        false,
    );
    verify_non_conforming_update(&proof_for(&zero), &prefix, &AllowAll).unwrap();
}

// ---------------------------------------------------------------------------
// Binding to the ledger. One operator key runs several ledgers (cl-deposits
// nodes open their own ledger and operate another with the node key).
// ledger_id is signed (DEP-02 v2), so a relabelled copy carries no valid
// operator signature; the verifiers also bind a chain break to the named
// ledger through the previous_hash, walked back to this ledger's genesis.
// ---------------------------------------------------------------------------

/// Ledger X: another ledger by the same operator key, with its own reserves.
fn ledger_x() -> Vec<SignedLedgerUpdate> {
    let id =
        deposits_protocol::types::LedgerState::compute_ledger_id(&pubkey(OP), "bcrt1qreservesX", 0);
    let ops = [
        LedgerOperation::LedgerOpen {
            operator_id: pubkey(OP),
            reserves_id: "bcrt1qreservesX".to_string(),
            genesis_block: 0,
            reserves_amount: RESERVES,
            collateral_amount: COLLATERAL,
            protocol_version: None,
        },
        LedgerOperation::DepositOpen {
            deposit_id: DEPOSIT,
            descriptor: "wpkh(deadbeef)".to_string(),
            fees: None,
            transfer_fees: None,
            payment_hash: None,
            invoice: None,
            cosigner_guarantee_signature: None,
            receive_requires_sig: false,
            fee_change_after_blocks: None,
            fee_change_notice_blocks: None,
            fee_change_limit_bps: None,
            commitment: None,
        },
        credit(9, 1_000),
        credit(10, 2_000),
        credit(11, 3_000),
    ];
    let mut chain: Vec<SignedLedgerUpdate> = Vec::new();
    for (seq, op) in ops.iter().enumerate() {
        let prev = chain.last().map(|u| u.chain_hash()).unwrap_or([0u8; 32]);
        chain.push(signed_update(
            seq as u64,
            id,
            prev,
            OP,
            &op.tlv_encode(),
            false,
        ));
    }
    chain
}

#[test]
fn an_honest_update_of_another_ledger_relabelled_is_not_proof() {
    let y = ledger_c_prefix();
    let x = ledger_x();
    // X's honest seq-4 credit, relabelled as ledger Y (C). ledger_id is
    // signed, so the operator's signature no longer verifies.
    let mut relabelled = x[4].clone();
    relabelled.ledger_id = ledger();
    assert!(relabelled.verify_operator_signature().is_err());
    assert_ne!(relabelled.previous_hash, y[3].chain_hash());

    assert!(verify_non_conforming_update(&proof_for(&relabelled), &y, &AllowAll).is_err());
    // Even with X's history mixed into what the relay returns for Y (a
    // relabelled copy of all of it): X's genesis opens X, not Y.
    let mut mixed = y.clone();
    mixed.extend(x.iter().cloned().map(|mut u| {
        u.ledger_id = ledger();
        u
    }));
    assert!(verify_non_conforming_update(&proof_for(&relabelled), &mixed, &AllowAll).is_err());
    assert_eq!(
        find_non_conforming_update(&mixed, &pubkey(OP), &AllowAll),
        None
    );
    // And on X, where it belongs, it is an honest update.
    assert!(verify_non_conforming_update(&proof_for(&x[4]), &x, &AllowAll).is_err());
}

#[test]
fn an_update_following_nothing_in_the_history_is_not_proof() {
    let prefix = ledger_c_prefix();
    let orphan = signed_update(
        4,
        ledger(),
        [0xFF; 32],
        OP,
        &credit(3, 1).tlv_encode(),
        false,
    );
    let err = verify_non_conforming_update(&proof_for(&orphan), &prefix, &AllowAll).unwrap_err();
    assert!(err.contains("nothing binds it to this ledger"), "{}", err);
}

fn equivocation(a: &SignedLedgerUpdate, b: &SignedLedgerUpdate) -> FraudProof {
    FraudProof {
        proof_type: FraudProofType::Equivocation,
        accused: hex::encode(a.operator_id.serialize()),
        ledger_id: hex::encode(a.ledger_id),
        evidence: FraudEvidence::Equivocation {
            sequence: a.sequence_number,
            update_a_hex: hex::encode(a.tlv_encode()),
            update_b_hex: hex::encode(b.tlv_encode()),
        },
    }
}

#[test]
fn two_ledgers_updates_at_one_sequence_are_not_equivocation() {
    use deposits_protocol::fraud::{find_equivocation, verify_equivocation};
    let y = ledger_c_prefix();
    let x = ledger_x();
    // Seq 3 on both ledgers, same operator key. X's relabelled as Y no longer
    // carries the operator's signature: ledger_id is signed.
    let mut relabelled = x[3].clone();
    relabelled.ledger_id = ledger();
    assert!(relabelled.verify_operator_signature().is_err());
    let proof = equivocation(&y[3], &relabelled);
    assert!(verify_equivocation(&proof, &y).is_err());

    let mut mixed = y.clone();
    mixed.extend(x.iter().cloned().map(|mut u| {
        u.ledger_id = ledger();
        u
    }));
    assert!(verify_equivocation(&proof, &mixed).is_err());
    assert_eq!(find_equivocation(&mixed, &pubkey(OP)), None);
}

#[test]
fn a_genuine_equivocation_still_verifies() {
    use deposits_protocol::fraud::{find_equivocation, verify_equivocation};
    let y = ledger_c_prefix();
    let a = signed_update(
        4,
        ledger(),
        y[3].chain_hash(),
        OP,
        &credit(3, 1).tlv_encode(),
        false,
    );
    let b = signed_update(
        4,
        ledger(),
        y[3].chain_hash(),
        OP,
        &credit(4, 2).tlv_encode(),
        false,
    );
    verify_equivocation(&equivocation(&a, &b), &y).unwrap();
    let mut history = y.clone();
    history.extend([a.clone(), b.clone()]);
    assert_eq!(find_equivocation(&history, &pubkey(OP)), Some(4));

    // As a broadcast, with the accused ledger's history.
    let provider = move |id: &str| (id == hex::encode(ledger())).then(|| history.clone());
    let bc = FraudBroadcast {
        proof: equivocation(&a, &b),
        embedding: None,
        causal_chain: vec![],
    };
    verify_fraud_broadcast(&bc, &provider, &no_blocks, &AllowAll).unwrap();
    // Without the history, nothing binds the pair: fail closed.
    let nothing = |_: &str| -> Option<Vec<SignedLedgerUpdate>> { None };
    assert!(verify_fraud_broadcast(&bc, &nothing, &no_blocks, &AllowAll).is_err());
}

/// A judge's work is in the updates it was given, not in the sequences they claim: it went through
/// every number below the highest, so one update a stranger signed at 2^64 - 2 kept every judge of
/// this equivocation from ever answering (found 2026-12-17).
#[test]
fn a_huge_sequence_holds_up_no_judge() {
    use deposits_protocol::fraud::{find_equivocation, verify_equivocation};
    let y = ledger_c_prefix();
    let at = |seq, prev, by, n| {
        signed_update(seq, ledger(), prev, by, &credit(n, n as u64).tlv_encode(), false)
    };
    let (a, b) = (at(4, y[3].chain_hash(), OP, 1), at(4, y[3].chain_hash(), OP, 2));
    for by in [77, OP] {
        let mut history = y.clone();
        history.extend([a.clone(), b.clone(), at(u64::MAX - 1, [9; 32], by, 3)]);
        let (pair, whole) = (equivocation(&a, &b), history.clone());
        let (tx, answers) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let verdict = verify_equivocation(&pair, &whole);
            let _ = tx.send((verdict, find_equivocation(&whole, &pubkey(OP))));
        });
        let (verdict, found) = answers
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("an answer");
        assert_eq!((verdict, found), (Ok(()), Some(4)));
    }
}

/// `u` cosigned by each of `cosigners` (key seeds), then signed by `OP` over those cosignatures.
fn cosigned(mut u: SignedLedgerUpdate, cosigners: &[u8]) -> SignedLedgerUpdate {
    let secp = Secp256k1::new();
    let key = |s: u8| Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[s; 32]).unwrap());
    let sign = |d: [u8; 32], s: u8| {
        secp.sign_schnorr_no_aux_rand(&Message::from_digest(d), &key(s))
            .serialize()
    };
    u.cosignatures = cosigners
        .iter()
        .map(|s| deposits_protocol::types::CosignEntry {
            cosigner_pubkey: pubkey(*s),
            cosign_signature: sign(u.cosign_digest(&[*s; 32]), *s),
            member_ledger_hash: [*s; 32],
        })
        .collect();
    u.cosignatures
        .sort_by_key(|c| c.cosigner_pubkey.serialize());
    u.content_hash = u.compute_hash();
    u.operator_signature = sign(u.operator_digest(), OP);
    u
}

/// The copies anyone can make of a cosigned update: the operator's signature covers the
/// cosignatures' bytes, not the `member_ledger_hash` or the pubkey beside them, and still verifies.
fn altered_copies(u: &SignedLedgerUpdate) -> [SignedLedgerUpdate; 2] {
    let mut hash = u.clone();
    hash.cosignatures[0].member_ledger_hash = [9; 32];
    let mut key = u.clone();
    key.cosignatures[0].cosigner_pubkey = pubkey(5);
    for c in [&mut hash, &mut key] {
        c.content_hash = c.compute_hash();
        assert!(c.verify_operator_signature().is_ok());
        assert_ne!(*c, *u);
    }
    assert_ne!(hash.content_hash, u.content_hash);
    [hash, key]
}

#[test]
fn an_altered_copy_is_no_equivocation() {
    use deposits_protocol::fraud::{find_equivocation, verify_equivocation};
    let y = ledger_c_prefix();
    let at4 = |op: LedgerOperation| {
        let m = op.tlv_encode();
        cosigned(
            signed_update(4, ledger(), y[3].chain_hash(), OP, &m, false),
            &[MEMBER],
        )
    };
    let (honest, second) = (at4(credit(3, 1)), at4(credit(4, 2)));
    for copy in altered_copies(&honest) {
        for (a, b) in [(&honest, &copy), (&copy, &honest)] {
            let err = verify_equivocation(&equivocation(a, b), &y).unwrap_err();
            assert!(err.contains("one operator digest"), "{}", err);
        }
        let mut held = y.clone();
        held.extend([honest.clone(), copy.clone()]);
        assert_eq!(find_equivocation(&held, &pubkey(OP)), None);
        // nor does a copy hide a genuine pair
        held.push(second.clone());
        assert_eq!(find_equivocation(&held, &pubkey(OP)), Some(4));
        verify_equivocation(&equivocation(&copy, &second), &y).unwrap();
    }
}

/// A copy with a cosignature that no longer verifies is no fault of its operator or its cosigner,
/// and an honest child is no chain break to a verifier that holds the copy of its parent.
#[test]
fn an_altered_copy_is_no_fault() {
    use deposits_protocol::fraud::{contagion_proofs, verify_non_conforming_cosignature};
    let y = ledger_c_prefix();
    let next = |prev: &SignedLedgerUpdate, op: LedgerOperation| {
        let m = op.tlv_encode();
        let seq = prev.sequence_number + 1;
        cosigned(
            signed_update(seq, ledger(), prev.chain_hash(), OP, &m, false),
            &[MEMBER],
        )
    };
    let honest = next(&y[3], credit(3, 1));
    let child = next(&honest, credit(4, 1));
    let theft = next(&y[3], credit(9, 40_000_000_000));
    let contagion = |u: &SignedLedgerUpdate, accused: u8| FraudProof {
        proof_type: FraudProofType::NonConformingCosignature,
        accused: hex::encode(pubkey(accused).serialize()),
        ledger_id: "ab".repeat(32),
        evidence: FraudEvidence::NonConformingCosignature {
            fault_ledger_id: hex::encode(ledger()),
            fault_sequence: u.sequence_number,
            governing_quorumbegin_seq: 1,
            fault_update_hex: hex::encode(u.tlv_encode()),
        },
    };
    verify_non_conforming_cosignature(&contagion(&theft, MEMBER), &y, &AllowAll).unwrap();
    for copy in altered_copies(&honest) {
        assert!(verify_non_conforming_update(&proof_for(&copy), &y, &AllowAll).is_err());
        for accused in [OP, MEMBER] {
            let p = contagion(&copy, accused);
            assert!(verify_non_conforming_cosignature(&p, &y, &AllowAll).is_err());
        }
        let mut held = y.clone();
        held.push(copy);
        assert!(verify_non_conforming_update(&proof_for(&child), &held, &AllowAll).is_err());
        assert_eq!(
            find_non_conforming_update(&held, &pubkey(OP), &AllowAll),
            None
        );
    }
    // A copy of a real fault still convicts the operator, and names no cosigner it did not have.
    for copy in altered_copies(&theft) {
        verify_non_conforming_update(&proof_for(&copy), &y, &AllowAll).unwrap();
        assert!(
            verify_non_conforming_cosignature(&contagion(&copy, MEMBER), &y, &AllowAll).is_err()
        );
        let accused = proof_for(&copy).accused_keys();
        assert_eq!(accused, [pubkey(OP).x_only_public_key().0]);
        let sent = contagion_proofs(&copy, 1, &|_| vec!["ab".repeat(32)], None);
        assert_eq!(sent.len(), 1);
    }
}

/// OPEN (cl-deposits docs/ADVERSARIAL.md, "A guilty cosigner hides"; cl's gate of the same name in
/// inspect/lottery-test.lisp). Only a cosignature that verifies names a signer, so nobody writes an
/// honest rival into a copy; by the same rule a cosigner of a real fault writes itself out of the
/// copy its own `DisputeEnter` carries. The fault still convicts the operator, the member's
/// contagion proof no longer verifies, and the member is not among the accused, so it keeps its
/// place in the lottery of its own fraud unless another entrant carries the published copy. This
/// states what holds today: the assertions marked OPEN flip when the hole is closed.
#[test]
fn a_cosigner_that_spoils_its_own_entry_hides_from_that_copy_only() {
    use deposits_protocol::fraud::verify_non_conforming_cosignature;
    let y = ledger_c_prefix();
    let m = credit(9, 40_000_000_000).tlv_encode();
    let theft = cosigned(
        signed_update(4, ledger(), y[3].chain_hash(), OP, &m, false),
        &[MEMBER],
    );
    let member = pubkey(MEMBER).x_only_public_key().0;
    let contagion = |u: &SignedLedgerUpdate| FraudProof {
        proof_type: FraudProofType::NonConformingCosignature,
        accused: hex::encode(pubkey(MEMBER).serialize()),
        ledger_id: "ab".repeat(32),
        evidence: FraudEvidence::NonConformingCosignature {
            fault_ledger_id: hex::encode(ledger()),
            fault_sequence: u.sequence_number,
            governing_quorumbegin_seq: 1,
            fault_update_hex: hex::encode(u.tlv_encode()),
        },
    };
    // the copy the operator published convicts both
    verify_non_conforming_update(&proof_for(&theft), &y, &AllowAll).unwrap();
    verify_non_conforming_cosignature(&contagion(&theft), &y, &AllowAll).unwrap();
    assert!(proof_for(&theft).accused_keys().contains(&member));

    let [spoiled, _] = altered_copies(&theft);
    assert_eq!(spoiled.operator_digest(), theft.operator_digest());
    assert_eq!(
        spoiled.cosignatures[0].cosign_signature,
        theft.cosignatures[0].cosign_signature
    );
    verify_non_conforming_update(&proof_for(&spoiled), &y, &AllowAll).unwrap();
    // OPEN: the member is gone from its own copy
    assert!(!proof_for(&spoiled).accused_keys().contains(&member));
    assert!(verify_non_conforming_cosignature(&contagion(&spoiled), &y, &AllowAll).is_err());
    // not from the grounds of an entrant that carries the published one
    let all: Vec<_> = [&spoiled, &theft]
        .iter()
        .flat_map(|u| proof_for(u).accused_keys())
        .collect();
    assert!(all.contains(&member));
}

// ---------------------------------------------------------------------------
// Only the ledger's operator at the fault's sequence can be accused.
// ---------------------------------------------------------------------------

const MEMBER: u8 = 2; // ledger C's quorum member

/// A quorum member signs two different updates at the next sequence, chained
/// onto the operator's tip, and accuses itself. Neither is the ledger's
/// update: the operator at seq 4 is `OP`. Refused explicitly, not only
/// because an index happens to hold just the accused's own updates.
#[test]
fn a_member_accusing_itself_is_refused() {
    use deposits_protocol::fraud::verify_equivocation;
    let y = ledger_c_prefix();
    let a = signed_update(
        4,
        ledger(),
        y[3].chain_hash(),
        MEMBER,
        &credit(3, 1).tlv_encode(),
        false,
    );
    let b = signed_update(
        4,
        ledger(),
        y[3].chain_hash(),
        MEMBER,
        &credit(4, 2).tlv_encode(),
        false,
    );
    let mut history = y.clone();
    history.extend([a.clone(), b.clone()]);
    for h in [&y, &history] {
        let err = verify_equivocation(&equivocation(&a, &b), h).unwrap_err();
        assert!(
            err.contains("the accused does not operate the ledger at that sequence"),
            "wrong error: {}",
            err
        );
    }

    // The same as a NonConformingUpdate: a credit past reserves, by the member.
    let fraud = ledger_c_fraud(&y, MEMBER);
    let err = verify_non_conforming_update(&proof_for(&fraud), &y, &AllowAll).unwrap_err();
    assert!(
        err.contains("the accused does not operate the ledger at that sequence"),
        "wrong error: {}",
        err
    );
    // The operator's own is proof.
    verify_non_conforming_update(&proof_for(&ledger_c_fraud(&y, OP)), &y, &AllowAll).unwrap();
}

const SUCCESSOR: u8 = 9;

/// Ledger C taken over: DisputeEnter, DisputeArmed and DisputeAcquire (seq 4
/// to 6) move custody to `SUCCESSOR`, which signs from there.
fn taken_over() -> Vec<SignedLedgerUpdate> {
    let mut chain = ledger_c_prefix();
    let ops = [
        LedgerOperation::DisputeEnter {
            last_valid_sequence: 3,
            reason: "fraud_proof".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: None,
            fraud_proof: None,
        },
        LedgerOperation::DisputeArmed {
            armed_block: 100,
            commitment_hash: [0; 20],
            target_reserves: "bcrt1qnew".into(),
            replacement_collateral: None,
            rearm_round: None,
        },
        LedgerOperation::DisputeAcquire {
            new_custodian: pubkey(SUCCESSOR),
            claim_txid: [9; 32],
            new_reserves_address: "bcrt1qnew".into(),
            confiscation_txid: None,
        },
    ];
    for op in ops {
        let prev = chain.last().unwrap().chain_hash();
        let seq = chain.len() as u64;
        chain.push(signed_update(
            seq,
            ledger(),
            prev,
            SUCCESSOR,
            &op.tlv_encode(),
            false,
        ));
    }
    chain
}

/// The searches a confiscation is grounded by find a custodian's faults too, its chain starting with
/// its predecessor's updates; and nothing in the disputes around them: its own losing entries from
/// before it acquired the ledger, or another member's fork off its chain.
#[test]
fn a_custodians_faults_are_found() {
    use deposits_protocol::fraud::find_equivocation;
    let mut history = taken_over();
    let tip = history[6].chain_hash();
    let enter = |seq: u64, prev: [u8; 32], by: u8, reason: &str| {
        let op = LedgerOperation::DisputeEnter {
            last_valid_sequence: seq - 1,
            reason: reason.into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: None,
            fraud_proof: None,
        };
        signed_update(seq, ledger(), prev, by, &op.tlv_encode(), false)
    };
    let fork_point = history[3].chain_hash();
    history.push(enter(4, fork_point, SUCCESSOR, "an entry it abandoned"));
    history.push(enter(7, tip, MEMBER, "fraud_proof"));
    let successor = pubkey(SUCCESSOR);
    assert_eq!(find_equivocation(&history, &successor), None);
    assert_eq!(
        find_non_conforming_update(&history, &successor, &AllowAll),
        None
    );

    let one = signed_update(
        7,
        ledger(),
        tip,
        SUCCESSOR,
        &credit(3, 1).tlv_encode(),
        false,
    );
    let other = signed_update(
        7,
        ledger(),
        tip,
        SUCCESSOR,
        &credit(4, 2).tlv_encode(),
        false,
    );
    let mut two = history.clone();
    two.extend([one, other]);
    assert_eq!(find_equivocation(&two, &successor), Some(7));
    assert_eq!(find_equivocation(&two, &pubkey(OP)), None);

    let mut over = history;
    over.push(signed_update(
        7,
        ledger(),
        tip,
        SUCCESSOR,
        &credit(2, FRAUD).tlv_encode(),
        false,
    ));
    assert_eq!(
        find_non_conforming_update(&over, &successor, &AllowAll).map(|f| f.0),
        Some(7)
    );
}

/// A member of the custodian's quorum that saw the custodian's fraud and did nothing is derelict, as
/// one of a first operator's is (DEP-19 §6): the fraud verifies on the whole chain, and what the
/// member did in the dispute the custodian won is no answer to this one.
#[test]
fn a_custodians_quorum_member_can_be_derelict() {
    use deposits_protocol::fraud::{verify_equivocation, verify_inactive_quorum_member};
    use deposits_protocol::types::CosignEntry;
    const DISCLOSER: u8 = 11;
    let enter = |lvs: u64, reason: &str, proof: Option<[u8; 32]>| LedgerOperation::DisputeEnter {
        last_valid_sequence: lvs,
        reason: reason.into(),
        anchor_block_hash: None,
        anchor_block_height: None,
        fraud_proof_hash: proof,
        fraud_proof: None,
    };
    let LedgerOperation::QuorumBegin {
        reserves_id,
        amount,
        quorum_expiry,
        collateral_amount,
        protocol_version,
        ..
    } = LedgerOperation::tlv_decode(&ledger_c_prefix()[1].message).unwrap()
    else {
        panic!("seq 1 is the QuorumBegin")
    };
    let begin = LedgerOperation::QuorumBegin {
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
        collateral_return: None,
        quorum_standbys: Vec::new(),
        rotation_rungs: vec![],
        max_op_expiry_blocks: None,
        reserves_id,
        spending_txid: [0; 32],
        new_outpoint_txid: [5; 32],
        new_outpoint_vout: 0,
        amount,
        quorum_expiry,
        ledger_hash: [0; 32],
        quorum_members: vec![
            QuorumMemberRef::pubkey_only(pubkey(MEMBER)),
            QuorumMemberRef::pubkey_only(pubkey(DISCLOSER)),
        ],
        collateral_amount,
        protocol_version,
    };
    let after = |u: &SignedLedgerUpdate, by: u8, op: &LedgerOperation| {
        let seq = u.sequence_number + 1;
        signed_update(seq, ledger(), u.chain_hash(), by, &op.tlv_encode(), false)
    };
    let mut held = taken_over();
    let qb = after(held.last().unwrap(), SUCCESSOR, &begin);
    held.push(qb.clone());
    let mut seen = after(&qb, SUCCESSOR, &credit(30, 1));
    let other = after(&qb, SUCCESSOR, &credit(31, 1));
    let secp = Secp256k1::new();
    let member = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[MEMBER; 32]).unwrap());
    seen.cosignatures = vec![CosignEntry {
        cosigner_pubkey: pubkey(MEMBER),
        cosign_signature: secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(seen.cosign_digest(&[0; 32])), &member)
            .serialize(),
        member_ledger_hash: [0; 32],
    }];
    // the operator's signature covers the cosignatures
    let operator =
        Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[SUCCESSOR; 32]).unwrap());
    seen.operator_signature = secp
        .sign_schnorr_no_aux_rand(&Message::from_digest(seen.operator_digest()), &operator)
        .serialize();
    let fraud = equivocation(&seen, &other);
    held.extend([seen.clone(), other]);
    verify_equivocation(&fraud, &held).unwrap();

    let disclosure = after(
        &qb,
        DISCLOSER,
        &enter(qb.sequence_number, "fraud_proof", Some(fraud.proof_hash())),
    );
    held.push(disclosure.clone());
    // the member fought the first operator, not this one
    let first = held[3].clone();
    held.push(after(&first, MEMBER, &enter(3, "fraud_proof", None)));

    // and kept operating its own ledger past the default window
    let mut own = signed_update(
        0,
        [8; 32],
        [0; 32],
        MEMBER,
        &genesis_op().tlv_encode(),
        false,
    );
    own.block_height = deposits_protocol::fraud::DEFAULT_DISPUTE_RESPONSE_BLOCKS;
    own.content_hash = own.compute_hash();
    own.operator_signature = secp
        .sign_schnorr_no_aux_rand(&Message::from_digest(own.operator_digest()), &member)
        .serialize();
    let own = [own];
    let proof = FraudProof {
        proof_type: FraudProofType::DisputeDereliction,
        accused: hex::encode(pubkey(MEMBER).serialize()),
        ledger_id: hex::encode([8; 32]),
        evidence: FraudEvidence::DisputeDereliction {
            original_fraud_hash: hex::encode(fraud.proof_hash()),
            original_proof: Box::new(fraud),
            disclosure_update: hex::encode(disclosure.tlv_encode()),
            quorum_begin_update: hex::encode(qb.tlv_encode()),
            visibility_update: hex::encode(seen.tlv_encode()),
            member_ledger_id: hex::encode([8; 32]),
            member_active_sequence: 0,
            member_pubkey: hex::encode(pubkey(MEMBER).serialize()),
        },
    };
    let judge = |held: &[SignedLedgerUpdate]| {
        verify_inactive_quorum_member(&proof, &own, held, &no_blocks, &AllowAll)
    };
    judge(&held).unwrap();
    // one that did dispute the custodian is not
    held.push(after(
        &qb,
        MEMBER,
        &enter(qb.sequence_number, "fraud_proof", None),
    ));
    assert_eq!(
        judge(&held).unwrap_err(),
        "the accused disputed it"
    );
}

/// The same judged on cl-deposits' ledger (inspect/gen-second-dispute.lisp), byte for byte.
#[test]
fn a_custodians_derelict_member_matches_cl() {
    use deposits_protocol::fraud::verify_inactive_quorum_member;
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/custodian_dereliction.json")).unwrap();
    let updates = |v: &serde_json::Value| -> Vec<SignedLedgerUpdate> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|h| {
                SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap()
            })
            .collect()
    };
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for c in cases {
        let proof: FraudProof = serde_json::from_value(c["proof"].clone()).unwrap();
        assert_eq!(
            hex::encode(proof.proof_hash()),
            c["proof_hash"].as_str().unwrap()
        );
        let verdict = verify_inactive_quorum_member(
            &proof,
            &updates(&c["member_ledger"]),
            &updates(&c["defrauded_updates"]),
            &no_blocks,
            &AllowAll,
        );
        assert_eq!(
            verdict.is_ok(),
            c["expect"] == "ok",
            "{}: {verdict:?}",
            c["name"]
        );
    }
}

/// Review 2026-12-23, as cl-deposits' check on the same vector: every update the accused signed on
/// the defrauded ledger held only as its parity copy (the header key's first byte flipped, under no
/// hash: the copy verifies). A copy is the update it copies, so the verdicts are the vector's: the
/// member that disputed the custodian too is not convicted.
#[test]
fn a_custodians_member_whose_acts_are_held_as_copies_matches_cl() {
    use deposits_protocol::fraud::verify_inactive_quorum_member;
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/custodian_dereliction.json")).unwrap();
    let updates = |v: &serde_json::Value| -> Vec<SignedLedgerUpdate> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|h| {
                SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap()
            })
            .collect()
    };
    let mut copies = 0;
    for c in v["cases"].as_array().unwrap() {
        let proof: FraudProof = serde_json::from_value(c["proof"].clone()).unwrap();
        let accused: bitcoin::secp256k1::PublicKey = proof.accused.parse().unwrap();
        let defrauded: Vec<SignedLedgerUpdate> = updates(&c["defrauded_updates"])
            .into_iter()
            .map(|u| {
                if u.operator_id.x_only_public_key().0 != accused.x_only_public_key().0 {
                    return u;
                }
                let mut k = u.operator_id.serialize();
                k[0] ^= 1;
                let mut t = u.clone();
                t.operator_id = bitcoin::secp256k1::PublicKey::from_slice(&k).unwrap();
                if t.verify_authentic().is_ok() {
                    copies += 1;
                    t
                } else {
                    u
                }
            })
            .collect();
        let verdict = verify_inactive_quorum_member(
            &proof,
            &updates(&c["member_ledger"]),
            &defrauded,
            &no_blocks,
            &AllowAll,
        );
        assert_eq!(
            verdict.is_ok(),
            c["expect"] == "ok",
            "{}, the accused's updates as copies: {verdict:?}",
            c["name"]
        );
    }
    assert!(copies >= 4, "the accused's updates have copies that verify ({copies})");
}

/// After a DisputeAcquire the operator is the new custodian, by the replayed
/// prefix: its faults are proof (they could not be proved before: the index
/// held only its updates, which do not reach the genesis), and the former
/// operator's updates onto the successor's chain are not its fault.
#[test]
fn custody_follows_dispute_acquire() {
    use deposits_protocol::fraud::verify_equivocation;
    let chain = taken_over();
    let tip = chain[6].chain_hash();
    let over_reserves = credit(2, FRAUD).tlv_encode();

    let by_successor = signed_update(7, ledger(), tip, SUCCESSOR, &over_reserves, false);
    verify_non_conforming_update(&proof_for(&by_successor), &chain, &AllowAll)
        .expect("the new custodian's fault is proof");

    let by_former = signed_update(7, ledger(), tip, OP, &over_reserves, false);
    let err = verify_non_conforming_update(&proof_for(&by_former), &chain, &AllowAll).unwrap_err();
    assert!(
        err.contains("does not operate the ledger"),
        "wrong error: {}",
        err
    );

    let a = signed_update(7, ledger(), tip, OP, &credit(3, 1).tlv_encode(), false);
    let b = signed_update(7, ledger(), tip, OP, &credit(4, 2).tlv_encode(), false);
    let err = verify_equivocation(&equivocation(&a, &b), &chain).unwrap_err();
    assert!(
        err.contains("does not operate the ledger"),
        "wrong error: {}",
        err
    );
    let a = signed_update(
        7,
        ledger(),
        tip,
        SUCCESSOR,
        &credit(3, 1).tlv_encode(),
        false,
    );
    let b = signed_update(
        7,
        ledger(),
        tip,
        SUCCESSOR,
        &credit(4, 2).tlv_encode(),
        false,
    );
    verify_equivocation(&equivocation(&a, &b), &chain).unwrap();

    // The former operator's fault from before the takeover still verifies:
    // it did operate the ledger at seq 4. Whether to act on it is the node's
    // call (a proof against a former operator disputes nothing).
    verify_non_conforming_update(&proof_for(&ledger_c_fraud(&chain, OP)), &chain, &AllowAll)
        .unwrap();
}

/// DEP-06 "Verify before publishing" (signet soak, 2026-10-30): a replica whose
/// state is wrong (here it missed the DepositOpen, as a replica that applied an
/// update twice or skipped one would hold the wrong balances) refuses the
/// operator's next update, but the history accepts it. A node judges from the
/// history before it publishes, so this is no proof, and its author must not
/// publish one.
#[test]
fn a_wrong_replica_state_is_not_a_proof() {
    let did = [4u8; 16];
    let g = signed_update(
        0,
        ledger(),
        [0u8; 32],
        OP,
        &genesis_op().tlv_encode(),
        false,
    );
    let open = LedgerOperation::DepositOpen {
        deposit_id: did,
        descriptor: "pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)"
            .to_string(),
        fees: None,
        transfer_fees: None,
        payment_hash: None,
        invoice: None,
        cosigner_guarantee_signature: None,
        receive_requires_sig: false,
        fee_change_after_blocks: None,
        fee_change_notice_blocks: None,
        fee_change_limit_bps: None,
        commitment: None,
    };
    let u1 = signed_update(1, ledger(), g.chain_hash(), OP, &open.tlv_encode(), false);
    let credit = LedgerOperation::InvoiceCredit {
        payment_hash: [9u8; 32],
        deposit_id: did,
        amount: 1_000,
        invoice_id: "i".to_string(),
        sequence_number: 0,
        wallet_authorization: None,
        commitment: None,
    };
    let fault = signed_update(
        2,
        ledger(),
        u1.chain_hash(),
        OP,
        &credit.tlv_encode(),
        false,
    );

    // The replica that missed seq 1 refuses the credit.
    let mut replica =
        deposits_protocol::types::LedgerState::new(pubkey(OP), "bcrt1qreserves".to_string(), 0);
    replica.apply_update_in_place(&g).unwrap();
    assert!(
        !replica
            .check_speculative_at(&credit, &AllowAll, 0, 0)
            .is_empty(),
        "the wrong replica state refuses the update"
    );

    // The history accepts it: no proof.
    let history = vec![g, u1];
    assert!(
        verify_non_conforming_update(&proof_for(&fault), &history, &AllowAll).is_err(),
        "a replay of the history accepts the update, so it is not a NonConformingUpdate"
    );
}

// --- DEP-06 "Verify before publishing" from a checkpoint ---------------------------------------
// A node judges its own NonConformingUpdate from a checkpoint it replayed itself and the updates
// after it, so it need not hold the whole history. Same verdicts as from genesis.

fn replayed_after(
    prefix: &[SignedLedgerUpdate],
    seq: usize,
) -> deposits_protocol::types::LedgerState {
    let mut s = deposits_protocol::fraud::genesis_state(&prefix[0]).unwrap();
    for u in &prefix[..=seq] {
        s.apply_update_in_place(u).unwrap();
    }
    s
}

#[test]
fn a_fault_is_proven_from_a_checkpoint() {
    use deposits_protocol::fraud::verify_non_conforming_update_from;
    let prefix = ledger_c_prefix();
    let fraud = ledger_c_fraud(&prefix, OP);
    let cp = replayed_after(&prefix, 1);
    verify_non_conforming_update_from(&proof_for(&fraud), &cp, &prefix[1..], &AllowAll)
        .expect("the checkpoint and segment can judge it")
        .expect("and the fault is proven");
}

#[test]
fn a_conforming_update_is_not_proven_from_a_checkpoint() {
    use deposits_protocol::fraud::verify_non_conforming_update_from;
    let prefix = ledger_c_prefix();
    let ok_credit = signed_update(
        4,
        ledger(),
        prefix[3].chain_hash(),
        OP,
        &credit(3, 1_000_000_000).tlv_encode(),
        false,
    );
    let cp = replayed_after(&prefix, 1);
    let verdict =
        verify_non_conforming_update_from(&proof_for(&ok_credit), &cp, &prefix[1..], &AllowAll)
            .expect("the checkpoint and segment can judge it");
    assert!(verdict.unwrap_err().contains("applies cleanly"));
}

#[test]
fn a_checkpoint_off_the_segment_cannot_judge() {
    use deposits_protocol::fraud::verify_non_conforming_update_from;
    let prefix = ledger_c_prefix();
    let fraud = ledger_c_fraud(&prefix, OP);
    // A checkpoint at seq 1 offered with a segment starting at seq 2: not the same chain point.
    let cp = replayed_after(&prefix, 1);
    assert!(
        verify_non_conforming_update_from(&proof_for(&fraud), &cp, &prefix[2..], &AllowAll)
            .is_err()
    );
    // A fault at or before the checkpoint: back to the full history.
    let cp3 = replayed_after(&prefix, 3);
    assert!(verify_non_conforming_update_from(
        &proof_for(&prefix[3]),
        &cp3,
        &prefix[3..],
        &AllowAll
    )
    .is_err());
}

// ---------------------------------------------------------------------------
// Pruned history: binding through the verifier's own verified checkpoint.
//
// Signet 2026-11-20: a Rust node keeps HISTORY_RETAIN (50 000) updates in memory, so on a
// 432 510-update ledger its history no longer reaches the seq-0 LedgerOpen. Its Equivocation
// verifier bound only through the genesis and refused its OWN proof ("update_a does not follow an
// update of this ledger in its history"); NonConformingUpdate already judged from the checkpoint.
// Every chain-binding verifier now takes the checkpoint as a root.

/// The state after `chain` (from genesis), as a node's verified checkpoint holds it.
fn replayed(chain: &[SignedLedgerUpdate]) -> deposits_protocol::types::LedgerState {
    let mut s = deposits_protocol::fraud::genesis_state(&chain[0]).unwrap();
    for u in chain {
        s.apply_update_in_place(u).unwrap();
    }
    s
}

fn equivocating_pair(after: &SignedLedgerUpdate) -> (SignedLedgerUpdate, SignedLedgerUpdate) {
    let mk = |n: u8| {
        signed_update(
            after.sequence_number + 1,
            ledger(),
            after.chain_hash(),
            OP,
            &credit(n, 1).tlv_encode(),
            false,
        )
    };
    (mk(30), mk(31))
}

#[test]
fn an_equivocation_on_pruned_history_binds_through_the_checkpoint() {
    use deposits_protocol::fraud::{verify_equivocation, verify_equivocation_rooted};
    let y = ledger_c_prefix();
    let (a, b) = equivocating_pair(&y[3]);
    let proof = equivocation(&a, &b);
    let cp = replayed(&y[..3]); // checkpoint after seq 2
    assert_eq!(cp.sequence, 2);
    assert_eq!(cp.chain_tip_hash, y[2].chain_hash());

    // Pruned below its genesis: refused from the history alone (the signet failure) ...
    let pruned = y[2..].to_vec();
    let err = verify_equivocation(&proof, &pruned).unwrap_err();
    assert!(
        err.contains("does not follow an update of this ledger"),
        "{err}"
    );
    // ... and verified through the checkpoint, with or without the checkpoint's own update.
    verify_equivocation_rooted(&proof, &pruned, Some(&cp)).expect("binds through the checkpoint");
    verify_equivocation_rooted(&proof, &y[3..], Some(&cp))
        .expect("the checkpoint's tip binds seq 3");
    // The full history still verifies with no root, and a root changes nothing there.
    verify_equivocation(&proof, &y).unwrap();
    verify_equivocation_rooted(&proof, &y, Some(&cp)).unwrap();
}

#[test]
fn a_checkpoint_binds_only_its_own_chain() {
    use deposits_protocol::fraud::verify_equivocation_rooted;
    let y = ledger_c_prefix();
    let (a, b) = equivocating_pair(&y[3]);
    let proof = equivocation(&a, &b);
    // Another ledger's checkpoint (same operator key) binds nothing on this one.
    let x = ledger_x();
    let other = replayed(&x[..3]);
    assert!(verify_equivocation_rooted(&proof, &y[2..], Some(&other)).is_err());
    // A checkpoint PAST the equivocation's predecessor cannot vouch for it.
    let late = replayed(&y[..4]); // after seq 3
    let (a2, b2) = equivocating_pair(&y[2]); // at seq 3, below the checkpoint
    assert!(verify_equivocation_rooted(&equivocation(&a2, &b2), &y[3..], Some(&late)).is_err());
    // An update after the checkpoint that does not chain onto it is not bound.
    let stray = signed_update(
        4,
        ledger(),
        [0xEE; 32],
        OP,
        &credit(40, 1).tlv_encode(),
        false,
    );
    let stray2 = signed_update(
        4,
        ledger(),
        [0xEE; 32],
        OP,
        &credit(41, 1).tlv_encode(),
        false,
    );
    let cp = replayed(&y[..3]);
    assert!(
        verify_equivocation_rooted(&equivocation(&stray, &stray2), &y[2..], Some(&cp)).is_err()
    );
}

#[test]
fn a_non_conforming_update_on_pruned_history_binds_through_the_checkpoint() {
    use deposits_protocol::fraud::verify_non_conforming_update_rooted;
    let prefix = ledger_c_prefix();
    let fraud = ledger_c_fraud(&prefix, OP);
    let cp = replayed(&prefix[..3]);
    let pruned = prefix[2..].to_vec();
    assert!(verify_non_conforming_update(&proof_for(&fraud), &pruned, &AllowAll).is_err());
    verify_non_conforming_update_rooted(&proof_for(&fraud), &pruned, Some(&cp), &AllowAll)
        .expect("judged from the checkpoint");
    // And a conforming update is still not proof that way.
    let honest = signed_update(
        4,
        ledger(),
        prefix[3].chain_hash(),
        OP,
        &credit(5, 1).tlv_encode(),
        false,
    );
    assert!(verify_non_conforming_update_rooted(
        &proof_for(&honest),
        &pruned,
        Some(&cp),
        &AllowAll
    )
    .is_err());
}

#[test]
fn a_non_conforming_cosignature_on_pruned_history_binds_through_the_checkpoint() {
    use deposits_protocol::fraud::{
        verify_non_conforming_cosignature, verify_non_conforming_cosignature_rooted,
    };
    let prefix = ledger_c_prefix();
    let fraud = ledger_c_fraud(&prefix, OP);
    // The fault's own operator, accused on its own ledger (DEP-19 §5), governed by the
    // QuorumBegin at seq 1: below the checkpoint, so known only as the checkpoint's seat.
    let proof = FraudProof {
        proof_type: FraudProofType::NonConformingCosignature,
        accused: hex::encode(pubkey(OP).serialize()),
        ledger_id: hex::encode(ledger()),
        evidence: FraudEvidence::NonConformingCosignature {
            fault_ledger_id: hex::encode(ledger()),
            fault_sequence: 4,
            governing_quorumbegin_seq: 1,
            fault_update_hex: hex::encode(fraud.tlv_encode()),
        },
    };
    verify_non_conforming_cosignature(&proof, &prefix, &AllowAll).expect("full history");
    let cp = replayed(&prefix[..3]);
    assert_eq!(cp.quorum_begin_sequence, Some(1));
    let pruned = prefix[2..].to_vec();
    assert!(verify_non_conforming_cosignature(&proof, &pruned, &AllowAll).is_err());
    verify_non_conforming_cosignature_rooted(&proof, &pruned, Some(&cp), &AllowAll)
        .expect("judged from the checkpoint");
    // A governing seq the checkpoint was not seated by fails closed.
    let mut wrong = proof.clone();
    if let FraudEvidence::NonConformingCosignature {
        governing_quorumbegin_seq,
        ..
    } = &mut wrong.evidence
    {
        *governing_quorumbegin_seq = 0;
    }
    assert!(
        verify_non_conforming_cosignature_rooted(&wrong, &pruned, Some(&cp), &AllowAll).is_err()
    );
}

/// Through the dispatcher, as a node calls it: a provider whose history is pruned and which
/// offers its checkpoint (`LedgerProvider::ledger_checkpoint`) gets the proof verified; one that
/// offers none still fails closed.
#[test]
fn the_dispatcher_passes_the_providers_checkpoint() {
    use deposits_protocol::fraud::{verify_fraud_evidence, LedgerProvider};
    struct Pruned {
        history: Vec<SignedLedgerUpdate>,
        cp: Option<deposits_protocol::types::LedgerState>,
    }
    impl LedgerProvider for Pruned {
        fn ledger_history(&self, id: &str) -> Option<Vec<SignedLedgerUpdate>> {
            (id == hex::encode(ledger())).then(|| self.history.clone())
        }
        fn ledger_checkpoint(&self, id: &str) -> Option<deposits_protocol::types::LedgerState> {
            if id == hex::encode(ledger()) {
                self.cp.clone()
            } else {
                None
            }
        }
    }
    let y = ledger_c_prefix();
    let (a, b) = equivocating_pair(&y[3]);
    let with = Pruned {
        history: y[2..].to_vec(),
        cp: Some(replayed(&y[..3])),
    };
    let without = Pruned {
        history: y[2..].to_vec(),
        cp: None,
    };
    for proof in [equivocation(&a, &b), proof_for(&ledger_c_fraud(&y, OP))] {
        verify_fraud_evidence(&proof, &with, &no_blocks, &AllowAll).unwrap();
        assert!(verify_fraud_evidence(&proof, &without, &no_blocks, &AllowAll).is_err());
    }
}
