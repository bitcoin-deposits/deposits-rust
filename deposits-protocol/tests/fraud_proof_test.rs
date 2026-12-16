//! Tests for fraud proof hashing, causal chains, and evidence types.

// This crate has no descriptor evaluator, so these verifier calls pass
// `AllowAll`: witnesses are not judged here. Nodes pass deposits-core's
// `Dep16Authorizer`; the witness cases are tested in
// deposits-core/tests/fraud_proof_witness.rs.
use deposits_protocol::fraud::*;
use deposits_protocol::types::AllowAll;

/// The address the offers of these tests name.
const OFFER_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

/// The start of `ledger`: its operator opens it and seats `members` (DEP-06 §The cosigner reads
/// them from there).
fn seated(
    operator: bitcoin::secp256k1::PublicKey,
    ledger: [u8; 32],
    members: &[bitcoin::secp256k1::PublicKey],
) -> Vec<deposits_protocol::types::SignedLedgerUpdate> {
    use deposits_protocol::messages::LedgerOperation;
    use deposits_protocol::tlv::TlvEncode;
    let open = LedgerOperation::LedgerOpen {
        operator_id: operator,
        reserves_id: "r".into(),
        genesis_block: 0,
        reserves_amount: 0,
        collateral_amount: 0,
        protocol_version: None,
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
        rotation_rungs: vec![],
        max_op_expiry_blocks: None,
        reserves_id: "r".into(),
        spending_txid: [0; 32],
        new_outpoint_txid: [0x11; 32],
        new_outpoint_vout: 0,
        amount: 0,
        quorum_expiry: 5000,
        ledger_hash: [0; 32],
        quorum_members: members
            .iter()
            .map(|pk| deposits_protocol::messages::QuorumMemberRef {
                pubkey: *pk,
                member_ledger_id: String::new(),
            })
            .collect(),
        collateral_amount: 0,
        protocol_version: None,
    };
    [open, begin]
        .iter()
        .zip(0..)
        .map(|(op, seq)| deposits_protocol::types::SignedLedgerUpdate {
            message: op.tlv_encode(),
            message_type: op.message_type(),
            operator_id: operator,
            ledger_id: ledger,
            sequence_number: seq,
            previous_hash: [0; 32],
            content_hash: [0; 32],
            block_height: 0,
            block_hash: [0; 32],
            operator_signature: [0; 64],
            cosignatures: vec![],
        })
        .collect()
}

/// A chain of these blocks, each holding any output asked for: 100,000 sats to the offer's address.
struct PaidOracle(std::collections::HashMap<[u8; 32], u32>);
impl BlockOracle for PaidOracle {
    fn confirms(&self, h: &[u8; 32]) -> Option<u32> {
        self.0.get(h).copied()
    }
    fn output_in_block(&self, _: &[u8; 32], _: u32, block: &[u8; 32]) -> ChainOutput {
        use std::str::FromStr;
        let a = bitcoin::Address::from_str(OFFER_ADDRESS).unwrap().assume_checked();
        match self.confirms(block) {
            None => ChainOutput::NoBlock(1_000_000),
            Some(height) => ChainOutput::Paid {
                height,
                script: a.script_pubkey().to_bytes(),
                sats: 100_000,
            },
        }
    }
}

fn make_accused() -> String {
    "02".to_string() + &"ab".repeat(32)
}
fn make_ledger_id() -> String {
    "aa".repeat(32)
}

fn make_onchain_proof() -> FraudProof {
    FraudProof {
        proof_type: FraudProofType::UncreditedOnchainPayment,
        accused: make_accused(),
        ledger_id: make_ledger_id(),
        evidence: FraudEvidence::UncreditedOnchain {
            offer_id: "bb".repeat(16),
            deposit_id: hex::encode(deposits_protocol::types::compute_deposit_id(
                "test-descriptor",
            )),
            descriptor: "test-descriptor".to_string(),
            funding_address: "bcrt1qtest".to_string(),
            accused_operator_pubkey: "02".to_string() + &"ab".repeat(32),
            deadline_block: 600,
            cosigner_pubkey: "02".to_string() + &"cc".repeat(32),
            cosigner_ledger_hash: "00".repeat(32),
            cosign_signature: "dd".repeat(32),
            txid: "ee".repeat(32),
            vout: 0,
            amount_sats: 100_000,
            confirmed_at_block_hash: [0xAA; 32],
            required_confirmations: 6,
            proof_sequence: 42,
        },
    }
}

fn make_lightning_proof() -> FraudProof {
    FraudProof {
        proof_type: FraudProofType::UncreditedLightningPayment,
        accused: make_accused(),
        ledger_id: make_ledger_id(),
        evidence: FraudEvidence::UncreditedLightning {
            invoice: "lnbcrt1test".to_string(),
            payment_hash: "ff".repeat(32),
            deposit_id: deposits_protocol::DepositId::default(),
            amount_msat: 1_000_000,
            cosigner_pubkey: "02".to_string() + &"cc".repeat(32),
            cosigner_ledger_hash: "00".repeat(32),
            cosign_signature: "dd".repeat(32),
            preimage: "11".repeat(32),
            proof_sequence: 50,
        },
    }
}

fn make_stale_cosign_proof() -> FraudProof {
    FraudProof {
        proof_type: FraudProofType::StaleCosignature,
        accused: make_accused(),
        ledger_id: make_ledger_id(),
        evidence: FraudEvidence::StaleCosign {
            stale_update_sequence: 100,
            stale_update_hash: "22".repeat(32),
            declared_member_hash: "33".repeat(32),
            member_later_sequence: 105,
            member_later_hash: "44".repeat(32),
            member_ledger_id: "55".repeat(32),
        },
    }
}

fn make_inactive_proof() -> FraudProof {
    let original = make_nonconforming_proof();
    FraudProof {
        proof_type: FraudProofType::DisputeDereliction,
        accused: make_accused(),
        ledger_id: make_ledger_id(),
        evidence: FraudEvidence::DisputeDereliction {
            original_fraud_hash: hex::encode(original.proof_hash()),
            original_proof: Box::new(original),
            disclosure_update: "aa".repeat(40),
            quorum_begin_update: "bb".repeat(40),
            visibility_update: "cc".repeat(40),
            member_ledger_id: hex::encode([0xBB; 32]),
            member_active_sequence: 200,
            member_pubkey: "02".to_string() + &"77".repeat(32),
        },
    }
}

fn make_nonconforming_proof() -> FraudProof {
    FraudProof {
        proof_type: FraudProofType::NonConformingUpdate,
        accused: make_accused(),
        ledger_id: make_ledger_id(),
        evidence: FraudEvidence::NonConforming {
            sequence: 99,
            update_b64: "AQID".to_string(), // base64 of [1,2,3]
            violation: "balance underflow".to_string(),
        },
    }
}

fn make_quorum_expired_proof() -> FraudProof {
    FraudProof {
        proof_type: FraudProofType::QuorumExpired,
        accused: make_accused(),
        ledger_id: make_ledger_id(),
        evidence: FraudEvidence::QuorumExpired {
            anchor_block_hash: [0xCC; 32],
            quorum_expiry: 800_000,
        },
    }
}

// =========================================================================
// Hash determinism and uniqueness
// =========================================================================

#[test]
fn proof_hash_deterministic() {
    let p = make_onchain_proof();
    assert_eq!(p.proof_hash(), p.proof_hash());
}

#[test]
fn proof_hash_nonzero() {
    let p = make_onchain_proof();
    assert_ne!(p.proof_hash(), [0u8; 32]);
}

#[test]
fn each_proof_type_has_distinct_hash() {
    let hashes: Vec<[u8; 32]> = vec![
        make_onchain_proof().proof_hash(),
        make_lightning_proof().proof_hash(),
        make_stale_cosign_proof().proof_hash(),
        make_inactive_proof().proof_hash(),
        make_nonconforming_proof().proof_hash(),
        make_quorum_expired_proof().proof_hash(),
    ];
    // All pairwise distinct
    for i in 0..hashes.len() {
        for j in (i + 1)..hashes.len() {
            assert_ne!(
                hashes[i], hashes[j],
                "proof types {} and {} have same hash",
                i, j
            );
        }
    }
}

#[test]
fn changing_accused_changes_hash() {
    let mut p = make_onchain_proof();
    let h1 = p.proof_hash();
    p.accused = "02".to_string() + &"ff".repeat(32);
    assert_ne!(p.proof_hash(), h1);
}

#[test]
fn changing_ledger_id_changes_hash() {
    let mut p = make_onchain_proof();
    let h1 = p.proof_hash();
    p.ledger_id = "bb".repeat(32);
    assert_ne!(p.proof_hash(), h1);
}

#[test]
fn changing_evidence_amount_changes_hash() {
    let mut p = make_onchain_proof();
    let h1 = p.proof_hash();
    if let FraudEvidence::UncreditedOnchain {
        ref mut amount_sats,
        ..
    } = p.evidence
    {
        *amount_sats = 200_000;
    }
    assert_ne!(p.proof_hash(), h1);
}

#[test]
fn changing_evidence_txid_changes_hash() {
    let mut p = make_onchain_proof();
    let h1 = p.proof_hash();
    if let FraudEvidence::UncreditedOnchain { ref mut txid, .. } = p.evidence {
        *txid = "ff".repeat(32);
    }
    assert_ne!(p.proof_hash(), h1);
}

#[test]
fn changing_preimage_changes_hash() {
    let mut p = make_lightning_proof();
    let h1 = p.proof_hash();
    if let FraudEvidence::UncreditedLightning {
        ref mut preimage, ..
    } = p.evidence
    {
        *preimage = "22".repeat(32);
    }
    assert_ne!(p.proof_hash(), h1);
}

#[test]
fn verify_embedding_matches_hash() {
    let p = make_onchain_proof();
    let hash = p.proof_hash();
    assert!(p.verify_embedding(&hash));
    assert!(!p.verify_embedding(&[0u8; 32]));
}

// =========================================================================
// Discriminant coverage
// =========================================================================

#[test]
fn discriminants_are_unique() {
    let types = [
        FraudProofType::UncreditedOnchainPayment,
        FraudProofType::UncreditedLightningPayment,
        FraudProofType::StaleCosignature,
        FraudProofType::DisputeDereliction,
        FraudProofType::NonConformingUpdate,
    ];
    let discs: Vec<u8> = types.iter().map(|t| t.discriminant()).collect();
    for i in 0..discs.len() {
        for j in (i + 1)..discs.len() {
            assert_ne!(discs[i], discs[j]);
        }
    }
}

// =========================================================================
// Causal chain verification
// =========================================================================

// =========================================================================
// Embedding classification (DEP-06: self-evident proofs need no embedding)
// =========================================================================

#[test]
fn embedding_classification() {
    // DEP-06 §Embedding (2026-11-04): only a lightning payment's timing needs
    // an embedding; an on-chain offer proof dates itself.
    assert!(
        FraudProofType::UncreditedLightningPayment.requires_embedding(),
        "UncreditedLightningPayment must require an embedding"
    );
    for t in [
        FraudProofType::UncreditedOnchainPayment,
        FraudProofType::NonConformingUpdate,
        FraudProofType::Equivocation,
        FraudProofType::NonConformingCosignature,
        FraudProofType::StaleCosignature,
        FraudProofType::QuorumExpired,
        FraudProofType::WinnerCollateralDeviation,
        // DisputeDereliction is self-evident: the proof carries its own
        // chain-anchored evidence (original_fraud_block_hash + the member's
        // own signed, confirmed active update), so no embedding of this
        // proof's hash is required. Matches cl-deposits' verifier.
        FraudProofType::DisputeDereliction,
    ] {
        assert!(t.is_self_evident(), "{:?} must be self-evident", t);
    }
}

#[test]
fn uncredited_payment_without_embedding_rejected() {
    let empty =
        |_: &str| -> Option<Vec<deposits_protocol::types::SignedLedgerUpdate>> { Some(vec![]) };
    let oracle = |_: &[u8; 32]| -> Option<u32> { None };
    // Only a lightning payment needs an embedding (DEP-06 §Embedding).
    let b = FraudBroadcast {
        proof: make_lightning_proof(),
        embedding: None,
        causal_chain: vec![],
    };
    let err = b.verify_chain_structure().unwrap_err();
    assert!(
        err.contains("requires an embedding"),
        "wrong error: {}",
        err
    );
    let err = verify_fraud_broadcast(&b, &empty, &oracle, &AllowAll).unwrap_err();
    assert!(
        err.contains("requires an embedding"),
        "wrong error: {}",
        err
    );

    // An uncredited on-chain payment is self-evident (DEP-06 §Entering a
    // dispute): its structure passes bare, and it is judged on its evidence.
    let b = FraudBroadcast {
        proof: make_onchain_proof(),
        embedding: None,
        causal_chain: vec![],
    };
    assert!(b.verify_chain_structure().is_ok());
    let err = verify_fraud_broadcast(&b, &empty, &oracle, &AllowAll).unwrap_err();
    assert!(
        !err.contains("requires an embedding"),
        "an offer proof must not be rejected for a missing embedding: {}",
        err
    );

    // DisputeDereliction is self-evident: a missing embedding is never the
    // reason it fails. It is rejected (if at all) on its own evidence.
    let b = FraudBroadcast {
        proof: make_inactive_proof(),
        embedding: None,
        causal_chain: vec![],
    };
    assert!(
        b.verify_chain_structure().is_ok(),
        "self-evident DisputeDereliction must pass structural checks without an embedding"
    );
    let err = verify_fraud_broadcast(&b, &empty, &oracle, &AllowAll).unwrap_err();
    assert!(
        !err.contains("requires an embedding"),
        "DisputeDereliction must not be rejected for a missing embedding: {}",
        err
    );
}

#[test]
fn uncredited_payment_embedding_required_on_the_wire() {
    // An embedding-required broadcast (a lightning payment, DEP-06) without the key still parses (the
    // field is optional on the wire) but fails verification.
    let json = serde_json::json!({ "proof": make_lightning_proof() }).to_string();
    let b: FraudBroadcast = serde_json::from_str(&json).unwrap();
    assert!(b.embedding.is_none());
    assert!(b.verify_chain_structure().is_err());
}

#[test]
fn direct_embedding_valid() {
    let proof = make_lightning_proof();
    let b = FraudBroadcast {
        embedding: Some(ProofEmbedding {
            ledger_id: proof.ledger_id.clone(),
            sequence: 50,
            update_hash: "ff".repeat(32),
            field: "transfer_nonce".to_string(),
        }),
        causal_chain: vec![],
        proof,
    };
    assert!(b.verify_chain_structure().is_ok());
}

#[test]
fn direct_embedding_with_chain_rejected() {
    let proof = make_lightning_proof();
    let b = FraudBroadcast {
        embedding: Some(ProofEmbedding {
            ledger_id: proof.ledger_id.clone(),
            sequence: 50,
            update_hash: "ff".repeat(32),
            field: "transfer_nonce".to_string(),
        }),
        causal_chain: vec![CausalLink {
            ledger_id: proof.ledger_id.clone(),
            sequence: 55,
            update_hash: "ee".repeat(32),
            member_ledger_hash: "dd".repeat(32),
            source_ledger_id: "11".repeat(32),
        }],
        proof,
    };
    assert!(b.verify_chain_structure().is_err());
}

#[test]
fn indirect_missing_chain_rejected() {
    let proof = make_lightning_proof();
    let b = FraudBroadcast {
        embedding: Some(ProofEmbedding {
            ledger_id: "11".repeat(32), // different from accused
            sequence: 10,
            update_hash: "22".repeat(32),
            field: "transfer_nonce".to_string(),
        }),
        causal_chain: vec![],
        proof,
    };
    assert!(b.verify_chain_structure().is_err());
}

#[test]
fn one_hop_valid() {
    let proof = make_lightning_proof();
    let member = "11".repeat(32);
    let b = FraudBroadcast {
        embedding: Some(ProofEmbedding {
            ledger_id: member.clone(),
            sequence: 10,
            update_hash: "22".repeat(32),
            field: "transfer_nonce".to_string(),
        }),
        causal_chain: vec![CausalLink {
            ledger_id: proof.ledger_id.clone(),
            sequence: 55,
            update_hash: "33".repeat(32),
            member_ledger_hash: "44".repeat(32),
            source_ledger_id: member,
        }],
        proof,
    };
    assert!(b.verify_chain_structure().is_ok());
}

#[test]
fn one_hop_wrong_source_rejected() {
    let proof = make_lightning_proof();
    let b = FraudBroadcast {
        embedding: Some(ProofEmbedding {
            ledger_id: "11".repeat(32),
            sequence: 10,
            update_hash: "22".repeat(32),
            field: "transfer_nonce".to_string(),
        }),
        causal_chain: vec![CausalLink {
            ledger_id: proof.ledger_id.clone(),
            sequence: 55,
            update_hash: "33".repeat(32),
            member_ledger_hash: "44".repeat(32),
            source_ledger_id: "99".repeat(32), // wrong — doesn't match embedding
        }],
        proof,
    };
    assert!(b.verify_chain_structure().is_err());
}

#[test]
fn two_hop_valid() {
    let proof = make_lightning_proof();
    let a = "11".repeat(32);
    let b_ledger = "22".repeat(32);
    let b = FraudBroadcast {
        embedding: Some(ProofEmbedding {
            ledger_id: a.clone(),
            sequence: 10,
            update_hash: "ff".repeat(32),
            field: "transfer_nonce".to_string(),
        }),
        causal_chain: vec![
            CausalLink {
                ledger_id: b_ledger.clone(),
                sequence: 20,
                update_hash: "ee".repeat(32),
                member_ledger_hash: "dd".repeat(32),
                source_ledger_id: a,
            },
            CausalLink {
                ledger_id: proof.ledger_id.clone(),
                sequence: 30,
                update_hash: "cc".repeat(32),
                member_ledger_hash: "bb".repeat(32),
                source_ledger_id: b_ledger,
            },
        ],
        proof,
    };
    assert!(b.verify_chain_structure().is_ok());
}

#[test]
fn two_hop_broken_middle_rejected() {
    let proof = make_lightning_proof();
    let a = "11".repeat(32);
    let b_ledger = "22".repeat(32);
    let b = FraudBroadcast {
        embedding: Some(ProofEmbedding {
            ledger_id: a.clone(),
            sequence: 10,
            update_hash: "ff".repeat(32),
            field: "transfer_nonce".to_string(),
        }),
        causal_chain: vec![
            CausalLink {
                ledger_id: b_ledger.clone(),
                sequence: 20,
                update_hash: "ee".repeat(32),
                member_ledger_hash: "dd".repeat(32),
                source_ledger_id: a,
            },
            CausalLink {
                ledger_id: proof.ledger_id.clone(),
                sequence: 30,
                update_hash: "cc".repeat(32),
                member_ledger_hash: "bb".repeat(32),
                source_ledger_id: "99".repeat(32), // broken — doesn't match b_ledger
            },
        ],
        proof,
    };
    assert!(b.verify_chain_structure().is_err());
}

#[test]
fn chain_not_reaching_accused_rejected() {
    let proof = make_lightning_proof();
    let b = FraudBroadcast {
        embedding: Some(ProofEmbedding {
            ledger_id: "11".repeat(32),
            sequence: 10,
            update_hash: "22".repeat(32),
            field: "transfer_nonce".to_string(),
        }),
        causal_chain: vec![CausalLink {
            ledger_id: "99".repeat(32), // wrong destination
            sequence: 55,
            update_hash: "33".repeat(32),
            member_ledger_hash: "44".repeat(32),
            source_ledger_id: "11".repeat(32),
        }],
        proof,
    };
    assert!(b.verify_chain_structure().is_err());
}

// =========================================================================
// Causal hash in compute_hash
// =========================================================================

#[test]
fn compute_hash_changes_with_member_ledger_hash() {
    use deposits_protocol::types::SignedLedgerUpdate;

    let pk = {
        use std::str::FromStr;
        bitcoin::secp256k1::PublicKey::from_str(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap()
    };

    let mut update = SignedLedgerUpdate {
        message: vec![1, 2, 3],
        message_type: 1,
        operator_id: pk,
        ledger_id: [0x12; 32],
        sequence_number: 1,
        previous_hash: [0u8; 32],
        content_hash: [0u8; 32],
        block_height: 0,
        block_hash: [0u8; 32],
        operator_signature: [0u8; 64],
        cosignatures: Vec::new(),
    };

    let hash_without = update.compute_hash();

    update.cosignatures = vec![deposits_protocol::types::CosignEntry {
        cosigner_pubkey: pk,
        cosign_signature: [0u8; 64],
        member_ledger_hash: [0xAA; 32],
    }];
    let hash_with = update.compute_hash();

    assert_ne!(
        hash_without, hash_with,
        "member_ledger_hash should change the hash"
    );

    update.cosignatures = vec![deposits_protocol::types::CosignEntry {
        cosigner_pubkey: pk,
        cosign_signature: [0u8; 64],
        member_ledger_hash: [0xBB; 32],
    }];
    let hash_with_different = update.compute_hash();

    assert_ne!(
        hash_with, hash_with_different,
        "different member_ledger_hash should produce different hash"
    );
}

#[test]
fn compute_hash_includes_cosign_signature() {
    use deposits_protocol::types::SignedLedgerUpdate;

    let pk = {
        use std::str::FromStr;
        bitcoin::secp256k1::PublicKey::from_str(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap()
    };

    let mut update = SignedLedgerUpdate {
        message: vec![1, 2, 3],
        message_type: 1,
        operator_id: pk,
        ledger_id: [0x12; 32],
        sequence_number: 1,
        previous_hash: [0u8; 32],
        content_hash: [0u8; 32],
        block_height: 0,
        block_hash: [0u8; 32],
        operator_signature: [0u8; 64],
        cosignatures: Vec::new(),
    };

    let hash_no_sig = update.compute_hash();

    update.cosignatures = vec![deposits_protocol::types::CosignEntry {
        cosigner_pubkey: pk,
        cosign_signature: [0xAA; 64],
        member_ledger_hash: [0u8; 32],
    }];
    let hash_with_sig = update.compute_hash();

    assert_ne!(
        hash_no_sig, hash_with_sig,
        "cosign_signature should change compute_hash"
    );

    update.cosignatures = vec![deposits_protocol::types::CosignEntry {
        cosigner_pubkey: pk,
        cosign_signature: [0xBB; 64],
        member_ledger_hash: [0u8; 32],
    }];
    let hash_different_sig = update.compute_hash();

    assert_ne!(
        hash_with_sig, hash_different_sig,
        "different cosign_signature = different hash"
    );
}

#[test]
fn chain_hash_includes_operator_signature() {
    use deposits_protocol::types::SignedLedgerUpdate;

    let pk = {
        use std::str::FromStr;
        bitcoin::secp256k1::PublicKey::from_str(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap()
    };

    let mut update = SignedLedgerUpdate {
        message: vec![1, 2, 3],
        message_type: 1,
        operator_id: pk,
        ledger_id: [0x12; 32],
        sequence_number: 1,
        previous_hash: [0u8; 32],
        content_hash: [0u8; 32],
        block_height: 0,
        block_hash: [0u8; 32],
        operator_signature: [0u8; 64],
        cosignatures: Vec::new(),
    };
    update.content_hash = update.compute_hash();

    let chain_no_sig = update.chain_hash();

    update.operator_signature = [0xCC; 64];
    let chain_with_sig = update.chain_hash();

    assert_ne!(
        chain_no_sig, chain_with_sig,
        "operator_signature should change chain_hash"
    );
    // chain_hash != content_hash
    assert_ne!(
        update.chain_hash(),
        update.content_hash,
        "chain_hash should differ from content_hash"
    );
}

// =========================================================================
// Receiver-level dispatch (verify_fraud_broadcast)
// =========================================================================
//
// `verify_fraud_broadcast` is the entry point the daemon calls. It composes:
//
//   1. structural sanity (`verify_chain_structure`)
//   2. embedding present in claimed ledger
//   3. causal-link presence per chain hop
//   4. per-type evidence verifier
//
// The tests below construct the smallest valid setup per fraud type and
// confirm the full pipeline accepts the genuine case + rejects each
// individual component being broken. The per-type verifiers themselves
// are unit-tested separately in `mod stale_cosignature` etc. above —
// these tests cover the *composition* of structural + embedding +
// chain + evidence checks.

mod dispatch {
    use deposits_protocol::fraud::*;
    use deposits_protocol::messages::LedgerOperation;
    use deposits_protocol::tlv::TlvEncode;
    use deposits_protocol::types::AllowAll;
    use deposits_protocol::types::{CosignEntry, SignedLedgerUpdate};
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;

    fn pk_from_seed(seed: u8) -> bitcoin::secp256k1::PublicKey {
        use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[seed; 32]).unwrap();
        Keypair::from_secret_key(&secp, &secret).public_key()
    }

    fn sign_invoice_cosig(
        cosigner_seed: u8,
        ledger_id: &str,
        payment_hash: &[u8; 32],
        deposit_id: &deposits_protocol::DepositId,
        amount_msat: u64,
        cosigner_ledger_hash: &[u8; 32],
    ) -> ([u8; 64], bitcoin::secp256k1::PublicKey) {
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[cosigner_seed; 32]).unwrap();
        let keypair = Keypair::from_secret_key(&secp, &secret);
        let msg_hash = deposits_protocol::invoice_cosign_signing_message(
            ledger_id,
            payment_hash,
            deposit_id,
            amount_msat,
            cosigner_ledger_hash,
        );
        let msg = Message::from_digest(msg_hash);
        let sig = secp.sign_schnorr_no_aux_rand(&msg, &keypair);
        (sig.serialize(), keypair.public_key())
    }

    fn sign_offer_cosig(
        cosigner_seed: u8,
        ledger_id: &str,
        offer_id: &[u8; 32],
        accused_op: &bitcoin::secp256k1::PublicKey,
        funding_address: &str,
        deadline_block: u32,
        cosigner_ledger_hash: &[u8; 32],
    ) -> ([u8; 64], bitcoin::secp256k1::PublicKey) {
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[cosigner_seed; 32]).unwrap();
        let keypair = Keypair::from_secret_key(&secp, &secret);
        let msg_hash = deposits_protocol::offer_cosign_signing_message(
            ledger_id,
            offer_id,
            &deposits_protocol::types::compute_deposit_id("test-descriptor"),
            accused_op,
            funding_address,
            deadline_block,
            cosigner_ledger_hash,
        );
        let msg = Message::from_digest(msg_hash);
        let sig = secp.sign_schnorr_no_aux_rand(&msg, &keypair);
        (sig.serialize(), keypair.public_key())
    }

    /// LedgerProvider backed by a HashMap<String, Vec<SignedLedgerUpdate>>.
    fn provider_from(m: HashMap<String, Vec<SignedLedgerUpdate>>) -> impl LedgerProvider {
        move |id: &str| m.get(id).cloned()
    }

    /// BlockOracle backed by a static map. Tests that don't need block
    /// confirmations just pass an empty map.
    struct MockOracle(HashMap<[u8; 32], u32>);
    impl BlockOracle for MockOracle {
        fn confirms(&self, h: &[u8; 32]) -> Option<u32> {
            self.0.get(h).copied()
        }
    }

    /// Build a SignedLedgerUpdate carrying `op` at `seq`. Stale-cosig and
    /// embedding tests need control over `block_height`, `cosignatures`,
    /// and `content_hash`; we accept overrides for those.
    fn update_with(
        seq: u64,
        ledger_id: [u8; 32],
        op: LedgerOperation,
        cosigs_with_member_hashes: &[[u8; 32]],
        block_height: u32,
    ) -> SignedLedgerUpdate {
        SignedLedgerUpdate {
            message: op.tlv_encode(),
            message_type: op.message_type(),
            operator_id: pk_from_seed(0xAB),
            ledger_id,
            sequence_number: seq,
            previous_hash: [0u8; 32],
            content_hash: [0u8; 32],
            block_height,
            block_hash: [0u8; 32],
            operator_signature: [0u8; 64],
            cosignatures: cosigs_with_member_hashes
                .iter()
                .map(|h| CosignEntry {
                    cosigner_pubkey: pk_from_seed(0xCD),
                    cosign_signature: [0u8; 64],
                    member_ledger_hash: *h,
                })
                .collect(),
        }
    }

    fn dummy_transfer_lock(nonce: [u8; 32]) -> LedgerOperation {
        LedgerOperation::TransferLock {
            transfer_nonce: nonce,
            source_deposit_id: deposits_protocol::DepositId::default(),
            destination_deposit_id: deposits_protocol::DepositId::default(),
            amount: 1,
            fee: 0,
            completion_script: String::new(),
            timeout_height: 0,
            transfer_id: [0u8; 32],
            expiry: u32::MAX,
            nonce: 0,
            witness: Default::default(),
            commitment: None,
        }
    }

    /// `u` with its one cosignature made by the key of `seed`, over the hash it already carries.
    fn cosigned_by(mut u: SignedLedgerUpdate, seed: u8) -> SignedLedgerUpdate {
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
        let secp = Secp256k1::new();
        let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[seed; 32]).unwrap());
        for i in 0..u.cosignatures.len() {
            let d = u.cosign_digest(&u.cosignatures[i].member_ledger_hash);
            u.cosignatures[i].cosigner_pubkey = kp.public_key();
            u.cosignatures[i].cosign_signature = secp
                .sign_schnorr_no_aux_rand(&Message::from_digest(d), &kp)
                .serialize();
        }
        u
    }

    // ---------------- StaleCosignature -----------------

    /// Build a verified stale-cosig scenario:
    ///   - Member ledger M has chain_hash H_old at seq 5 (block 90),
    ///     advances at blocks 95/100.
    ///   - Accused operator A cosigns at seq 30 (block 110) declaring H_old.
    ///   - Embedding: a TransferLock at seq 50 on A whose nonce = proof_hash.
    fn stale_cosig_scenario() -> (FraudBroadcast, HashMap<String, Vec<SignedLedgerUpdate>>) {
        let accused_ledger = [0xAA; 32];
        let member_ledger = [0xBB; 32];

        // Member history.
        let member_history = vec![
            update_with(5, member_ledger, dummy_transfer_lock([0; 32]), &[], 90),
            update_with(6, member_ledger, dummy_transfer_lock([1; 32]), &[], 95),
            update_with(7, member_ledger, dummy_transfer_lock([2; 32]), &[], 100),
        ];
        let h_old = member_history[0].chain_hash();
        let later_hash = member_history[2].chain_hash();

        // Build the proof to compute proof_hash; embedding nonce = proof_hash.
        let stale_content = [0x33; 32];
        let proof_template = FraudProof {
            proof_type: FraudProofType::StaleCosignature,
            accused: hex::encode(pk_from_seed(0xAB).serialize()),
            ledger_id: hex::encode(accused_ledger),
            evidence: FraudEvidence::StaleCosign {
                stale_update_sequence: 30,
                stale_update_hash: hex::encode(stale_content),
                declared_member_hash: hex::encode(h_old),
                member_later_sequence: 7,
                member_later_hash: hex::encode(later_hash),
                member_ledger_id: hex::encode(member_ledger),
            },
        };
        let proof_hash = proof_template.proof_hash();

        // Accused history: seq 30 = stale cosign update; seq 50 = embedding TL.
        let mut stale_update = update_with(
            30,
            accused_ledger,
            dummy_transfer_lock([0; 32]),
            &[h_old],
            110,
        );
        stale_update.content_hash = stale_content;
        // the member's own updates above are signed as 0xAB, as everything update_with makes is
        let stale_update = cosigned_by(stale_update, 0xAB);
        let embedding_update = update_with(
            50,
            accused_ledger,
            dummy_transfer_lock(proof_hash),
            &[],
            120,
        );
        let accused_history = vec![stale_update, embedding_update];

        let broadcast = FraudBroadcast {
            embedding: Some(ProofEmbedding {
                ledger_id: hex::encode(accused_ledger),
                sequence: 50,
                update_hash: hex::encode([0u8; 32]),
                field: "transfer_nonce".into(),
            }),
            causal_chain: vec![],
            proof: proof_template,
        };

        let mut histories = HashMap::new();
        histories.insert(hex::encode(accused_ledger), accused_history);
        histories.insert(hex::encode(member_ledger), member_history);
        (broadcast, histories)
    }

    #[test]
    fn dispatch_accepts_genuine_stale_cosignature() {
        let (broadcast, histories) = stale_cosig_scenario();
        let provider = provider_from(histories);
        let oracle = MockOracle(HashMap::new());
        verify_fraud_broadcast(&broadcast, &provider, &oracle, &AllowAll).unwrap();
    }

    #[test]
    fn dispatch_ignores_stale_cosig_embedding() {
        // StaleCosignature is self-evident (two signed hashes from the
        // member's own chain): a wrong or absent embedding does not matter,
        // the evidence alone decides.
        let (mut broadcast, histories) = stale_cosig_scenario();
        broadcast.embedding.as_mut().unwrap().sequence = 999; // no update at this seq
        let provider = provider_from(histories.clone());
        let oracle = MockOracle(HashMap::new());
        verify_fraud_broadcast(&broadcast, &provider, &oracle, &AllowAll).unwrap();
        broadcast.embedding = None;
        verify_fraud_broadcast(&broadcast, &provider_from(histories), &oracle, &AllowAll).unwrap();
    }

    #[test]
    fn dispatch_rejects_stale_cosig_when_evidence_lies() {
        // Genuine setup, but flip the evidence to claim a later_sequence
        // that doesn't show member advancing past declared_member_hash.
        let (mut broadcast, histories) = stale_cosig_scenario();
        if let FraudEvidence::StaleCosign {
            member_later_sequence,
            ..
        } = &mut broadcast.proof.evidence
        {
            *member_later_sequence = 5; // = the declared hash itself, no advancement
        }
        // proof_hash changes when evidence changes — re-embed.
        let proof_hash = broadcast.proof.proof_hash();
        let mut histories = histories;
        let accused_id = broadcast.embedding.as_ref().unwrap().ledger_id.clone();
        let accused_history = histories.get_mut(&accused_id).unwrap();
        accused_history[1] = update_with(50, [0xAA; 32], dummy_transfer_lock(proof_hash), &[], 120);
        let provider = provider_from(histories);
        let oracle = MockOracle(HashMap::new());
        let err = verify_fraud_broadcast(&broadcast, &provider, &oracle, &AllowAll).unwrap_err();
        assert!(
            err.contains("did not advance past")
                || err.contains("doesn't appear in member history"),
            "wrong error: {}",
            err
        );
    }

    // ---------------- UncreditedLightning -----------------

    fn uncredited_lightning_scenario() -> (FraudBroadcast, HashMap<String, Vec<SignedLedgerUpdate>>)
    {
        let accused_ledger = [0xAA; 32];
        let preimage = [0xBE; 32];
        let payment_hash: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(preimage);
            h.finalize().into()
        };
        let deposit_id = deposits_protocol::DepositId::default();
        let amount_msat = 1_000_000u64;
        let cosigner_ledger_hash = [0xCC; 32];

        let ledger_id_hex = hex::encode(accused_ledger);
        let (sig, cosigner_pk) = sign_invoice_cosig(
            0xAA,
            &ledger_id_hex,
            &payment_hash,
            &deposit_id,
            amount_msat,
            &cosigner_ledger_hash,
        );

        let proof_template = FraudProof {
            proof_type: FraudProofType::UncreditedLightningPayment,
            accused: hex::encode(pk_from_seed(0xAB).serialize()),
            ledger_id: ledger_id_hex.clone(),
            evidence: FraudEvidence::UncreditedLightning {
                invoice: "lnbcrt1ptest".into(),
                payment_hash: hex::encode(payment_hash),
                deposit_id,
                amount_msat,
                cosigner_pubkey: hex::encode(cosigner_pk.serialize()),
                cosigner_ledger_hash: hex::encode(cosigner_ledger_hash),
                cosign_signature: hex::encode(sig),
                preimage: hex::encode(preimage),
                proof_sequence: 50,
            },
        };
        let proof_hash = proof_template.proof_hash();

        let mut accused_history =
            super::seated(pk_from_seed(0xAB), accused_ledger, &[cosigner_pk]);
        accused_history.push(update_with(
            50,
            accused_ledger,
            dummy_transfer_lock(proof_hash),
            &[],
            0,
        ));

        let broadcast = FraudBroadcast {
            embedding: Some(ProofEmbedding {
                ledger_id: ledger_id_hex.clone(),
                sequence: 50,
                update_hash: hex::encode([0u8; 32]),
                field: "transfer_nonce".into(),
            }),
            causal_chain: vec![],
            proof: proof_template,
        };

        let mut histories = HashMap::new();
        histories.insert(ledger_id_hex, accused_history);
        (broadcast, histories)
    }

    /// A causal link is a member's own statement of its ledger's tip: a hash written into a copy of
    /// an update links nothing, though the operator's signature still verifies on the copy.
    #[test]
    fn a_causal_link_is_a_cosignature_that_verifies() {
        let (mut broadcast, mut histories) = uncredited_lightning_scenario();
        let embedded_on = [0xEE; 32];
        let accused = broadcast.proof.ledger_id.clone();
        let embed = dummy_transfer_lock(broadcast.proof.proof_hash());
        let source = update_with(10, embedded_on, embed, &[], 0);
        let tip = source.chain_hash();
        histories.insert(hex::encode(embedded_on), vec![source]);
        broadcast.embedding.as_mut().unwrap().ledger_id = hex::encode(embedded_on);
        broadcast.embedding.as_mut().unwrap().sequence = 10;
        broadcast.causal_chain = vec![CausalLink {
            ledger_id: accused.clone(),
            sequence: 60,
            update_hash: "00".repeat(32),
            member_ledger_hash: hex::encode(tip),
            source_ledger_id: hex::encode(embedded_on),
        }];
        let verify = |link: SignedLedgerUpdate| {
            let mut h = histories.clone();
            h.get_mut(&accused).unwrap().push(link);
            let oracle = MockOracle(HashMap::new());
            verify_fraud_broadcast(&broadcast, &provider_from(h), &oracle, &AllowAll)
        };
        let op = dummy_transfer_lock([6; 32]);
        let ledger = [0xAA; 32];
        let linked = cosigned_by(update_with(60, ledger, op.clone(), &[tip], 0), 0xCD);
        verify(linked).unwrap();
        let mut copy = cosigned_by(update_with(60, ledger, op, &[[7; 32]], 0), 0xCD);
        copy.cosignatures[0].member_ledger_hash = tip;
        let err = verify(copy).unwrap_err();
        assert!(err.contains("causal link not found"), "{}", err);
    }

    #[test]
    fn dispatch_accepts_genuine_uncredited_lightning() {
        let (broadcast, histories) = uncredited_lightning_scenario();
        verify_fraud_broadcast(
            &broadcast,
            &provider_from(histories),
            &MockOracle(HashMap::new()),
            &AllowAll,
        )
        .unwrap();
    }

    #[test]
    fn dispatch_rejects_uncredited_lightning_with_credit_present() {
        let (broadcast, mut histories) = uncredited_lightning_scenario();
        let payment_hash_bytes = match &broadcast.proof.evidence {
            FraudEvidence::UncreditedLightning { payment_hash, .. } => {
                let v = hex::decode(payment_hash).unwrap();
                let mut a = [0u8; 32];
                a.copy_from_slice(&v);
                a
            }
            _ => unreachable!(),
        };
        // Add an InvoiceCredit for this payment_hash before proof_sequence.
        let credit_op = LedgerOperation::InvoiceCredit {
            payment_hash: payment_hash_bytes,
            deposit_id: deposits_protocol::DepositId::default(),
            amount: 1000,
            invoice_id: "x".into(),
            sequence_number: 30,
            wallet_authorization: None,
            commitment: None,
        };
        let id = broadcast.embedding.as_ref().unwrap().ledger_id.clone();
        let v = histories.get_mut(&id).unwrap();
        v.insert(2, update_with(30, [0xAA; 32], credit_op, &[], 0));
        let err = verify_fraud_broadcast(
            &broadcast,
            &provider_from(histories),
            &MockOracle(HashMap::new()),
            &AllowAll,
        )
        .unwrap_err();
        assert!(err.contains("InvoiceCredit found"), "wrong error: {}", err);
    }

    // ---------------- UncreditedOnchain -----------------

    fn uncredited_onchain_scenario(
        elapsed: u32,
        required: u32,
    ) -> (
        FraudBroadcast,
        HashMap<String, Vec<SignedLedgerUpdate>>,
        HashMap<[u8; 32], u32>,
    ) {
        let accused_ledger = [0xAA; 32];
        let funding_block = [0xDD; 32];
        let proof_block = [0xEE; 32];
        let txid = [0xCC; 32];
        let offer_id = [0x33; 32];
        let funding_address = super::OFFER_ADDRESS;
        let deadline_block = 1600u32;

        let mut blocks = HashMap::new();
        blocks.insert(funding_block, 1000);
        blocks.insert(proof_block, 1000 + elapsed);

        let accused_op = pk_from_seed(0xAB);
        let cosigner_ledger_hash = [0x44; 32];
        let ledger_id_hex = hex::encode(accused_ledger);
        let (sig, cosigner_pk) = sign_offer_cosig(
            0xAA,
            &ledger_id_hex,
            &offer_id,
            &accused_op,
            funding_address,
            deadline_block,
            &cosigner_ledger_hash,
        );

        let proof_template = FraudProof {
            proof_type: FraudProofType::UncreditedOnchainPayment,
            accused: hex::encode(accused_op.serialize()),
            ledger_id: ledger_id_hex.clone(),
            evidence: FraudEvidence::UncreditedOnchain {
                offer_id: hex::encode(offer_id),
                deposit_id: hex::encode(deposits_protocol::types::compute_deposit_id(
                    "test-descriptor",
                )),
                descriptor: "test-descriptor".to_string(),
                funding_address: funding_address.into(),
                accused_operator_pubkey: hex::encode(accused_op.serialize()),
                deadline_block,
                cosigner_pubkey: hex::encode(cosigner_pk.serialize()),
                cosigner_ledger_hash: hex::encode(cosigner_ledger_hash),
                cosign_signature: hex::encode(sig),
                txid: hex::encode(txid),
                vout: 0,
                amount_sats: 100_000,
                confirmed_at_block_hash: funding_block,
                required_confirmations: required,
                proof_sequence: 50,
            },
        };
        let proof_hash = proof_template.proof_hash();

        let mut proof_update =
            update_with(50, accused_ledger, dummy_transfer_lock(proof_hash), &[], 0);
        proof_update.block_hash = proof_block;
        // DEP-02: dated by its signed height, not by resolving its hash.
        proof_update.block_height = 1000 + elapsed;

        let mut histories = HashMap::new();
        let mut history = super::seated(accused_op, accused_ledger, &[cosigner_pk]);
        history.push(proof_update);
        histories.insert(ledger_id_hex.clone(), history);

        let broadcast = FraudBroadcast {
            embedding: Some(ProofEmbedding {
                ledger_id: ledger_id_hex,
                sequence: 50,
                update_hash: hex::encode([0u8; 32]),
                field: "transfer_nonce".into(),
            }),
            causal_chain: vec![],
            proof: proof_template,
        };
        (broadcast, histories, blocks)
    }

    #[test]
    fn dispatch_accepts_genuine_uncredited_onchain() {
        let (broadcast, histories, blocks) = uncredited_onchain_scenario(80, 6);
        verify_fraud_broadcast(
            &broadcast,
            &provider_from(histories),
            &super::PaidOracle(blocks),
            &AllowAll,
        )
        .unwrap();
    }

    #[test]
    fn dispatch_rejects_uncredited_onchain_with_insufficient_confs() {
        let (broadcast, histories, blocks) = uncredited_onchain_scenario(3, 6);
        let err = verify_fraud_broadcast(
            &broadcast,
            &provider_from(histories),
            &super::PaidOracle(blocks),
            &AllowAll,
        )
        .unwrap_err();
        assert!(err.contains("only 3 blocks past"), "wrong error: {}", err);
    }

    #[test]
    fn dispatch_rejects_uncredited_onchain_with_tampered_offer() {
        let (mut broadcast, histories, blocks) = uncredited_onchain_scenario(80, 6);
        // Tamper with deadline_block — invalidates cosig.
        if let FraudEvidence::UncreditedOnchain { deadline_block, .. } =
            &mut broadcast.proof.evidence
        {
            *deadline_block = 9999;
        }
        // Re-anchor embedding since proof_hash changed.
        let new_hash = broadcast.proof.proof_hash();
        let id = broadcast.embedding.as_ref().unwrap().ledger_id.clone();
        let mut histories = histories;
        let v = histories.get_mut(&id).unwrap();
        v[2] = {
            let mut u = update_with(50, [0xAA; 32], dummy_transfer_lock(new_hash), &[], 0);
            u.block_hash = [0xEE; 32];
            u
        };
        let err = verify_fraud_broadcast(
            &broadcast,
            &provider_from(histories),
            &super::PaidOracle(blocks),
            &AllowAll,
        )
        .unwrap_err();
        assert!(
            err.contains("offer cosignature failed BIP-340"),
            "wrong error: {}",
            err
        );
    }
}

// =========================================================================
// Per-type evidence verifiers
// =========================================================================

mod stale_cosignature {
    use deposits_protocol::fraud::*;
    use deposits_protocol::types::{CosignEntry, SignedLedgerUpdate};

    fn dummy_pk() -> bitcoin::secp256k1::PublicKey {
        use std::str::FromStr;
        bitcoin::secp256k1::PublicKey::from_str(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap()
    }

    const MEMBER: u8 = 0xBB;

    fn member_pk() -> bitcoin::secp256k1::PublicKey {
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[MEMBER; 32]).unwrap())
    }

    /// `u` with its one cosignature made by the key of `seed`, over the hash it already carries.
    fn cosigned_by(mut u: SignedLedgerUpdate, seed: u8) -> SignedLedgerUpdate {
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
        let secp = Secp256k1::new();
        let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[seed; 32]).unwrap());
        for i in 0..u.cosignatures.len() {
            let d = u.cosign_digest(&u.cosignatures[i].member_ledger_hash);
            u.cosignatures[i].cosigner_pubkey = kp.public_key();
            u.cosignatures[i].cosign_signature = secp
                .sign_schnorr_no_aux_rand(&Message::from_digest(d), &kp)
                .serialize();
        }
        u
    }

    /// Build a SignedLedgerUpdate with controllable hash + block_height
    /// + cosignatures. Other fields are dummies — staleness verification
    /// only cares about the named ones.
    fn member_update(seq: u64, content_hash: [u8; 32], block_height: u32) -> SignedLedgerUpdate {
        SignedLedgerUpdate {
            message: vec![],
            message_type: 1,
            operator_id: member_pk(),
            ledger_id: [0xBB; 32],
            sequence_number: seq,
            previous_hash: [0u8; 32],
            content_hash,
            block_height,
            block_hash: [0u8; 32],
            operator_signature: [0u8; 64],
            cosignatures: Vec::new(),
        }
    }

    fn accused_update(
        seq: u64,
        content_hash: [u8; 32],
        block_height: u32,
        cosigs_with_member_hashes: &[[u8; 32]],
    ) -> SignedLedgerUpdate {
        SignedLedgerUpdate {
            message: vec![],
            message_type: 1,
            operator_id: dummy_pk(),
            ledger_id: [0xAA; 32],
            sequence_number: seq,
            previous_hash: [0u8; 32],
            content_hash,
            block_height,
            block_hash: [0u8; 32],
            operator_signature: [0u8; 64],
            cosignatures: cosigs_with_member_hashes
                .iter()
                .map(|h| CosignEntry {
                    cosigner_pubkey: member_pk(),
                    cosign_signature: [0u8; 64],
                    member_ledger_hash: *h,
                })
                .collect(),
        }
    }

    /// Build a `StaleCosignature` proof + the matching ledger histories.
    /// The "genuine fraud" scenario: at member seq 5, member's chain_hash
    /// is H_old; member advances to seq 6/7 at blocks 95/100; accused
    /// operator cosigns at seq 30 at block 110 declaring H_old.
    ///
    /// `cosign_block_height` controls when the accused cosigned — set
    /// > 100 for fraud (member already advanced) or < 100 for not-fraud.
    fn build_fixture(
        cosign_block_height: u32,
    ) -> (FraudProof, Vec<SignedLedgerUpdate>, Vec<SignedLedgerUpdate>) {
        // Member history. content_hashes are arbitrary; what matters is
        // chain_hash() of each entry (= sha256(content_hash || op_sig)).
        // With op_sig = [0; 64], chain_hash() is deterministic from
        // content_hash, so we just compute it after-the-fact and use it
        // as the declared_member_hash.
        let member_history = vec![
            member_update(5, [0x11; 32], 90),
            member_update(6, [0xAB; 32], 95),
            member_update(7, [0x22; 32], 100),
        ];
        let h_old = member_history[0].chain_hash(); // member's chain at seq 5

        let stale_content_hash = [0x33; 32];
        let accused_history = vec![cosigned_by(
            accused_update(30, stale_content_hash, cosign_block_height, &[h_old]),
            MEMBER,
        )];

        let later_chain_hash = member_history[2].chain_hash();

        let proof = FraudProof {
            proof_type: FraudProofType::StaleCosignature,
            accused: hex::encode(member_pk().serialize()),
            ledger_id: hex::encode([0xAA; 32]),
            evidence: FraudEvidence::StaleCosign {
                stale_update_sequence: 30,
                stale_update_hash: hex::encode(stale_content_hash),
                declared_member_hash: hex::encode(h_old),
                member_later_sequence: 7,
                member_later_hash: hex::encode(later_chain_hash),
                member_ledger_id: hex::encode([0xBB; 32]),
            },
        };

        (proof, accused_history, member_history)
    }

    fn genuine_fraud_fixture() -> (FraudProof, Vec<SignedLedgerUpdate>, Vec<SignedLedgerUpdate>) {
        // Cosign at block 110 — AFTER member advanced at block 100. Stale.
        build_fixture(110)
    }

    #[test]
    fn accepts_genuine_stale_cosignature() {
        let (proof, accused, member) = genuine_fraud_fixture();
        verify_stale_cosignature(&proof, &accused, &member).unwrap();
    }

    /// The hash is the member's only if the member signed it: the operator's signature does not cover
    /// it, so anyone can write an old one into a copy of an honest update, or sign one themselves.
    #[test]
    fn rejects_a_hash_the_member_did_not_declare() {
        let (proof, accused, member) = genuine_fraud_fixture();
        let h_old = accused[0].cosignatures[0].member_ledger_hash;
        let mut honest = accused_update(30, accused[0].content_hash, 110, &[[0x77; 32]]);
        honest = cosigned_by(honest, MEMBER);
        honest.cosignatures[0].member_ledger_hash = h_old;
        let by_another = cosigned_by(accused[0].clone(), 0xCC);
        for u in [honest, by_another] {
            let err = verify_stale_cosignature(&proof, &[u], &member).unwrap_err();
            assert!(err.contains("is not the member's"), "wrong error: {}", err);
        }
    }

    /// The operator whose update carries the stale cosignature did not declare the hash.
    #[test]
    fn rejects_the_operator_as_accused() {
        let (mut proof, accused, member) = genuine_fraud_fixture();
        proof.accused = hex::encode(accused[0].operator_id.serialize());
        let err = verify_stale_cosignature(&proof, &accused, &member).unwrap_err();
        assert!(err.contains("not the member that declared"), "wrong error: {}", err);
    }

    #[test]
    fn rejects_when_member_didnt_advance_before_cosign() {
        // Cosign at block 80 — BEFORE member's seq 6/7 (blocks 95/100).
        // Member only had seq 5 = declared_member_hash at the cosign moment,
        // hadn't advanced past it yet → not stale.
        let (proof, accused, member) = build_fixture(80);
        let err = verify_stale_cosignature(&proof, &accused, &member).unwrap_err();
        assert!(err.contains("did not advance past"), "wrong error: {}", err);
    }

    #[test]
    fn rejects_when_declared_hash_never_appears_in_member_history() {
        let (mut proof, accused, member) = genuine_fraud_fixture();
        if let FraudEvidence::StaleCosign {
            declared_member_hash,
            ..
        } = &mut proof.evidence
        {
            *declared_member_hash = "ff".repeat(32);
        }
        let err = verify_stale_cosignature(&proof, &accused, &member).unwrap_err();
        // The declared hash isn't among the cosignatures on the stale update,
        // so we fail at that earlier check.
        assert!(
            err.contains("not found among CosignEntries"),
            "wrong error: {}",
            err
        );
    }

    #[test]
    fn rejects_when_stale_update_seq_missing() {
        let (mut proof, accused, member) = genuine_fraud_fixture();
        if let FraudEvidence::StaleCosign {
            stale_update_sequence,
            ..
        } = &mut proof.evidence
        {
            *stale_update_sequence = 999;
        }
        let err = verify_stale_cosignature(&proof, &accused, &member).unwrap_err();
        assert!(
            err.contains("not in accused history"),
            "wrong error: {}",
            err
        );
    }

    #[test]
    fn rejects_when_member_later_seq_missing() {
        let (mut proof, accused, member) = genuine_fraud_fixture();
        if let FraudEvidence::StaleCosign {
            member_later_sequence,
            ..
        } = &mut proof.evidence
        {
            *member_later_sequence = 999;
        }
        let err = verify_stale_cosignature(&proof, &accused, &member).unwrap_err();
        assert!(
            err.contains("not in member history"),
            "wrong error: {}",
            err
        );
    }

    #[test]
    fn rejects_when_stale_update_hash_doesnt_match() {
        let (mut proof, accused, member) = genuine_fraud_fixture();
        if let FraudEvidence::StaleCosign {
            stale_update_hash, ..
        } = &mut proof.evidence
        {
            *stale_update_hash = "ff".repeat(32);
        }
        let err = verify_stale_cosignature(&proof, &accused, &member).unwrap_err();
        assert!(
            err.contains("stale_update_hash mismatch"),
            "wrong error: {}",
            err
        );
    }

    #[test]
    fn rejects_wrong_evidence_type() {
        let (mut proof, accused, member) = genuine_fraud_fixture();
        proof.evidence = FraudEvidence::NonConforming {
            sequence: 1,
            update_b64: "AA==".to_string(),
            violation: "x".to_string(),
        };
        let err = verify_stale_cosignature(&proof, &accused, &member).unwrap_err();
        assert!(err.contains("wrong evidence type"), "wrong error: {}", err);
    }
}

mod uncredited_lightning {
    use deposits_protocol::fraud::*;
    use deposits_protocol::messages::LedgerOperation;
    use deposits_protocol::tlv::TlvEncode;
    use deposits_protocol::types::SignedLedgerUpdate;
    use sha2::{Digest, Sha256};

    fn dummy_pk() -> bitcoin::secp256k1::PublicKey {
        use std::str::FromStr;
        bitcoin::secp256k1::PublicKey::from_str(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap()
    }

    /// Build a real BIP-340 schnorr cosignature over the canonical
    /// invoice signing message. Returns (cosigner_pubkey, sig_hex,
    /// cosigner_ledger_hash).
    fn cosign_invoice(
        ledger_id: &str,
        payment_hash: &[u8; 32],
        deposit_id: &deposits_protocol::DepositId,
        amount_msat: u64,
        cosigner_seed: u8,
    ) -> (bitcoin::secp256k1::PublicKey, String, [u8; 32]) {
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1};

        let cosigner_ledger_hash = [0xCC; 32];
        let secp = Secp256k1::new();
        let secret = bitcoin::secp256k1::SecretKey::from_slice(&[cosigner_seed; 32]).unwrap();
        let keypair = Keypair::from_secret_key(&secp, &secret);
        let cosigner_pubkey = keypair.public_key();

        let msg_hash = deposits_protocol::invoice_cosign_signing_message(
            ledger_id,
            payment_hash,
            deposit_id,
            amount_msat,
            &cosigner_ledger_hash,
        );
        let msg = Message::from_digest(msg_hash);
        let sig = secp.sign_schnorr_no_aux_rand(&msg, &keypair);

        (
            cosigner_pubkey,
            hex::encode(sig.serialize()),
            cosigner_ledger_hash,
        )
    }

    fn fixture_update(seq: u64, op: LedgerOperation) -> SignedLedgerUpdate {
        SignedLedgerUpdate {
            message: op.tlv_encode(),
            message_type: op.message_type(),
            operator_id: dummy_pk(),
            ledger_id: [0xAA; 32],
            sequence_number: seq,
            previous_hash: [0u8; 32],
            content_hash: [0u8; 32],
            block_height: 0,
            block_hash: [0u8; 32],
            operator_signature: [0u8; 64],
            cosignatures: Vec::new(),
        }
    }

    /// Tiny placeholder TransferLock used as "an update at this seq" when
    /// the test only cares about the seq (not the op contents).
    fn dummy_op() -> LedgerOperation {
        LedgerOperation::TransferLock {
            transfer_nonce: [0u8; 32],
            source_deposit_id: deposits_protocol::DepositId::default(),
            destination_deposit_id: deposits_protocol::DepositId::default(),
            amount: 1,
            fee: 0,
            completion_script: String::new(),
            timeout_height: 0,
            transfer_id: [0u8; 32],
            nonce: 0,
            expiry: u32::MAX,
            witness: Default::default(),
            commitment: None,
        }
    }

    fn proof_for(preimage: [u8; 32], proof_sequence: u64) -> FraudProof {
        let payment_hash: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(preimage);
            h.finalize().into()
        };
        let ledger_id = hex::encode([0xAA; 32]);
        let deposit_id = deposits_protocol::DepositId::default();
        let amount_msat = 1_000_000u64;
        let (cosigner_pk, sig_hex, cosigner_ledger_hash) =
            cosign_invoice(&ledger_id, &payment_hash, &deposit_id, amount_msat, 0xAA);

        FraudProof {
            proof_type: FraudProofType::UncreditedLightningPayment,
            accused: hex::encode(dummy_pk().serialize()),
            ledger_id,
            evidence: FraudEvidence::UncreditedLightning {
                invoice: "lnbcrt1ptest".to_string(),
                payment_hash: hex::encode(payment_hash),
                deposit_id,
                amount_msat,
                cosigner_pubkey: hex::encode(cosigner_pk.serialize()),
                cosigner_ledger_hash: hex::encode(cosigner_ledger_hash),
                cosign_signature: sig_hex,
                preimage: hex::encode(preimage),
                proof_sequence,
            },
        }
    }

    /// The accused's ledger, with the cosigner of `cosign_invoice` in its quorum, then `updates`.
    fn history(updates: Vec<SignedLedgerUpdate>) -> Vec<SignedLedgerUpdate> {
        let cosigner = cosign_invoice("", &[0; 32], &Default::default(), 0, 0xAA).0;
        let mut h = super::seated(dummy_pk(), [0xAA; 32], &[cosigner]);
        h.extend(updates);
        h
    }

    #[test]
    fn accepts_genuine_uncredited_payment() {
        let preimage = [0xBE; 32];
        let proof = proof_for(preimage, 50);
        // Accused's history has unrelated updates, none crediting this payment.
        let history = history(vec![fixture_update(50, dummy_op())]);
        verify_uncredited_lightning(&proof, &history).unwrap();
    }

    #[test]
    fn rejects_when_preimage_doesnt_match_payment_hash() {
        let preimage = [0xBE; 32];
        let mut proof = proof_for(preimage, 50);
        if let FraudEvidence::UncreditedLightning { payment_hash, .. } = &mut proof.evidence {
            *payment_hash = "ff".repeat(32); // doesn't match hash(preimage)
        }
        let history = history(vec![fixture_update(50, dummy_op())]);
        let err = verify_uncredited_lightning(&proof, &history).unwrap_err();
        assert!(
            err.contains("preimage doesn't hash to payment_hash"),
            "wrong error: {}",
            err
        );
    }

    #[test]
    fn rejects_when_invoice_credit_present() {
        let preimage = [0xBE; 32];
        let proof = proof_for(preimage, 50);
        let payment_hash: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(preimage);
            h.finalize().into()
        };
        // Accused DID credit the deposit at seq 30 (before proof_sequence=50).
        let credit_op = LedgerOperation::InvoiceCredit {
            payment_hash,
            deposit_id: deposits_protocol::DepositId::default(),
            amount: 1000,
            invoice_id: "test".to_string(),
            sequence_number: 30,
            wallet_authorization: None,
            commitment: None,
        };
        let history = history(vec![
            fixture_update(30, credit_op),
            fixture_update(50, dummy_op()),
        ]);
        let err = verify_uncredited_lightning(&proof, &history).unwrap_err();
        assert!(err.contains("InvoiceCredit found"), "wrong error: {}", err);
    }

    #[test]
    fn rejects_when_invoice_fulfill_present() {
        let preimage = [0xBE; 32];
        let proof = proof_for(preimage, 50);
        // Accused fulfilled the invoice (preimage in InvoiceFulfill).
        let fulfill_op = LedgerOperation::InvoiceFulfill {
            deposit_id: deposits_protocol::DepositId::default(),
            amount: 1000,
            payment_id: [0u8; 32],
            sequence_number: 30,
            witness: Default::default(),
            preimage,
            commitment: None,
        };
        let history = history(vec![
            fixture_update(30, fulfill_op),
            fixture_update(50, dummy_op()),
        ]);
        let err = verify_uncredited_lightning(&proof, &history).unwrap_err();
        assert!(err.contains("InvoiceFulfill found"), "wrong error: {}", err);
    }

    #[test]
    fn rejects_when_proof_sequence_missing() {
        let preimage = [0xBE; 32];
        let proof = proof_for(preimage, 50);
        let history = history(vec![fixture_update(49, dummy_op())]); // 50 missing
        let err = verify_uncredited_lightning(&proof, &history).unwrap_err();
        assert!(
            err.contains("not in accused history"),
            "wrong error: {}",
            err
        );
    }

    #[test]
    fn ignores_credit_after_proof_sequence() {
        // If operator credits AFTER proof_sequence, that's irrelevant — by
        // proof_sequence they should already have credited. Still fraud.
        let preimage = [0xBE; 32];
        let proof = proof_for(preimage, 50);
        let payment_hash: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(preimage);
            h.finalize().into()
        };
        let credit_op = LedgerOperation::InvoiceCredit {
            payment_hash,
            deposit_id: deposits_protocol::DepositId::default(),
            amount: 1000,
            invoice_id: "test".to_string(),
            sequence_number: 60,
            wallet_authorization: None,
            commitment: None,
        };
        let history = history(vec![
            fixture_update(50, dummy_op()),
            fixture_update(60, credit_op), // after proof_sequence
        ]);
        verify_uncredited_lightning(&proof, &history).unwrap();
    }

    #[test]
    fn rejects_wrong_evidence_type() {
        let mut proof = proof_for([0xBE; 32], 50);
        proof.evidence = FraudEvidence::NonConforming {
            sequence: 1,
            update_b64: "AA==".to_string(),
            violation: "x".to_string(),
        };
        let history = history(vec![fixture_update(50, dummy_op())]);
        let err = verify_uncredited_lightning(&proof, &history).unwrap_err();
        assert!(err.contains("wrong evidence type"), "wrong error: {}", err);
    }

    #[test]
    fn rejects_invalid_cosignature() {
        // Signature that's syntactically a 64-byte schnorr but doesn't
        // verify against the canonical signing message. We swap in a
        // signature from a different message so structure passes but
        // verification fails.
        let other_proof = proof_for([0xCC; 32], 99); // signs a different message
        let other_sig = match &other_proof.evidence {
            FraudEvidence::UncreditedLightning {
                cosign_signature, ..
            } => cosign_signature.clone(),
            _ => unreachable!(),
        };

        let mut proof = proof_for([0xBE; 32], 50);
        if let FraudEvidence::UncreditedLightning {
            cosign_signature, ..
        } = &mut proof.evidence
        {
            *cosign_signature = other_sig;
        }
        let history = history(vec![fixture_update(50, dummy_op())]);
        let err = verify_uncredited_lightning(&proof, &history).unwrap_err();
        assert!(
            err.contains("invoice cosignature failed BIP-340 verification"),
            "wrong error: {}",
            err
        );
    }

    #[test]
    fn rejects_signature_over_wrong_message() {
        // Cosignature is over a DIFFERENT amount_msat than what evidence claims.
        // Anyone tampering with the amount field after the cosig was made
        // should be detected.
        let mut proof = proof_for([0xBE; 32], 50);
        if let FraudEvidence::UncreditedLightning { amount_msat, .. } = &mut proof.evidence {
            *amount_msat = 9_999_999; // tampered
        }
        let history = history(vec![fixture_update(50, dummy_op())]);
        let err = verify_uncredited_lightning(&proof, &history).unwrap_err();
        assert!(
            err.contains("invoice cosignature failed BIP-340 verification"),
            "wrong error: {}",
            err
        );
    }
}

mod uncredited_onchain {
    use deposits_protocol::fraud::*;
    use deposits_protocol::messages::LedgerOperation;
    use deposits_protocol::tlv::TlvEncode;
    use deposits_protocol::types::SignedLedgerUpdate;
    use std::collections::HashMap;

    use super::PaidOracle;

    fn fixture_update(
        seq: u64,
        block_height: u32,
        block_hash: [u8; 32],
        op: LedgerOperation,
    ) -> SignedLedgerUpdate {
        SignedLedgerUpdate {
            message: op.tlv_encode(),
            message_type: op.message_type(),
            operator_id: accused_op().0,
            ledger_id: [0xAA; 32],
            sequence_number: seq,
            previous_hash: [0u8; 32],
            content_hash: [0u8; 32],
            block_height,
            block_hash,
            operator_signature: [0u8; 64],
            cosignatures: Vec::new(),
        }
    }

    fn dummy_op() -> LedgerOperation {
        LedgerOperation::TransferLock {
            transfer_nonce: [0u8; 32],
            source_deposit_id: deposits_protocol::DepositId::default(),
            destination_deposit_id: deposits_protocol::DepositId::default(),
            amount: 1,
            fee: 0,
            completion_script: String::new(),
            timeout_height: 0,
            transfer_id: [0u8; 32],
            nonce: 0,
            expiry: u32::MAX,
            witness: Default::default(),
            commitment: None,
        }
    }

    /// Build a deterministic accused operator keypair so the offer-cosig
    /// signing message can be reproduced (operator pubkey is part of the
    /// hash). Returns (accused_pubkey, accused_pubkey_hex).
    fn accused_op() -> (bitcoin::secp256k1::PublicKey, String) {
        use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[0xAB; 32]).unwrap();
        let keypair = Keypair::from_secret_key(&secp, &secret);
        let pk = keypair.public_key();
        (pk, hex::encode(pk.serialize()))
    }

    /// Sign an offer cosig with a deterministic cosigner key. Returns
    /// (cosigner_pubkey_hex, sig_hex, cosigner_ledger_hash).
    fn cosign_offer(
        ledger_id: &str,
        offer_id: &[u8; 32],
        accused_pk: &bitcoin::secp256k1::PublicKey,
        funding_address: &str,
        deadline_block: u32,
    ) -> (String, String, [u8; 32]) {
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
        let cosigner_ledger_hash = [0xDD; 32];
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[0xCD; 32]).unwrap();
        let keypair = Keypair::from_secret_key(&secp, &secret);
        let cosigner_pk = keypair.public_key();
        let msg_hash = deposits_protocol::offer_cosign_signing_message(
            ledger_id,
            offer_id,
            &deposits_protocol::types::compute_deposit_id("test-descriptor"),
            accused_pk,
            funding_address,
            deadline_block,
            &cosigner_ledger_hash,
        );
        let msg = Message::from_digest(msg_hash);
        let sig = secp.sign_schnorr_no_aux_rand(&msg, &keypair);
        (
            hex::encode(cosigner_pk.serialize()),
            hex::encode(sig.serialize()),
            cosigner_ledger_hash,
        )
    }

    /// The accused's ledger, with the cosigner of `cosign_offer` in its quorum, then `updates`.
    fn history(updates: Vec<SignedLedgerUpdate>) -> Vec<SignedLedgerUpdate> {
        use std::str::FromStr;
        let cosigner = cosign_offer("", &[0; 32], &accused_op().0, "", 0).0;
        let cosigner = bitcoin::secp256k1::PublicKey::from_str(&cosigner).unwrap();
        let mut h = super::seated(accused_op().0, [0xAA; 32], &[cosigner]);
        h.extend(updates);
        h
    }

    fn fixture(
        elapsed_blocks: u32,
        required_confs: u32,
    ) -> (FraudProof, Vec<SignedLedgerUpdate>, PaidOracle, [u8; 32]) {
        let funding_block_hash = [0xBB; 32];
        let proof_block_hash = [0xCC; 32];
        let txid_bytes = [0xEE; 32];
        let offer_id = [0xBB; 32];
        let funding_address = super::OFFER_ADDRESS;
        let deadline_block = 1600u32;

        let mut oracle = HashMap::new();
        oracle.insert(funding_block_hash, 1000u32);
        oracle.insert(proof_block_hash, 1000 + elapsed_blocks);

        let history = history(vec![fixture_update(
            50,
            1000 + elapsed_blocks,
            proof_block_hash,
            dummy_op(),
        )]);

        let (accused_pk, accused_hex) = accused_op();
        let ledger_id = hex::encode([0xAA; 32]);
        let (cosigner_pk_hex, sig_hex, cosigner_ledger_hash) = cosign_offer(
            &ledger_id,
            &offer_id,
            &accused_pk,
            funding_address,
            deadline_block,
        );

        let proof = FraudProof {
            proof_type: FraudProofType::UncreditedOnchainPayment,
            accused: accused_hex.clone(),
            ledger_id,
            evidence: FraudEvidence::UncreditedOnchain {
                offer_id: hex::encode(offer_id),
                deposit_id: hex::encode(deposits_protocol::types::compute_deposit_id(
                    "test-descriptor",
                )),
                descriptor: "test-descriptor".to_string(),
                funding_address: funding_address.to_string(),
                accused_operator_pubkey: accused_hex,
                deadline_block,
                cosigner_pubkey: cosigner_pk_hex,
                cosigner_ledger_hash: hex::encode(cosigner_ledger_hash),
                cosign_signature: sig_hex,
                txid: hex::encode(txid_bytes),
                vout: 0,
                amount_sats: 100_000,
                confirmed_at_block_hash: funding_block_hash,
                required_confirmations: required_confs,
                proof_sequence: 50,
            },
        };

        (proof, history, PaidOracle(oracle), txid_bytes)
    }

    #[test]
    fn accepts_genuine_uncredited_onchain() {
        // Operator's update is 80 blocks past funding: past the ledger's terms (72 by default).
        let (proof, history, oracle, _) = fixture(80, 6);
        verify_uncredited_onchain(&proof, &history, &oracle).unwrap();
    }

    #[test]
    fn a_lowered_carried_deadline_is_ignored() {
        // DEP-06: a forger claiming required_confirmations 0 cannot frame an operator whose
        // update came only 10 blocks after the payment: the ledger's terms (72) decide.
        let (proof, history, oracle, _) = fixture(10, 0);
        let err = verify_uncredited_onchain(&proof, &history, &oracle).unwrap_err();
        assert!(
            err.contains("the ledger's terms need 72"),
            "wrong error: {}",
            err
        );
    }

    #[test]
    fn rejects_when_not_enough_confirmations() {
        // Operator's update only 3 blocks past funding; required = 6.
        let (proof, history, oracle, _) = fixture(3, 6);
        let err = verify_uncredited_onchain(&proof, &history, &oracle).unwrap_err();
        assert!(
            err.contains("only 3 blocks past funding"),
            "wrong error: {}",
            err
        );
    }

    #[test]
    fn rejects_unconfirmed_funding_block() {
        let (mut proof, history, _, _) = fixture(80, 6);
        if let FraudEvidence::UncreditedOnchain {
            confirmed_at_block_hash,
            ..
        } = &mut proof.evidence
        {
            *confirmed_at_block_hash = [0xFF; 32];
        }
        let err =
            verify_uncredited_onchain(&proof, &history, &PaidOracle(HashMap::new())).unwrap_err();
        assert!(
            err.contains("confirmed_at_block_hash") && err.contains("not in verifier"),
            "wrong error: {}",
            err
        );
    }

    #[test]
    fn a_reorganised_proof_block_is_not_a_fault() {
        // DEP-02 §Block height and hash: the proof update is dated by its signed height. Drop
        // its block from the oracle (reorganised out): the proof still verifies.
        let (proof, history, oracle, _) = fixture(80, 6);
        let funding_block_hash = if let FraudEvidence::UncreditedOnchain {
            confirmed_at_block_hash,
            ..
        } = &proof.evidence
        {
            *confirmed_at_block_hash
        } else {
            unreachable!()
        };
        let mut oracle_map = HashMap::new();
        oracle_map.insert(funding_block_hash, oracle.0[&funding_block_hash]);
        let oracle = PaidOracle(oracle_map);
        verify_uncredited_onchain(&proof, &history, &oracle).unwrap();
    }

    #[test]
    fn rejects_when_onchain_credit_present() {
        let (proof, _hist, oracle, txid_bytes) = fixture(80, 6);
        let credit_op = LedgerOperation::OnchainCredit {
            txid: txid_bytes,
            vout: 0,
            deposit_id: deposits_protocol::DepositId::default(),
            amount: 100_000,
            funding_address: super::OFFER_ADDRESS.to_string(),
            commitment: None,
        };
        let history = history(vec![
            fixture_update(40, 1080, [0xCC; 32], credit_op),
            fixture_update(50, 1080, [0xCC; 32], dummy_op()),
        ]);
        let err = verify_uncredited_onchain(&proof, &history, &oracle).unwrap_err();
        assert!(err.contains("OnchainCredit found"), "wrong error: {}", err);
    }

    #[test]
    fn ignores_credit_for_different_outpoint() {
        let (proof, _hist, oracle, _) = fixture(80, 6);
        // OnchainCredit exists but for a different (txid, vout).
        let credit_op = LedgerOperation::OnchainCredit {
            txid: [0x00; 32],
            vout: 99,
            deposit_id: deposits_protocol::DepositId::default(),
            amount: 100_000,
            funding_address: "bcrt1qother".to_string(),
            commitment: None,
        };
        let history = history(vec![
            fixture_update(40, 1080, [0xCC; 32], credit_op),
            fixture_update(50, 1080, [0xCC; 32], dummy_op()),
        ]);
        verify_uncredited_onchain(&proof, &history, &oracle).unwrap();
    }

    #[test]
    fn rejects_when_proof_sequence_missing() {
        let (proof, _, oracle, _) = fixture(80, 6);
        let history: Vec<SignedLedgerUpdate> = vec![]; // no update at seq 50
        let err = verify_uncredited_onchain(&proof, &history, &oracle).unwrap_err();
        assert!(
            err.contains("not in accused history"),
            "wrong error: {}",
            err
        );
    }

    #[test]
    fn rejects_wrong_evidence_type() {
        let (mut proof, history, oracle, _) = fixture(80, 6);
        proof.evidence = FraudEvidence::NonConforming {
            sequence: 1,
            update_b64: "AA==".to_string(),
            violation: "x".to_string(),
        };
        let err = verify_uncredited_onchain(&proof, &history, &oracle).unwrap_err();
        assert!(err.contains("wrong evidence type"), "wrong error: {}", err);
    }

    #[test]
    fn rejects_offer_signature_over_wrong_message() {
        // Tamper with deadline_block after the cosig was made.
        let (mut proof, history, oracle, _) = fixture(80, 6);
        if let FraudEvidence::UncreditedOnchain { deadline_block, .. } = &mut proof.evidence {
            *deadline_block = 999_999;
        }
        let err = verify_uncredited_onchain(&proof, &history, &oracle).unwrap_err();
        assert!(
            err.contains("offer cosignature failed BIP-340 verification"),
            "wrong error: {}",
            err
        );
    }

    #[test]
    fn rejects_offer_signature_with_swapped_funding_address() {
        let (mut proof, history, oracle, _) = fixture(80, 6);
        if let FraudEvidence::UncreditedOnchain {
            funding_address, ..
        } = &mut proof.evidence
        {
            *funding_address = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry".to_string();
        }
        let err = verify_uncredited_onchain(&proof, &history, &oracle).unwrap_err();
        assert!(
            err.contains("offer cosignature failed BIP-340 verification"),
            "wrong error: {}",
            err
        );
    }
}

// =========================================================================
// Embedding source verification
// =========================================================================
//
// Two source types for the embedded hash:
//   - TransferLock.nonce        (wallet-controlled embed via a transfer)
//   - DeliveryEmbed.request_hash (operator-recorded embed of a request)
//
// Two paths the verifier walks to reach the embedding:
//   - Same ledger as the accused (no chain hops; chain is empty)
//   - A quorum member's ledger reached via the operator's `member_ledger_hash`
//     cosign field (one or more chain hops)
//
// `LedgerOperation::embedded_hash` extracts the hash regardless of source,
// and `ProofEmbedding::verify_in_history` finds the right update in a
// ledger's history. The chain-walking piece is `verify_chain_structure`,
// which is independent of source type.

mod embedding {
    use deposits_protocol::fraud::*;
    use deposits_protocol::messages::LedgerOperation;
    use deposits_protocol::tlv::TlvEncode;
    use deposits_protocol::types::SignedLedgerUpdate;

    fn dummy_pk() -> bitcoin::secp256k1::PublicKey {
        use std::str::FromStr;
        bitcoin::secp256k1::PublicKey::from_str(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap()
    }

    /// Build a SignedLedgerUpdate carrying `op` at `seq` on `ledger_id`. Hash
    /// chain fields aren't computed — the embedding lookup only cares about
    /// `sequence_number` + decoded `message`.
    fn fixture(seq: u64, ledger_id: [u8; 32], op: LedgerOperation) -> SignedLedgerUpdate {
        SignedLedgerUpdate {
            message: op.tlv_encode(),
            message_type: op.message_type(),
            operator_id: dummy_pk(),
            ledger_id,
            sequence_number: seq,
            previous_hash: [0u8; 32],
            content_hash: [0u8; 32],
            block_height: 0,
            block_hash: [0u8; 32],
            operator_signature: [0u8; 64],
            cosignatures: Vec::new(),
        }
    }

    fn transfer_lock(nonce: [u8; 32]) -> LedgerOperation {
        LedgerOperation::TransferLock {
            transfer_nonce: nonce,
            source_deposit_id: deposits_protocol::DepositId::default(),
            destination_deposit_id: deposits_protocol::DepositId::default(),
            amount: 1,
            fee: 0,
            completion_script: String::new(),
            timeout_height: 0,
            transfer_id: [0u8; 32],
            expiry: u32::MAX,
            nonce: 0,
            witness: Default::default(),
            commitment: None,
        }
    }

    fn delivery_embed(request_hash: [u8; 32]) -> LedgerOperation {
        LedgerOperation::DeliveryEmbed {
            request_hash,
            target_ledger_id: [0u8; 32],
            target_operator: dummy_pk(),
        }
    }

    // ---- LedgerOperation::embedded_hash returns the right field ----

    #[test]
    fn embedded_hash_extracts_transfer_lock_nonce() {
        let nonce = [0xAB; 32];
        assert_eq!(transfer_lock(nonce).embedded_hash(), Some(&nonce));
    }

    #[test]
    fn embedded_hash_extracts_delivery_embed_request_hash() {
        let h = [0xCD; 32];
        assert_eq!(delivery_embed(h).embedded_hash(), Some(&h));
    }

    #[test]
    fn embedded_hash_returns_none_for_unsupported_ops() {
        assert!(LedgerOperation::dispute_yield().embedded_hash().is_none());
        assert!(LedgerOperation::LedgerClose.embedded_hash().is_none());
    }

    // ---- ProofEmbedding::verify_in_history covers the source × path matrix ----
    //
    // `verify_in_history` operates on a single ledger's history. The "path"
    // distinction (same ledger vs. cross-ledger via cosign hash) is the
    // caller's job: same-ledger lookups query the operator's history, cross-
    // ledger lookups query the source ledger's history. This pair of tests
    // exercises both source types over both call patterns.

    fn proof_for(ledger_id: [u8; 32]) -> FraudProof {
        FraudProof {
            proof_type: FraudProofType::NonConformingUpdate,
            accused: "02".to_string() + &"ab".repeat(32),
            ledger_id: hex::encode(ledger_id),
            evidence: FraudEvidence::NonConforming {
                sequence: 99,
                update_b64: "AAA=".to_string(),
                violation: "test".to_string(),
            },
        }
    }

    #[test]
    fn verify_in_history_same_ledger_transfer_lock() {
        let accused_ledger = [0x11u8; 32];
        let proof = proof_for(accused_ledger);
        let ph = proof.proof_hash();

        let history = vec![fixture(50, accused_ledger, transfer_lock(ph))];
        let embedding = ProofEmbedding {
            ledger_id: hex::encode(accused_ledger),
            sequence: 50,
            update_hash: hex::encode([0xAA; 32]),
            field: "transfer_nonce".to_string(),
        };
        assert!(embedding.verify_in_history(&history, &ph));
    }

    #[test]
    fn verify_in_history_same_ledger_delivery_embed() {
        let accused_ledger = [0x22u8; 32];
        let proof = proof_for(accused_ledger);
        let ph = proof.proof_hash();

        let history = vec![fixture(7, accused_ledger, delivery_embed(ph))];
        let embedding = ProofEmbedding {
            ledger_id: hex::encode(accused_ledger),
            sequence: 7,
            update_hash: hex::encode([0xAA; 32]),
            field: "delivery_request_hash".to_string(),
        };
        assert!(embedding.verify_in_history(&history, &ph));
    }

    #[test]
    fn verify_in_history_cross_ledger_transfer_lock() {
        // Embedding lives on a member's ledger. Caller fetches the member's
        // history (this pure helper doesn't know about the chain hop) and
        // passes it in. The chain-walking is independently verified by
        // `verify_chain_structure` on the FraudBroadcast.
        let member_ledger = [0x33u8; 32];
        let proof = proof_for([0x44u8; 32]); // accused != member
        let ph = proof.proof_hash();

        let history = vec![fixture(10, member_ledger, transfer_lock(ph))];
        let embedding = ProofEmbedding {
            ledger_id: hex::encode(member_ledger),
            sequence: 10,
            update_hash: hex::encode([0xAA; 32]),
            field: "transfer_nonce".to_string(),
        };
        assert!(embedding.verify_in_history(&history, &ph));
    }

    #[test]
    fn verify_in_history_cross_ledger_delivery_embed() {
        let member_ledger = [0x55u8; 32];
        let proof = proof_for([0x66u8; 32]);
        let ph = proof.proof_hash();

        let history = vec![fixture(3, member_ledger, delivery_embed(ph))];
        let embedding = ProofEmbedding {
            ledger_id: hex::encode(member_ledger),
            sequence: 3,
            update_hash: hex::encode([0xAA; 32]),
            field: "delivery_request_hash".to_string(),
        };
        assert!(embedding.verify_in_history(&history, &ph));
    }

    // ---- Negative cases ----

    #[test]
    fn verify_in_history_rejects_wrong_hash() {
        let accused_ledger = [0x77u8; 32];
        let proof = proof_for(accused_ledger);
        let ph = proof.proof_hash();
        let wrong = [0xFFu8; 32];

        let history = vec![fixture(1, accused_ledger, transfer_lock(ph))];
        let embedding = ProofEmbedding {
            ledger_id: hex::encode(accused_ledger),
            sequence: 1,
            update_hash: hex::encode([0xAA; 32]),
            field: "transfer_nonce".to_string(),
        };
        assert!(!embedding.verify_in_history(&history, &wrong));
    }

    #[test]
    fn verify_in_history_rejects_wrong_sequence() {
        let accused_ledger = [0x88u8; 32];
        let proof = proof_for(accused_ledger);
        let ph = proof.proof_hash();

        let history = vec![fixture(1, accused_ledger, delivery_embed(ph))];
        let embedding = ProofEmbedding {
            ledger_id: hex::encode(accused_ledger),
            sequence: 99, // wrong
            update_hash: hex::encode([0xAA; 32]),
            field: "delivery_request_hash".to_string(),
        };
        assert!(!embedding.verify_in_history(&history, &ph));
    }

    #[test]
    fn verify_in_history_rejects_unsupported_op() {
        // Even if some random op happens to contain bytes equal to the
        // proof_hash somewhere in its TLV, an op type not listed in
        // `embedded_hash` cannot serve as an embedding source.
        let ledger = [0x99u8; 32];
        let proof = proof_for(ledger);
        let ph = proof.proof_hash();

        let history = vec![fixture(1, ledger, LedgerOperation::dispute_yield())];
        let embedding = ProofEmbedding {
            ledger_id: hex::encode(ledger),
            sequence: 1,
            update_hash: hex::encode([0xAA; 32]),
            field: "any".to_string(),
        };
        assert!(!embedding.verify_in_history(&history, &ph));
    }

    #[test]
    fn verify_in_history_rejects_empty_history() {
        let ledger = [0xAAu8; 32];
        let proof = proof_for(ledger);
        let embedding = ProofEmbedding {
            ledger_id: hex::encode(ledger),
            sequence: 0,
            update_hash: hex::encode([0xAA; 32]),
            field: "any".to_string(),
        };
        assert!(!embedding.verify_in_history(&[], &proof.proof_hash()));
    }
}

#[test]
fn chain_hash_is_sha256_of_content_hash_and_operator_sig() {
    use deposits_protocol::types::SignedLedgerUpdate;
    use sha2::{Digest, Sha256};

    let pk = {
        use std::str::FromStr;
        bitcoin::secp256k1::PublicKey::from_str(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap()
    };

    let mut update = SignedLedgerUpdate {
        message: vec![1, 2, 3],
        message_type: 1,
        operator_id: pk,
        ledger_id: [0x12; 32],
        sequence_number: 1,
        previous_hash: [0u8; 32],
        content_hash: [0u8; 32],
        block_height: 0,
        block_hash: [0u8; 32],
        operator_signature: [0xBB; 64],
        cosignatures: vec![deposits_protocol::types::CosignEntry {
            cosigner_pubkey: pk,
            cosign_signature: [0xAA; 64],
            member_ledger_hash: [0xCC; 32],
        }],
    };
    update.content_hash = update.compute_hash();

    // Manual chain_hash computation
    let mut hasher = Sha256::new();
    hasher.update(update.content_hash);
    hasher.update(update.operator_signature);
    let expected: [u8; 32] = hasher.finalize().into();

    assert_eq!(update.chain_hash(), expected);
}

#[cfg(test)]
mod quorum_expired_verifier {
    use super::*;
    use deposits_protocol::fraud::verify_quorum_expired;
    use deposits_protocol::messages::LedgerOperation;
    use deposits_protocol::tlv::TlvEncode;
    use deposits_protocol::types::SignedLedgerUpdate;
    use std::collections::HashMap;

    struct MockOracle(HashMap<[u8; 32], u32>);
    impl BlockOracle for MockOracle {
        fn confirms(&self, h: &[u8; 32]) -> Option<u32> {
            self.0.get(h).copied()
        }
    }

    /// Build a minimal SignedLedgerUpdate carrying a QuorumBegin at the
    /// given expiry. Other fields are zeroed since the verifier only
    /// reads the message bytes.
    fn quorum_begin_update(seq: u64, quorum_expiry: u32) -> SignedLedgerUpdate {
        let op = LedgerOperation::QuorumBegin {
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
            reserves_id: "rid".into(),
            spending_txid: [0; 32],
            new_outpoint_txid: [0x11; 32],
            new_outpoint_vout: 0,
            amount: 1_000_000,
            quorum_expiry,
            ledger_hash: [0; 32],
            quorum_members: vec![],
            collateral_amount: 50_000,
            protocol_version: Some("cltv-offset-v2".to_string()),
        };
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[1u8; 32]).unwrap();
        let operator_id = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk);
        SignedLedgerUpdate {
            message: op.tlv_encode(),
            message_type: 0,
            operator_id,
            ledger_id: [0xAA; 32],
            sequence_number: seq,
            previous_hash: [0; 32],
            content_hash: [0; 32],
            block_height: 0,
            block_hash: [0; 32],
            operator_signature: [0; 64],
            cosignatures: vec![],
        }
    }

    fn make_proof(anchor: [u8; 32], claimed_expiry: u32) -> FraudProof {
        FraudProof {
            proof_type: FraudProofType::QuorumExpired,
            accused: "02".to_string() + &"ab".repeat(32),
            ledger_id: hex::encode([0xAA; 32]),
            evidence: FraudEvidence::QuorumExpired {
                anchor_block_hash: anchor,
                quorum_expiry: claimed_expiry,
            },
        }
    }

    #[test]
    fn accepts_genuine_expiry() {
        // QuorumBegin recorded expiry=500; anchor confirmed at height 600.
        let history = vec![quorum_begin_update(1, 500)];
        let anchor = [0xCC; 32];
        let mut oracle_map = HashMap::new();
        oracle_map.insert(anchor, 600);
        let oracle = MockOracle(oracle_map);
        verify_quorum_expired(&make_proof(anchor, 500), &history, &oracle).unwrap();
    }

    #[test]
    fn rejects_anchor_at_expiry_block() {
        // Anchor at the expiry block itself is NOT past — that block is
        // still cosignable per the cosigner-edge rule. Need anchor > expiry.
        let history = vec![quorum_begin_update(1, 500)];
        let anchor = [0xCC; 32];
        let mut oracle_map = HashMap::new();
        oracle_map.insert(anchor, 500);
        let oracle = MockOracle(oracle_map);
        let err = verify_quorum_expired(&make_proof(anchor, 500), &history, &oracle).unwrap_err();
        assert!(
            err.contains("not past quorum_expiry"),
            "expected expiry guard error, got: {}",
            err
        );
    }

    #[test]
    fn rejects_anchor_before_expiry() {
        let history = vec![quorum_begin_update(1, 500)];
        let anchor = [0xCC; 32];
        let mut oracle_map = HashMap::new();
        oracle_map.insert(anchor, 400);
        let oracle = MockOracle(oracle_map);
        let err = verify_quorum_expired(&make_proof(anchor, 500), &history, &oracle).unwrap_err();
        assert!(err.contains("not past quorum_expiry"));
    }

    #[test]
    fn rejects_unknown_anchor() {
        let history = vec![quorum_begin_update(1, 500)];
        let anchor = [0xCC; 32];
        let oracle = MockOracle(HashMap::new()); // empty
        let err = verify_quorum_expired(&make_proof(anchor, 500), &history, &oracle).unwrap_err();
        assert!(err.contains("not in verifier's confirmed chain"));
    }

    #[test]
    fn rejects_mismatched_expiry() {
        // Ledger recorded expiry=500; proof claims expiry=400. The
        // verifier reads the actual expiry from history and refuses
        // the binding — without this, a forged proof could fabricate
        // any expiry.
        let history = vec![quorum_begin_update(1, 500)];
        let anchor = [0xCC; 32];
        let mut oracle_map = HashMap::new();
        oracle_map.insert(anchor, 600);
        let oracle = MockOracle(oracle_map);
        let err = verify_quorum_expired(&make_proof(anchor, 400), &history, &oracle).unwrap_err();
        assert!(
            err.contains("doesn't match the ledger's most"),
            "expected mismatch error, got: {}",
            err
        );
    }

    #[test]
    fn rejects_no_quorum_begin_in_history() {
        // Ledger never had a QuorumBegin (PreQuorum forever). Can't be
        // "expired."
        let history = vec![];
        let anchor = [0xCC; 32];
        let mut oracle_map = HashMap::new();
        oracle_map.insert(anchor, 600);
        let oracle = MockOracle(oracle_map);
        let err = verify_quorum_expired(&make_proof(anchor, 500), &history, &oracle).unwrap_err();
        assert!(err.contains("no QuorumBegin"));
    }

    #[test]
    fn uses_most_recent_quorum_begin() {
        // Two QuorumBegins: re-rotation case. The verifier should bind
        // to the most recent one (current quorum), not the earliest.
        let history = vec![
            quorum_begin_update(1, 200), // old, already expired
            quorum_begin_update(2, 500), // current
        ];
        let anchor = [0xCC; 32];
        let mut oracle_map = HashMap::new();
        oracle_map.insert(anchor, 600);
        let oracle = MockOracle(oracle_map);
        verify_quorum_expired(&make_proof(anchor, 500), &history, &oracle).unwrap();
        // And the old expiry is rejected (matches a stale QuorumBegin):
        let err = verify_quorum_expired(&make_proof(anchor, 200), &history, &oracle).unwrap_err();
        assert!(err.contains("doesn't match the ledger's most"));
    }
}

#[cfg(test)]
mod winner_collateral_deviation_tests {
    use super::*;
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};
    use deposits_protocol::messages::{LedgerOperation, ReplacementCollateral};
    use deposits_protocol::tlv::{TlvDecode, TlvEncode};
    use deposits_protocol::types::SignedLedgerUpdate;
    use std::collections::HashMap;

    struct MockOracle(HashMap<[u8; 32], u32>);
    impl BlockOracle for MockOracle {
        fn confirms(&self, h: &[u8; 32]) -> Option<u32> {
            self.0.get(h).copied()
        }
        /// Every block it knows holds the claim asked for.
        fn output_in_block(&self, _: &[u8; 32], _: u32, block: &[u8; 32]) -> ChainOutput {
            match self.confirms(block) {
                None => ChainOutput::NoBlock(1_000_000),
                Some(height) => ChainOutput::Paid {
                    height,
                    script: vec![],
                    sats: 0,
                },
            }
        }
    }

    fn winner_keypair() -> (Keypair, bitcoin::secp256k1::PublicKey) {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x77; 32]).unwrap();
        let kp = Keypair::from_secret_key(&secp, &sk);
        let pk = bitcoin::secp256k1::PublicKey::from_keypair(&kp);
        (kp, pk)
    }

    /// The claim is the winner's, through a leaf holding the commitment of the arm
    /// `make_armed_update` makes.
    fn claimant() -> Option<(bitcoin::secp256k1::XOnlyPublicKey, Option<[u8; 20]>)> {
        Some((winner_keypair().1.x_only_public_key().0, Some([0xAB; 20])))
    }

    /// Build a `DisputeArmed` SignedLedgerUpdate with the given declaration,
    /// signed by the winner. Returns `(hex_bytes, target_script)`.
    fn make_armed_update(
        rc: Option<ReplacementCollateral>,
        target_address: &str,
    ) -> (String, ScriptBuf) {
        let (kp, pk) = winner_keypair();
        let op = LedgerOperation::DisputeArmed {
            armed_block: 800_100,
            commitment_hash: [0xAB; 20],
            target_reserves: target_address.into(),
            replacement_collateral: rc,
            rearm_round: None,
        };
        let message = op.tlv_encode();
        let mut update = SignedLedgerUpdate {
            message,
            message_type: 9, // LEDGER_UPDATE
            operator_id: pk,
            ledger_id: [0xAA; 32],
            sequence_number: 5,
            previous_hash: [0; 32],
            content_hash: [0; 32],
            block_height: 800_000,
            block_hash: [0xBB; 32],
            operator_signature: [0; 64],
            cosignatures: vec![],
        };
        update.operator_signature = Secp256k1::new()
            .sign_schnorr_no_aux_rand(
                &bitcoin::secp256k1::Message::from_digest(update.operator_digest()),
                &kp,
            )
            .serialize();
        let bytes = update.tlv_encode();
        let script = bitcoin::Address::from_str(target_address)
            .unwrap()
            .assume_checked()
            .script_pubkey();
        (hex::encode(&bytes), script)
    }

    fn make_claim_tx(
        lottery_outpoint: OutPoint,
        lottery_amount: u64,
        rc_input: Option<(OutPoint, u64)>,
        out_script: ScriptBuf,
        out_amount: u64,
    ) -> bitcoin::Transaction {
        let mut input = vec![TxIn {
            previous_output: lottery_outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }];
        if let Some((rc_outpoint, _amount)) = rc_input {
            input.push(TxIn {
                previous_output: rc_outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            });
        }
        let _ = lottery_amount;
        bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input,
            output: vec![TxOut {
                value: Amount::from_sat(out_amount),
                script_pubkey: out_script,
            }],
        }
    }

    fn make_proof(armed_hex: String, claim_txid: String, anchor: [u8; 32]) -> FraudProof {
        FraudProof {
            proof_type: FraudProofType::WinnerCollateralDeviation,
            accused: hex::encode(winner_keypair().1.serialize()),
            ledger_id: make_ledger_id(),
            evidence: FraudEvidence::WinnerCollateralDeviation {
                winner_armed_update_hex: armed_hex,
                claim_txid,
                claim_block_hash: anchor,
            },
        }
    }

    use std::str::FromStr;

    const REGTEST_TARGET: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";

    #[test]
    fn winner_did_not_deviate_returns_err() {
        let (armed_hex, target_script) = make_armed_update(
            Some(ReplacementCollateral {
                txid: [0x11; 32],
                vout: 3,
                amount: 30_000,
            }),
            REGTEST_TARGET,
        );
        let lottery_outpoint = OutPoint::new(
            bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([0x22; 32])),
            0,
        );
        let lottery_amount = 100_000;
        let rc_outpoint = OutPoint::new(
            bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([0x11; 32])),
            3,
        );
        let claim_tx = make_claim_tx(
            lottery_outpoint,
            lottery_amount,
            Some((rc_outpoint, 30_000)),
            target_script,
            // lottery + declared - small fee, well above 10_000 budget floor
            lottery_amount + 30_000 - 1_200,
        );
        let claim_txid = claim_tx.compute_txid().to_string();
        let anchor = [0xCC; 32];
        let mut oracle_map = HashMap::new();
        oracle_map.insert(anchor, 800_500);
        let oracle = MockOracle(oracle_map);
        let proof = make_proof(armed_hex, claim_txid, anchor);
        let err = verify_winner_collateral_deviation(&proof, &claim_tx, claimant(), lottery_amount, &oracle)
            .unwrap_err();
        assert!(err.contains("matches the declared"), "got: {}", err);
    }

    /// A deviating claim convicts the one that armed and claimed, and it signed both: not whoever a
    /// stranger names in an arm of its own making, nor an armer that lost to the claimant.
    #[test]
    fn only_the_claimants_own_arm_convicts_it() {
        let declared = ReplacementCollateral {
            txid: [0x11; 32],
            vout: 3,
            amount: 30_000,
        };
        let (armed_hex, script) = make_armed_update(Some(declared), REGTEST_TARGET);
        let lottery = OutPoint::new(
            bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([0x22; 32])),
            0,
        );
        let claim = make_claim_tx(lottery, 100_000, None, script, 99_600);
        let anchor = [0xCC; 32];
        let oracle = MockOracle(HashMap::from([(anchor, 800_500)]));
        let txid = claim.compute_txid().to_string();
        let proof = make_proof(armed_hex.clone(), txid.clone(), anchor);
        let judge = |proof: &FraudProof, by| {
            verify_winner_collateral_deviation(proof, &claim, by, 100_000, &oracle)
        };
        judge(&proof, claimant()).unwrap();

        let mut forged =
            SignedLedgerUpdate::tlv_decode(&hex::decode(&armed_hex).unwrap()).unwrap();
        forged.operator_signature[0] ^= 1;
        let forged = make_proof(hex::encode(forged.tlv_encode()), txid, anchor);
        let err = judge(&forged, claimant()).unwrap_err();
        assert!(err.contains("signature"), "{}", err);

        let mut other = proof.clone();
        other.accused = make_accused();
        let err = judge(&other, claimant()).unwrap_err();
        assert!(err.contains("did not sign the arm"), "{}", err);

        let winner = bitcoin::secp256k1::XOnlyPublicKey::from_slice(&[0xAB; 32])
            .ok()
            .map(|k| (k, Some([0xAB; 20])));
        for by in [winner, None] {
            let err = judge(&proof, by).unwrap_err();
            assert!(err.contains("not the accused's"), "{}", err);
        }
    }

    /// The arm beside a claim is its declaration only if the claim's lottery was built from it
    /// (DEP-03 §Claim transaction), which the commitment in the claim's leaf shows. An honest
    /// winner's arm in another dispute, or of an earlier round, declares another pledge: set
    /// beside this claim it read as a deviation, and anyone could convict the winner with it.
    /// And the claim is read from our own chain, in the block the proof names.
    #[test]
    fn a_claim_answers_only_to_the_arm_its_lottery_was_built_from() {
        let declared = ReplacementCollateral {
            txid: [0x11; 32],
            vout: 3,
            amount: 30_000,
        };
        let (armed_hex, script) = make_armed_update(Some(declared), REGTEST_TARGET);
        let lottery = OutPoint::new(
            bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([0x22; 32])),
            0,
        );
        // a claim that does not spend what that arm declared
        let claim = make_claim_tx(lottery, 100_000, None, script, 99_600);
        let anchor = [0xCC; 32];
        let oracle = MockOracle(HashMap::from([(anchor, 800_500)]));
        let proof = make_proof(armed_hex, claim.compute_txid().to_string(), anchor);
        let me = winner_keypair().1.x_only_public_key().0;
        let judge = |by, oracle: &dyn BlockOracle| {
            verify_winner_collateral_deviation(&proof, &claim, by, 100_000, oracle)
        };
        judge(Some((me, Some([0xAB; 20]))), &oracle).unwrap();

        // the same key's claim of another lottery: built from another arm
        let err = judge(Some((me, Some([0xCD; 20]))), &oracle).unwrap_err();
        assert!(err.contains("not the one the claim's lottery"), "{err}");
        // a sole participant's leaf names no arm
        let err = judge(Some((me, None)), &oracle).unwrap_err();
        assert!(err.contains("ties it"), "{err}");

        // the claim is not in the block named, though the block is on our chain
        struct Says(ChainOutput);
        impl BlockOracle for Says {
            fn confirms(&self, _: &[u8; 32]) -> Option<u32> {
                Some(800_500)
            }
            fn output_in_block(&self, _: &[u8; 32], _: u32, _: &[u8; 32]) -> ChainOutput {
                self.0.clone()
            }
        }
        let err = judge(Some((me, Some([0xAB; 20]))), &Says(ChainOutput::Absent)).unwrap_err();
        assert!(err.contains("not in the block"), "{err}");
        let err = judge(
            Some((me, Some([0xAB; 20]))),
            &Says(ChainOutput::Unread("down".into())),
        )
        .unwrap_err();
        assert!(deposits_protocol::fraud::is_no_verdict(&err), "{err}");
    }

    #[test]
    fn winner_skipped_declared_input_proves_deviation() {
        let (armed_hex, target_script) = make_armed_update(
            Some(ReplacementCollateral {
                txid: [0x11; 32],
                vout: 3,
                amount: 30_000,
            }),
            REGTEST_TARGET,
        );
        let lottery_outpoint = OutPoint::new(
            bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([0x22; 32])),
            0,
        );
        let lottery_amount = 100_000;
        // Single-input claim TX — declared collateral skipped.
        let claim_tx = make_claim_tx(
            lottery_outpoint,
            lottery_amount,
            None,
            target_script,
            lottery_amount - 400,
        );
        let claim_txid = claim_tx.compute_txid().to_string();
        let anchor = [0xCC; 32];
        let mut oracle_map = HashMap::new();
        oracle_map.insert(anchor, 800_500);
        let oracle = MockOracle(oracle_map);
        let proof = make_proof(armed_hex, claim_txid, anchor);
        verify_winner_collateral_deviation(&proof, &claim_tx, claimant(), lottery_amount, &oracle).unwrap();
    }

    #[test]
    fn winner_used_different_outpoint_proves_deviation() {
        let (armed_hex, target_script) = make_armed_update(
            Some(ReplacementCollateral {
                txid: [0x11; 32],
                vout: 3,
                amount: 30_000,
            }),
            REGTEST_TARGET,
        );
        let lottery_outpoint = OutPoint::new(
            bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([0x22; 32])),
            0,
        );
        // Different outpoint than declared — deviation.
        let wrong_outpoint = OutPoint::new(
            bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([0x99; 32])),
            7,
        );
        let lottery_amount = 100_000;
        let claim_tx = make_claim_tx(
            lottery_outpoint,
            lottery_amount,
            Some((wrong_outpoint, 30_000)),
            target_script,
            lottery_amount + 30_000 - 1_200,
        );
        let claim_txid = claim_tx.compute_txid().to_string();
        let anchor = [0xCC; 32];
        let mut oracle_map = HashMap::new();
        oracle_map.insert(anchor, 800_500);
        let oracle = MockOracle(oracle_map);
        let proof = make_proof(armed_hex, claim_txid, anchor);
        verify_winner_collateral_deviation(&proof, &claim_tx, claimant(), lottery_amount, &oracle).unwrap();
    }

    #[test]
    fn winner_routed_value_away_proves_deviation() {
        let (armed_hex, target_script) = make_armed_update(
            Some(ReplacementCollateral {
                txid: [0x11; 32],
                vout: 3,
                amount: 30_000,
            }),
            REGTEST_TARGET,
        );
        let lottery_outpoint = OutPoint::new(
            bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([0x22; 32])),
            0,
        );
        let rc_outpoint = OutPoint::new(
            bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([0x11; 32])),
            3,
        );
        let lottery_amount = 100_000;
        // Output is materially short — value siphoned to change.
        let claim_tx = make_claim_tx(
            lottery_outpoint,
            lottery_amount,
            Some((rc_outpoint, 30_000)),
            target_script,
            // Way short of expected lottery + declared - fee.
            50_000,
        );
        let claim_txid = claim_tx.compute_txid().to_string();
        let anchor = [0xCC; 32];
        let mut oracle_map = HashMap::new();
        oracle_map.insert(anchor, 800_500);
        let oracle = MockOracle(oracle_map);
        let proof = make_proof(armed_hex, claim_txid, anchor);
        verify_winner_collateral_deviation(&proof, &claim_tx, claimant(), lottery_amount, &oracle).unwrap();
    }

    #[test]
    fn unconfirmed_anchor_block_rejects_proof() {
        let (armed_hex, _target_script) = make_armed_update(
            Some(ReplacementCollateral {
                txid: [0x11; 32],
                vout: 3,
                amount: 30_000,
            }),
            REGTEST_TARGET,
        );
        let lottery_outpoint = OutPoint::new(
            bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([0x22; 32])),
            0,
        );
        let lottery_amount = 100_000;
        let claim_tx = make_claim_tx(
            lottery_outpoint,
            lottery_amount,
            None,
            ScriptBuf::new(),
            10_000,
        );
        let claim_txid = claim_tx.compute_txid().to_string();
        // Oracle doesn't know about the anchor — verifier rejects.
        let anchor = [0xCC; 32];
        let oracle = MockOracle(HashMap::new());
        let proof = make_proof(armed_hex, claim_txid, anchor);
        let err = verify_winner_collateral_deviation(&proof, &claim_tx, claimant(), lottery_amount, &oracle)
            .unwrap_err();
        assert!(
            err.contains("not in verifier's confirmed chain"),
            "got: {}",
            err
        );
    }

    #[test]
    fn no_declaration_means_nothing_to_deviate_from() {
        let (armed_hex, target_script) = make_armed_update(None, REGTEST_TARGET);
        let lottery_outpoint = OutPoint::new(
            bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([0x22; 32])),
            0,
        );
        let lottery_amount = 100_000;
        let claim_tx = make_claim_tx(
            lottery_outpoint,
            lottery_amount,
            None,
            target_script,
            lottery_amount - 400,
        );
        let claim_txid = claim_tx.compute_txid().to_string();
        let anchor = [0xCC; 32];
        let mut oracle_map = HashMap::new();
        oracle_map.insert(anchor, 800_500);
        let oracle = MockOracle(oracle_map);
        let proof = make_proof(armed_hex, claim_txid, anchor);
        let err = verify_winner_collateral_deviation(&proof, &claim_tx, claimant(), lottery_amount, &oracle)
            .unwrap_err();
        assert!(
            err.contains("nothing for the claim TX to deviate from"),
            "got: {}",
            err
        );
    }
}

/// DEP-06 wire discriminants, pinned by the vector shared with cl-deposits
/// (inspect/vectors/proof_types.txt there).
#[test]
fn discriminants_match_shared_vector() {
    let text = include_str!("fixtures/proof_types.txt");
    let mut n = 0;
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let (byte, name) = line.split_once(' ').unwrap();
        let t: FraudProofType = serde_json::from_str(&format!("\"{name}\"")).unwrap();
        assert_eq!(t.discriminant(), byte.parse::<u8>().unwrap(), "{name}");
        n += 1;
    }
    assert_eq!(n, 10);
}

/// DEP-06: a proof's JSON writes byte strings as hex and reads the earlier arrays too. cl writes
/// hex, and our `anchor_block_hash` (QuorumExpired) took only arrays: every cl QuorumExpired
/// proof was dropped unparsed (regtest 2026-10-14). Shared with cl-deposits
/// (inspect/vectors/proof_json.txt).
#[test]
fn proof_json_hex_and_array_forms() {
    let text = include_str!("fixtures/proof_json.txt");
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{k} ")))
            .unwrap()
    };
    for form in ["hex", "array"] {
        let p: FraudProof = serde_json::from_str(get(form))
            .unwrap_or_else(|e| panic!("the {form} form does not parse: {e}"));
        assert_eq!(hex::encode(p.proof_hash()), get("hash"), "{form} hash");
        let back: serde_json::Value = serde_json::to_value(&p).unwrap();
        let want: serde_json::Value = serde_json::from_str(get("hex")).unwrap();
        assert_eq!(back, want, "{form} re-encodes as the hex form");
    }
}
