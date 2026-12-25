//! DEP-23's proofs against the vectors cl-deposits writes: `VaultSignatureRefusal` (DEP-06
//! type 12) and the linked `DisputeDereliction` (type 4). Every case hashes as cl hashed it
//! and gets the verdict cl recorded, and the equivocation a removal carries convicts.

use deposits_protocol::fraud::{verify_equivocation, FraudEvidence, FraudProof, FraudProofType};
use deposits_protocol::fraud_one_vault::{
    verify_dispute_dereliction, verify_vault_signature_refusal, RefusalView, Verdict,
};
use deposits_protocol::types::SignedLedgerUpdate;
use deposits_protocol::TlvDecode;
use serde_json::Value;

fn update(v: &Value) -> SignedLedgerUpdate {
    SignedLedgerUpdate::tlv_decode(&hex::decode(v.as_str().unwrap()).unwrap()).unwrap()
}

fn updates(v: &Value) -> Vec<SignedLedgerUpdate> {
    v.as_array().unwrap().iter().map(update).collect()
}

fn verdict(v: &Verdict) -> &'static str {
    match v {
        Verdict::Proven => "proven",
        Verdict::Invalid(_) => "invalid",
        Verdict::NoVerdict(_) => "no verdict",
    }
}

#[test]
fn a_vault_signature_refusal() {
    let v: Value =
        serde_json::from_str(include_str!("vectors/vault_signature_refusal.json")).unwrap();
    let ledger = updates(&v["ledger"]);
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    let mut seen = std::collections::BTreeSet::new();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let proof: FraudProof = serde_json::from_value(c["proof"].clone()).unwrap();
        assert_eq!(
            hex::encode(proof.proof_hash()),
            c["hash"].as_str().unwrap(),
            "{name}: its hash"
        );
        assert_eq!(proof.ledger_id, v["ledger_id"].as_str().unwrap(), "{name}");
        // the JSON form is the one cl wrote
        assert_eq!(serde_json::to_value(&proof).unwrap(), c["proof"], "{name}");
        let confirmed: Vec<[u8; 32]> = c["confirmed"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                hex::decode(t.as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap()
            })
            .collect();
        let answered = c["answered"].as_bool().unwrap();
        let copy: Vec<SignedLedgerUpdate> = match c["without_sequence"].as_u64() {
            Some(without) => ledger
                .iter()
                .filter(|u| u.sequence_number != without)
                .cloned()
                .collect(),
            None => ledger.clone(),
        };
        let got = verify_vault_signature_refusal(
            &proof,
            &copy,
            RefusalView {
                confirmed: Some(&|txid| confirmed.contains(txid)),
                answered: Some(&|_, _| answered),
                signable: None,
            },
        );
        assert_eq!(
            verdict(&got),
            c["verdict"].as_str().unwrap(),
            "{name}: {got:?}"
        );
        seen.insert(verdict(&got));
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        ["invalid", "no verdict", "proven"]
    );
    assert_eq!(FraudProofType::VaultSignatureRefusal.discriminant(), 12);

    // without a view of the chain nothing says whether a move confirmed
    let proof: FraudProof = serde_json::from_value(cases[0]["proof"].clone()).unwrap();
    assert!(matches!(
        verify_vault_signature_refusal(&proof, &ledger, RefusalView::default()),
        Verdict::NoVerdict(_)
    ));
}

#[test]
fn a_linked_dispute_dereliction() {
    let v: Value = serde_json::from_str(include_str!("vectors/linked_dereliction.json")).unwrap();
    let d = updates(&v["ledgers"][v["defrauded_ledger"].as_str().unwrap()]);
    let m = updates(&v["ledgers"][v["member_ledger"].as_str().unwrap()]);
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    let mut seen = std::collections::BTreeSet::new();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let proof: FraudProof = serde_json::from_value(c["proof"].clone()).unwrap();
        assert_eq!(
            hex::encode(proof.proof_hash()),
            c["hash"].as_str().unwrap(),
            "{name}: its hash"
        );
        assert_eq!(serde_json::to_value(&proof).unwrap(), c["proof"], "{name}");
        assert_eq!(proof.ledger_id, v["member_ledger"].as_str().unwrap());
        assert_eq!(proof.accused, v["accused"].as_str().unwrap());
        let copy: Vec<SignedLedgerUpdate> = match c["defrauded_below"].as_u64() {
            Some(below) => d
                .iter()
                .filter(|u| u.sequence_number < below)
                .cloned()
                .collect(),
            None => d.clone(),
        };
        let got = verify_dispute_dereliction(&proof, &m, &m, &copy, None);
        assert_eq!(
            verdict(&got),
            c["verdict"].as_str().unwrap(),
            "{name}: {got:?}"
        );
        seen.insert(verdict(&got));
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        ["invalid", "no verdict", "proven"]
    );
    assert_eq!(FraudProofType::DisputeDereliction.discriminant(), 4);

    // the form without a link is no proof
    let mut proof: FraudProof = serde_json::from_value(cases[0]["proof"].clone()).unwrap();
    if let FraudEvidence::DisputeDereliction { link_sequence, .. } = &mut proof.evidence {
        *link_sequence = None;
    }
    assert!(matches!(
        verify_dispute_dereliction(&proof, &m, &m, &d, None),
        Verdict::Invalid(_)
    ));
}

/// DEP-06 type 8 as a removal carries it (TLV 426): the proofs hash to what the dereliction
/// vector names, and the equivocation convicts the operator on the ledger it forked.
#[test]
fn the_equivocation_a_removal_carries() {
    let v: Value = serde_json::from_str(include_str!("vectors/linked_dereliction.json")).unwrap();
    let d = updates(&v["ledgers"][v["defrauded_ledger"].as_str().unwrap()]);
    let outer: FraudProof = serde_json::from_value(v["cases"][0]["proof"].clone()).unwrap();
    let FraudEvidence::DisputeDereliction {
        original_proof,
        original_fraud_hash,
        ..
    } = &outer.evidence
    else {
        panic!("a dereliction");
    };
    assert_eq!(original_proof.proof_type.discriminant(), 8);
    assert_eq!(
        &hex::encode(original_proof.proof_hash()),
        original_fraud_hash
    );
    verify_equivocation(original_proof, &d).unwrap();
}
