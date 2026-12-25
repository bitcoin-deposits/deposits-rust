//! DisputeDereliction (DEP-19 §6, FINDINGS D1): the shared vector cl-deposits
//! writes from its node gate (`inspect/node-test.lisp`, CL_DEPOSITS_WRITE_VECTORS=1).
//! Every case must get the verdict cl recorded and hash as cl hashed it: a real
//! report verifies; an invented original hash, an invented original proof, an
//! outsider's own disclosure (old block, carried window 0), a carried window of
//! 0 with the member still inside its own window, an unseated accused, and a
//! member that disputed within its window are all rejected.

use deposits_core::dep16::Dep16Authorizer;
use deposits_core::fraud::{
    verify_fraud_evidence, BlockOracle, FraudEvidence, FraudProof, LedgerProvider,
};
use deposits_core::types::SignedLedgerUpdate;
use deposits_core::TlvDecode;
use std::collections::HashMap;

struct Oracle(HashMap<[u8; 32], u32>);
impl BlockOracle for Oracle {
    fn confirms(&self, hash: &[u8; 32]) -> Option<u32> {
        self.0.get(hash).copied()
    }
}

struct Ledgers(HashMap<String, Vec<SignedLedgerUpdate>>);
impl LedgerProvider for Ledgers {
    fn ledger_history(&self, ledger_id: &str) -> Option<Vec<SignedLedgerUpdate>> {
        self.0.get(ledger_id).cloned()
    }
}

fn decode(hex_str: &serde_json::Value) -> SignedLedgerUpdate {
    SignedLedgerUpdate::tlv_decode(&hex::decode(hex_str.as_str().unwrap()).unwrap()).unwrap()
}

#[test]
fn every_case_matches_cl() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/dereliction.json")).unwrap();
    let blocks = v["blocks"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, h)| {
            (
                <[u8; 32]>::try_from(hex::decode(k).unwrap()).unwrap(),
                h.as_u64().unwrap() as u32,
            )
        })
        .collect();
    let oracle = Oracle(blocks);
    let defrauded: Vec<SignedLedgerUpdate> = v["defrauded_updates"]
        .as_array()
        .unwrap()
        .iter()
        .map(decode)
        .collect();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let proof: FraudProof = serde_json::from_value(c["proof"].clone()).unwrap();
        assert_eq!(
            hex::encode(proof.proof_hash()),
            c["proof_hash"].as_str().unwrap(),
            "{name}: proof hash"
        );
        let FraudEvidence::DisputeDereliction { original_proof, .. } = &proof.evidence else {
            panic!("{name}: not a dereliction");
        };
        let mut m = HashMap::new();
        m.insert(
            proof.ledger_id.clone(),
            c["member_ledger"]
                .as_array()
                .unwrap()
                .iter()
                .map(decode)
                .collect(),
        );
        m.insert(original_proof.ledger_id.clone(), defrauded.clone());
        let got = verify_fraud_evidence(&proof, &Ledgers(m), &oracle, &Dep16Authorizer::new());
        let want_ok = c["expect"].as_str().unwrap() == "ok";
        assert_eq!(got.is_ok(), want_ok, "{name}: {got:?}");
    }
}

/// `dereliction_open.json`, read beside it: what a stranger signs at sequence 0 does not open the
/// ledger, so it takes no member's earlier dispute away as its answer.
#[test]
fn a_strangers_first_update_takes_no_answer_away() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/dereliction.json")).unwrap();
    let more: serde_json::Value =
        serde_json::from_str(include_str!("vectors/dereliction_open.json")).unwrap();
    let blocks = v["blocks"].as_object().unwrap().iter();
    let oracle = Oracle(
        blocks
            .map(|(k, h)| {
                let hash = hex::decode(k).unwrap().try_into().unwrap();
                (hash, h.as_u64().unwrap() as u32)
            })
            .collect(),
    );
    let all = |u: &serde_json::Value| u.as_array().unwrap().iter().map(decode).collect::<Vec<_>>();
    let c = &v["cases"][0];
    let proof: FraudProof = serde_json::from_value(c["proof"].clone()).unwrap();
    let FraudEvidence::DisputeDereliction { original_proof, .. } = &proof.evidence else {
        panic!("not a dereliction");
    };
    for (beside, convicts) in [
        (vec![], true),
        (vec!["stranger_open"], true),
        (vec!["early_act"], false),
        (vec!["stranger_open", "early_act"], false),
    ] {
        let mut defrauded: Vec<_> = beside.iter().map(|k| decode(&more[*k])).collect();
        defrauded.extend(all(&v["defrauded_updates"]));
        let ledgers = Ledgers(HashMap::from([
            (proof.ledger_id.clone(), all(&c["member_ledger"])),
            (original_proof.ledger_id.clone(), defrauded),
        ]));
        let got = verify_fraud_evidence(&proof, &ledgers, &oracle, &Dep16Authorizer::new());
        assert_eq!(got.is_ok(), convicts, "{beside:?}: {got:?}");
    }
}

/// Review 2026-12-23: the accused's dispute held only as its parity copy (the header key's first
/// byte flipped: under no hash, so the copy verifies) is that dispute. A judge whose relay kept
/// the copy in place of the update convicts no member that acted.
#[test]
fn the_copy_of_the_accuseds_act_answers_as_the_act() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/dereliction.json")).unwrap();
    let more: serde_json::Value =
        serde_json::from_str(include_str!("vectors/dereliction_open.json")).unwrap();
    let blocks = v["blocks"].as_object().unwrap().iter();
    let oracle = Oracle(
        blocks
            .map(|(k, h)| {
                let hash = hex::decode(k).unwrap().try_into().unwrap();
                (hash, h.as_u64().unwrap() as u32)
            })
            .collect(),
    );
    let all = |u: &serde_json::Value| u.as_array().unwrap().iter().map(decode).collect::<Vec<_>>();
    let c = &v["cases"][0];
    let proof: FraudProof = serde_json::from_value(c["proof"].clone()).unwrap();
    let FraudEvidence::DisputeDereliction { original_proof, .. } = &proof.evidence else {
        panic!("not a dereliction");
    };
    let act = decode(&more["early_act"]);
    let mut copy = act.clone();
    let mut k = copy.operator_id.serialize();
    k[0] ^= 1;
    copy.operator_id = bitcoin::secp256k1::PublicKey::from_slice(&k).unwrap();
    assert!(copy.verify_authentic().is_ok(), "the copy verifies");
    assert_eq!(copy.chain_hash(), act.chain_hash(), "and has the update's hashes");
    for (name, beside, convicts) in [
        ("neither", vec![], true),
        ("the act", vec![act.clone()], false),
        ("only its copy", vec![copy.clone()], false),
        ("both", vec![copy, act], false),
    ] {
        let mut defrauded = beside;
        defrauded.extend(all(&v["defrauded_updates"]));
        let ledgers = Ledgers(HashMap::from([
            (proof.ledger_id.clone(), all(&c["member_ledger"])),
            (original_proof.ledger_id.clone(), defrauded),
        ]));
        let got = verify_fraud_evidence(&proof, &ledgers, &oracle, &Dep16Authorizer::new());
        assert_eq!(got.is_ok(), convicts, "{name}: {got:?}");
    }
}

/// `dereliction_late.json`, read beside it (DEP-19 §6, "The window is the judge's own"): the accused's
/// entry or arm answers the proof at whatever height it was signed; a quorum-expiry entry does not.
#[test]
fn an_entry_after_the_window_still_answers() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/dereliction.json")).unwrap();
    let more: serde_json::Value =
        serde_json::from_str(include_str!("vectors/dereliction_late.json")).unwrap();
    let blocks = v["blocks"].as_object().unwrap().iter();
    let oracle = Oracle(
        blocks
            .map(|(k, h)| {
                let hash = hex::decode(k).unwrap().try_into().unwrap();
                (hash, h.as_u64().unwrap() as u32)
            })
            .collect(),
    );
    let all = |u: &serde_json::Value| u.as_array().unwrap().iter().map(decode).collect::<Vec<_>>();
    let c = &v["cases"][0];
    let proof: FraudProof = serde_json::from_value(c["proof"].clone()).unwrap();
    let FraudEvidence::DisputeDereliction { original_proof, .. } = &proof.evidence else {
        panic!("not a dereliction");
    };
    for (beside, convicts) in [
        (vec![], true),
        (vec!["late_entry"], false),
        (vec!["late_arm"], false),
        (vec!["late_expiry"], true),
    ] {
        let mut defrauded: Vec<_> = beside.iter().map(|k| decode(&more[*k])).collect();
        defrauded.extend(all(&v["defrauded_updates"]));
        let ledgers = Ledgers(HashMap::from([
            (proof.ledger_id.clone(), all(&c["member_ledger"])),
            (original_proof.ledger_id.clone(), defrauded),
        ]));
        let got = verify_fraud_evidence(&proof, &ledgers, &oracle, &Dep16Authorizer::new());
        assert_eq!(got.is_ok(), convicts, "{beside:?}: {got:?}");
    }
}
