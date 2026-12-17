//! DEP-20 §8.3: `UncreditedOnchainPayment` with migration evidence, against the vector
//! cl-deposits generates (tests/vectors/migration_proof.txt): the receiver's governing deadline,
//! the producer, cl's broadcast JSON, a forged carried deadline (ignored, so rejected), and the
//! proof hash and verdict at several proof updates.
use deposits_core::fraud::{
    governing_service_response_blocks, uncredited_migration_proof, verify_uncredited_migration,
    FraudBroadcast, FraudEvidence, FraudProof, FraudProofType,
};
use deposits_core::types::SignedLedgerUpdate;
use deposits_core::{TlvDecode, TlvEncode};
use std::collections::HashMap;

mod common;

/// The source ledger's chain, as verified: the vector is of what the proof itself must say.
fn sources(kv: &HashMap<String, String>) -> common::Sources {
    let dec = |h: &str| SignedLedgerUpdate::tlv_decode(&hex::decode(h).unwrap()).unwrap();
    common::Sources(vec![vec![dec(&kv["notice"]), dec(&kv["qb"])]])
}

#[test]
fn migration_proof_matches_cl() {
    let mut kv: HashMap<String, String> = HashMap::new();
    let mut history: Vec<SignedLedgerUpdate> = Vec::new();
    let mut blocks: HashMap<[u8; 32], u32> = HashMap::new();
    let mut output = Vec::new();
    let mut checked = 0;
    let dec = |h: &str| SignedLedgerUpdate::tlv_decode(&hex::decode(h).unwrap()).unwrap();
    for line in include_str!("vectors/migration_proof.txt").lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let w: Vec<&str> = line.split(' ').collect();
        let confirmed = || *blocks.iter().find(|(_, h)| **h == 150).unwrap().0;
        match w[0] {
            "update" => history.push(dec(w[1])),
            "block" => {
                blocks.insert(
                    hex::decode(w[1]).unwrap().try_into().unwrap(),
                    w[2].parse().unwrap(),
                );
            }
            "output" => output.push(common::Output::parse(&w)),
            "terms" => {
                assert_eq!(
                    governing_service_response_blocks(&history, 5).to_string(),
                    w[1]
                );
                checked += 1;
            }
            "produce" => {
                let upto: u64 = w[1].parse().unwrap();
                let source = vec![dec(&kv["notice"]), dec(&kv["qb"])];
                let receiver: Vec<SignedLedgerUpdate> = history
                    .iter()
                    .filter(|u| u.sequence_number <= upto)
                    .cloned()
                    .collect();
                let p = uncredited_migration_proof(&source, &receiver, confirmed(), 150);
                let got = p.map_or("none".to_string(), |p| match p.evidence {
                    FraudEvidence::UncreditedMigration { proof_update, .. } => {
                        dec(&proof_update).sequence_number.to_string()
                    }
                    _ => "other".into(),
                });
                assert_eq!(got, w[2], "{line}");
                checked += 1;
            }
            "json" | "forged" => {
                let js = &line[w[0].len() + 1..line.find(" verdict ").unwrap_or(line.len())];
                let b: FraudBroadcast = serde_json::from_str(js).unwrap();
                assert!(!b.proof.requires_embedding());
                b.verify_chain_structure().unwrap();
                if w[0] == "forged" {
                    let oracle = common::Chain(&blocks, output.clone());
                    let v = verify_uncredited_migration(&b.proof, &history, &oracle, &sources(&kv));
                    assert!(v.is_err(), "a carried deadline must be ignored: {v:?}");
                    assert_eq!(*w.last().unwrap(), "0");
                }
                checked += 1;
            }
            "proof" => {
                let seq: u64 = w[1].parse().unwrap();
                let pu = history.iter().find(|u| u.sequence_number == seq).unwrap();
                let proof = FraudProof {
                    proof_type: FraudProofType::UncreditedOnchainPayment,
                    accused: kv["accused"].clone(),
                    ledger_id: kv["ledger"].clone(),
                    evidence: FraudEvidence::UncreditedMigration {
                        source_notice_update: kv["notice"].clone(),
                        source_qb_update: kv["qb"].clone(),
                        proof_update: hex::encode(pu.tlv_encode()),
                        confirmed_at_block_hash: confirmed(),
                        source_chain: Vec::new(),
                    },
                };
                assert_eq!(hex::encode(proof.proof_hash()), w[5], "hash of {line}");
                let oracle = common::Chain(&blocks, output.clone());
                // "through M": an entry that forked from the receiver's chain at M
                let through = w.get(7).map_or(u64::MAX, |m| m.parse().unwrap());
                let ledgers = common::Through(sources(&kv), through);
                let verdict = verify_uncredited_migration(&proof, &history, &oracle, &ledgers);
                assert_eq!(verdict.is_ok(), w[3] == "1", "{line}: {verdict:?}");
                checked += 1;
            }
            k => {
                kv.insert(k.to_string(), w[1].to_string());
            }
        }
    }
    assert_eq!(checked, 10);
}

/// A member's duty to enter on an uncredited migration runs from its accused's window later (DEP-19
/// §6): `migration_dereliction.json`, written by cl-deposits' `inspect/gen-migration-proof.lisp`.
#[test]
fn a_members_duty_waits_for_the_accuseds_answer() {
    use deposits_core::fraud::{verify_fraud_evidence, LedgerProvider, Unproven};
    struct Held(common::Sources, HashMap<String, Vec<SignedLedgerUpdate>>);
    impl LedgerProvider for Held {
        fn ledger_history(&self, id: &str) -> Option<Vec<SignedLedgerUpdate>> {
            self.1.get(id).cloned()
        }
        fn source_chains(
            &self,
            id: &[u8; 32],
            carried: &[SignedLedgerUpdate],
        ) -> Vec<Vec<SignedLedgerUpdate>> {
            self.0.source_chains(id, carried)
        }
        fn vault_script(&self, qb: &SignedLedgerUpdate) -> Result<Vec<u8>, Unproven> {
            self.0.vault_script(qb)
        }
    }
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/migration_dereliction.json")).unwrap();
    let lines = |k: &str| -> Vec<String> { serde_json::from_value(v[k].clone()).unwrap() };
    let updates = |v: &serde_json::Value| -> Vec<SignedLedgerUpdate> {
        let hexes: Vec<String> = serde_json::from_value(v.clone()).unwrap();
        let dec = |h: &String| SignedLedgerUpdate::tlv_decode(&hex::decode(h).unwrap()).unwrap();
        hexes.iter().map(dec).collect()
    };
    let mut blocks: HashMap<[u8; 32], u32> = HashMap::new();
    for l in lines("blocks") {
        let w: Vec<&str> = l.split(' ').collect();
        let hash = hex::decode(w[1]).unwrap().try_into().unwrap();
        blocks.insert(hash, w[2].parse().unwrap());
    }
    let outputs = lines("outputs");
    let outputs = outputs
        .iter()
        .map(|l| common::Output::parse(&l.split(' ').collect::<Vec<_>>()))
        .collect();
    let chain = common::Chain(&blocks, outputs);
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let proof: FraudProof = serde_json::from_value(c["proof"].clone()).unwrap();
        assert_eq!(hex::encode(proof.proof_hash()), c["proof_hash"], "{name}");
        let FraudEvidence::DisputeDereliction { original_proof, .. } = &proof.evidence else {
            panic!("{name}: not a dereliction")
        };
        let held = Held(
            common::Sources(vec![updates(&v["source"])]),
            HashMap::from([
                (proof.ledger_id.clone(), updates(&c["member_ledger"])),
                (original_proof.ledger_id.clone(), updates(&v["defrauded_updates"])),
            ]),
        );
        let authorizer = deposits_core::dep16::Dep16Authorizer::new();
        let got = verify_fraud_evidence(&proof, &held, &chain, &authorizer);
        assert_eq!(got.is_ok(), c["expect"] == "ok", "{name}: {got:?}");
    }
}
