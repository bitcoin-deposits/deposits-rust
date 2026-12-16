//! DEP-06 proof 10 and §Spend challenge, against the vector cl-deposits generates
//! (tests/vectors/vault_spend_anchor.txt; inspect/rotation-test.lisp there). A vault spend
//! carries an anchor `H` or is theft on its face. Anchored, it is answered only by a
//! `QuorumBegin` whose `previous_hash` is `H`, signed by the operator, naming the spend among
//! its rungs and cosigned to the spend's tier threshold; decoys beside the real chain answer
//! nothing. Proved: unanchored on the witness alone; anchored only by a challenge that lapsed.

mod common;

use common::Held;
use deposits_core::fraud::{BlockOracle, ChainOutput};
use deposits_core::tapscript_reserves::anchor_of;
use deposits_core::vault_spend::{
    rotation_answer, verify_unauthorized_vault_spend, verify_unauthorized_vault_spend_read,
    NO_VERDICT,
};
use deposits_protocol::fraud::FraudProof;
use deposits_protocol::tlv::TlvDecode;
use deposits_protocol::types::SignedLedgerUpdate;
use std::collections::HashMap;

struct Vector {
    updates: Vec<SignedLedgerUpdate>,
    blocks: HashMap<[u8; 32], u32>,
    spends: HashMap<String, bitcoin::Transaction>,
    answers: Vec<(String, String, String)>,
    proofs: Vec<(String, bool, String, String)>,
    judges: Vec<(String, bool, String)>,
    chains: Vec<(String, String, String)>,
    governing: u64,
}

fn vector() -> Vector {
    let mut v = Vector {
        updates: vec![],
        blocks: HashMap::new(),
        spends: HashMap::new(),
        answers: vec![],
        proofs: vec![],
        judges: vec![],
        chains: vec![],
        governing: 0,
    };
    for line in include_str!("vectors/vault_spend_anchor.txt")
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let w: Vec<&str> = line.split(' ').collect();
        match w[0] {
            "governing" => v.governing = w[1].parse().unwrap(),
            "prevout" => {}
            "update" => v
                .updates
                .push(SignedLedgerUpdate::tlv_decode(&hex::decode(w[1]).unwrap()).unwrap()),
            "block" => {
                v.blocks.insert(
                    hex::decode(w[1]).unwrap().try_into().unwrap(),
                    w[2].parse().unwrap(),
                );
            }
            "spend" => {
                v.spends.insert(
                    w[1].to_string(),
                    bitcoin::consensus::deserialize(&hex::decode(w[2]).unwrap()).unwrap(),
                );
            }
            "answer" => v.answers.push((w[1].into(), w[2].into(), w[3].into())),
            "judge" => v
                .judges
                .push((w[1].into(), w[2] == "readable", w[3].into())),
            "chain" => v.chains.push((w[1].into(), w[2].into(), w[3].into())),
            "proof" => {
                let json = line.splitn(5, ' ').nth(4).unwrap().to_string();
                v.proofs.push((w[1].into(), w[2] == "1", w[3].into(), json));
            }
            k => panic!("unknown key {k}"),
        }
    }
    v
}

fn chain_hash(u: &SignedLedgerUpdate) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(u.compute_hash());
    h.update(u.operator_signature);
    hex::encode(h.finalize())
}

#[test]
fn answers_match_the_shared_vector() {
    // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
    deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
    let v = vector();
    assert_eq!((v.answers.len(), v.proofs.len()), (5, 10));
    let mut rev = v.updates.clone();
    rev.reverse();
    for (name, anchor, want) in &v.answers {
        let tx = &v.spends[name];
        let a = anchor_of(tx);
        assert_eq!(
            a.map(hex::encode).unwrap_or("none".into()),
            *anchor,
            "{name}: anchor"
        );
        for updates in [&v.updates, &rev] {
            let got = a.and_then(|a| {
                rotation_answer(
                    updates,
                    &v.updates,
                    v.governing,
                    &a,
                    &bitcoin::hashes::Hash::to_byte_array(tx.compute_txid()),
                    0,
                )
            });
            assert_eq!(
                got.map(chain_hash).unwrap_or("none".into()),
                *want,
                "{name}: answered by"
            );
        }
    }
}

#[test]
fn proofs_match_the_shared_vector() {
    // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
    deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
    let v = vector();
    let hob = |b: &[u8; 32]| v.blocks.get(b).copied();
    let answered = |txid: &[u8; 32], anchor: &[u8; 32], tier: usize| {
        rotation_answer(&v.updates, &v.updates, v.governing, anchor, txid, tier).is_some()
    };
    for (name, verdict, hash, json) in &v.proofs {
        let p: FraudProof = serde_json::from_str(json).unwrap();
        assert_eq!(hex::encode(p.proof_hash()), *hash, "{name}: proof hash");
        let got = verify_unauthorized_vault_spend(&p, &v.updates, &Held(hob), &answered);
        assert_eq!(got.is_ok(), *verdict, "{name}: {:?}", got);
    }
}

/// DEP-06: a lapse is judged where answers are read. An answer found still rebuts; none found,
/// where the places answers go could not be read, is no verdict; a form needing no answer is
/// unaffected.
#[test]
fn proofs_judged_by_readability_match_the_shared_vector() {
    // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
    deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
    let v = vector();
    assert_eq!(v.judges.len(), 5);
    let hob = |b: &[u8; 32]| v.blocks.get(b).copied();
    let answered = |txid: &[u8; 32], anchor: &[u8; 32], tier: usize| {
        rotation_answer(&v.updates, &v.updates, v.governing, anchor, txid, tier).is_some()
    };
    for (name, readable, want) in &v.judges {
        let (_, _, _, json) = v.proofs.iter().find(|p| &p.0 == name).unwrap();
        let p: FraudProof = serde_json::from_str(json).unwrap();
        let got =
            verify_unauthorized_vault_spend_read(&p, &v.updates, &Held(hob), &answered, *readable);
        let verdict = match &got {
            Ok(()) => "1",
            Err(e) if e.starts_with(NO_VERDICT) => "u",
            Err(_) => "0",
        };
        assert_eq!(verdict, want, "{name} (readable {readable}): {:?}", got);
    }
}

/// What the judge's chain says of every spend it is asked for.
struct Says<'a>(&'a HashMap<[u8; 32], u32>, &'a str);

impl BlockOracle for Says<'_> {
    fn confirms(&self, b: &[u8; 32]) -> Option<u32> {
        self.0.get(b).copied()
    }
    fn output_in_block(&self, _: &[u8; 32], _: u32, _: &[u8; 32]) -> ChainOutput {
        match self.1 {
            "absent" => ChainOutput::Absent,
            _ => ChainOutput::Unread("down".into()),
        }
    }
}

/// DEP-06: the spend is read from the judge's own chain, in the block the proof names. Held there,
/// it is judged; absent from it, the proof is rejected; a chain that did not answer is no verdict.
/// What the accused did not sign needs no chain to refuse.
#[test]
fn proofs_judged_by_what_the_chain_holds_match_the_shared_vector() {
    // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
    deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
    let v = vector();
    assert_eq!(v.chains.len(), 10);
    let hob = |b: &[u8; 32]| v.blocks.get(b).copied();
    let answered = |txid: &[u8; 32], anchor: &[u8; 32], tier: usize| {
        rotation_answer(&v.updates, &v.updates, v.governing, anchor, txid, tier).is_some()
    };
    for (name, reading, want) in &v.chains {
        let (_, _, _, json) = v.proofs.iter().find(|p| &p.0 == name).unwrap();
        let p: FraudProof = serde_json::from_str(json).unwrap();
        let got = match reading.as_str() {
            "held" => verify_unauthorized_vault_spend(&p, &v.updates, &Held(hob), &answered),
            r => verify_unauthorized_vault_spend(&p, &v.updates, &Says(&v.blocks, r), &answered),
        };
        let verdict = match &got {
            Ok(()) => "1",
            Err(e) if e.starts_with(NO_VERDICT) => "u",
            Err(_) => "0",
        };
        assert_eq!(verdict, want, "{name} (spend {reading}): {:?}", got);
    }
}

/// A verifier that reads no transactions convicts no one of a spend.
#[test]
fn a_judge_with_no_chain_view_reaches_no_verdict() {
    // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
    deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
    struct Blind;
    impl BlockOracle for Blind {
        fn confirms(&self, _: &[u8; 32]) -> Option<u32> {
            Some(1000)
        }
    }
    let v = vector();
    let (_, _, _, json) = v.proofs.iter().find(|p| p.0 == "unanchored").unwrap();
    let p: FraudProof = serde_json::from_str(json).unwrap();
    let err =
        verify_unauthorized_vault_spend(&p, &v.updates, &Blind, &|_, _, _| false).unwrap_err();
    assert!(deposits_core::fraud::is_no_verdict(&err), "{err}");
}
