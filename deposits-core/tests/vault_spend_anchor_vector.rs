//! DEP-06 proof 10 and §Spend challenge under DEP-23's one vault, against the vector cl-deposits
//! generates (tests/vectors/vault_spend_anchor.txt, its inspect/vectors/ file byte for byte;
//! inspect/rotation-test.lisp there). The vault is three members and two standbys, 3 of 5, and
//! the operator holds no key of it. A vault spend carries an anchor `H` or is theft on its face.
//! Anchored, it is answered only by a record whose `previous_hash` is `H`, naming the spend
//! among its rungs and cosigned by the vault's keys to its threshold; decoys beside the real
//! chain answer nothing. Proved: unanchored on the witness alone; anchored only by a challenge
//! that lapsed, which has no verdict where answers could not be read, and which stands, whatever
//! is published afterwards, once a final removal carries it (DEP-23 §5).

mod common;

use common::Held;
use deposits_core::fraud::{BlockOracle, ChainOutput};
use deposits_core::vault_spend::{
    rotation_answer, spent_vault, verify_unauthorized_vault_spend, Judging, SpentVault,
    NO_VERDICT,
};
use deposits_protocol::fraud::FraudProof;
use deposits_protocol::onevault::anchor_of;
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
    removals: Vec<(String, bool, String)>,
    governing: u64,
    prevout: String,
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
        removals: vec![],
        governing: 0,
        prevout: String::new(),
    };
    for line in include_str!("vectors/vault_spend_anchor.txt")
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let w: Vec<&str> = line.split(' ').collect();
        match w[0] {
            "governing" => v.governing = w[1].parse().unwrap(),
            "prevout" => v.prevout = w[1].to_string(),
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
            "removal" => v
                .removals
                .push((w[1].into(), w[2] == "readable", w[3].into())),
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

fn txid(tx: &bitcoin::Transaction) -> [u8; 32] {
    bitcoin::hashes::Hash::to_byte_array(tx.compute_txid())
}

/// The judge's answer, as the vector's gate looks for it: among every update it holds.
fn answered(v: &Vector) -> impl Fn(&[u8; 32], &[u8; 32], &SpentVault, u32) -> Result<bool, String> + '_ {
    |txid, anchor, vault, _| Ok(rotation_answer(&v.updates, anchor, txid, vault, &[]).is_some())
}

fn verdict(got: &Result<(), String>) -> &'static str {
    match got {
        Ok(()) => "1",
        Err(e) if e.starts_with(NO_VERDICT) => "u",
        Err(_) => "0",
    }
}

fn proof(v: &Vector, name: &str) -> FraudProof {
    let (_, _, _, json) = v.proofs.iter().find(|p| p.0 == name).unwrap();
    serde_json::from_str(json).unwrap()
}

#[test]
fn the_spent_vault_is_rebuilt_from_the_governing_quorum_begin() {
    let v = vector();
    let vault = spent_vault(&v.updates, v.governing).unwrap();
    assert_eq!(
        v.prevout,
        format!("50000:{}", hex::encode(vault.vault.script_pubkey().as_bytes())),
        "the prevout is the vault's"
    );
    // three members and two standbys, 3 of 5, and no key of the operator's
    assert_eq!((vault.keys().len(), vault.threshold()), (5, 3));
    assert!(!vault.keys().contains(&vault.operator.x_only_public_key().0));
    assert_eq!(vault.ruleset.as_deref(), Some("one-vault-v10"));
}

#[test]
fn answers_match_the_shared_vector() {
    let v = vector();
    assert_eq!((v.answers.len(), v.proofs.len()), (5, 9));
    let vault = spent_vault(&v.updates, v.governing).unwrap();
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
        // whatever order the judge gathered the updates in
        for updates in [&v.updates, &rev] {
            let got = a.and_then(|a| rotation_answer(updates, &a, &txid(tx), &vault, &[]));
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
    let v = vector();
    let hob = |b: &[u8; 32]| v.blocks.get(b).copied();
    for (name, want, hash, json) in &v.proofs {
        let p: FraudProof = serde_json::from_str(json).unwrap();
        assert_eq!(hex::encode(p.proof_hash()), *hash, "{name}: proof hash");
        let got =
            verify_unauthorized_vault_spend(&p, &v.updates, &Held(hob), &answered(&v), Judging::READ);
        assert_eq!(got.is_ok(), *want, "{name}: {:?}", got);
    }
}

/// DEP-06: a lapse is judged where answers are read. An answer found still rebuts; none found,
/// where the places answers go could not be read, is no verdict; a form needing no answer is
/// unaffected.
#[test]
fn proofs_judged_by_readability_match_the_shared_vector() {
    let v = vector();
    assert_eq!(v.judges.len(), 5);
    let hob = |b: &[u8; 32]| v.blocks.get(b).copied();
    for (name, readable, want) in &v.judges {
        let how = Judging {
            answers_readable: *readable,
            standing: false,
        };
        let got =
            verify_unauthorized_vault_spend(&proof(&v, name), &v.updates, &Held(hob), &answered(&v), how);
        assert_eq!(verdict(&got), want, "{name} (readable {readable}): {:?}", got);
    }
}

/// DEP-23 §5: carried by a final removal, a lapsed proof is not rebutted by an answer, found or
/// unread: its keys signed once the challenge's window had ended, and the removal stands whatever
/// is published afterwards. Everything else is judged as a received proof is.
#[test]
fn proofs_in_a_final_removal_match_the_shared_vector() {
    let v = vector();
    assert_eq!(v.removals.len(), 10);
    let hob = |b: &[u8; 32]| v.blocks.get(b).copied();
    for (name, readable, want) in &v.removals {
        let how = Judging {
            answers_readable: *readable,
            standing: true,
        };
        let got =
            verify_unauthorized_vault_spend(&proof(&v, name), &v.updates, &Held(hob), &answered(&v), how);
        assert_eq!(
            verdict(&got),
            want,
            "{name} in a final removal (readable {readable}): {:?}",
            got
        );
    }
    // and an answer nobody could look for does not hold up a removal that stands
    let cannot_tell = |_: &[u8; 32], _: &[u8; 32], _: &SpentVault, _: u32| Err("not held".to_string());
    let how = Judging {
        answers_readable: false,
        standing: true,
    };
    let p = proof(&v, "lapsed_but_answered");
    assert!(verify_unauthorized_vault_spend(&p, &v.updates, &Held(hob), &cannot_tell, how).is_ok());
    // while a received proof whose answer cannot be told has no verdict
    let got = verify_unauthorized_vault_spend(&p, &v.updates, &Held(hob), &cannot_tell, Judging::READ);
    assert_eq!(verdict(&got), "u", "{:?}", got);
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
    let v = vector();
    assert_eq!(v.chains.len(), 10);
    let hob = |b: &[u8; 32]| v.blocks.get(b).copied();
    for (name, reading, want) in &v.chains {
        let p = proof(&v, name);
        let got = match reading.as_str() {
            "held" => verify_unauthorized_vault_spend(&p, &v.updates, &Held(hob), &answered(&v), Judging::READ),
            r => verify_unauthorized_vault_spend(&p, &v.updates, &Says(&v.blocks, r), &answered(&v), Judging::READ),
        };
        assert_eq!(verdict(&got), want, "{name} (spend {reading}): {:?}", got);
    }
}

/// A verifier that reads no transactions convicts no one of a spend.
#[test]
fn a_judge_with_no_chain_view_reaches_no_verdict() {
    struct Blind;
    impl BlockOracle for Blind {
        fn confirms(&self, _: &[u8; 32]) -> Option<u32> {
            Some(1000)
        }
    }
    let v = vector();
    let err = verify_unauthorized_vault_spend(
        &proof(&v, "unanchored"),
        &v.updates,
        &Blind,
        &|_, _, _, _| Ok(false),
        Judging::READ,
    )
    .unwrap_err();
    assert!(deposits_core::fraud::is_no_verdict(&err), "{err}");
}

/// DEP-23 §10: an unauthorised spend convicts every key whose signature is in its witness, and
/// no key that left its slot empty: the three members signed, the two standbys did not.
#[test]
fn a_spend_convicts_every_key_that_signed_it() {
    let v = vector();
    let vault = spent_vault(&v.updates, v.governing).unwrap();
    let p = proof(&v, "unanchored");
    let convicted = p.accused_keys();
    assert_eq!(convicted.len(), 3);
    assert!(convicted.iter().all(|k| vault.keys().contains(k)));
    let standby = proof(&v, "standby_did_not_sign");
    let accused = hex::decode(&standby.accused).unwrap();
    let accused = bitcoin::secp256k1::PublicKey::from_slice(&accused).unwrap();
    assert!(vault.keys().contains(&accused.x_only_public_key().0));
    assert!(!convicted.contains(&accused.x_only_public_key().0));
}
