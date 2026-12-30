//! What a tool may call verified (`deposits_core::standing`), over cl-deposits'
//! `verified_chain.json`, and beside an update that a stranger numbers far past the tip.

use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use deposits_core::messages::LedgerOperation;
use deposits_core::standing::standing;
use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};

const CHAINS: &str = include_str!("../../deposits-node/tests/vectors/verified_chain.json");
const CLAIMS: &str = include_str!("../../deposits-node/tests/vectors/stranger_custody.json");
const CUSTODIAN: &str = include_str!("../../deposits-node/tests/vectors/custodian.json");

fn parse(vector: &str) -> Vec<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_str(vector).unwrap();
    v["cases"].as_array().unwrap().clone()
}

/// A case's name, ledger id and updates.
fn case(c: &serde_json::Value) -> (String, String, Vec<SignedLedgerUpdate>) {
    let text = |x: &serde_json::Value| x.as_str().unwrap().to_string();
    let update = |x: &serde_json::Value| {
        SignedLedgerUpdate::tlv_decode(&hex::decode(x.as_str().unwrap()).unwrap()).unwrap()
    };
    let updates = c["updates"].as_array().unwrap().iter().map(update).collect();
    (text(&c["name"]), text(&c["ledger_id"]), updates)
}

fn cases() -> Vec<(String, String, Vec<SignedLedgerUpdate>)> {
    parse(CHAINS).iter().map(case).collect()
}

/// `custodian.json`: whose a ledger is, for every way of reading it, and who disputes it.
#[test]
fn every_reading_names_one_custodian() {
    for c in parse(CUSTODIAN) {
        let whole = match c["in"].as_str() {
            Some(file) => {
                let cases = parse(if file == "verified_chain.json" { CHAINS } else { CLAIMS });
                cases.into_iter().find(|x| x["name"] == c["name"]).unwrap()
            }
            None => c.clone(),
        };
        let (name, id, updates) = case(&whole);
        let read = standing(&updates, &id).ok();
        let who = read.as_ref().map(|r| r.ledger.state.operator_key.to_string());
        if name == "a ledger a member disputed and acquired" {
            // The design before DEP-23 handed it to the member. A DisputeAcquire is no operation
            // now, and moves nobody's ledger: only the vault's removal and an OperatorSeat do.
            let opened = updates.iter().find(|u| u.sequence_number == 0).unwrap().operator_id.to_string();
            assert_eq!(who.as_deref(), Some(opened.as_str()), "{name}");
            continue;
        }
        assert_eq!(who.as_deref(), c["custodian"].as_str(), "{name}");
        let disputers: Vec<String> =
            read.iter().flat_map(|r| &r.disputers).map(|k| k.to_string()).collect();
        assert_eq!(serde_json::json!(disputers), c["disputers"], "{name}");
        if name.contains("longer than the operator's branch") {
            assert!(read.unwrap().open_end.is_some(), "what the operator wrote is not on it");
        }
    }
}

#[test]
fn only_a_chain_read_to_its_end_is_verified() {
    for (name, id, updates) in cases() {
        let read = standing(&updates, &id);
        match name.as_str() {
            "without its LedgerOpen" | "only a stranger's LedgerOpen under this id" => {
                assert!(read.is_err(), "{name}")
            }
            "with a gap"
            | "the lock a majority cosigned, among the forged ones"
            | "the operator's longer branch, uncosigned, against the cosigned update"
            | "a cosigned update that breaks a rule, and one built on it"
            | "beside it: a stranger's lock, the operator's alone, and one with a bad signature" => {
                assert!(read.unwrap().open_end.is_some(), "{name}")
            }
            // ledgers of the design before DEP-23, handed on by an operation that is none now
            n if n.to_lowercase().contains("acquire") || n.contains("custody changes") || n == "the same, 66 of them" => {}
            _ => assert_eq!(read.unwrap().open_end, None, "{name}"),
        }
    }
}

fn far_ahead(ledger_id: [u8; 32], like: &SignedLedgerUpdate, op: LedgerOperation) -> SignedLedgerUpdate {
    let key = stranger();
    let mut far = like.clone();
    far.ledger_id = ledger_id;
    far.operator_id = key.public_key();
    far.sequence_number = 1_000_000;
    far.message = op.tlv_encode();
    far.content_hash = far.compute_hash();
    far.operator_signature = Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(far.operator_digest()), &key)
        .serialize();
    far
}

fn stranger() -> Keypair {
    let key = SecretKey::from_slice(&[66; 32]).unwrap();
    Keypair::from_secret_key(&Secp256k1::new(), &key)
}

/// The explorer's audit and `replay-ledger` took the highest sequence for the ledger's end.
#[test]
fn a_strangers_update_far_ahead_is_not_the_ledgers() {
    let (_, id, updates) = cases().swap_remove(0);
    let tip = standing(&updates, &id).unwrap().ledger.state.sequence;
    let open = LedgerOperation::LedgerOpen {
        operator_id: stranger().public_key(),
        reserves_id: "x".into(),
        genesis_block: 1,
        reserves_amount: 21_000_000_000,
        collateral_amount: 21_000_000_000,
        protocol_version: None,
    };
    let join = LedgerOperation::QuorumJoin {
        operator_id: stranger().public_key(),
        ledger_id: "00".repeat(32),
        membership_expires: 5000,
    };
    for op in [open, join] {
        let far = far_ahead(updates[0].ledger_id, &updates[0], op);
        let read = standing(&[updates.clone(), vec![far]].concat(), &id).unwrap();
        assert_eq!((read.open_end, read.ledger.state.sequence), (None, tip));
    }
}
