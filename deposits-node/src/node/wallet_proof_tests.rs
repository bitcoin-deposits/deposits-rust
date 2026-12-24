//! A depositor whose payment is never credited proves it with its own wallet: the command itself,
//! over a relay, to a member that judges it on its own chain, disputes the ledger on it, and owes it
//! when the vault is confiscated (DEP-06, proof type 1). No wallet could: the web wallet's broadcast
//! was no proof, and the others had none.

use super::offer_evidence_tests::World;
use super::test_net::{alone, ALONE};
use super::verified_inbound_tests::{kp, publish_old};
use bitcoin::hashes::Hash;
use deposits_core::fraud::{FraudEvidence, FraudProof};
use deposits_core::messages::LedgerOperation;
use deposits_core::TlvDecode;
use deposits_wallet::wallet_cli::proof::{keep_offer, offers, payments_in, prove_payment};
use serde_json::{json, Value};

const SATS: u64 = 9000;

/// The offer behind `proof`, as its operator answered `make_offer` with it.
fn offer(proof: &FraudProof) -> Value {
    let e = serde_json::to_value(&proof.evidence).unwrap()["UncreditedOnchain"].clone();
    let mut o = json!({ "operator_id": proof.accused });
    for k in [
        "offer_id",
        "deposit_id",
        "funding_address",
        "deadline_block",
        "min_sats",
        "max_sats",
        "operator_signature",
        "cosigner_pubkey",
        "cosigner_ledger_hash",
        "cosign_signature",
    ] {
        o[k] = e[k].clone();
    }
    o
}

/// An explorer that answers every request with `tx`.
fn explorer(tx: Value) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/api", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let mut s = s.unwrap();
            let _ = s.read(&mut [0; 4096]);
            let body = tx.to_string();
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    url
}

#[test]
fn a_wallet_keeps_every_offer_and_reads_an_explorers_answer() {
    let mut record = json!({ "offer": { "offer_id": "a" } });
    keep_offer(record.as_object_mut().unwrap(), &json!({ "offer_id": "b" }));
    keep_offer(record.as_object_mut().unwrap(), &json!({ "offer_id": "b" }));
    let ids: Vec<_> = offers(&record).iter().map(|o| o["offer_id"].clone()).collect();
    assert_eq!(ids, ["a", "b"]);

    let mut tx = json!({ "txid": "aa", "status": { "confirmed": false }, "vout": [
        { "scriptpubkey_address": "x", "value": 1 }, { "scriptpubkey": "6a" },
        { "scriptpubkey_address": "y", "value": 7 }] });
    assert!(payments_in(&tx, &["y".into()]).unwrap_err().contains("not confirmed"));
    tx["status"] = json!({ "confirmed": true, "block_height": 5, "block_hash": "bb" });
    let found = payments_in(&tx, &["y".into()]).unwrap();
    assert_eq!((found.len(), found[0].vout, found[0].sats), (1, 2, 7));
}
