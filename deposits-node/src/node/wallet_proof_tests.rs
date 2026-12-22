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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_depositor_proves_with_its_wallet_that_it_was_never_credited() {
    if std::env::var(ALONE).is_err() {
        return assert!(alone("wallet_proof_tests::a_depositor_proves_with_its_wallet_that_it_was_never_credited", "").status().unwrap().success());
    }
    let mut w = World::new().await;
    w.net
        .chain
        .fund(w.m.script(), 1_000_000_000);
    let paid = w.pay(SATS);
    let base = w.proof(&kp(11), paid, SATS);
    let FraudEvidence::UncreditedOnchain {
        descriptor,
        confirmed_at_block_hash,
        funding_address,
        ..
    } = &base.evidence
    else {
        panic!()
    };
    let id = hex::encode(w.chain.id);
    let dir = tempfile::tempdir().unwrap();
    let mut record = json!({ "alias": "mine", "ledger_id": id, "descriptor": descriptor });
    let map = record.as_object_mut().unwrap();
    keep_offer(map, &offer(&base));
    // Another was asked for since: the payment is still the first one's.
    let mut later = offer(&base);
    later["funding_address"] = json!("bcrt1qlater");
    keep_offer(map, &later);
    let keep = |record: &Value| {
        std::fs::write(dir.path().join("deposits.json"), json!([record]).to_string()).unwrap()
    };
    keep(&record);
    let url = explorer(json!({
        "txid": paid.txid.to_string(),
        "vout": [{ "scriptpubkey_address": funding_address, "value": SATS }],
        "status": {
            "confirmed": true,
            "block_height": 100,
            "block_hash": bitcoin::BlockHash::from_byte_array(*confirmed_at_block_hash).to_string(),
        },
    }));
    let ask = |extra: &[&str]| {
        let mut args: Vec<String> = [
            "mine",
            &paid.txid.to_string(),
            "--relay",
            &w.net.relay,
            "--network",
            "regtest",
            "--seed",
            &"42".repeat(32),
            "--data-dir",
            dir.path().to_str().unwrap(),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        args.extend(extra.iter().map(|s| s.to_string()));
        args
    };
    w.m.start().await;

    // Every update of the operator's but the last: none is dated when the credit is overdue.
    let (last, before) = w.chain.updates.split_last().unwrap();
    publish_old(&w.net, before).await;
    let early = ask(&["--explorer", &url]);
    let e = prove_payment(&early).await.unwrap_err().to_string();
    assert!(e.contains("too early") && e.contains("until block 172"), "{e}");
    publish_old(&w.net, std::slice::from_ref(last)).await;
    w.net.mine(80, &[&w.m]);

    // An offer nobody signed proves nothing, and is not sent.
    let mut unsigned = record.clone();
    unsigned["offers"][0]["operator_signature"] = Value::Null;
    keep(&unsigned);
    let e = prove_payment(&early).await.unwrap_err().to_string();
    assert!(e.contains("did not sign this offer"), "{e}");
    assert!(w.m.node.nostr.try_recv_fraud_proof().is_none());
    keep(&record);

    prove_payment(&early).await.unwrap();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let sent = loop {
        if let Some(fp) = w.m.node.nostr.try_recv_fraud_proof() {
            break fp;
        }
        assert!(std::time::Instant::now() < end, "the proof never arrived");
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    };
    let proof = sent.broadcast.proof.clone();
    w.m.node.handle_fraud_proof(sent).await;
    assert!(w.disputing(), "the member disputes the ledger on it");
    for _ in 0..4 {
        w.m.node.auto_rearm_disputes().await;
        w.net.mine(1, &[&w.m]);
    }

    // The offer alone, as the web wallet shows it, from a wallet that holds no such deposit.
    let mut shown = offer(&base);
    shown["ledger_id"] = json!(id);
    shown["descriptor"] = json!(descriptor);
    let shown_at = dir.path().join("offer.json");
    std::fs::write(&shown_at, shown.to_string()).unwrap();
    let mut args = ask(&["--explorer", &url, "--offer", shown_at.to_str().unwrap()]);
    args.remove(0);
    prove_payment(&args).await.unwrap();

    // The web wallet's saved state, made a data directory by web-wallet-to-cli.py. Its last code
    // (1925453^, storeEvidence) kept an offer without its descriptor and without the operator's
    // signature, and an offer the operator did not sign proves nothing: the converter says so, and
    // prove-payment finds nothing to prove with.
    let kept = json!({
        "type": "offer", "deposit_alias": "mine", "created": 1797000000, "offer_id": shown["offer_id"],
        "funding_address": funding_address, "operator_id": shown["operator_id"],
        "deadline_block": shown["deadline_block"], "cosigner_pubkey": shown["cosigner_pubkey"],
        "cosigner_ledger_hash": shown["cosigner_ledger_hash"], "cosign_signature": shown["cosign_signature"],
        "cosign_verified": true, "ledger_id": id,
    });
    let web = json!({
        "seed": "42".repeat(32), "network": "regtest",
        "deposits": [{ "alias": "mine", "ledger_id": id, "descriptor": descriptor }],
        "evidence": [kept],
    });
    let saved = dir.path().join("web-state.json");
    std::fs::write(&saved, web.to_string()).unwrap();
    let converted = dir.path().join("from-the-web");
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../deposits-web/wallet/web-wallet-to-cli.py");
    let out = std::process::Command::new("python3").args([script, saved.to_str().unwrap(), converted.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("1 offers the web wallet kept carry no signature of their operator"));
    let from_web: Vec<String> = [
        "mine", &paid.txid.to_string(), "--explorer", &url, "--relay", &w.net.relay,
        "--network", "regtest", "--data-dir", converted.to_str().unwrap(),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let why = prove_payment(&from_web).await.unwrap_err().to_string();
    assert!(why.contains("holds no offer for that deposit"), "{why}");

    // What its arm is signed over names the payment: owed by the confiscation, or by the winner.
    let key = {
        let ledgers = w.m.node.handler.ledgers.lock().unwrap();
        ledgers.keys().find(|k| k.starts_with(&id) && **k != id).cloned().unwrap()
    };
    let fork = w.m.ledger(&key).history;
    let ops: Vec<_> = fork
        .iter()
        .filter(|u| u.operator_id == w.m.pk())
        .map(|u| LedgerOperation::tlv_decode(&u.message).unwrap())
        .collect();
    let recorded = ops.iter().position(|o| {
        matches!(o, LedgerOperation::ObligationRecord { uncredited_proof: Some(p), .. }
            if serde_json::from_slice::<FraudProof>(p).unwrap().proof_hash() == proof.proof_hash())
    });
    let armed = ops
        .iter()
        .position(|o| matches!(o, LedgerOperation::DisputeArmed { .. }));
    assert!(recorded.is_some() && recorded < armed, "{recorded:?} {armed:?}");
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
