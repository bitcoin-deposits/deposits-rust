//! `deposits-audit/tests/fixtures/invoice_chain.json`: a ledger's chain up to when an invoice was made,
//! and what may come after it, for whoever says "paid" of one (`deposits_audit::follow`, the explorer).

use super::acquisition_tests::{kp, seat_vault, with_vault};
use super::bridge_tests::{funded, START};
use super::test_net::{Chain, TestNet};
use bitcoin::secp256k1::Keypair;
use deposits_core::messages::{BalanceCommitment, LedgerOperation};
use deposits_core::types::DepositId;
use deposits_core::{SignedLedgerUpdate, TlvEncode};
use serde_json::{json, Value};

const PRICE: u64 = 50_000;

fn credit(deposit_id: DepositId, hash: u8, amount: u64, before: u64) -> LedgerOperation {
    LedgerOperation::InvoiceCredit {
        payment_hash: [hash; 32],
        deposit_id,
        amount,
        invoice_id: hex::encode([hash; 32]),
        sequence_number: 1,
        wallet_authorization: None,
        commitment: Some(BalanceCommitment { balance_after: before + amount, locked_after: 0 }),
    }
}

fn blobs(updates: &[SignedLedgerUpdate]) -> Value {
    use base64::{engine::general_purpose::STANDARD, Engine};
    updates.iter().map(|u| STANDARD.encode(u.tlv_encode())).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_invoice_chain_fixture() {
    let net = TestNet::new(100).await;
    let (op, a, b, c) = (kp(1), kp(11), kp(12), kp(13));
    let all = [&a, &b, &c];
    let seats = all.map(|k| (*k, hex::encode(Chain::open(k, "bcrt1qown", 0, 0).id)));
    let mut chain = with_vault(&net, &op, "bcrt1qshop", &seats, 5000, 20_000_000_000, 30_000_000_000);
    let shop = funded(&mut chain, &op, &kp(40), &all);
    let other = funded(&mut chain, &op, &kp(41), &all);
    let had = START;
    // an earlier invoice of the same amount, long paid
    chain.push(&op, credit(shop, 6, PRICE, had), 31, &all);
    let (base, had) = (chain.updates.len(), had + PRICE);
    let pays = || credit(shop, 7, PRICE, had);
    let join = || LedgerOperation::QuorumJoin {
        operator_id: op.public_key(),
        ledger_id: "x".into(),
        membership_expires: 5000,
    };
    let after = |ops: &[(&Keypair, LedgerOperation, &[&Keypair])]| {
        let mut c = chain.clone();
        ops.iter().for_each(|(by, op, cosigners)| c.push(by, op.clone(), 32, cosigners));
        c.updates.split_off(base)
    };
    let enter = |last_valid_sequence| LedgerOperation::DisputeEnter {
        last_valid_sequence,
        reason: "quorum_expired".into(),
        anchor_block_hash: None,
        anchor_block_height: None,
        fraud_proof_hash: None,
        fraud_proof: None,
    };
    let tip = chain.updates[base - 1].sequence_number;
    let paid = after(&[(&op, pays(), &all)]);
    let more = after(&[(&op, credit(shop, 7, PRICE + 1, had), &all)]);
    let batch = LedgerOperation::Batch(vec![credit(other, 8, 1000, had - PRICE), pays()]);
    let cases = [
        ("paid", paid.clone()),
        ("paid: more than asked", more.clone()),
        ("paid: a later update, the credit in a batch", after(&[(&op, join(), &all), (&op, batch, &all)])),
        ("unpaid: nothing new", vec![]),
        ("unpaid: cosigned by nobody", after(&[(&op, pays(), &[])])),
        ("unpaid: cosigned by one of three", after(&[(&op, pays(), &[&a])])),
        ("unpaid: signed and cosigned by strangers", after(&[(&kp(50), pays(), &[&kp(51), &kp(52), &kp(53)])])),
        ("unpaid: to another deposit", after(&[(&op, credit(other, 7, PRICE, had - PRICE), &all)])),
        ("unpaid: another payment", after(&[(&op, credit(shop, 8, PRICE, had), &all)])),
        ("unpaid: too little", after(&[(&op, credit(shop, 7, PRICE - 1, had), &all)])),
        ("unpaid: an update before it missing", after(&[(&op, join(), &all), (&op, pays(), &all)]).split_off(1)),
        ("refused: its operator signed another there", [paid.clone(), more].concat()),
        ("refused: a member disputes it", [paid, after(&[(&a, enter(tip), &[])])].concat()),
    ];
    // a ledger that has no quorum, where its operator's is the only signature
    let mut alone = Chain::open(&op, "bcrt1qalone", 20_000_000_000, 30_000_000_000);
    let theirs = funded(&mut alone, &op, &kp(40), &[]);
    assert_eq!(theirs, shop);
    let begun = alone.updates.len();
    let pays = |cosigners: &[&Keypair]| {
        let mut c = alone.clone();
        c.push(&op, credit(shop, 7, PRICE, START), 32, cosigners);
        c
    };
    let mut seated = pays(&[]);
    seat_vault(&net, &mut seated, &op, &seats, 5000, (20_000_000_000, 30_000_000_000));
    let word = [
        ("word: no quorum", pays(&[])),
        ("word: strangers' cosignatures", pays(&[&kp(51), &kp(52), &kp(53)])),
        ("word: a quorum only after the credit", seated),
    ]
    .map(|(name, c)| (name, c.updates[begun..].to_vec()));
    let named = |cases: &[(&str, Vec<SignedLedgerUpdate>)]| -> Vec<Value> {
        cases.iter().map(|(name, updates)| json!({ "name": name, "updates": blobs(updates) })).collect()
    };
    let got = json!({
        "description": "Written by deposits-node's the_invoice_chain_fixture (WRITE_FIXTURE=1). chain: a ledger up to when the invoice was made; each case: what was published after it. alone: the same of a ledger without a quorum, where only its operator's word stands behind a credit.",
        "ledger_id": hex::encode(chain.id),
        "deposit_id": hex::encode(shop),
        "payment_hash": hex::encode([7; 32]),
        "older_payment_hash": hex::encode([6; 32]),
        "amount_msats": PRICE,
        "tip": tip,
        "chain": blobs(&chain.updates),
        "cases": named(&cases),
        "alone": {
            "ledger_id": hex::encode(alone.id),
            "tip": alone.updates[begun - 1].sequence_number,
            "chain": blobs(&alone.updates),
            "cases": named(&word),
        },
    });
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../deposits-audit/tests/fixtures/invoice_chain.json");
    if std::env::var_os("WRITE_FIXTURE").is_some() {
        std::fs::write(path, serde_json::to_string_pretty(&got).unwrap() + "\n").unwrap();
    }
    let held: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert!(held == got, "the fixture is out of date");
}
