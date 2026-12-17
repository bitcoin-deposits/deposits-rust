//! `wallet_proof.json`, shared with cl-deposits: the proof a depositor's wallet makes of an offer and
//! its payment (DEP-06 type 1), and when it makes none.

use deposits_core::{SignedLedgerUpdate, TlvDecode};
use deposits_wallet::wallet_cli::proof::{payment_proof, Payment};
use serde_json::Value;

#[test]
fn the_same_offer_and_payment_make_the_same_proof() {
    let v: Value = serde_json::from_str(include_str!(
        "../../deposits-core/tests/vectors/wallet_proof.json"
    ))
    .unwrap();
    let history: Vec<_> = v["updates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| SignedLedgerUpdate::tlv_decode(&hex::decode(u.as_str().unwrap()).unwrap()).unwrap())
        .collect();
    let (p, offer) = (&v["payment"], &v["offer"]);
    let text = |k: &str| p[k].as_str().unwrap().to_string();
    let paid = Payment {
        txid: text("txid"),
        vout: 0,
        sats: p["sats"].as_u64().unwrap(),
        address: text("address"),
        block_hash: text("block_hash"),
        height: p["height"].as_u64().unwrap() as u32,
    };
    let made = |history: &[SignedLedgerUpdate], offer: &Value, paid: &Payment| {
        payment_proof(
            v["ledger_id"].as_str().unwrap(),
            history,
            v["descriptor"].as_str().unwrap(),
            offer,
            paid,
        )
        .map(|p| serde_json::to_value(p).unwrap())
    };
    let without = |k: &str| {
        let mut o = offer.clone();
        o.as_object_mut().unwrap().remove(k);
        o
    };
    assert_eq!(made(&history, offer, &paid).unwrap(), v["proof"]);
    for (why, got) in [
        ("too early", made(&history[..history.len() - 1], offer, &paid)),
        ("did not sign", made(&history, &without("operator_signature"), &paid)),
        ("no member", made(&history, &without("cosign_signature"), &paid)),
        ("minimum", made(&history, offer, &Payment { sats: 0, ..paid.clone() })),
    ] {
        let e = got.unwrap_err();
        assert!(e.contains(why), "{why}: {e}");
    }
}
