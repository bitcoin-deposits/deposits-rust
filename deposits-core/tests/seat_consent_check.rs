//! The shared vector seat_consent_check.json (written by cl inspect/gen-seat-consent-check.lisp): what a winner
//! takes as a consent and what a member asked to cosign a winner's first QuorumBegin refuses (node behaviour,
//! DEP-06 §Phase 4 "Whom it seats"; lands with decision 62).
use bitcoin::secp256k1::PublicKey;
use deposits_core::seat_consent::{acquisition_seat_refusal, seat_consented};
use serde_json::Value;

const VECTOR: &str = include_str!("vectors/seat_consent_check.json");

fn key(v: &Value) -> PublicKey {
    PublicKey::from_slice(&hex::decode(v.as_str().unwrap()).unwrap()).unwrap()
}

fn consented(stage: &Value, operator: &PublicKey, ledger: &str, require: bool) -> bool {
    let sig64 = |v: &Value| -> Option<[u8; 64]> { v.as_str().map(|h| hex::decode(h).unwrap().try_into().unwrap()) };
    let blob = stage["member_response"].as_str().map(|h| hex::decode(h).unwrap());
    seat_consented(
        operator,
        ledger,
        &key(&stage["member"]),
        &sig64(&stage["consent"]).unwrap(),
        blob.as_deref(),
        sig64(&stage["member_signature"]).as_ref(),
        require,
    )
}

#[test]
fn seat_consent_check_consents_as_cl() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let cases = v["consents"].as_array().unwrap();
    assert_eq!(cases.len(), 11);
    for c in cases {
        let (op, l) = (key(&c["operator"]), c["ledger_id"].as_str().unwrap());
        assert_eq!(consented(&c["stage"], &op, l, false), c["consented"].as_bool().unwrap(), "{}", c["name"]);
        assert_eq!(
            consented(&c["stage"], &op, l, true),
            c["consented_with_member_response"].as_bool().unwrap(),
            "{} (member-response required)",
            c["name"]
        );
    }
}

#[test]
fn seat_consent_check_refusals_as_cl() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let cases = v["refusals"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for c in cases {
        let (op, l) = (key(&c["operator"]), c["ledger_id"].as_str().unwrap());
        let former: Vec<_> = c["quorum_at_fork"].as_array().unwrap().iter().map(key).collect();
        let seated: Vec<_> = c["seated"].as_array().unwrap().iter().map(key).collect();
        let stages = c["stages"].as_array().unwrap();
        let why = acquisition_seat_refusal(&op, &former, &seated, |m| {
            stages
                .iter()
                .find(|s| key(&s["member"]) == *m)
                .is_some_and(|s| consented(s, &op, l, true))
        });
        assert_eq!(why.is_some(), c["refused"].as_bool().unwrap(), "{}", c["name"]);
        if let Some(seat) = c["refused_seat"].as_str() {
            let w = why.unwrap();
            assert!(w.contains(&seat[..16]), "{}: {w}", c["name"]);
        }
    }
}
