//! [`deposits_core::offer_term`]: when no funding offer is given, cosigned or taken for its quorum (DEP-10
//! §Offers). Vector `offer_term.json`, shared with cl-deposits.

use deposits_core::offer_term::offer_term_refusal;

#[test]
fn when_an_offer_is_refused_for_its_quorum() {
    let path = format!(
        "{}/tests/vectors/offer_term.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    for c in cases {
        let got = offer_term_refusal(
            c["quorum_state"] == "pre-quorum",
            c["members"].as_u64().unwrap() as usize,
            c["quorum_expiry"].as_u64().map(|e| e as u32),
            c["height"].as_u64().unwrap() as u32,
            c["in_dispute"].as_bool().unwrap(),
        );
        assert_eq!(
            got.map(|r| r.name()),
            c["refusal"].as_str(),
            "{}",
            c["name"]
        );
    }
}
