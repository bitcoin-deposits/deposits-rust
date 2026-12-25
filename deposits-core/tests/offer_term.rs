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
    let mut read = 0;
    for c in cases {
        // a dispute and a custodian without a quorum are the two-vault rules'
        if c["in_dispute"] == true || c["refusal"] == "no_quorum" {
            continue;
        }
        read += 1;
        let got = offer_term_refusal(
            c["quorum_state"] == "pre-quorum",
            c["quorum_expiry"].as_u64().map(|e| e as u32),
            c["height"].as_u64().unwrap() as u32,
            false,
        );
        assert_eq!(
            got.map(|r| r.name()),
            c["refusal"].as_str(),
            "{}",
            c["name"]
        );
    }
    assert_eq!(read, 6);
    // DEP-23 §7, §8.4: a vacant ledger, and one whose seated winner has not rotated, takes no credit
    use deposits_core::offer_term::OfferTermRefusal::{TermOver, Vacant};
    assert_eq!(offer_term_refusal(false, Some(2000), 1500, true), Some(Vacant));
    assert_eq!(offer_term_refusal(false, Some(2000), 2400, true), Some(Vacant));
    assert_eq!(offer_term_refusal(false, Some(2000), 2400, false), Some(TermOver));
    assert_eq!(offer_term_refusal(true, None, 1500, true), None);
}
