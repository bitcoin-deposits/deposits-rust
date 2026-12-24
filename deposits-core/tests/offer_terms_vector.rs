//! DEP-10 §Offers: the terms of a `make_offer`, in range or refused, never cut (shared vector
//! `deposits-protocol/tests/vectors/offer_terms.json`; cl-deposits `cf:offer-terms-refusal` passes
//! the same file).

#[test]
fn offer_terms_vector() {
    let text = include_str!("../../deposits-protocol/tests/vectors/offer_terms.json");
    let v: serde_json::Value = serde_json::from_str(text).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 25);
    let mut wrong = Vec::new();
    for c in cases {
        let why = deposits_core::operation_validation::offer_terms_refusal(c);
        if why.is_none() != c["accepted"].as_bool().unwrap() {
            wrong.push(format!("{}: {:?}", c["name"].as_str().unwrap(), why));
        }
        // the refusal word for word, as cl-deposits gives it
        if why.as_deref() != c["why"].as_str() {
            wrong.push(format!("{}: {:?}, not {:?}", c["name"].as_str().unwrap(), why, c["why"]));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
