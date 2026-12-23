//! DEP-08 §Receive authorization, pinned by the shared vector
//! `deposits-protocol/tests/vectors/receive_witness.json` (cl-deposits `cf:receive-refusal` passes the same
//! file): a `receive_witness` judged under the deposit's descriptor at a height, for one request on one
//! ledger of one network, as every request handler judges it. Its sequences, which spend nonces, are
//! deposits-node's `receive_witness_vector_sequences`.

#[test]
fn receive_witness_vector() {
    let text = include_str!("../../deposits-protocol/tests/vectors/receive_witness.json");
    let v: serde_json::Value = serde_json::from_str(text).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 50);
    let mut wrong = Vec::new();
    for c in cases {
        let height = c["height"].as_u64().unwrap() as u32;
        let why = deposits_core::receive_witness_vector::refusal(
            c,
            &c["request"],
            &c["receive_witness"],
            height,
        );
        if why.is_none() != c["accepted"].as_bool().unwrap() {
            wrong.push(format!("{}: {:?}", c["name"].as_str().unwrap(), why));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The refusals word for word that cl-deposits gives: a key that is no point, or a key or signature
/// not of its length or not hex.
#[test]
fn receive_witness_vector_key_refusals_as_cl() {
    let text = include_str!("../../deposits-protocol/tests/vectors/receive_witness.json");
    let v: serde_json::Value = serde_json::from_str(text).unwrap();
    let names = [
        "the owner's and a key that is no point",
        "a key of 32 bytes",
        "a signature of 63 bytes",
        "a signature not hex",
    ];
    for c in v["cases"].as_array().unwrap() {
        if names.contains(&c["name"].as_str().unwrap()) {
            let why = deposits_core::receive_witness_vector::refusal(
                c,
                &c["request"],
                &c["receive_witness"],
                c["height"].as_u64().unwrap() as u32,
            );
            assert_eq!(
                why.as_deref(),
                Some("the receive_witness names no key, or no signature, it could"),
                "{}",
                c["name"]
            );
        }
    }
}
