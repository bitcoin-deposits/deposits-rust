//! DEP-05 §Operation expiry window, against the vectors shared with cl-deposits
//! (inspect/vectors/) and the spec (vectors/): the cosign decision
//! (`cosign_expiry_window.json`) and QuorumBegin TLV 375 (`quorum_begin_expiry_window.json`).

use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::types::{cosign_expiry_verdict, offer_cosignable};
use deposits_protocol::{TlvDecode, TlvEncode};

#[test]
fn cosign_expiry_window_matches_the_shared_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/cosign_expiry_window.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for case in cases {
        let window = case["max_op_expiry_blocks"].as_u64().map(|w| w as u32);
        let got = cosign_expiry_verdict(
            window,
            case["expiry"].as_u64().unwrap() as u32,
            case["height"].as_u64().unwrap() as u32,
        );
        assert_eq!(
            got.as_str(),
            case["verdict"].as_str().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn quorum_begin_window_tlv_matches_the_shared_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/quorum_begin_expiry_window.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 4);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let bytes = hex::decode(case["operation_hex"].as_str().unwrap()).unwrap();
        let op = LedgerOperation::tlv_decode(&bytes).expect(name);
        let LedgerOperation::QuorumBegin {
            max_op_expiry_blocks,
            ..
        } = &op
        else {
            panic!("{name}: not a QuorumBegin");
        };
        assert_eq!(
            *max_op_expiry_blocks,
            case["max_op_expiry_blocks"].as_u64().map(|w| w as u32),
            "{name}: decoded"
        );
        assert_eq!(
            hex::encode(op.tlv_encode()),
            case["operation_hex"].as_str().unwrap(),
            "{name}: re-encoded"
        );
    }
}

/// DEP-10 §Not past the quorum's term (`offer_past_expiry.json`).
#[test]
fn an_offer_past_the_quorums_term_is_refused_as_the_shared_vector_says() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/offer_past_expiry.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 5);
    for case in cases {
        let expiry = case["quorum_expiry"].as_u64().map(|e| e as u32);
        let got = offer_cosignable(expiry, case["height"].as_u64().unwrap() as u32);
        let said = if got { "cosign" } else { "refuse" };
        assert_eq!(said, case["verdict"].as_str().unwrap(), "{}", case["name"]);
    }
}
