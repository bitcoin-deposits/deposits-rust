//! DEP-02: the highest `sequence_number` is 2^64 - 2 (shared with cl-deposits and the spec).

use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::tlv::TlvDecode;
use deposits_protocol::types::SignedLedgerUpdate;

#[test]
fn an_update_at_the_top_number_does_not_decode() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/sequence_bounds.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for c in cases {
        let bytes = hex::decode(c["update"].as_str().unwrap()).unwrap();
        let seq = SignedLedgerUpdate::decode_authentic(&bytes)
            .ok()
            .map(|u| u.sequence_number.to_string());
        let expect = c["decodes"]
            .as_bool()
            .unwrap()
            .then(|| c["sequence_number"].as_str().unwrap().to_string());
        assert_eq!(seq, expect, "{}", c["name"]);
    }
    let operations = v["operations"].as_array().unwrap();
    assert_eq!(operations.len(), 10);
    for o in operations {
        let bytes = hex::decode(o["operation"].as_str().unwrap()).unwrap();
        let decodes = LedgerOperation::tlv_decode(&bytes).is_ok();
        assert_eq!(decodes, o["decodes"].as_bool().unwrap(), "{}", o["name"]);
    }
}
