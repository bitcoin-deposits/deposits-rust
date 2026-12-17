//! `record_forms.json`, shared with cl-deposits and the spec: which bytes are an operation or an
//! update at all.

use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::tlv::TlvDecode;
use deposits_protocol::types::SignedLedgerUpdate;

#[test]
fn record_forms_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/record_forms.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 59, "{}", cases.len());
    let mut wrong = Vec::new();
    for c in cases {
        let b = hex::decode(c["hex"].as_str().unwrap()).unwrap();
        let got = match c["what"].as_str().unwrap() {
            "operation" => LedgerOperation::tlv_decode(&b).map(|_| ()),
            _ => SignedLedgerUpdate::tlv_decode(&b).map(|_| ()),
        };
        if got.is_ok() != c["reads"].as_bool().unwrap() {
            wrong.push(format!("{}: {got:?}", c["name"]));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
