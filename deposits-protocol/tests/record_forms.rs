//! `record_forms.json`, shared with cl-deposits and the spec: which bytes are an operation or an
//! update at all.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use deposits_protocol::messages::LedgerOperation;
use bitcoin::hashes::Hash;
use deposits_protocol::tlv::{TlvDecode, TlvEncode};
use deposits_protocol::types::SignedLedgerUpdate;

#[test]
fn record_forms_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/record_forms.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 106, "{}", cases.len());
    let mut wrong = Vec::new();
    for c in cases {
        let b = hex::decode(c["hex"].as_str().unwrap()).unwrap();
        if let Some(id) = c["id"].as_str() {
            let op = LedgerOperation::tlv_decode(&b).unwrap();
            let h = bitcoin::hashes::sha256::Hash::hash(&op.tlv_encode());
            if h.to_string() != id {
                wrong.push(format!("{}: another id", c["name"]));
            }
        }
        let got = match c["what"].as_str().unwrap() {
            "operation" => LedgerOperation::tlv_decode(&b).map(|_| ()),
            "text" => match BASE64.decode(&b) {
                Ok(b) => SignedLedgerUpdate::tlv_decode(&b).map(|_| ()),
                Err(e) => Err(deposits_protocol::tlv::TlvError::IoError(e.to_string())),
            },
            _ => SignedLedgerUpdate::tlv_decode(&b).map(|_| ()),
        };
        if got.is_ok() != c["reads"].as_bool().unwrap() {
            wrong.push(format!("{}: {got:?}", c["name"]));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
