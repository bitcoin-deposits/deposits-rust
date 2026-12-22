//! DEP-08 §Receive authorization, pinned by the shared vector
//! `deposits-protocol/tests/vectors/receive_witness.json` (cl-deposits `cf:receive-refusal` passes the same
//! file): a `receive_witness` judged under the deposit's descriptor at a height, as every request handler
//! judges it.

use deposits_core::dep16::receive_refusal;
use deposits_protocol::types::Readings;

#[test]
fn receive_witness_vector() {
    let text = include_str!("../../deposits-protocol/tests/vectors/receive_witness.json");
    let v: serde_json::Value = serde_json::from_str(text).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 30);
    let mut wrong = Vec::new();
    for c in cases {
        let id: [u8; 16] = hex::decode(c["deposit_id"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let tid = c["transfer_id"].as_str().map(|t| hex::decode(t).unwrap());
        let height = c["height"].as_u64().unwrap() as u32;
        let r = &c["readings"];
        let readings = Readings::Deposit {
            balance: r["balance"].as_u64().unwrap(),
            last_signed_activity: r["last_signed_activity"].as_u64().unwrap() as u32,
            opened_at_block: r["opened_at_block"].as_u64().unwrap() as u32,
            height,
        };
        let witness = match &c["receive_witness"] {
            serde_json::Value::Null => None,
            w => Some(w),
        };
        let why = receive_refusal(
            c["descriptor"].as_str().unwrap(),
            &id,
            tid.as_deref(),
            witness,
            height,
            &readings,
        );
        if why.is_none() != c["accepted"].as_bool().unwrap() {
            wrong.push(format!("{}: {:?}", c["name"].as_str().unwrap(), why));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
