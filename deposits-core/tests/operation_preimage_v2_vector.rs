//! DEP-17 §"the ledger-bound preimage" (`confirmed-vault-v10`) against the vector shared with
//! cl-deposits and the spec: the `0x01` and `0x02` preimages of every operation type a depositor
//! signs, for one deposit on two ledgers, and which signature each ledger takes.

use deposits_core::dep16::operations::{in_form, operation_sighash, receive_op, to_dep16};
use deposits_core::dep16::{Dep16Authorizer, ReceiveWitness};
use deposits_core::messages::LedgerOperation;
use deposits_core::signing_form::{bound_under, BoundLedger};
use deposits_core::types::Authorizer;
use deposits_core::types::DescriptorWitness;
use deposits_core::TlvDecode;
use serde_json::Value;

fn b32(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn sign_with(op: LedgerOperation, sig: Vec<u8>) -> LedgerOperation {
    let mut op = op;
    match &mut op {
        LedgerOperation::InvoiceLock { witness, .. }
        | LedgerOperation::OnchainLock { witness, .. }
        | LedgerOperation::TransferLock { witness, .. }
        | LedgerOperation::ExitRequest { witness, .. }
        | LedgerOperation::ExitCancel { witness, .. }
        | LedgerOperation::DepositKeyRotate { witness, .. } => {
            *witness = DescriptorWitness { stack: vec![sig] }
        }
        LedgerOperation::TransferComplete { script_witness, .. } => {
            *script_witness = DescriptorWitness { stack: vec![sig] }
        }
        other => panic!("not depositor-signed: {other:?}"),
    }
    op
}

#[test]
fn operation_preimage_v2_vector() {
    let v: Value =
        serde_json::from_str(include_str!("vectors/operation_preimage_v2.json")).unwrap();
    let descriptor = v["descriptor"].as_str().unwrap();
    let deposit_id = deposits_core::types::compute_deposit_id(descriptor);
    assert_eq!(hex::encode(deposit_id), v["deposit_id"].as_str().unwrap());
    let form = |name: &str| -> BoundLedger { (name != "v1").then(|| b32(&v[name])) };
    let auth = Dep16Authorizer::new();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let op = c["operation"]
            .as_str()
            .map(|h| LedgerOperation::tlv_decode(&hex::decode(h).unwrap()).unwrap());
        let r = &c["receive"];
        let transfer_id = r["transfer_id"].as_str().map(|h| hex::decode(h).unwrap());
        let nonce = r["nonce"].as_u64().unwrap_or(0);
        let expiry = r["expiry"].as_u64().unwrap_or(0) as u32;
        let dep16 = match &op {
            Some(op) => to_dep16(op).unwrap(),
            None => receive_op(&deposit_id, nonce, expiry, transfer_id.as_deref()),
        };
        let v1 = miniscript::calculus::operation_preimage(&dep16);
        for f in ["v1", "ledger_a", "ledger_b"] {
            let p = in_form(&v1, form(f));
            assert_eq!(
                hex::encode(&p),
                c[f]["preimage"].as_str().unwrap(),
                "{name}, {f}"
            );
            let h = miniscript::calculus::operation_sighash(&p);
            assert_eq!(h, b32(&c[f]["sighash"]), "{name}, {f}");
            if let Some(op) = &op {
                assert_eq!(operation_sighash(op, form(f)), Some(h), "{name}, {f}");
            }
        }
        for j in v["verdicts"].as_array().unwrap() {
            let on = b32(&v[j["on"].as_str().unwrap()]);
            let bound = bound_under(j["ruleset"].as_str().unwrap(), &on);
            let sig = &c[j["signed"].as_str().unwrap()]["signature"];
            let sig = sig.as_str().unwrap();
            let ok = match &op {
                Some(op) => {
                    let op = sign_with(op.clone(), hex::decode(sig).unwrap());
                    auth.authorize(descriptor, &op, bound)
                }
                None => {
                    let key = &descriptor[3..descriptor.len() - 1];
                    let w: ReceiveWitness = serde_json::from_value(serde_json::json!({
                        "nonce": nonce, "expiry": expiry, "signatures": { key: sig },
                    }))
                    .unwrap();
                    auth.authorize_receive(
                        descriptor,
                        &deposit_id,
                        transfer_id.as_deref(),
                        &w,
                        bound,
                    )
                }
            };
            assert_eq!(ok, j["verdict"] == "accept", "{name}: {j}");
        }
    }
}
