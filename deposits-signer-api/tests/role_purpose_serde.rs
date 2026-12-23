//! Smoke tests for the wire types — `SigRole` and `SigPurpose` need to be
//! round-trip-stable as soon as `RemoteSigner` lands. Lock the format here.

use deposits_signer_api::{KeyPath, SigPurpose, SigRole, SignContext};

#[test]
fn no_ledger_round_trip() {
    let ctx = SignContext {
        role: SigRole::NoLedger,
        purpose: SigPurpose::InvoiceCosign,
        key: KeyPath::Operator,
    };
    let bytes = serde_json::to_vec(&ctx).unwrap();
    let decoded: SignContext = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(ctx, decoded);
}

#[test]
fn operator_update_round_trip() {
    let ctx = SignContext::operator_update([0xab; 32], 42);
    let bytes = serde_json::to_vec(&ctx).unwrap();
    let decoded: SignContext = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(ctx, decoded);
    if let SigRole::OperatorUpdate { ledger_id, seq } = decoded.role {
        assert_eq!(ledger_id, [0xab; 32]);
        assert_eq!(seq, 42);
    } else {
        panic!("expected OperatorUpdate role");
    }
}

#[test]
fn cosign_update_round_trip() {
    let ctx = SignContext::cosign_update([0xcd; 32], 7, [0xef; 32], vec![0xab; 140]);
    let bytes = serde_json::to_vec(&ctx).unwrap();
    let decoded: SignContext = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(ctx, decoded);
}

#[test]
fn a_cosign_request_from_before_the_cosign_data_reads_as_none() {
    // a daemon from before decision 57 sends no cosign_data: empty, so the signer refuses a
    // second signature at the sequence as it always did
    let ctx = SignContext::cosign_update([0xcd; 32], 7, [0xef; 32], vec![0xab; 140]);
    let mut v = serde_json::to_value(&ctx).unwrap();
    let role = v.get_mut("role").unwrap();
    let inner = role.as_object_mut().unwrap().values_mut().next().unwrap();
    assert_eq!(inner["cosign_data"], serde_json::Value::String("ab".repeat(140)), "hex on the wire");
    inner.as_object_mut().unwrap().remove("cosign_data").unwrap();
    let decoded: SignContext = serde_json::from_value(v).unwrap();
    assert_eq!(decoded, SignContext::cosign_update([0xcd; 32], 7, [0xef; 32], vec![]));
}

#[test]
fn key_path_round_trips() {
    let cases = vec![
        SignContext::no_ledger(SigPurpose::Bip340Untagged),
        SignContext::no_ledger(SigPurpose::Bip340Untagged).with_key(KeyPath::Operator),
        SignContext::no_ledger(SigPurpose::Bip340Untagged).with_key(KeyPath::Deposit { index: 0 }),
        SignContext::no_ledger(SigPurpose::Bip340Untagged).with_key(KeyPath::Deposit { index: 99 }),
        SignContext::deposit(42, SigPurpose::DepositGuarantee),
    ];
    for ctx in cases {
        let bytes = serde_json::to_vec(&ctx).unwrap();
        let decoded: SignContext = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(ctx, decoded);
    }
}

#[test]
fn legacy_signcontext_without_key_field_decodes_to_operator() {
    // SignContext predates KeyPath; pre-existing wire bytes lack the
    // `key` field. `serde(default)` on the field means decoders fold
    // missing fields to KeyPath::Operator (via Default) — the backwards-
    // compat path that lets the new wire types co-exist with old
    // SignContext serializations on disk / in-flight.
    let json = r#"{"role":"NoLedger","purpose":"Bip340Untagged"}"#;
    let decoded: SignContext = serde_json::from_str(json).unwrap();
    assert_eq!(decoded.key, KeyPath::Operator);
}

#[test]
fn every_purpose_round_trips() {
    for purpose in [
        SigPurpose::Bip340Untagged,
        SigPurpose::InvoiceCosign,
        SigPurpose::NostrEvent,
        SigPurpose::Attestation,
        SigPurpose::DepositGuarantee,
        SigPurpose::Payment,
        SigPurpose::PaymentAuthorization,
        SigPurpose::DepositOffer,
        SigPurpose::Withdrawal,
        SigPurpose::OnchainSighash,
    ] {
        let ctx = SignContext::no_ledger(purpose);
        let bytes = serde_json::to_vec(&ctx).unwrap();
        let decoded: SignContext = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(ctx, decoded);
    }
}
