//! DEP-17 §nonce and expiry through the fold, against the vector shared with cl-deposits
//! (inspect/vectors/nonce_window.json) and the spec (vectors/nonce_window.json): the replay and
//! expiry verdicts, and the entries a deposit keeps once expired ones are dropped.

use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::types::{
    with_apply_ctx, AllowAll, ApplyCtx, ConformanceViolation, DescriptorWitness,
};
use deposits_protocol::{Deposit, LedgerState};

fn state(ruleset: &str) -> (LedgerState, [u8; 16]) {
    let operator_key = bitcoin::secp256k1::PublicKey::from_slice(&[
        0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
        0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
        0xf8, 0x17, 0x98,
    ])
    .unwrap();
    let mut state = LedgerState::new(operator_key, "vector_reserves".to_string(), 0);
    state.active_ruleset_name = ruleset.to_string();
    let mut deposit = Deposit::new(
        "pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)".to_string(),
        None,
    );
    deposit.balance = 1_000_000;
    let did = deposit.deposit_id;
    state.deposits.insert(did, deposit);
    state.rebuild_balance_cache();
    (state, did)
}

#[test]
fn nonce_window_matches_the_shared_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/nonce_window.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 11);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let (mut st, did) = state(case["ruleset"].as_str().unwrap());
        // DEP-05 §Operation expiry window: the quorum's window, which no verdict reads.
        st.max_op_expiry_blocks = case["max_op_expiry_blocks"].as_u64().map(|w| w as u32);
        for (i, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            let nonce = step["nonce"].as_u64().unwrap();
            let expiry = step["expiry"].as_u64().unwrap() as u32;
            let height = step["height"].as_u64().unwrap() as u32;
            let mut pid = [0u8; 32];
            pid[0] = i as u8 + 1;
            let op = LedgerOperation::InvoiceLock {
                deposit_id: did,
                amount: 1,
                payment_id: pid,
                sequence_number: i as u64 + 1,
                nonce,
                expiry,
                timeout_height: None,
                fee: None,
                witness: DescriptorWitness::new(),
                commitment: None,
            };
            let ctx = ApplyCtx {
                height,
                seq: i as u64 + 1,
                hash: [0; 32],
                operator: None,
            };
            let (next, violations) =
                with_apply_ctx(ctx, || st.apply_with_verifier(&op, &AllowAll, height)).unwrap();
            let verdict = if violations
                .iter()
                .any(|v| matches!(v, ConformanceViolation::ExpiryPassed { .. }))
            {
                "expired"
            } else if violations
                .iter()
                .any(|v| matches!(v, ConformanceViolation::NonceReplay { .. }))
            {
                "replay"
            } else {
                "accept"
            };
            assert_eq!(
                verdict,
                step["verdict"].as_str().unwrap(),
                "{name}, step {i}"
            );
            let kept: Vec<(u64, u32)> = next.deposits[&did].seen_nonces.iter().cloned().collect();
            let want: Vec<(u64, u32)> = step["kept"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| (p[0].as_u64().unwrap(), p[1].as_u64().unwrap() as u32))
                .collect();
            assert_eq!(kept, want, "{name}, step {i}: kept");
            st = next;
        }
    }
}
