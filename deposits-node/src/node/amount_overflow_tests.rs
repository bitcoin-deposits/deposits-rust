//! An amount in sats that does not fit 64 bits in millisats is refused. A release build wraps where these
//! tests, built with overflow checks, would panic: 2^61 + 1 sats became 1 sat.

use super::acquisition_tests::{kp, request};
use super::test_net::{Chain, TestNet};
use deposits_core::messages::LedgerOperation;
use deposits_core::types::DescriptorWitness;

const WRAPS: u64 = (1 << 61) + 1;

#[test]
fn it_wraps_to_one() {
    assert_eq!(WRAPS.wrapping_mul(1000), 1000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_amount_that_wraps_is_refused() {
    let net = TestNet::new(1010).await;
    let op = net.node(20).await;
    // without a quorum yet: what an offer may promise is not looked at there, only the limit on one deposit
    let mut c = Chain::open(&op.kp, "bcrt1qamounts", 0, 0);
    let descriptor = format!("pk({})", kp(99).public_key());
    let deposit_id = deposits_core::compute_deposit_id(&descriptor);
    let opens = LedgerOperation::DepositOpen {
        deposit_id,
        descriptor: descriptor.clone(),
        fees: None,
        transfer_fees: None,
        payment_hash: None,
        invoice: None,
        cosigner_guarantee_signature: None,
        receive_requires_sig: false,
        fee_change_after_blocks: None,
        fee_change_notice_blocks: None,
        fee_change_limit_bps: None,
        commitment: None,
    };
    c.push(&op.kp, opens, 20, &[]);
    op.hold(&c);
    let id = hex::encode(c.id);
    for sats in [WRAPS, u64::MAX, u64::MAX / 1000 + 1] {
        let offer = serde_json::json!({
            "descriptor": descriptor, "max_sats": sats, "min_sats": 1, "blocks_valid": 100,
        });
        let (ok, _, e) = op
            .node
            .process_make_offer_request(&request("make_offer", &id, offer))
            .await;
        assert!(!ok);
        assert!(e.as_deref().unwrap().starts_with("max_sats must be an integer"), "{e:?}");

        let invoice = serde_json::json!({ "descriptor": descriptor, "amount_sats": sats });
        let (ok, _, e) = op
            .node
            .process_make_invoice_request(&request("make_invoice", &id, invoice))
            .await;
        assert!(!ok);
        assert_eq!(e.unwrap(), "amount_sats is too large");
    }
    for (amount, fee) in [
        (WRAPS, 0),
        (1, WRAPS - 1),
        (1, u64::MAX),
        (u64::MAX, u64::MAX),
    ] {
        let w = DescriptorWitness { stack: vec![] };
        let locks = op.node.lock_withdrawal(
            &id,
            deposit_id,
            "x".into(),
            amount,
            fee,
            [7; 32],
            1,
            5000,
            w,
            None,
        );
        let e = locks.await.unwrap_err().to_string();
        assert!(e.contains("too large"), "{amount} + {fee}: {e}");
    }
}
