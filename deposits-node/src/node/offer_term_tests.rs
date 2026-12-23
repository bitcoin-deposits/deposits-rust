//! DEP-10 §Offers: no funding offer is given, cosigned or taken once its quorum's term is over or its ledger
//! is in dispute (vector `offer_term.json`, [`deposits_core::offer_term`]). Until 2026-12-23 an operator
//! whose quorum had ended gave one, cosigned by a member of that quorum, and the wallet took it.

use super::request_auth::tests::Quorum;
use super::verified_inbound_tests::kp;

/// An offer the operator signed, as `cosign_offer` and `make_offer`'s answer carry it.
fn signed_offer(q: &Quorum, deadline: u32) -> serde_json::Value {
    use deposits_core::types::DepositOffer;
    let descriptor = format!("pk({})", kp(99).public_key());
    let mut o = DepositOffer {
        operator_id: q.op.pk(),
        ledger_id: q.id.clone(),
        deposit_id: deposits_core::compute_deposit_id(&descriptor),
        descriptor,
        funding_address: "bcrt1qours".into(),
        max_amount_sats: 2000,
        min_amount_sats: 1000,
        deadline_block: deadline,
        created_at_block: 100,
        offer_id: [7; 32],
        operator_signature: [0; 64],
        fees: Default::default(),
        transfer_fees: None,
    };
    let msg = bitcoin::secp256k1::Message::from_digest(o.digest());
    o.operator_signature = bitcoin::secp256k1::Secp256k1::new()
        .sign_schnorr_no_aux_rand(&msg, &q.op.kp)
        .serialize();
    serde_json::json!({
        "offer_id": hex::encode(o.offer_id), "deposit_id": hex::encode(o.deposit_id),
        "operator_id": o.operator_id.to_string(), "funding_address": o.funding_address,
        "deadline_block": o.deadline_block, "min_sats": o.min_amount_sats,
        "max_sats": o.max_amount_sats, "operator_signature": hex::encode(o.operator_signature),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_offer_is_given_or_cosigned_once_its_quorums_term_is_over() {
    let q = Quorum::new().await;
    let expiry =
        q.op.ledger(&q.id)
            .state
            .quorum_expiry
            .expect("a quorum with a term");
    let offer = signed_offer(&q, expiry + 500);
    let asks = q.op.kp.secret_key();
    let r = q.ask(&asks, "cosign_offer", offer.clone()).await;
    assert!(r.success, "within its term a member cosigns: {:?}", r.error);
    let all: Vec<&super::test_net::TestNode> = std::iter::once(&q.op).chain(&q.ms).collect();
    let tip = q.net.chain.tip();
    q.net.mine(expiry - tip, &all);
    let r = q.ask(&asks, "cosign_offer", offer).await;
    let e = r.error.unwrap_or_default();
    assert!(
        !r.success && e.contains("term"),
        "at its expiry block no member cosigns: {e}"
    );
    let depositor = kp(99).secret_key();
    let asked = serde_json::json!({
        "descriptor": format!("pk({})", kp(99).public_key()), "max_sats": 2000, "min_sats": 1, "blocks_valid": 144,
    });
    let r = q.ask(&depositor, "make_offer", asked).await;
    let e = r.error.unwrap_or_default();
    assert!(
        !r.success && e.contains("term"),
        "nor does the operator give one: {e}"
    );
}
