//! DEP-10 §Offers: no funding offer is given, cosigned or taken once its quorum's term is over, nor on a
//! ledger without an operator (vector `offer_term.json`, [`deposits_core::offer_term`]). Until 2026-12-23 an operator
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
    // A member refuses in silence (another may yet sign): its handler says why.
    let asked = |action: &str, params: serde_json::Value, by: &bitcoin::secp256k1::Keypair| {
        crate::nostr::LedgerRequest {
            action: action.into(),
            ledger_id: q.id.clone(),
            params,
            event_id: "22".repeat(32),
            sender: hex::encode(by.x_only_public_key().0.serialize()),
            timestamp: 0,
            gift_wrap_sender: None,
            subkey_account: None,
            subkey_attestation: None,
            addressee: None,
        }
    };
    for m in &q.ms {
        let (signed, _, e) = m
            .node
            .process_cosign_offer_request(&asked("cosign_offer", offer.clone(), &q.op.kp))
            .await;
        let e = e.unwrap_or_default();
        assert!(
            !signed && e.contains("term"),
            "at its expiry block no member cosigns: {e}"
        );
    }
    let wanted = serde_json::json!({
        "descriptor": format!("pk({})", kp(99).public_key()), "max_sats": 2000, "min_sats": 1, "blocks_valid": 144,
    });
    let (given, _, e) =
        q.op.node
            .process_make_offer_request(&asked("make_offer", wanted, &kp(99)))
            .await;
    let e = e.unwrap_or_default();
    assert!(
        !given && e.contains("term"),
        "nor does the operator give one: {e}"
    );
}

/// Within its term: a member that holds grounds for a removal of the operator cosigns no offer (DEP-23 §4), and
/// on a ledger that has no operator nobody gives one (§7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_offer_is_cosigned_over_a_proof_or_given_on_a_vacant_ledger() {
    let q = Quorum::new().await;
    let base = q.op.ledger(&q.id);
    let expiry = base.state.quorum_expiry.expect("a quorum with a term");
    let offer = signed_offer(&q, expiry + 500);
    let asked = |action: &str, params: serde_json::Value, by: &bitcoin::secp256k1::Keypair| {
        crate::nostr::LedgerRequest {
            action: action.into(),
            ledger_id: q.id.clone(),
            params,
            event_id: "23".repeat(32),
            sender: hex::encode(by.x_only_public_key().0.serialize()),
            timestamp: 0,
            gift_wrap_sender: None,
            subkey_account: None,
            subkey_attestation: None,
            addressee: None,
        }
    };
    let m = &q.ms[0];
    (m.node).note_removal_grounds(&q.id, base.state.sequence, Some([7; 32]), None);
    let (signed, _, e) = m
        .node
        .process_cosign_offer_request(&asked("cosign_offer", offer.clone(), &q.op.kp))
        .await;
    let e = e.unwrap_or_default();
    assert!(!signed && e.contains("we hold grounds for a removal"), "it cosigns none: {e}");
    super::one_vault::clear_removal_grounds(&m.node.data_dir, &q.id);

    // the ledger left vacant, as a QuorumRemoval that names a vacate_reason leaves it
    {
        let ledgers = q.op.node.handler.ledgers.lock().unwrap();
        let mut l = ledgers.get(&q.id).unwrap().write().unwrap();
        l.state.vacant = Some(deposits_core::types::Vacancy {
            seq: base.state.sequence,
            height: q.net.chain.tip(),
        });
    }
    let wanted = serde_json::json!({
        "descriptor": format!("pk({})", kp(99).public_key()), "max_sats": 2000, "min_sats": 1, "blocks_valid": 144,
    });
    let (given, _, e) =
        q.op.node
            .process_make_offer_request(&asked("make_offer", wanted, &kp(99)))
            .await;
    let e = e.unwrap_or_default();
    assert!(
        !given && e.contains("no operator that may take a payment"),
        "the operator gives none: {e}"
    );
}
