//! The signing limit (DEP-10 §Depth: nothing signed past the due block of a payment not credited)
//! must not let a payment stop an honest operator's ledger. Every payment a stranger can make for a few
//! hundred sats is credited, or owed nothing, and the operator signs on. Mirrors the gate of the same
//! name in cl-deposits' inspect/deposit-depth-test.lisp.

use bitcoin::{Address, OutPoint};

use super::acquisition_tests::kp;
use super::request_auth::tests::Quorum;

async fn sign(q: &Quorum, stranger: u8) -> Result<(), String> {
    let d = format!("pk({})", kp(stranger).public_key());
    let r = q.op.node.open_deposit(&q.id, &d, None, None, false).await;
    r.map(|_| ()).map_err(|e| e.to_string())
}

fn pay(q: &Quorum, address: &str, sats: u64) -> OutPoint {
    let a = address.parse::<Address<_>>().unwrap().assume_checked();
    q.net.chain.fund(a.script_pubkey(), sats)
}

async fn blocks(q: &Quorum, n: u32) {
    let all: Vec<_> = std::iter::once(&q.op).chain(&q.ms).collect();
    for _ in 0..n {
        q.net.mine(1, &all);
        q.op.node.auto_complete_deposits().await;
    }
}

/// 330 sats to an offer for a deposit that no member lets anyone open stopped the ledger.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_offer_is_made_for_a_deposit_that_cannot_be_opened() {
    let q = Quorum::new().await;
    let long = format!("{}{}", "0".repeat(9000), kp(98).public_key());
    for descriptor in [
        "garbage",
        "thresh(18446744073709551617, pk(02))",
        long.as_str(),
    ] {
        let made =
            q.op.node
                .create_deposit_offer(&q.id, descriptor, 1000, 1, 144, None);
        if let Ok(offer) = &made {
            pay(&q, &offer.funding_address, 330);
            blocks(&q, 80).await;
        }
        sign(&q, 60)
            .await
            .unwrap_or_else(|e| panic!("stopped: {e}"));
        let why = made.unwrap_err().to_string();
        assert!(why.contains("offer refused"), "{why}");
        let params = serde_json::json!({
            "descriptor": descriptor, "max_sats": 1000, "min_sats": 1, "blocks_valid": 144,
        });
        let r = q.ask(&kp(98).secret_key(), "make_offer", params).await;
        let why = r.error.unwrap_or_default();
        assert!(!r.success && why.contains("offer refused"), "{why}");
        blocks(&q, 1).await;
        let d: [u8; 16] =
            deposits_core::compute_deposit_id(&format!("pk({})", kp(60).public_key()));
        let close = deposits_core::messages::LedgerOperation::DepositClose {
            deposit_id: d,
            commitment: None,
        };
        q.op.node.commit_operation(&q.id, close).await.unwrap();
    }
    assert!(q.op.node.list_deposit_offers().is_empty());
}

/// Below the minimum, above the maximum, twice, after the deadline, to a deposit since closed, and to an
/// offer from before operators signed theirs, and one it signed, that name no deposit anyone can open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_small_payment_stops_a_ledger() {
    let q = Quorum::new().await;
    let node = &q.op.node;
    let descriptor = |seed: u8| format!("pk({})", kp(seed).public_key());
    let offer = |seed: u8, valid: u32| {
        node.create_deposit_offer(&q.id, &descriptor(seed), 4000, 1000, valid, None)
            .unwrap()
    };
    let balance = |seed: u8| {
        let id = deposits_core::compute_deposit_id(&descriptor(seed));
        let state = q.op.ledger(&q.id).state;
        state.deposits.get(&id).map(|d| d.balance)
    };
    let (good, short, closed) = (offer(90, 144), offer(91, 1), offer(92, 144));
    pay(&q, &good.funding_address, 330);
    pay(&q, &good.funding_address, 9000);
    pay(&q, &good.funding_address, 1000);
    pay(&q, &good.funding_address, 1000);
    node.open_deposit(&q.id, &descriptor(92), None, None, false)
        .await
        .unwrap();
    let close = deposits_core::messages::LedgerOperation::DepositClose {
        deposit_id: closed.deposit_id,
        commitment: None,
    };
    node.commit_operation(&q.id, close).await.unwrap();
    pay(&q, &closed.funding_address, 1000);
    // an unsigned offer, as one kept from before 2026-12-16
    let old = offer(93, 144);
    {
        let mut offers = node.deposit_offers.lock().unwrap();
        let o = &mut offers.get_mut(&old.offer_id).unwrap().0;
        o.descriptor = "garbage".into();
        o.deposit_id = deposits_core::compute_deposit_id("garbage");
        o.operator_signature = [9; 64];
    }
    pay(&q, &old.funding_address, 1000);
    // one it signed before it looked at descriptors: no evidence either (DEP-06 §The payment)
    let signed = offer(95, 144);
    {
        let mut offers = node.deposit_offers.lock().unwrap();
        let o = &mut offers.get_mut(&signed.offer_id).unwrap().0;
        o.descriptor = "garbage".into();
        o.deposit_id = deposits_core::compute_deposit_id("garbage");
        let digest = bitcoin::secp256k1::Message::from_digest(o.digest());
        o.operator_signature = bitcoin::secp256k1::Secp256k1::new()
            .sign_schnorr_no_aux_rand(&digest, &q.op.kp)
            .serialize();
    }
    pay(&q, &signed.funding_address, 1000);
    blocks(&q, 3).await;
    pay(&q, &short.funding_address, 1000);
    blocks(&q, 80).await;
    sign(&q, 60)
        .await
        .unwrap_or_else(|e| panic!("stopped: {e}"));
    assert_eq!(balance(90), Some(4_000_000 + 2_000_000));
    assert_eq!(balance(91), None);
    assert_eq!(balance(92), Some(1_000_000));
    assert_eq!(
        node.load_offer_watch().owed.len(),
        2,
        "the payments nobody can credit are still tried"
    );
}

/// Acceptable when it was signed, and not later: a deposit somebody else opened on other terms is
/// credited, and a member whose limit would refuse a deposit already promised is not seated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_promised_stays_creditable() {
    let q = Quorum::new().await;
    let node = &q.op.node;
    let descriptor = format!("pk({})", kp(94).public_key());
    let offer = node
        .create_deposit_offer(&q.id, &descriptor, 4000, 1000, 144, None)
        .unwrap();
    let fees = deposits_core::types::FeeStructure {
        annualized_msats: 0,
        annualized_bps: 100,
        frequency_blocks: 500,
    };
    node.open_deposit(&q.id, &descriptor, Some(fees), None, true)
        .await
        .unwrap();
    pay(&q, &offer.funding_address, 1000);
    blocks(&q, 80).await;
    sign(&q, 60).await.unwrap();
    assert_eq!(
        q.op.ledger(&q.id).state.deposits[&offer.deposit_id].balance,
        1_000_000
    );

    let c = super::test_net::Chain::open(&kp(40), "bcrt1qnew", 0, 0);
    let mut op = super::acquisition_tests::add(&c, &q.op.kp, &kp(40), &hex::encode(c.id), None);
    let deposits_core::messages::LedgerOperation::QuorumAddMember {
        max_descriptor_bytes,
        ..
    } = &mut op
    else {
        unreachable!()
    };
    *max_descriptor_bytes = Some(100);
    let why = node.commit_operation(&q.id, op).await.unwrap_err();
    assert!(
        why.to_string().contains("we promise credits under"),
        "{why}"
    );
}
