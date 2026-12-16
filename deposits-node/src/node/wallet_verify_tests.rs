//! What a wallet takes off a relay. A relay returns whatever anyone published under a ledger's
//! tag, and a response is matched to its request by an id that is public: the wallet acts only
//! on the ledger's verified chain (`deposits_core::chain::verified_ledger`) and on answers from
//! the operator that chain names.

use super::test_net::{Chain, TestNet};
use super::verified_inbound_tests::{id, kp, ledger, publish_old, publisher, OP};
use bitcoin::secp256k1::Keypair;
use deposits_core::messages::LedgerOperation;
use deposits_core::types::{
    compute_deposit_id, DescriptorWitness, FeeStructure, TransferFeeSchedule,
};
use deposits_core::SignedLedgerUpdate;
use deposits_wallet::wallet_cli::swap::{watch_for_lock, watch_for_reveal};
use deposits_wallet::wallet_cli::view::LedgerView;
use deposits_wallet::wallet_cli::WalletRequests;

const HASH: &str = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8";
const AMOUNT: u64 = 250_000;

fn members() -> [Keypair; 3] {
    [kp(10), kp(11), kp(12)]
}

fn open(descriptor: &str) -> LedgerOperation {
    LedgerOperation::DepositOpen {
        deposit_id: compute_deposit_id(descriptor),
        descriptor: descriptor.to_string(),
        fees: Some(FeeStructure::default()),
        transfer_fees: Some(TransferFeeSchedule {
            fixed_msats: 0,
            rate_bps: 0,
        }),
        payment_hash: None,
        invoice: None,
        cosigner_guarantee_signature: None,
        receive_requires_sig: false,
        fee_change_after_blocks: None,
        fee_change_notice_blocks: None,
        fee_change_limit_bps: None,
        commitment: None,
    }
}

fn lock(nonce: u8) -> LedgerOperation {
    LedgerOperation::TransferLock {
        transfer_nonce: [nonce; 32],
        source_deposit_id: compute_deposit_id("pk(payer)"),
        destination_deposit_id: compute_deposit_id("pk(us)"),
        amount: AMOUNT,
        fee: 0,
        completion_script: format!("sha256({HASH})"),
        timeout_height: 900,
        transfer_id: [nonce; 32],
        nonce: 0,
        expiry: u32::MAX,
        witness: DescriptorWitness {
            stack: vec![vec![0x11; 64]],
        },
        commitment: None,
    }
}

/// A ledger of a three-member quorum where a payer holds a balance and we hold a deposit.
fn funded(net: &TestNet) -> Chain {
    let mut c = ledger(net, &members(), 1);
    let m = members();
    let all: Vec<&Keypair> = m.iter().collect();
    c.push(&kp(OP), open("pk(payer)"), 31, &all);
    c.push(&kp(OP), open("pk(us)"), 31, &all);
    let credit = LedgerOperation::InvoiceCredit {
        payment_hash: [3; 32],
        deposit_id: compute_deposit_id("pk(payer)"),
        amount: 1_000_000,
        invoice_id: "inv-1".into(),
        sequence_number: 1,
        wallet_authorization: None,
        commitment: None,
    };
    c.push(&kp(OP), credit, 31, &all);
    c
}

/// What anyone can put beside the chain to make a wallet think it was paid: a lock a stranger
/// signed, and one the operator signed alone, without its quorum. (An update whose signature
/// does not verify is the third; a relay refuses to carry nothing, so it is published too.)
fn forged_locks(c: &Chain) -> Vec<SignedLedgerUpdate> {
    let mut strangers = c.clone();
    strangers.push(&kp(66), lock(7), 32, &[]);
    let mut alone = c.clone();
    alone.push(&kp(OP), lock(8), 32, &[]);
    let mut unsigned = c.clone();
    unsigned.push(&kp(OP), lock(9), 32, &[&kp(10), &kp(11)]);
    let mut unsigned = unsigned.updates.pop().unwrap();
    unsigned.operator_signature = [7; 64];
    unsigned.content_hash = unsigned.compute_hash();
    vec![
        strangers.updates.pop().unwrap(),
        alone.updates.pop().unwrap(),
        unsigned,
    ]
}

async fn wallet(net: &TestNet) -> crate::nostr::NostrTransport {
    crate::nostr::NostrTransport::new(kp(88).secret_key(), vec![net.relay.clone()])
        .await
        .unwrap()
}

/// The worst of it: a swap, a courier payment and a bridge receive all wait for "a lock that
/// pays us" and then publish the preimage, which is what lets the other side take its own leg.
/// A lock anyone signed released it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_lock_releases_no_preimage() {
    let net = TestNet::new(100).await;
    let mut c = funded(&net);
    let us = compute_deposit_id("pk(us)");
    publish_old(&net, &c.updates).await;
    let p = publisher(&net).await;
    for u in forged_locks(&c) {
        p.broadcast_ledger_update(&u).await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let w = wallet(&net).await;
    let seen = watch_for_lock(&w, &id(&c), HASH, us, AMOUNT, 4).await;
    assert!(
        seen.is_err(),
        "the wallet would reveal its preimage against forged lock {:?}",
        seen.map(hex::encode)
    );

    // The lock the quorum cosigned is the one that counts.
    let m = members();
    c.push(&kp(OP), lock(1), 32, &[&m[0], &m[1]]);
    p.broadcast_ledger_update(c.updates.last().unwrap())
        .await
        .unwrap();
    assert_eq!(
        watch_for_lock(&w, &id(&c), HASH, us, AMOUNT, 20)
            .await
            .unwrap(),
        [1; 32]
    );

    // And only while it is pending: once it is completed there is nothing to reveal against,
    // and what it revealed is the chain's to say, not a stranger's TransferComplete.
    let complete = |preimage: u8| LedgerOperation::TransferComplete {
        transfer_id: [1; 32],
        script_witness: DescriptorWitness {
            stack: vec![vec![preimage; 32]],
        },
        commitment: None,
        dest_commitment: None,
    };
    let mut strangers = c.clone();
    strangers.push(&kp(66), complete(0x66), 33, &[]);
    p.broadcast_ledger_update(strangers.updates.last().unwrap())
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(watch_for_reveal(&w, &id(&c), [1; 32], 3).await.is_err());
    c.push(&kp(OP), complete(0x22), 33, &[&m[0], &m[1]]);
    p.broadcast_ledger_update(c.updates.last().unwrap())
        .await
        .unwrap();
    assert_eq!(
        watch_for_reveal(&w, &id(&c), [1; 32], 20).await.unwrap(),
        [0x22; 32]
    );
    assert!(watch_for_lock(&w, &id(&c), HASH, us, AMOUNT, 3)
        .await
        .is_err());
}

/// A response is matched to its request by the request's id, which everyone on the relay sees:
/// a stranger's answer (a balance, a funding address, "your exit is confirmed") was the
/// operator's to the wallet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_operator_answers_for_its_ledger() {
    let net = TestNet::new(100).await;
    let c = funded(&net);
    publish_old(&net, &c.updates).await;
    let w = wallet(&net).await;
    let stranger = publisher(&net).await;
    let operator = crate::nostr::NostrTransport::new(kp(OP).secret_key(), vec![net.relay.clone()])
        .await
        .unwrap();
    let said = |sats: u64| Some(serde_json::json!({ "balance_msats": sats }));

    let asked = w
        .request(&id(&c), "balance_query", serde_json::json!({}))
        .await
        .unwrap();
    stranger
        .send_ledger_response(
            &asked,
            &id(&c),
            "balance_query",
            true,
            said(21_000_000),
            None,
            None,
        )
        .await
        .unwrap();
    let heard = w.wait_for_response(&asked, 3000).await;
    assert!(
        heard.is_err(),
        "took a stranger's answer: {:?}",
        heard.map(|r| r.result)
    );
    operator
        .send_ledger_response(&asked, &id(&c), "balance_query", true, said(5), None, None)
        .await
        .unwrap();
    let heard = w.wait_for_response(&asked, 20_000).await.unwrap();
    assert_eq!(heard.result, said(5));
}

/// A ledger whose chain the relay does not return from its genesis is unverified, and says so:
/// nothing on it is shown as the ledger's, and no request that moves value is sent about it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ledger_without_its_genesis_is_unverified() {
    let net = TestNet::new(100).await;
    let c = funded(&net);
    publish_old(&net, &c.updates[1..]).await;
    let w = wallet(&net).await;
    let view = LedgerView::read(&w, &id(&c), None).await;
    assert!(view.verified().is_none());
    assert!(
        view.standing().starts_with("UNVERIFIED"),
        "{}",
        view.standing()
    );
    assert!(view.ops().is_empty() && view.operator().is_none());
    assert!(!view.holds(&c.updates[3]));
    let refused = w
        .request(&id(&c), "transfer_lock", serde_json::json!({}))
        .await;
    assert!(refused.is_err_and(|e| e.to_string().contains("UNVERIFIED")));

    // With all of it, it is the ledger, its operator and its quorum; a stranger's
    // QuorumAddMember beside it seats nobody.
    let mut strangers = c.clone();
    let seat = super::acquisition_tests::add(&c, &kp(66), &kp(67), &"ab".repeat(32), None);
    strangers.push(&kp(66), seat, 32, &[]);
    publish_old(
        &net,
        &[c.updates[0].clone(), strangers.updates.pop().unwrap()],
    )
    .await;
    let view = LedgerView::read(&w, &id(&c), None).await;
    assert_eq!(view.operator(), Some(kp(OP).public_key()));
    assert_eq!(
        view.standing(),
        format!("verified through seq {}", c.updates.len() - 1)
    );
    assert!(view.is_member(&kp(11).public_key()) && !view.is_member(&kp(67).public_key()));
}
