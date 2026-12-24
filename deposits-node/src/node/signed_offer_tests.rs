//! DEP-10 §Offers: an offer is the operator's when the operator signed it. Until 2026-12-16 the
//! evidence showed only that a seated member had cosigned it, so one member convicted an honest
//! operator with an address somebody else had happened to pay, and was paid for it out of the vault.
//! (As cl-deposits' `inspect/signed-offer-test.lisp`; the verdicts: `offer_evidence_vector`, and
//! `offer_confiscation.json`, where a member's fork has such an offer on record.)

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, Secp256k1};
use bitcoin::{Address, Network, OutPoint, Transaction};
use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof};
use deposits_core::messages::LedgerOperation;
use deposits_core::types::DepositOfferStatus;

use super::acquisition_tests::kp;
use super::offer_evidence_tests::{sign_offer_evidence, World};
use super::request_auth::tests::Quorum;

/// The member that lies; it is seated.
fn liar() -> Keypair {
    kp(11)
}

/// The address of the key of seed `of`.
fn address_of(of: u8) -> Address {
    let key = kp(of).x_only_public_key().0;
    Address::p2tr(&Secp256k1::new(), key, None, Network::Regtest)
}

/// Every form of signature a member can put on an offer its operator never made.
fn forms(w: &World, paid: OutPoint, sats: u64) -> Vec<(&'static str, FraudProof)> {
    let mut unsigned = w.proof(&liar(), paid, sats);
    sign_offer_evidence(&mut unsigned, &kp(1), &liar(), false);
    let mut own = w.proof(&liar(), paid, sats);
    sign_offer_evidence(&mut own, &liar(), &liar(), true);
    // an offer the operator did make, its signature put on this one
    let genuine = w.proof(&liar(), paid, sats);
    let mut moved = genuine.clone();
    if let FraudEvidence::UncreditedOnchain {
        funding_address, ..
    } = &mut moved.evidence
    {
        *funding_address = address_of(41).to_string();
    }
    sign_offer_evidence(&mut moved, &kp(1), &liar(), true);
    let FraudEvidence::UncreditedOnchain {
        operator_signature: elsewhere,
        ..
    } = moved.evidence
    else {
        unreachable!()
    };
    let mut replayed = genuine.clone();
    if let FraudEvidence::UncreditedOnchain {
        operator_signature, ..
    } = &mut replayed.evidence
    {
        *operator_signature = elsewhere;
    }
    let mut emptied = genuine;
    if let FraudEvidence::UncreditedOnchain {
        operator_signature, ..
    } = &mut emptied.evidence
    {
        *operator_signature = Some(String::new());
    }
    vec![
        ("unsigned", unsigned),
        ("signed by the member", own),
        (
            "under the operator's signature on another address",
            replayed,
        ),
        ("its signature emptied", emptied),
    ]
}

/// The operator's signature leaves it with the request to cosign: whoever it seats can cosign that
/// offer later, answered or not, and a payment to it is then owed. So the operator holds the offer,
/// on disk too, from the moment it signs, and credits what is paid to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offer_no_member_answered_for_is_still_credited() {
    let q = Quorum::new().await;
    let descriptor = format!("pk({})", kp(99).public_key());
    let offer =
        q.op.node
            .create_deposit_offer(&q.id, &descriptor, 4000, 1000, 144, None)
            .unwrap();
    // a member of another ledger is asked: nobody answers
    let nowhere = "ab".repeat(32);
    q.op.node
        .request_offer_cosign(&nowhere, &offer)
        .await
        .expect_err("nobody cosigns");
    assert!(deposits_core::signature_utils::schnorr_verifies(
        &q.op.pk(),
        &offer.digest(),
        &offer.operator_signature
    ));
    let (held, status) = q.op.node.get_deposit_offer(&offer.offer_id).unwrap();
    assert_eq!((held, status), (offer.clone(), DepositOfferStatus::Pending));
    let address: Address = offer
        .funding_address
        .parse::<Address<_>>()
        .unwrap()
        .assume_checked();
    let before = q.balance();
    q.net.chain.fund(address.script_pubkey(), 3000);
    q.op.node.auto_complete_deposits().await;
    assert_eq!(q.balance(), before + 3_000_000);
}

/// Whoever has a copy of the ledger may answer a request to cosign, a member it had before among
/// them: the operator waits for one of its quorum.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offer_is_cosigned_by_a_member_alone() {
    let q = Quorum::new().await;
    let descriptor = format!("pk({})", kp(99).public_key());
    let offer = (q.op.node)
        .create_deposit_offer(&q.id, &descriptor, 4000, 1000, 144, None)
        .unwrap();
    let got = q.op.node.request_offer_cosign(&q.id, &offer).await.unwrap();
    let answer = serde_json::json!({
        "signature_hex": hex::encode(got.signature),
        "cosigner_pubkey": got.cosigner_pubkey.to_string(),
        "member_ledger_hash_hex": hex::encode(got.member_ledger_hash),
    });
    let members: Vec<_> = q.ms.iter().map(|m| m.pk()).collect();
    let taken = |members: &[_]| super::coordination::offer_cosignature(&offer, members, &answer);
    assert!(taken(&members).is_ok());
    let others: Vec<_> = (members.iter().copied())
        .filter(|m| *m != got.cosigner_pubkey)
        .collect();
    assert_eq!(others.len() + 1, members.len());
    let why = taken(&others).err().unwrap().to_string();
    assert!(why.contains("not in the ledger's quorum"), "{why}");

    // and one that holds the ledger and is not seated on it signs nothing: its operator itself here
    let request = crate::nostr::LedgerRequest {
        action: "cosign_offer".into(),
        ledger_id: q.id.clone(),
        params: serde_json::json!({
            "offer_id": hex::encode(offer.offer_id),
            "deposit_id": hex::encode(offer.deposit_id),
            "operator_id": offer.operator_id.to_string(),
            "funding_address": offer.funding_address,
            "deadline_block": offer.deadline_block,
            "min_sats": offer.min_amount_sats,
            "max_sats": offer.max_amount_sats,
            "operator_signature": hex::encode(offer.operator_signature),
        }),
        event_id: String::new(),
        sender: String::new(),
        timestamp: 0,
        addressee: None,
        gift_wrap_sender: None,
        subkey_account: None,
        subkey_attestation: None,
    };
    let (signed, _, why) = q.op.node.process_cosign_offer_request(&request).await;
    assert!(!signed && why.as_deref() == Some("not a quorum member"), "{why:?}");
    assert!(q.ms[0].node.process_cosign_offer_request(&request).await.0);
}

/// An offer made before 2026-12-16 and open at the upgrade: stored with its hash for an id and a
/// signature nothing reads. It is evidence of nothing ("unsigned", above), and the operator still
/// credits what it is paid.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsigned_offer_open_at_the_upgrade_is_credited() {
    let q = Quorum::new().await;
    let node = &q.op.node;
    let descriptor = format!("pk({})", kp(99).public_key());
    let made = node
        .create_deposit_offer(&q.id, &descriptor, 4000, 1000, 144, None)
        .unwrap();
    let file = node.data_dir.join("wallet").join("deposit_offers.json");
    let mut stored: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    stored[0][0]["offer_id"] = serde_json::json!(vec![7u8; 32]);
    stored[0][0]["operator_signature"] = serde_json::json!(vec![9u8; 64]);
    std::fs::write(&file, stored.to_string()).unwrap();
    // as a start does
    *node.deposit_offers.lock().unwrap() =
        super::Node::load_deposit_offers(&node.data_dir).unwrap();

    let (held, status) = node.get_deposit_offer(&[7; 32]).unwrap();
    assert_eq!(status, DepositOfferStatus::Pending);
    assert!(!deposits_core::signature_utils::schnorr_verifies(
        &q.op.pk(),
        &held.digest(),
        &held.operator_signature
    ));
    let address = made.funding_address.parse::<Address<_>>().unwrap();
    let before = q.balance();
    q.net
        .chain
        .fund(address.assume_checked().script_pubkey(), 3000);
    node.auto_complete_deposits().await;
    assert_eq!(q.balance(), before + 3_000_000);
}

