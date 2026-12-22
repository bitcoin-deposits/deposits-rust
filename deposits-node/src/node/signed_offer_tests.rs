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
use super::armers::Verdict;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_member_convicts_its_operator_with_an_offer_it_did_not_make() {
    for (whose, payee) in [("its own payment", 40), ("a payment between strangers", 88)] {
        let mut w = World::new().await;
        w.address = address_of(payee);
        let paid = w.pay(9000);
        w.net.mine(80, &[&w.m]);
        for (what, lie) in forms(&w, paid, 9000) {
            assert!(!w.receives(&lie).await, "{whose}, {what}");
            assert_eq!(w.parked(), 0, "{whose}, {what}: refused, not kept");
            // the member enters on it all the same: its arm has no grounds
            let mut fork = w.chain.clone();
            let body = FraudBroadcast {
                embedding: None,
                causal_chain: vec![],
                proof: lie.clone(),
            };
            fork.push(
                &liar(),
                LedgerOperation::DisputeEnter {
                    last_valid_sequence: fork.updates.last().unwrap().sequence_number,
                    reason: "uncredited_onchain_payment".into(),
                    anchor_block_hash: None,
                    anchor_block_height: None,
                    fraud_proof_hash: Some(lie.proof_hash()),
                    fraud_proof: Some(serde_json::to_string(&body).unwrap()),
                },
                180,
                &[],
            );
            let g = w.m.node.grounds_verdicts(&fork.updates).await;
            let verdict = &g.by_key[&liar().public_key()];
            assert_eq!(verdict.0, Verdict::Ungrounded, "{whose}, {what}: {g:?}");
        }
        // the same payment, under an offer the operator made
        assert!(w.receives(&w.proof(&liar(), paid, 9000)).await, "{whose}");
    }
}

/// The fold reads such a record, as forks recorded before 2026-12-16 hold some; its winner owes
/// nothing for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_of_an_offer_the_operator_did_not_sign_adds_no_residue() {
    let mut w = World::new().await;
    let paid = w.pay(3000);
    let real = w.proof(&liar(), paid, 3000);
    w.address = address_of(88);
    let strangers = w.pay(9000);
    let mut lie = w.proof(&liar(), strangers, 9000);
    sign_offer_evidence(&mut lie, &kp(1), &liar(), false);
    w.net.mine(80, &[&w.m]);
    let conf = w.net.chain.confirm(Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1000),
            script_pubkey: w.m.script(),
        }],
    });
    let mut won = w.chain.clone();
    let record = |p: FraudProof| LedgerOperation::ObligationRecord {
        source_notice_update: None,
        source_qb_update: None,
        uncredited_proof: Some(serde_json::to_vec(&p).unwrap()),
    };
    for op in [
        LedgerOperation::DisputeEnter {
            last_valid_sequence: won.updates.last().unwrap().sequence_number,
            reason: "quorum_expired".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: None,
            fraud_proof: None,
        },
        record(lie),
        record(real),
        LedgerOperation::DisputeArmed {
            armed_block: 180,
            commitment_hash: [1; 20],
            target_reserves: "t".into(),
            replacement_collateral: None,
            rearm_round: None,
        },
        LedgerOperation::DisputeAcquire {
            new_custodian: w.m.pk(),
            claim_txid: [3; 32],
            new_reserves_address: "bcrt1qclaim".into(),
            confiscation_txid: Some(conf.to_byte_array()),
        },
    ] {
        won.push(&w.m.kp, op, 180, &[]);
    }
    w.m.hold(&won);
    let held = w.m.ledger(&hex::encode(won.id)).history.len();
    assert_eq!(held, won.updates.len(), "the record is read");
    let id = hex::encode(won.id);
    let (owed, _) = w.m.node.residue_owed(&id).await.unwrap().unwrap();
    let msats: Vec<u64> = owed.items.iter().map(|i| i.msats).collect();
    assert_eq!(msats, [3_000_000], "{owed:?}");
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

/// Decision 35: past the quorum's term no credit of a payment to an offer can be cosigned, so no member
/// vouches for one (DEP-10). The block before it, the member cosigns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_offer_is_cosigned_past_the_quorums_term() {
    let q = Quorum::new().await;
    let descriptor = format!("pk({})", kp(99).public_key());
    let offer = (q.op.node)
        .create_deposit_offer(&q.id, &descriptor, 4000, 1000, 144, None)
        .unwrap();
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
    let m = &q.ms[0];
    let end = {
        let ledgers = m.node.handler.ledgers.lock().unwrap();
        let ledger = ledgers.get(&q.id).unwrap().read().unwrap();
        ledger.state.quorum_expiry.expect("a quorum sits")
    };
    let tip = m.node.wallet.get_block_height().unwrap();
    q.net.mine(end - 1 - tip, &[m]);
    assert!(m.node.process_cosign_offer_request(&request).await.0, "the block before its end");
    q.net.mine(1, &[m]);
    let (signed, _, why) = m.node.process_cosign_offer_request(&request).await;
    assert!(!signed && why.as_deref().is_some_and(|w| w.contains("no offer is cosigned past it")), "{why:?}");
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

/// Signed offers (DEP-10 §Offers) and deposit depth (§Depth) together. The operator's signature leaves
/// it before any member answers; the payment confirms on the offer's last block, and a member cosigns
/// while it is five deep. The wait convicts nobody; an operator that lets the terms pass is convicted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offer_signed_before_its_payment_is_deep_is_owed_and_the_wait_convicts_nobody() {
    let q = Quorum::new().await;
    let node = &q.op.node;
    for n in std::iter::once(&q.op).chain(&q.ms) {
        let mut all = super::acquire_rotation::TEST_CONFS.lock().unwrap();
        all.insert(n.node.data_dir.clone(), 6);
    }
    let all: Vec<_> = std::iter::once(&q.op).chain(&q.ms).collect();
    let descriptor = format!("pk({})", kp(99).public_key());
    let offer = node
        .create_deposit_offer(&q.id, &descriptor, 4000, 1000, 10, None)
        .unwrap();
    node.request_offer_cosign(&"ab".repeat(32), &offer)
        .await
        .expect_err("nobody cosigns");
    let address = offer.funding_address.parse::<Address<_>>().unwrap();
    while q.net.chain.tip() < offer.deadline_block {
        q.net.mine(1, &all);
        node.auto_complete_deposits().await;
    }
    let paid = q
        .net
        .chain
        .fund(address.assume_checked().script_pubkey(), 3000);
    let at = q.net.chain.tip();
    assert_eq!(at, offer.deadline_block);
    let before = q.balance();
    let id = &q.id;
    let stranger = |seed: u8| {
        let d = format!("pk({})", kp(seed).public_key());
        async move { node.open_deposit(id, &d, None, None, false).await.unwrap() }
    };
    let judged = |history: &[deposits_core::SignedLedgerUpdate]| {
        let mut proof = FraudProof {
            proof_type: deposits_core::fraud::FraudProofType::UncreditedOnchainPayment,
            accused: q.op.pk().to_string(),
            ledger_id: q.id.clone(),
            evidence: FraudEvidence::UncreditedOnchain {
                offer_id: hex::encode(offer.offer_id),
                deposit_id: hex::encode(offer.deposit_id),
                descriptor: descriptor.clone(),
                funding_address: offer.funding_address.clone(),
                accused_operator_pubkey: q.op.pk().to_string(),
                deadline_block: offer.deadline_block,
                cosigner_pubkey: String::new(),
                cosigner_ledger_hash: hex::encode([6; 32]),
                cosign_signature: String::new(),
                txid: hex::encode(paid.txid.to_byte_array()),
                vout: paid.vout,
                amount_sats: 3000,
                confirmed_at_block_hash: super::test_net::FakeChain::hash_at(at),
                required_confirmations: 6,
                proof_sequence: history.last().unwrap().sequence_number,
                min_sats: Some(offer.min_amount_sats),
                max_sats: Some(offer.max_amount_sats),
                operator_signature: Some(hex::encode(offer.operator_signature)),
            },
        };
        // the member signs over the signature the operator gave the offer
        sign_offer_evidence(&mut proof, &q.op.kp, &q.ms[0].kp, true);
        deposits_core::fraud::verify_uncredited_onchain(&proof, history, &*q.ms[0].node.wallet)
    };
    node.auto_complete_deposits().await;
    for _ in 0..4 {
        q.net.mine(1, &all);
        node.auto_complete_deposits().await;
    }
    stranger(60).await;
    let early = q.op.ledger(&q.id).history;
    let why = judged(&early).unwrap_err();
    assert!(why.contains("only 4 blocks past"), "{why}");
    assert_eq!(q.balance(), before, "credited five deep");

    // the terms pass, and no pass of the watch among them
    q.net.mine(80, &all);
    stranger(61).await;
    let history = q.op.ledger(&q.id).history;
    assert_eq!(q.balance(), before + 3_000_000);
    let why = judged(&history).unwrap_err();
    assert!(why.contains("did credit"), "{why}");

    // the same operator, had it signed on and left the payment out
    let left_out = |height| {
        let mut h = early.clone();
        let mut next = h.last().unwrap().clone();
        next.previous_hash = next.chain_hash();
        next.sequence_number += 1;
        next.block_height = height;
        h.push(next);
        judged(&h)
    };
    assert!(left_out(at + 71).is_err());
    assert_eq!(left_out(at + 72), Ok(3000));
}
