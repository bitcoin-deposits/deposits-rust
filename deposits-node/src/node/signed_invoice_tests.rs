//! DEP-10 §Offline receive, DEP-06 type 2: what a Lightning proof shows of the operator it accuses.

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use deposits_core::types::DescriptorWitness;
use deposits_core::fraud::{
    governing_service_response_blocks, FraudBroadcast, FraudEvidence, FraudProof, FraudProofType, ProofEmbedding,
};
use deposits_core::messages::LedgerOperation;

use super::acquisition_tests::kp;
use super::armers::Verdict;
use super::offer_evidence_tests::World;

const PREIMAGE: [u8; 32] = [0x77; 32];
const AMOUNT: u64 = 9_000_000;
/// The payee's and the seated member that lies.
const PAYEE: u8 = 99;

fn hash() -> [u8; 32] {
    sha256::Hash::hash(&PREIMAGE).to_byte_array()
}

fn deposit(seed: u8) -> [u8; 16] {
    deposits_core::compute_deposit_id(&format!("pk({})", kp(seed).public_key()))
}

/// Evidence that the operator never credited the payment of `hash()` by its update `at`, of an
/// invoice `by` cosigned and `signer` signed in the operator's place.
fn proof(w: &World, signer: &Keypair, by: &Keypair, at: u64) -> FraudProof {
    use deposits_core::signature_utils as sigs;
    let ledger_id = hex::encode(w.chain.id);
    let tip = [6; 32];
    let sign = |digest: [u8; 32], by: &Keypair| {
        let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(digest), by);
        sig.serialize()
    };
    let terms = sigs::invoice_digest(&ledger_id, &hash(), &deposit(PAYEE), AMOUNT);
    let signature = sign(terms, signer);
    let digest = sigs::invoice_cosign_digest(&terms, &kp(1).public_key(), &signature, &tip);
    FraudProof {
        proof_type: FraudProofType::UncreditedLightningPayment,
        accused: kp(1).public_key().to_string(),
        ledger_id,
        evidence: FraudEvidence::UncreditedLightning {
            invoice: "lnbcrt90u1made".into(),
            payment_hash: hex::encode(hash()),
            deposit_id: deposit(PAYEE),
            amount_msat: AMOUNT,
            cosigner_pubkey: by.public_key().to_string(),
            cosigner_ledger_hash: hex::encode(tip),
            cosign_signature: hex::encode(sign(digest, by)),
            preimage: hex::encode(PREIMAGE),
            proof_sequence: at,
            operator_signature: Some(hex::encode(signature)),
            anchor_txid: None,
            anchor_vout: None,
            anchor_block_hash: None,
            anchor_path: Vec::new(),
        },
    }
}

/// A depositor's dust transfer to itself, whose nonce is the hash it embeds.
fn embed(hash: [u8; 32]) -> LedgerOperation {
    let op = LedgerOperation::TransferLock {
        transfer_nonce: hash,
        source_deposit_id: deposit(PAYEE),
        destination_deposit_id: deposit(PAYEE),
        amount: 1000,
        fee: 0,
        completion_script: format!("sha256({})", hex::encode([1; 32])),
        timeout_height: 900,
        transfer_id: [4; 32],
        nonce: 1,
        expiry: 400,
        witness: DescriptorWitness::new(),
        commitment: None,
    };
    deposits_core::signing::sign_op(op, &kp(PAYEE).secret_key()).unwrap()
}

fn credit(hash: [u8; 32]) -> LedgerOperation {
    LedgerOperation::InvoiceCredit {
        payment_hash: hash,
        deposit_id: deposit(PAYEE),
        amount: AMOUNT,
        invoice_id: "bolt11:lnbcrt90u1".into(),
        sequence_number: 1,
        wallet_authorization: None,
        commitment: None,
    }
}

/// The payee's deposit, opened, with a balance to send dust from.
fn funded(w: &mut World) {
    let all = [w.m.kp, kp(11), kp(12)];
    let all: Vec<&Keypair> = all.iter().collect();
    let mut first = credit([8; 32]);
    if let LedgerOperation::InvoiceCredit { amount, .. } = &mut first {
        *amount = 1_000_000;
    }
    let open = LedgerOperation::DepositOpen {
        deposit_id: deposit(PAYEE),
        descriptor: format!("pk({})", kp(PAYEE).public_key()),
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
    for op in [open, first] {
        w.chain.push(&kp(1), op, 180, &all);
    }
    w.m.hold(&w.chain);
}

async fn receives(w: &World, proof: &FraudProof, embedded_at: u64) -> bool {
    w.m.node
        .handle_fraud_proof(crate::nostr::FraudProofEvent {
            broadcast: FraudBroadcast {
                embedding: Some(ProofEmbedding {
                    ledger_id: proof.ledger_id.clone(),
                    sequence: embedded_at,
                    update_hash: String::new(),
                    field: "transfer_nonce".into(),
                }),
                causal_chain: vec![],
                proof: proof.clone(),
            },
            event_id: "e".repeat(64),
            sender: String::new(),
        })
        .await;
    w.disputing()
}

async fn grounds(w: &World, proof: &FraudProof) -> Verdict {
    let mut fork = w.chain.clone();
    let body = FraudBroadcast {
        embedding: None,
        causal_chain: vec![],
        proof: proof.clone(),
    };
    fork.push(
        &kp(11),
        LedgerOperation::DisputeEnter {
            last_valid_sequence: fork.updates.last().unwrap().sequence_number,
            reason: "uncredited_lightning_payment".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: Some(proof.proof_hash()),
            fraud_proof: Some(serde_json::to_string(&body).unwrap()),
        },
        w.chain.updates.last().unwrap().block_height,
        &[],
    );
    let g = w.m.node.grounds_verdicts(&fork.updates).await;
    g.by_key[&kp(11).public_key()].0.clone()
}

/// A seated member cosigned an invoice its operator never made. Anybody makes a preimage, and a
/// payment between two strangers gives one to both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invoice_the_operator_never_made_convicts_nobody() {
    let mut w = World::new().await;
    funded(&mut w);
    let all = [w.m.kp, kp(11), kp(12)];
    let all: Vec<&Keypair> = all.iter().collect();
    let at = w.chain.updates.last().unwrap().sequence_number;
    // signed in its place by the member itself, or by nobody
    let signed = proof(&w, &kp(11), &kp(11), at);
    let mut unsigned = signed.clone();
    if let FraudEvidence::UncreditedLightning {
        operator_signature, ..
    } = &mut unsigned.evidence
    {
        *operator_signature = None;
    }
    for p in [signed, unsigned] {
        w.chain.push(&kp(1), embed(p.proof_hash()), 180, &all);
        w.m.hold(&w.chain);
        let at = w.chain.updates.last().unwrap().sequence_number;
        assert!(!receives(&w, &p, at).await, "an honest operator is disputed");
        assert!(matches!(grounds(&w, &p).await, Verdict::Ungrounded));
    }
}

/// Whoever paid an invoice that was credited cites an update from before the credit, and has the hash
/// embedded afterwards: nothing dates the payment before the update it cites.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_credited_payment_convicts_nobody_by_an_earlier_update() {
    let mut w = World::new().await;
    funded(&mut w);
    let all = [w.m.kp, kp(11), kp(12)];
    let all: Vec<&Keypair> = all.iter().collect();
    let before = w.chain.updates.last().unwrap().sequence_number;
    w.chain.push(&kp(1), credit(hash()), 181, &all);
    let p = proof(&w, &kp(1), &kp(11), before);
    w.m.hold(&w.chain);
    assert!(matches!(grounds(&w, &p).await, Verdict::Ungrounded));
    w.chain.push(&kp(1), embed(p.proof_hash()), 182, &all);
    let at = w.chain.updates.last().unwrap().sequence_number;
    w.m.hold(&w.chain);
    assert!(!receives(&w, &p, at).await, "an honest operator is disputed");
    assert!(matches!(grounds(&w, &p).await, Verdict::Ungrounded));
}

/// A paid invoice never credited convicts, once the ledger's terms have passed since the payment was
/// known and no sooner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_uncredited_invoice_convicts_a_window_after_its_payment_was_known() {
    let mut w = World::new().await;
    funded(&mut w);
    let all = [w.m.kp, kp(11), kp(12)];
    let all: Vec<&Keypair> = all.iter().collect();
    let p = proof(&w, &kp(1), &kp(11), 0);
    w.chain.push(&kp(1), embed(p.proof_hash()), 181, &all);
    let at = w.chain.updates.last().unwrap().sequence_number;
    let terms = governing_service_response_blocks(&w.chain.updates, at);
    let citing = |w: &World| {
        let at = w.chain.updates.last().unwrap().sequence_number;
        proof(w, &kp(1), &kp(11), at)
    };
    w.chain.push(&kp(1), embed([9; 32]), 181 + terms - 1, &all);
    w.m.hold(&w.chain);
    let early = citing(&w);
    assert!(!receives(&w, &early, at).await, "inside the window");
    assert!(matches!(grounds(&w, &early).await, Verdict::Ungrounded));
    w.chain.push(&kp(1), embed([10; 32]), 181 + terms, &all);
    w.m.hold(&w.chain);
    let now = citing(&w);
    assert!(matches!(grounds(&w, &now).await, Verdict::Grounded));
    assert!(receives(&w, &now, at).await, "a theft goes unpunished");
}

/// Option A: who has no balance on the ledger has the hash in no update of it. A Bitcoin transaction
/// holds it instead, for several proofs at once, whoever sends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_anchored_proof_convicts_without_the_operators_help() {
    use deposits_core::fraud::{anchor_script, anchor_tree};
    use std::sync::atomic::Ordering;
    let mut w = World::new().await;
    funded(&mut w);
    let hash = proof(&w, &kp(1), &kp(11), 0).proof_hash();
    let (root, paths) = anchor_tree(&[[1; 32], hash, [2; 32]]);
    let out = w.net.chain.fund(anchor_script(&root).into(), 0);
    let at = w.chain.updates.last().unwrap().sequence_number;
    let terms = governing_service_response_blocks(&w.chain.updates, at);
    let anchored = |w: &World| {
        let at = w.chain.updates.last().unwrap().sequence_number;
        let mut p = proof(w, &kp(1), &kp(11), at);
        let FraudEvidence::UncreditedLightning {
            anchor_txid,
            anchor_vout,
            anchor_block_hash,
            anchor_path,
            ..
        } = &mut p.evidence
        else {
            unreachable!()
        };
        *anchor_txid = Some(hex::encode(out.txid.to_byte_array()));
        *anchor_vout = Some(out.vout);
        *anchor_block_hash = Some(super::test_net::FakeChain::hash_at(100));
        *anchor_path = paths[1].iter().map(hex::encode).collect();
        assert_eq!(p.proof_hash(), hash);
        p
    };
    assert!(100 + terms <= 180, "the last update is a window after the anchor");
    let now = anchored(&w);
    let at = w.chain.updates.last().unwrap().sequence_number;
    let bare = proof(&w, &kp(1), &kp(11), at);
    assert!(matches!(grounds(&w, &bare).await, Verdict::Ungrounded));
    w.net.chain.blind.store(true, Ordering::Relaxed);
    assert!(!w.receives(&now).await);
    assert_eq!(w.parked(), 1, "no verdict while the chain is silent");
    w.net.chain.blind.store(false, Ordering::Relaxed);
    assert!(matches!(grounds(&w, &now).await, Verdict::Grounded));
    assert!(w.receives(&now).await, "a theft goes unpunished");
}
