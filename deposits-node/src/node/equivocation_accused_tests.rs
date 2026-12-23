//! Decision 57, option (f): an Equivocation of a draft and its re-stage convicts its operator alone,
//! and a member cosigns no other update at a sequence it cosigned. An in-process member (not behind
//! deposits-signer) asked for two drafts at one sequence cosigns both, as a re-stage asks; the
//! operator signs both. Before, every member that cosigned both was accused by its own dispute's
//! grounds, the lottery had no voter, and the vault waited for its time tiers, the first of which the
//! operator's key alone spends at expiry + 720. Mirrors cl's inspect/equivocation-accused-test.lisp.

use super::test_net::Chain;
use super::test_net::TestNet;
use super::verified_inbound_tests::{id, kp, member, request, OP};
use deposits_core::fraud::{FraudEvidence, FraudProof, FraudProofType};
use deposits_core::messages::LedgerOperation;
use deposits_core::tlv::TlvEncode;
use deposits_core::types::{compute_deposit_id, CosignEntry, FeeStructure, TransferFeeSchedule};

fn open(seed: u8) -> LedgerOperation {
    let d = format!("pk({})", hex::encode(kp(seed).public_key().serialize()));
    LedgerOperation::DepositOpen {
        deposit_id: compute_deposit_id(&d),
        descriptor: d,
        fees: Some(FeeStructure::default()),
        transfer_fees: Some(TransferFeeSchedule { fixed_msats: 0, rate_bps: 0 }),
        payment_hash: None,
        invoice: None,
        cosigner_guarantee_signature: None,
        receive_requires_sig: false,
        fee_change_after_blocks: None,
        fee_change_notice_blocks: None,
        fee_change_limit_bps: None,
        commitment: Some(deposits_core::messages::BalanceCommitment { balance_after: 0, locked_after: 0 }),
    }
}

fn ask(c: &Chain) -> crate::nostr::LedgerRequest {
    let u = c.updates.last().unwrap();
    let mut req = request(
        "cosign_update",
        c,
        serde_json::json!({
            "sequence_number": u.sequence_number,
            "cosign_data_hex": hex::encode(u.cosign_data()),
            "content_hash_hex": hex::encode(u.content_hash),
            "message_type": u.message_type,
        }),
    );
    req.sender = kp(OP).x_only_public_key().0.to_string();
    req
}

/// The draft at the tip of `c` with the member's answer as a cosignature, signed again by the operator.
fn with_cosig(c: &mut Chain, member: bitcoin::secp256k1::PublicKey, answer: &str) -> deposits_core::types::SignedLedgerUpdate {
    let r: serde_json::Value = serde_json::from_str(answer).unwrap();
    let h = |k: &str| hex::decode(r[k].as_str().unwrap()).unwrap();
    let u = c.updates.last_mut().unwrap();
    u.cosignatures.push(CosignEntry {
        cosigner_pubkey: member,
        cosign_signature: h("cosign_signature_hex").try_into().unwrap(),
        member_ledger_hash: h("member_ledger_hash_hex").try_into().unwrap(),
    });
    let secp = bitcoin::secp256k1::Secp256k1::new();
    u.operator_signature = secp
        .sign_schnorr_no_aux_rand(&bitcoin::secp256k1::Message::from_digest(u.operator_digest()), &kp(OP))
        .serialize();
    u.content_hash = u.compute_hash();
    u.clone()
}

fn proof(a: &deposits_core::types::SignedLedgerUpdate, b: &deposits_core::types::SignedLedgerUpdate) -> FraudProof {
    FraudProof {
        proof_type: FraudProofType::Equivocation,
        accused: hex::encode(kp(OP).public_key().serialize()),
        ledger_id: hex::encode(a.ledger_id),
        evidence: FraudEvidence::Equivocation {
            sequence: a.sequence_number,
            update_a_hex: hex::encode(a.tlv_encode()),
            update_b_hex: hex::encode(b.tlv_encode()),
        },
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_cosigns_a_re_stage_and_nothing_else_at_a_sequence() {
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 3, 0).await;
    m.node.start().await.unwrap();
    let mx = m.kp.x_only_public_key().0;
    let _ = id(&c);

    // a draft, then another operation at that sequence: refused (member policy, on disk)
    let (mut a, mut b) = (c.clone(), c.clone());
    a.push(&kp(OP), open(42), 97, &[]);
    b.push(&kp(OP), open(43), 100, &[]);
    let (oka, ra, wa) = m.node.process_cosign_request(&ask(&a)).await;
    let (okb, _, wb) = m.node.process_cosign_request(&ask(&b)).await;
    assert!(oka, "{wa:?}");
    assert!(!okb && wb.as_deref().is_some_and(|w| w.contains("member policy")), "{wb:?}");

    // the draft re-dated (a re-stage): cosigned again, and the pair convicts the operator alone
    let mut a2 = c.clone();
    a2.push(&kp(OP), open(42), 100, &[]);
    let (ok2, r2, w2) = m.node.process_cosign_request(&ask(&a2)).await;
    assert!(ok2, "{w2:?}");
    let (ua, ua2) = (with_cosig(&mut a, m.kp.public_key(), &ra.unwrap()), with_cosig(&mut a2, m.kp.public_key(), &r2.unwrap()));
    let p = proof(&ua, &ua2);
    assert_eq!(deposits_core::fraud::verify_equivocation(&p, &c.updates), Ok(()));
    assert_eq!(p.accused_keys(), vec![kp(OP).x_only_public_key().0], "the operator alone");

    // two updates that say different things, cosigned by the same keys (colluders, past any
    // member policy): every key on both is convicted
    let (mut x, mut y) = (c.clone(), c.clone());
    x.push(&kp(OP), open(42), 100, &[&kp(11), &kp(12)]);
    y.push(&kp(OP), open(43), 100, &[&kp(11), &kp(12)]);
    let p = proof(x.updates.last().unwrap(), y.updates.last().unwrap());
    assert_eq!(deposits_core::fraud::verify_equivocation(&p, &c.updates), Ok(()));
    let keys = p.accused_keys();
    for k in [kp(OP), kp(11), kp(12)] {
        assert!(keys.contains(&k.x_only_public_key().0));
    }
    assert!(!keys.contains(&mx));
}

/// Every member disputes on the operator's equivocation of one draft re-dated (as the published
/// proof has them do), judged grounded by the real verifier: the dispute's grounds convict the
/// operator alone, and every member votes in the lottery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_member_disputing_a_re_stage_equivocation_keeps_its_vote() {
    use super::acquisition_tests::with_vault;
    use bitcoin::hashes::Hash as _;
    use deposits_core::fraud::FraudBroadcast;
    let net = TestNet::new(1010).await;
    let members: Vec<(bitcoin::secp256k1::Keypair, String)> = (10..13).map(|i| (kp(i), "cd".repeat(32))).collect();
    let c = with_vault(&net, &kp(OP), "bcrt1qeqlast", &members, 1000, 20_000_000_000, 30_000_000_000);
    let ms: Vec<&bitcoin::secp256k1::Keypair> = members.iter().map(|(k, _)| k).collect();
    let (mut a, mut b) = (c.clone(), c.clone());
    a.push(&kp(OP), open(42), 1000, &ms);
    b.push(&kp(OP), open(42), 1001, &ms);
    let p = proof(a.updates.last().unwrap(), b.updates.last().unwrap());
    assert_eq!(deposits_core::fraud::verify_equivocation(&p, &c.updates), Ok(()));
    assert_eq!(p.accused_keys().len(), 1);
    let lvs = c.updates.len() as u64 - 1;
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let mut ups = c.updates.clone();
    for m in &ms {
        let mut f = c.clone();
        f.push(m, LedgerOperation::DisputeEnter {
            last_valid_sequence: lvs,
            reason: "equivocation".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: Some(p.proof_hash()),
            fraud_proof: Some(serde_json::to_string(&FraudBroadcast { proof: p.clone(), embedding: None, causal_chain: vec![] }).unwrap()),
        }, 1001, &[]);
        let own = bitcoin::ScriptBuf::new_p2tr(&secp, m.x_only_public_key().0, None);
        let coin = net.chain.fund_at(900, own, 50_000_000);
        f.push(m, LedgerOperation::DisputeArmed {
            armed_block: 1002,
            commitment_hash: [m.public_key().serialize()[5]; 20],
            target_reserves: "t".into(),
            replacement_collateral: Some(deposits_core::messages::ReplacementCollateral { txid: coin.txid.to_byte_array(), vout: coin.vout, amount: 50_000_000 }),
            rearm_round: None,
        }, 1002, &[]);
        ups.extend(f.updates.split_off(c.updates.len()));
    }
    let history = c.updates.clone();
    let grounds = super::armers::GroundsVerdicts::with_verifier(&ups, |bc| match deposits_core::fraud::verify_equivocation(&bc.proof, &history) {
        Ok(()) => (super::armers::Verdict::Grounded, "verified".into()),
        Err(e) => (super::armers::Verdict::Ungrounded, e),
    });
    let accused = super::armers::dispute_accused_keys(&ups, &grounds);
    let voters = super::armers::lottery_voters_with(&ups, &grounds);
    assert!(ms.iter().all(|m| !accused.contains(&m.x_only_public_key().0)), "no member is accused");
    assert!(accused.contains(&kp(OP).x_only_public_key().0));
    assert_eq!(voters.as_ref().map(|(v, t)| (v.len(), *t)), Some((3, 2)), "every member votes");
}

/// deposits-signer checks the digest it signs against its own copy of DEP-02's cosign digest and
/// header length: they are the protocol's.
#[test]
fn the_signers_cosign_digest_is_the_protocols() {
    let data: Vec<u8> = (0..200u8).collect();
    let mlh = [0x3c; 32];
    assert_eq!(
        deposits_signer_api::cosign_digest_for_data(&data, &mlh),
        deposits_core::types::SignedLedgerUpdate::cosign_digest_for_data(&data, &mlh)
    );
    assert_eq!(deposits_signer_api::COSIGN_DATA_HEADER, deposits_core::types::CosignData::HEADER_LEN);
}
