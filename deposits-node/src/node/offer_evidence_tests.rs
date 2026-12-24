//! DEP-06 §The payment, §The cosigner, through a member's own handler and the confiscation rebuild:
//! whose offer an uncredited payment's evidence shows, and what our own chain says of the payment.
//! The verdicts themselves: deposits-core's `offer_evidence_vector`.

use std::sync::atomic::Ordering;

use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use bitcoin::{Address, Network, OutPoint, Transaction, Txid};
use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
use deposits_core::messages::LedgerOperation;

use super::acquisition_tests::{kp, with_vault};
use super::armers::{GroundsVerdicts, Verdict};
use super::confiscation_rebuild::rebuild_arm_set;
use super::second_dispute_tests::Fixture;
use super::test_net::{Chain, FakeChain, TestNet, TestNode};
use crate::chain_backend::ChainOracle;

/// The terms every offer of these tests is signed with, sats.
const RANGE: (u64, u64) = (1, 10_000_000);

/// Evidence against `op` of an offer it signed (`signed`) and `by` cosigned, everything but its
/// signatures as `evidence` has it.
pub(crate) fn sign_offer_evidence(
    proof: &mut FraudProof,
    op: &Keypair,
    by: &Keypair,
    signed: bool,
) {
    use deposits_core::signature_utils as sigs;
    let ledger_id = proof.ledger_id.clone();
    let FraudEvidence::UncreditedOnchain {
        offer_id,
        deposit_id,
        funding_address,
        deadline_block,
        cosigner_pubkey,
        cosigner_ledger_hash,
        cosign_signature,
        min_sats,
        max_sats,
        operator_signature,
        ..
    } = &mut proof.evidence
    else {
        panic!("not offer evidence")
    };
    fn bytes<const N: usize>(h: &str) -> [u8; N] {
        hex::decode(h).unwrap().try_into().unwrap()
    }
    let sign = |digest: [u8; 32], by: &Keypair| {
        let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(digest), by);
        sig.serialize()
    };
    let (offer, deposit, tip) = (
        bytes(offer_id),
        bytes(deposit_id),
        bytes(cosigner_ledger_hash),
    );
    let digest = if signed {
        let terms = sigs::offer_digest(
            &ledger_id,
            &offer,
            &deposit,
            funding_address,
            *deadline_block,
            RANGE.0,
            RANGE.1,
        );
        let sig = sign(terms, op);
        (*min_sats, *max_sats) = (Some(RANGE.0), Some(RANGE.1));
        *operator_signature = Some(hex::encode(sig));
        sigs::signed_offer_cosign_digest(&terms, &op.public_key(), &sig, &tip)
    } else {
        (*min_sats, *max_sats, *operator_signature) = (None, None, None);
        sigs::offer_cosign_signing_message(
            &ledger_id,
            &offer,
            &deposit,
            &op.public_key(),
            funding_address,
            *deadline_block,
            &tip,
        )
    };
    *cosigner_pubkey = by.public_key().to_string();
    *cosign_signature = hex::encode(sign(digest, by));
}

/// An honest operator's ledger, member `m` (and two who run no node) in its quorum, its last update
/// 80 blocks after the tip at which `pay` pays.
pub(crate) struct World {
    pub(crate) net: TestNet,
    pub(crate) m: TestNode,
    pub(crate) chain: Chain,
    pub(crate) address: Address,
}

impl World {
    pub(crate) async fn new() -> Self {
        let net = TestNet::new(100).await;
        let m = net.node(10).await;
        let seats: Vec<(Keypair, String)> = [m.kp, kp(11), kp(12)]
            .iter()
            .map(|k| (*k, hex::encode(Chain::open(k, "bcrt1qown", 0, 0).id)))
            .collect();
        let mut chain = with_vault(
            &net,
            &kp(1),
            "bcrt1qop",
            &seats,
            5000,
            20_000_000_000,
            30_000_000_000,
        );
        chain.push(
            &kp(1),
            LedgerOperation::QuorumJoin {
                operator_id: kp(1).public_key(),
                ledger_id: "x".into(),
                membership_expires: 5000,
            },
            180,
            &[&m.kp, &kp(11), &kp(12)],
        );
        m.hold(&chain);
        let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
        own.push(
            &m.kp,
            LedgerOperation::QuorumJoin {
                operator_id: kp(1).public_key(),
                ledger_id: hex::encode(chain.id),
                membership_expires: 5000,
            },
            20,
            &[],
        );
        m.hold(&own);
        assert!(m.node.is_quorum_member_of_ledger(&hex::encode(chain.id)));
        let key = kp(40).x_only_public_key().0;
        let address = Address::p2tr(&Secp256k1::new(), key, None, Network::Regtest);
        World {
            net,
            m,
            chain,
            address,
        }
    }

    /// `sats` to the address the offers name, confirmed in the tip's block.
    pub(crate) fn pay(&self, sats: u64) -> OutPoint {
        self.net.chain.fund(self.address.script_pubkey(), sats)
    }

    /// The evidence that the operator never credited `paid`, with an offer it made and `by` cosigned.
    pub(crate) fn proof(&self, by: &Keypair, paid: OutPoint, sats: u64) -> FraudProof {
        let (op, ledger_id) = (kp(1).public_key(), hex::encode(self.chain.id));
        let descriptor = format!("pk({})", kp(99).public_key());
        let deposit_id = deposits_core::compute_deposit_id(&descriptor);
        let funding_address = self.address.to_string();
        let mut proof = FraudProof {
            proof_type: FraudProofType::UncreditedOnchainPayment,
            accused: op.to_string(),
            ledger_id,
            evidence: FraudEvidence::UncreditedOnchain {
                offer_id: hex::encode([5; 32]),
                deposit_id: hex::encode(deposit_id),
                descriptor,
                funding_address,
                accused_operator_pubkey: op.to_string(),
                deadline_block: 500,
                cosigner_pubkey: String::new(),
                cosigner_ledger_hash: hex::encode([6; 32]),
                cosign_signature: String::new(),
                txid: hex::encode(paid.txid.to_byte_array()),
                vout: paid.vout,
                amount_sats: sats,
                confirmed_at_block_hash: FakeChain::hash_at(100),
                required_confirmations: 6,
                proof_sequence: self.chain.updates.last().unwrap().sequence_number,
                min_sats: None,
                max_sats: None,
                operator_signature: None,
            },
        };
        sign_offer_evidence(&mut proof, &kp(1), by, true);
        proof
    }

    /// The member receives `proof`; whether it then disputes the ledger.
    pub(crate) async fn receives(&self, proof: &FraudProof) -> bool {
        self.m
            .node
            .handle_fraud_proof(crate::nostr::FraudProofEvent {
                broadcast: FraudBroadcast {
                    embedding: None,
                    causal_chain: vec![],
                    proof: proof.clone(),
                },
                event_id: String::new(),
                sender: String::new(),
            })
            .await;
        self.disputing()
    }

    pub(crate) fn disputing(&self) -> bool {
        let id = hex::encode(self.chain.id);
        let ledgers = self.m.node.handler.ledgers.lock().unwrap();
        ledgers.keys().any(|k| k.starts_with(&id) && *k != id)
    }

    pub(crate) fn parked(&self) -> usize {
        self.m.node.parked_fraud_proofs.lock().unwrap().len()
    }
}

/// Each was enough before to have every member confiscate an honest operator's vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_honest_operator_is_not_framed() {
    let w = World::new().await;
    let paid = w.pay(9000);
    w.net.mine(80, &[&w.m]);
    let never = OutPoint::new(Txid::from_byte_array([0xde; 32]), 0);
    for (what, p) in [
        (
            "a stranger's cosignature on a real payment",
            w.proof(&kp(77), paid, 9000),
        ),
        ("a payment that never was", w.proof(&kp(11), never, 9000)),
        ("more than was paid", w.proof(&kp(11), paid, 90_000)),
    ] {
        assert!(!w.receives(&p).await, "{what}");
        assert_eq!(w.parked(), 0, "{what}: refused, not kept");
    }
}

/// A seated member cosigns an offer its operator never made, naming an address somebody else was paid
/// at. Nobody paid the operator, and its signature is not on the offer (DEP-10): no evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_is_not_convicted_of_a_payment_between_strangers() {
    let mut w = World::new().await;
    let payee = kp(88).x_only_public_key().0;
    w.address = Address::p2tr(&Secp256k1::new(), payee, None, Network::Regtest);
    let paid = w.pay(9000);
    w.net.mine(80, &[&w.m]);
    let mut p = w.proof(&kp(11), paid, 9000);
    sign_offer_evidence(&mut p, &kp(1), &kp(11), false);
    assert!(!w.receives(&p).await, "a payment between strangers");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_never_credited_still_convicts() {
    let w = World::new().await;
    let paid = w.pay(9000);
    w.net.mine(80, &[&w.m]);
    assert!(w.receives(&w.proof(&kp(11), paid, 9000)).await);
}

/// While the chain cannot show the payment there is no verdict: the proof is kept, a lottery
/// cosigner holds the disputant's grounds unknown, and once the chain answers both are judged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_chain_cannot_show_yet_is_judged_again() {
    let w = World::new().await;
    let paid = w.pay(9000);
    w.net.mine(80, &[&w.m]);
    let p = w.proof(&kp(11), paid, 9000);
    let mut fork = w.chain.clone();
    let last_valid_sequence = fork.updates.last().unwrap().sequence_number;
    let body = FraudBroadcast {
        embedding: None,
        causal_chain: vec![],
        proof: p.clone(),
    };
    fork.push(
        &kp(12),
        LedgerOperation::DisputeEnter {
            last_valid_sequence,
            reason: "uncredited_onchain_payment".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: Some(p.proof_hash()),
            fraud_proof: Some(serde_json::to_string(&body).unwrap()),
        },
        180,
        &[],
    );
    let entered = kp(12).public_key();

    w.net.chain.blind.store(true, Ordering::Relaxed);
    assert!(!w.receives(&p).await);
    assert_eq!(w.parked(), 1);
    let g = w.m.node.grounds_verdicts(&fork.updates).await;
    assert_eq!(g.by_key[&entered].0, Verdict::Unknown, "{g:?}");

    w.net.chain.blind.store(false, Ordering::Relaxed);
    let g = w.m.node.grounds_verdicts(&fork.updates).await;
    assert_eq!(g.by_key[&entered].0, Verdict::Grounded, "{g:?}");
    w.m.node
        .parked_fraud_proofs
        .lock()
        .unwrap()
        .progress_rejudge = std::time::Duration::ZERO;
    w.m.node.rejudge_parked_fraud_proofs().await;
    assert!(w.disputing());
    assert_eq!(w.parked(), 0);
}

/// Copies of `b` that anybody can make, each with one thing its proof hash leaves out spoiled.
pub(crate) fn spoiled(b: &FraudBroadcast) -> Vec<(String, FraudBroadcast)> {
    use serde_json::{json, Value};
    let whole = serde_json::to_value(b).unwrap();
    let kind = whole["proof"]["evidence"].as_object().unwrap().keys().next().unwrap().clone();
    let mut at: Vec<(String, Value)> = whole["proof"]["evidence"][&kind]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| {
            let other = match v {
                Value::String(_) => json!("00"),
                Value::Number(n) => json!(n.as_u64().unwrap() + 1),
                _ => json!(["zz"]),
            };
            (format!("/proof/evidence/{kind}/{k}"), other)
        })
        .collect();
    // left out of the JSON when there is none
    if kind == "UncreditedMigration" {
        let path = format!("/proof/evidence/{kind}/source_chain");
        at.retain(|(p, _)| *p != path);
        at.extend([json!(["zz"]), json!(["00"])].map(|v| (path.clone(), v)));
    }
    let id = &b.proof.ledger_id;
    at.push((
        "/embedding".into(),
        json!({"ledger_id": id, "sequence": 0, "update_hash": "00", "field": "x"}),
    ));
    at.push((
        "/causal_chain".into(),
        json!([{"ledger_id": id, "sequence": 0, "update_hash": "00", "member_ledger_hash": "00",
                "source_ledger_id": "00"}]),
    ));
    let made = at.into_iter().filter_map(|(path, v)| {
        let mut copy = whole.clone();
        let (parent, field) = path.rsplit_once('/').unwrap();
        copy.pointer_mut(parent).unwrap()[field] = v;
        let copy: FraudBroadcast = serde_json::from_value(copy).ok()?;
        (copy.proof.proof_hash() == b.proof.proof_hash()).then_some((field.to_string(), copy))
    });
    made.collect()
}

/// A proof's hash does not cover all it is judged by. A copy with the same hash, and any of the rest
/// spoiled, neither keeps a true proof that cannot be judged yet from waiting nor ends its wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_spoiled_copy_ends_no_proofs_wait() {
    let mut lost = Vec::new();
    let mut tried = 0;
    for n in 0.. {
        let w = World::new().await;
        let p = w.proof(&kp(11), w.pay(9000), 9000);
        w.net.mine(80, &[&w.m]);
        let b = FraudBroadcast {
            embedding: None,
            causal_chain: vec![],
            proof: p,
        };
        let copies = spoiled(&b);
        let Some((field, copy)) = copies.get(n / 2) else {
            break;
        };
        tried += 1;
        let order = if n % 2 == 0 { [&b, copy] } else { [copy, &b] };
        w.net.chain.blind.store(true, Ordering::Relaxed);
        for b in order {
            let fp = crate::nostr::FraudProofEvent {
                broadcast: b.clone(),
                event_id: String::new(),
                sender: String::new(),
            };
            w.m.node.handle_fraud_proof(fp).await;
        }
        w.net.chain.blind.store(false, Ordering::Relaxed);
        w.m.node.parked_fraud_proofs.lock().unwrap().progress_rejudge = std::time::Duration::ZERO;
        w.m.node.rejudge_parked_fraud_proofs().await;
        if !w.disputing() {
            lost.push(format!("{field}, {}", ["after", "before"][n % 2]));
        }
    }
    assert!(tried >= 16, "{tried}");
    assert!(lost.is_empty(), "{tried} tried, lost: {lost:#?}");
}

/// The winner of the ledger owes what its confiscation left unpaid: a payment its own chain shows,
/// and nothing on a fork's record alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_winner_owes_the_payments_its_chain_shows() {
    let w = World::new().await;
    let paid = w.pay(9000);
    w.net.mine(80, &[&w.m]);
    let never = OutPoint::new(Txid::from_byte_array([0xde; 32]), 0);
    let conf = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1000),
            script_pubkey: w.m.script(),
        }],
    };
    let conf = w.net.chain.confirm(conf);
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
        record(w.proof(&kp(11), never, 5000)),
        record(w.proof(&kp(11), paid, 9000)),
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
    let id = hex::encode(won.id);
    let (owed, _) = w.m.node.residue_owed(&id).await.unwrap().unwrap();
    match &owed.items[..] {
        [super::residue::Item {
            msats: 9_000_000,
            duty: true,
            kind: super::residue::ItemKind::Payment { out, .. },
        }] => assert_eq!(*out, paid),
        _ => panic!("{owed:?}"),
    }
}

/// `offer_confiscation.json`: three payments proven uncredited, two of them to one deposit, on a
/// ledger that never accepted a migration. cl-deposits' confiscation, byte for byte.
#[test]
fn the_confiscation_pays_what_the_chain_shows_was_paid() {
    let f = Fixture::of(
        serde_json::from_str(include_str!(
            "../../../deposits-core/tests/vectors/offer_confiscation.json"
        ))
        .unwrap(),
    );
    let d = &f.v["dispute"];
    let lid: [u8; 32] = hex::decode(f.v["ledger_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let tx: Transaction =
        deserialize(&hex::decode(d["confiscation"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(
        tx.compute_txid().to_string(),
        d["landed"]["txid"].as_str().unwrap()
    );
    let landed = d["landed"]["height"].as_u64().unwrap() as u32;
    let chain = f.at(landed);
    let ups = f.then("dispute");
    let grounds = GroundsVerdicts::with_verifier(&ups, |b| {
        let mut base: Vec<_> = ups.clone();
        base.retain(|u| u.sequence_number <= d["fork_point"].as_u64().unwrap());
        match deposits_core::fraud::verify_uncredited_onchain(&b.proof, &base, &ChainOracle(&chain))
        {
            Ok(_) => (Verdict::Grounded, String::new()),
            Err(e) => (Verdict::Ungrounded, e),
        }
    });
    let rebuild = |t: &Transaction| {
        rebuild_arm_set(
            &chain,
            &lid,
            &ups,
            Network::Signet,
            t,
            Some(landed),
            &grounds,
        )
    };
    let mut armers: Vec<String> = rebuild(&tx)
        .expect("the same bytes")
        .iter()
        .map(|(k, ..)| k.x_only_public_key().0.to_string())
        .collect();
    armers.sort();
    let want: Vec<String> = serde_json::from_value(d["armers"].clone()).unwrap();
    assert_eq!(armers, want);
    let mut short = tx.clone();
    short.output[1].value -= bitcoin::Amount::from_sat(1);
    assert!(rebuild(&short).is_err(), "a payment a sat short");
}

/// A node's own offer on a ledger it operates: `max` 50 000 sats, `min` 1 000, deadline 110.
pub(super) fn offered(
    m: &TestNode,
    ledger: &Chain,
    offer_id: [u8; 32],
    status: deposits_core::types::DepositOfferStatus,
) -> Address {
    let descriptor = format!("pk({})", kp(99).public_key());
    let key = Keypair::from_seckey_slice(&Secp256k1::new(), &offer_id).unwrap();
    let address = Address::p2tr(
        &Secp256k1::new(),
        key.x_only_public_key().0,
        None,
        Network::Regtest,
    );
    let mut offer = deposits_core::types::DepositOffer {
        operator_id: m.pk(),
        ledger_id: hex::encode(ledger.id),
        deposit_id: deposits_core::compute_deposit_id(&descriptor),
        descriptor,
        funding_address: address.to_string(),
        max_amount_sats: 50_000,
        min_amount_sats: 1_000,
        deadline_block: 110,
        created_at_block: 100,
        offer_id,
        operator_signature: [0; 64],
        fees: None,
        transfer_fees: None,
    };
    offer.operator_signature = Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(offer.digest()), &m.kp)
        .serialize();
    m.node
        .deposit_offers
        .lock()
        .unwrap()
        .insert(offer_id, (offer, status));
    address
}

/// DEP-10 §Completion: the operator owes a credit to every output that pays an offer's address
/// and confirms by its deadline, and DEP-06 convicts it of each one it leaves out. It credited the
/// first payment it found and then held the offer completed: a second payment, a second output of
/// one transaction, and a payment confirmed by the deadline of an offer it had already marked
/// expired all went uncredited. Each is credited now, once, and nothing after the deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_payment_an_offer_is_owed_is_credited_once() {
    use deposits_core::types::DepositOfferStatus;
    let net = TestNet::new(100).await;
    let mut m = net.node(10).await;
    let mine = Chain::open(&m.kp, "bcrt1qmine", 20_000_000_000, 30_000_000_000);
    m.hold(&mine);
    m.start().await;
    let id = hex::encode(mine.id);
    let deposit = deposits_core::compute_deposit_id(&format!("pk({})", kp(99).public_key()));
    let credits = || -> Vec<u64> {
        super::test_net::ops(&m.ledger(&id).history)
            .into_iter()
            .filter_map(|op| match op {
                LedgerOperation::OnchainCredit { amount, .. } => Some(amount),
                _ => None,
            })
            .collect()
    };
    let balance = || m.ledger(&id).state.deposits[&deposit].balance;

    let open = offered(&m, &mine, [5; 32], DepositOfferStatus::Pending);
    net.chain.fund(open.script_pubkey(), 9000);
    m.node.auto_complete_deposits().await;
    assert_eq!(credits(), [9_000_000]);

    // a second payment, and one transaction paying the address twice
    net.mine(1, &[&m]);
    net.chain.fund(open.script_pubkey(), 7000);
    let pay = |sats| bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(sats),
        script_pubkey: open.script_pubkey(),
    };
    net.chain.confirm(Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![],
        output: vec![pay(3000), pay(4000)],
    });
    m.node.auto_complete_deposits().await;
    let mut got = credits();
    got.sort();
    assert_eq!(got, [3_000_000, 4_000_000, 7_000_000, 9_000_000]);
    assert_eq!(balance(), 23_000_000);

    // nothing is credited twice, by the watch or by a completion that names it again
    net.mine(1, &[&m]);
    m.node.auto_complete_deposits().await;
    let again = net.chain.fund(open.script_pubkey(), 2000);
    assert_eq!(
        m.node
            .complete_deposit_offer(&[5; 32], again.txid.to_string(), 0)
            .await
            .unwrap(),
        25_000_000
    );
    assert_eq!(
        m.node
            .complete_deposit_offer(&[5; 32], again.txid.to_string(), 0)
            .await
            .unwrap(),
        25_000_000
    );
    assert_eq!(credits().len(), 5);

    // an offer we hold expired still owes what confirmed by its deadline; not what came after
    let lapsed = offered(
        &m,
        &mine,
        [6; 32],
        DepositOfferStatus::Expired {
            expired_at_block: 111,
        },
    );
    net.mine(8, &[&m]);
    assert_eq!(net.chain.tip(), 110);
    net.chain.fund(lapsed.script_pubkey(), 6000);
    net.mine(1, &[&m]);
    let late = net.chain.fund(lapsed.script_pubkey(), 8000);
    m.node.auto_complete_deposits().await;
    assert_eq!(balance(), 31_000_000);
    assert!(m
        .node
        .complete_deposit_offer(&[6; 32], late.txid.to_string(), 0)
        .await
        .unwrap_err()
        .to_string()
        .contains("after the offer's deadline"));
    assert_eq!(credits().len(), 6);
}

/// The offer watch reads each new block once and matches its outputs against every watched
/// address. It asked the backend for the unspent outputs at each offer's address, once per offer
/// per block (bitcoind: `scantxoutset`, which flushes the chainstate under `cs_main`), and so
/// never saw a payment that was spent before it looked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_offer_watch_reads_blocks_not_the_utxo_set() {
    use crate::chain_backend::ChainBackend;
    use deposits_core::types::DepositOfferStatus;
    use std::sync::atomic::Ordering::Relaxed;
    let net = TestNet::new(100).await;
    let mut m = net.node(10).await;
    let mine = Chain::open(&m.kp, "bcrt1qmine", 20_000_000_000, 30_000_000_000);
    m.hold(&mine);
    m.start().await;
    let id = hex::encode(mine.id);
    let deposit = deposits_core::compute_deposit_id(&format!("pk({})", kp(99).public_key()));
    let balance = || {
        m.ledger(&id)
            .state
            .deposits
            .get(&deposit)
            .map_or(0, |d| d.balance)
    };
    let spend = |o: bitcoin::OutPoint| Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: o,
            ..Default::default()
        }],
        output: vec![],
    };

    // paid, and spent again before the watch looks
    let open = offered(&m, &mine, [5; 32], DepositOfferStatus::Pending);
    net.mine(1, &[&m]);
    let paid = net.chain.fund(open.script_pubkey(), 3000);
    net.mine(1, &[&m]);
    net.chain.confirm(spend(paid));
    assert!(
        net.chain
            .find_unspent_outputs_at(&open.script_pubkey())
            .unwrap()
            .is_empty(),
        "the coin is gone from the UTXO set"
    );
    m.node.auto_complete_deposits().await;
    assert_eq!(
        balance(),
        3_000_000,
        "a payment spent before the watch saw it"
    );
    assert_eq!(m.node.load_offer_watch().scanned, Some(102));

    // one read per new block, whatever the number of offers, and no scan by script
    let reads = |blocks: u32| {
        net.chain.block_reads.store(0, Relaxed);
        net.chain.script_scans.store(0, Relaxed);
        let (net, m) = (&net, &m);
        async move {
            for _ in 0..blocks {
                net.mine(1, &[m]);
                m.node.auto_complete_deposits().await;
            }
            (
                net.chain.block_reads.load(Relaxed),
                net.chain.script_scans.load(Relaxed),
            )
        }
    };
    assert_eq!(reads(3).await, (3, 0), "one offer");
    for n in 20..32u8 {
        offered(&m, &mine, [n; 32], DepositOfferStatus::Pending);
    }
    assert_eq!(reads(3).await, (3, 0), "thirteen offers");
    net.chain.block_reads.store(0, Relaxed);
    m.node.auto_complete_deposits().await;
    assert_eq!(net.chain.block_reads.load(Relaxed), 0, "no new block");
    assert_eq!(net.chain.tip(), 108);

    // a reorganisation: the block we scanned is replaced by one that pays the offer
    net.chain.reorg(
        108,
        Some(Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::from_consensus(77),
            input: vec![],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(2000),
                script_pubkey: open.script_pubkey(),
            }],
        }),
    );
    net.mine(1, &[&m]);
    for _ in 0..3 {
        m.node.auto_complete_deposits().await;
    }
    assert_eq!(
        balance(),
        5_000_000,
        "a payment in the block that replaced one we had scanned"
    );
    assert_eq!(m.node.load_offer_watch().scanned, Some(109));

    // behind (a restart reads the same file): a bounded number of blocks a pass, each once,
    // and what confirmed by the deadline while we were away is still owed
    net.chain.fund_at(110, open.script_pubkey(), 1500);
    net.chain.fund_at(111, open.script_pubkey(), 9999);
    net.mine(60, &[&m]);
    net.chain.block_reads.store(0, Relaxed);
    m.node.auto_complete_deposits().await;
    assert_eq!(
        net.chain.block_reads.load(Relaxed),
        crate::node::Node::OFFER_WATCH_BLOCKS_PER_PASS
    );
    for _ in 0..5 {
        m.node.auto_complete_deposits().await;
    }
    assert_eq!(net.chain.block_reads.load(Relaxed), 60);
    assert_eq!(
        balance(),
        6_500_000,
        "paid by the deadline while the watch was behind"
    );

    // the scan on record lost: it starts again from the offers' own heights, credits nothing twice
    m.node
        .save_offer_watch(&super::auto_tasks::OfferWatch::default())
        .unwrap();
    let credits = m.ledger(&id).history.len();
    for _ in 0..5 {
        m.node.auto_complete_deposits().await;
    }
    assert_eq!(m.ledger(&id).history.len(), credits);
    assert_eq!(m.node.load_offer_watch().scanned, Some(169));
}

/// An offer paid again and again (2026-12-16, found by review). Every output that pays an offer's
/// address by its deadline is owed its own credit, while a promise holds the offer's maximum
/// once: whoever held one offer paid it until the credits filled the reserves, then once more,
/// and the honest operator, unable to credit that payment, was convicted on it. It now credits
/// what its room holds, and 1 msat of a slack nothing else may take when it holds nothing
/// (DEP-06 judges that a credit names the output, not its amount). As cl-deposits' gate "an
/// offer paid past the ledger's room is credited what the room holds, and convicts no one".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offer_paid_past_the_room_is_credited_what_the_room_holds() {
    use deposits_core::types::DepositOfferStatus;
    let net = TestNet::new(100).await;
    let mut m = net.node(10).await;
    let mine = Chain::open(&m.kp, "bcrt1qmine", 15_600_000, 23_400_000);
    m.hold(&mine);
    m.start().await;
    let id = hex::encode(mine.id);
    let open = offered(&m, &mine, [5; 32], DepositOfferStatus::Pending);
    let paid: Vec<_> = (0..4)
        .map(|_| net.chain.fund(open.script_pubkey(), 9000))
        .collect();
    for _ in 0..3 {
        m.node.auto_complete_deposits().await;
        net.mine(1, &[&m]);
    }
    let history = m.ledger(&id).history;
    let credits: Vec<u64> = super::test_net::ops(&history)
        .into_iter()
        .filter_map(|op| match op {
            LedgerOperation::OnchainCredit { amount, .. } => Some(amount),
            _ => None,
        })
        .collect();
    assert_eq!(
        credits,
        [9_000_000, 5_600_000, 1, 1],
        "one in full, what the room had left, then 1 msat each from the slack"
    );
    for p in &paid {
        let txid = bitcoin::hashes::Hash::to_byte_array(p.txid);
        assert!(
            deposits_core::fraud::onchain_credit_seq(&history, &txid, p.vout).is_some(),
            "a credit names every payment, so none convicts"
        );
    }
    assert!(m.node.load_offer_watch().owed.is_empty());
}

/// One payment, credited once (2026-12-16, found by review). A wallet names its payment
/// (`complete_offer`) as the watch reads the block. Each read "credited already?" from the
/// history and committed through the actor with nothing looking again in between, so one
/// payment got two `OnchainCredit`s, both cosigned. They share a lock now (`credit_lock`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_named_as_the_watch_reads_it_is_credited_once() {
    use deposits_core::types::DepositOfferStatus;
    let net = TestNet::new(100).await;
    let mut m = net.node(10).await;
    let mine = Chain::open(&m.kp, "bcrt1qmine", 20_000_000_000, 30_000_000_000);
    m.hold(&mine);
    m.start().await;
    let id = hex::encode(mine.id);
    let deposit = deposits_core::compute_deposit_id(&format!("pk({})", kp(99).public_key()));
    let open = offered(&m, &mine, [5; 32], DepositOfferStatus::Pending);
    let twice = || {
        let mut seen = std::collections::HashMap::new();
        for op in super::test_net::ops(&m.ledger(&id).history) {
            if let LedgerOperation::OnchainCredit { txid, vout, .. } = op {
                *seen.entry((txid, vout)).or_insert(0u32) += 1;
            }
        }
        seen.values().filter(|n| **n > 1).count()
    };
    let mut paid = 0u64;
    let mut last = String::new();
    for i in 0..8u64 {
        if i > 0 {
            net.mine(1, &[&m]);
        }
        let txid = net.chain.fund(open.script_pubkey(), 2000 + i).txid;
        paid += (2000 + i) * 1000;
        last = txid.to_string();
        // the watch, the wallet's completion (twice: a wallet retries), and the watch again
        let mut tasks = Vec::new();
        for named in [false, true, true, false] {
            let (node, txid) = (m.node.clone(), txid.to_string());
            tasks.push(tokio::spawn(async move {
                if named {
                    let _ = node.complete_deposit_offer(&[5; 32], txid, 0).await;
                } else {
                    node.auto_complete_deposits().await;
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    }
    assert_eq!(twice(), 0, "a payment credited twice");
    assert_eq!(m.ledger(&id).state.deposits[&deposit].balance, paid);

    // A crash between the credit and its record: the ledger holds the credit, the offer's
    // record and the watch's place do not. Neither path credits it again.
    m.node
        .deposit_offers
        .lock()
        .unwrap()
        .get_mut(&[5; 32])
        .unwrap()
        .1 = DepositOfferStatus::Pending;
    m.node
        .save_offer_watch(&super::auto_tasks::OfferWatch::default())
        .unwrap();
    for _ in 0..3 {
        m.node.auto_complete_deposits().await;
    }
    let _ = m.node.complete_deposit_offer(&[5; 32], last, 0).await;
    assert_eq!(twice(), 0, "credited again after its record was lost");
    assert_eq!(m.ledger(&id).state.deposits[&deposit].balance, paid);

    // Member policy (never judged): no cosignature for a second credit of a payment to an
    // offer. A credit that names no address is the operator's own word and may repeat.
    let ledger = m.ledger(&id);
    let credit = super::test_net::ops(&ledger.history)
        .into_iter()
        .find(|op| matches!(op, LedgerOperation::OnchainCredit { .. }))
        .unwrap();
    assert!(ledger.repeat_credit_refusal(&credit).is_some());
    let LedgerOperation::OnchainCredit {
        txid,
        vout,
        deposit_id,
        amount,
        ..
    } = credit.clone()
    else {
        unreachable!()
    };
    let again = |vout, funding_address: &str| LedgerOperation::OnchainCredit {
        txid,
        vout,
        deposit_id,
        amount,
        funding_address: funding_address.to_string(),
        commitment: None,
    };
    assert!(ledger.repeat_credit_refusal(&again(vout, "")).is_none());
    assert!(ledger
        .repeat_credit_refusal(&again(vout + 1, &open.to_string()))
        .is_none());
    assert!(ledger
        .repeat_credit_refusal(&LedgerOperation::Batch(vec![
            again(vout + 1, &open.to_string()),
            again(vout + 1, &open.to_string())
        ]))
        .is_some());
}

/// One uncredited payment, its proof on the relays under both forms of the accused's key (DEP-06
/// "The accused is a party, not 33 bytes"), the form that is not as made heard first, and once more
/// with its txid in capitals, which is no proof (DEP-06 "Hex in a proof is lower-case": read as one
/// it was a second record of the payment): one `DisputeEnter`, one `ObligationRecord`, one arm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_payment_proven_in_every_form_is_owed_once() {
    let mut w = World::new().await;
    w.net.chain.fund(w.m.script(), 1_000_000_000);
    let paid = w.pay(9000);
    w.net.mine(80, &[&w.m]);
    let made = w.proof(&kp(11), paid, 9000);
    let mut other = made.clone();
    other.accused = {
        let mut k = hex::decode(&made.accused).unwrap();
        k[0] ^= 1;
        hex::encode(k)
    };
    let mut capitals = made.clone();
    if let FraudEvidence::UncreditedOnchain { txid, .. } = &mut capitals.evidence {
        *txid = txid.to_uppercase();
    }
    assert_ne!(made.proof_hash(), other.proof_hash());
    assert_eq!(made.same_fault(), other.same_fault());

    w.m.start().await;
    let stranger = crate::nostr::NostrTransport::new(kp(81).secret_key(), vec![w.net.relay.clone()])
        .await
        .unwrap();
    for p in [&other, &capitals, &made] {
        let b = FraudBroadcast { embedding: None, causal_chain: vec![], proof: p.clone() };
        stranger.broadcast_fraud_proof(&b).await.unwrap();
    }
    assert!(w.receives(&other).await, "the member disputes on the other form of the accused");
    let text = serde_json::to_string(&capitals).unwrap();
    let read = serde_json::from_str::<FraudProof>(&text);
    assert!(read.is_err_and(|e| e.to_string().contains(deposits_core::fraud::UPPER_CASE_HEX)));
    for p in [&made, &other, &made] {
        w.m.node.auto_rearm_disputes().await;
        w.net.mine(1, &[&w.m]);
        w.receives(p).await;
    }
    let id = hex::encode(w.chain.id);
    let forks: Vec<String> = {
        let ledgers = w.m.node.handler.ledgers.lock().unwrap();
        ledgers.keys().filter(|k| k.starts_with(&id) && **k != id).cloned().collect()
    };
    assert_eq!(forks.len(), 1, "one fork");
    let count = |want: fn(&LedgerOperation) -> bool| {
        use deposits_core::TlvDecode;
        w.m.ledger(&forks[0])
            .history
            .iter()
            .filter(|u| u.operator_id == w.m.pk())
            .filter(|u| LedgerOperation::tlv_decode(&u.message).is_ok_and(|o| want(&o)))
            .count()
    };
    assert_eq!(
        (
            count(|o| matches!(o, LedgerOperation::DisputeEnter { .. })),
            count(|o| matches!(o, LedgerOperation::ObligationRecord { .. })),
            count(|o| matches!(o, LedgerOperation::DisputeArmed { .. })),
        ),
        (1, 1, 1),
        "entries, records, arms"
    );
}

/// While the chain cannot show the payment, the proof under both forms of the accused's key waits
/// in one place: one thing awaits a verdict, and both leave when the chain answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_forms_of_a_proof_wait_in_one_place() {
    let w = World::new().await;
    let paid = w.pay(9000);
    w.net.mine(80, &[&w.m]);
    let made = w.proof(&kp(11), paid, 9000);
    let mut other = made.clone();
    other.accused = {
        let mut k = hex::decode(&made.accused).unwrap();
        k[0] ^= 1;
        hex::encode(k)
    };
    w.net.chain.blind.store(true, Ordering::Relaxed);
    assert!(!w.receives(&other).await);
    assert!(!w.receives(&made).await);
    let waiting: Vec<String> = (w.m.node.awaited().into_iter())
        .map(|(what, _, _)| what)
        .filter(|what| what.starts_with("fraud proof"))
        .collect();
    assert_eq!(waiting.len(), 1, "{waiting:?}");
    assert_eq!(w.parked(), 2, "two texts in that place");
}
