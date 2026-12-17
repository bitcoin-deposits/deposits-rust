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
        Self::on(TestNet::new(100).await).await
    }

    pub(crate) async fn on(net: TestNet) -> Self {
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

/// What is not on a fork before its arm is not owed by the confiscation. A relay that did not answer
/// was taken for one with no proofs, and the member armed at once without them. It waits now, and not
/// past its window: a relay that stays silent, or a crowd of proofs, keeps nobody from arming.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_whose_relays_do_not_answer_waits_to_arm() {
    for answers in [false, true] {
        let mut net = TestNet::new(100).await;
        let (relay, keep_back) = super::test_net::unfinishing(&net.relay, &[9101]).await;
        net.relay = relay;
        let w = World::on(net).await;
        w.net.chain.fund(w.m.script(), 1_000_000_000);
        let (first, second) = (w.pay(9000), w.pay(8000));
        w.net.mine(80, &[&w.m]);
        let told = FraudBroadcast {
            proof: w.proof(&kp(11), second, 8000),
            embedding: None,
            causal_chain: vec![],
        };
        let stranger = w.net.node(77).await;
        stranger.node.nostr.broadcast_fraud_proof(&told).await.unwrap();
        let id = hex::encode(w.chain.id);
        // our arms, and the payments on record before them
        let fork = || {
            let key = {
                let ledgers = w.m.node.handler.ledgers.lock().unwrap();
                ledgers.keys().find(|k| k.starts_with(&id) && **k != id).cloned()
            };
            let ops: Vec<_> = key
                .map(|k| w.m.ledger(&k).history)
                .unwrap_or_default()
                .iter()
                .filter(|u| u.operator_id == w.m.pk())
                .map(|u| deposits_core::TlvDecode::tlv_decode(&u.message).unwrap())
                .collect();
            let count = |f: fn(&LedgerOperation) -> bool| ops.iter().filter(|o| f(o)).count();
            (
                count(|o| matches!(o, LedgerOperation::DisputeArmed { .. })),
                count(|o| matches!(o, LedgerOperation::ObligationRecord { .. })),
            )
        };
        let patience = |secs| {
            let secs = std::time::Duration::from_secs(secs);
            w.m.node.nostr.set_read_timeout(secs);
        };
        keep_back.store(1_000_000, Ordering::SeqCst);
        patience(1);
        assert!(w.receives(&w.proof(&kp(11), first, 9000)).await);
        assert_eq!(fork(), (0, 0), "nothing read: not armed");
        if answers {
            keep_back.store(0, Ordering::SeqCst);
            patience(10);
            w.m.node.auto_rearm_disputes().await;
            assert_eq!(fork(), (1, 2), "read: armed, with what only the relay told of");
            continue;
        }
        // entered at 180, a window of 6 blocks
        w.net.mine(3, &[&w.m]);
        w.m.node.auto_rearm_disputes().await;
        assert_eq!(fork(), (0, 0), "three blocks before it closes");
        w.net.mine(1, &[&w.m]);
        w.m.node.auto_rearm_disputes().await;
        assert_eq!(fork().0, 1, "two before: armed all the same");
    }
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
    // anyone can copy it with a term its hash does not cover spoiled: refused, without it
    let mut spoiled = p.clone();
    let FraudEvidence::UncreditedOnchain {
        cosign_signature, ..
    } = &mut spoiled.evidence
    else {
        unreachable!()
    };
    *cosign_signature = "11".repeat(64);
    assert_eq!(spoiled.proof_hash(), p.proof_hash());
    assert!(!w.receives(&spoiled).await);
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

/// Anyone can fill a ledger's set of waiting proofs with false ones, and the relays' newest answers
/// too: the same offer, truly signed, and payments that never were. The true one is found again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn false_proofs_crowd_no_true_one_out() {
    let w = World::new().await;
    let p = w.proof(&kp(11), w.pay(9000), 9000);
    let say = |p: &FraudProof| FraudBroadcast {
        proof: p.clone(),
        embedding: None,
        causal_chain: vec![],
    };
    let stranger = w.net.node(77).await;
    stranger.node.nostr.broadcast_fraud_proof(&say(&p)).await.unwrap();
    // a relay's newest are told apart by the second
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let mut crowd = Vec::new();
    for i in 0..210u32 {
        let mut f = p.clone();
        let FraudEvidence::UncreditedOnchain { txid, .. } = &mut f.evidence else {
            unreachable!()
        };
        *txid = format!("{i:064x}");
        stranger.node.nostr.broadcast_fraud_proof(&say(&f)).await.unwrap();
        crowd.push(f);
    }
    let ledger_id = hex::encode(w.chain.id);
    let (owed, unread) =
        w.m.node.fetch_uncredited_payment_proofs(&ledger_id, &w.chain.updates).await;
    assert_eq!(unread, None);
    assert_eq!(owed.len(), 1, "what the confiscation owes is found behind them");
    let of = w.m.node.fetch_fraud_proof_type_for_ledger(&ledger_id).await;
    assert!(matches!(of, Ok(FraudProofType::UncreditedOnchainPayment)));

    // it has cosigned this ledger all along
    let ours = w.m.node.cosigned_replicas();
    w.m.node.parked_fraud_proofs.lock().unwrap().note_members(ours, None);
    w.net.chain.blind.store(true, Ordering::Relaxed);
    for f in &crowd[..super::parked_proofs::PARK_CAP_PER_LEDGER] {
        assert!(!w.receives(f).await);
    }
    assert!(!w.receives(&p).await);
    assert_eq!(w.parked(), super::parked_proofs::PARK_CAP_PER_LEDGER);
    let awaited = w.m.node.awaited();
    let proofs = awaited.iter().filter(|(what, ..)| what.starts_with("fraud proof"));
    assert_eq!(proofs.count(), super::parked_proofs::PARK_CAP_PER_LEDGER, "and no more are named");
    w.net.chain.blind.store(false, Ordering::Relaxed);
    w.m.node
        .parked_fraud_proofs
        .lock()
        .unwrap()
        .progress_rejudge = std::time::Duration::ZERO;
    w.m.node.rejudge_parked_fraud_proofs().await;
    assert!(!w.disputing(), "none of those kept was the true one");
    for _ in 0..600 {
        while let Some(fp) = w.m.node.nostr.try_recv_fraud_proof() {
            w.m.node.handle_fraud_proof(fp).await;
        }
        if w.disputing() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(w.disputing());
}

/// Anybody can make a key, open a ledger and publish a proof that names it. Neither the proofs nor the
/// ledgers they have us fetch take more room than a few do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_strangers_ledgers_takes_bounded_room() {
    let w = World::new().await;
    let ours = w.m.node.handler.ledgers.lock().unwrap().len();
    let names = |ledger: String, later: u64| FraudProof {
        proof_type: FraudProofType::StaleCosignature,
        accused: kp(1).public_key().to_string(),
        ledger_id: hex::encode(w.chain.id),
        evidence: FraudEvidence::StaleCosign {
            stale_update_sequence: 1,
            stale_update_hash: "11".repeat(32),
            declared_member_hash: "22".repeat(32),
            member_later_sequence: later,
            member_later_hash: "33".repeat(32),
            member_ledger_id: ledger,
        },
    };
    // each on the relay, by its own key
    let stranger = w.net.node(77).await;
    let mut opened = Vec::new();
    for i in 100..112u8 {
        let chain = Chain::open(&kp(i), &format!("strange {i}"), 1000, 0);
        for u in &chain.updates {
            stranger.node.nostr.broadcast_ledger_update(u).await.unwrap();
        }
        opened.push(hex::encode(chain.id));
    }
    let held = || {
        let ledgers = w.m.node.handler.ledgers.lock().unwrap();
        opened.iter().filter(|id| ledgers.contains_key(*id)).count()
    };
    let files = || {
        let dir = w.m.node.handler.data_dir.join("ledgers");
        let file = |id: &&String| dir.join(format!("{id}.jsonl")).exists();
        opened.iter().filter(file).count()
    };
    for id in &opened {
        assert!(!w.receives(&names(id.clone(), 0)).await);
        assert!(w.m.node.handler.ledgers.lock().unwrap().contains_key(id), "fetched to judge by");
    }
    use super::proof_visitors::MAX;
    assert_eq!((held(), files()), (MAX, MAX));
    assert_eq!(w.m.node.handler.ledgers.lock().unwrap().len(), ours + MAX);
    // one dropped is fetched again
    assert!(!w.receives(&names(opened[0].clone(), 0)).await);
    assert!(w.m.node.handler.ledgers.lock().unwrap().contains_key(&opened[0]));
    assert_eq!(held(), MAX);

    for i in 0..300u32 {
        let copy = names(format!("{i:064x}"), 7);
        assert!(!w.receives(&copy).await);
    }
    // these differ in what their hash leaves out: copies of one
    assert_eq!(w.parked(), super::parked_proofs::PARK_VARIANTS);
    for i in 0..300u32 {
        let mut other = names(format!("{i:064x}"), 7);
        let FraudEvidence::StaleCosign { stale_update_hash, .. } = &mut other.evidence else {
            unreachable!()
        };
        *stale_update_hash = format!("{i:064x}");
        assert!(!w.receives(&other).await);
    }
    let cap = super::parked_proofs::PARK_CAP_PER_LEDGER - 1 + super::parked_proofs::PARK_VARIANTS;
    assert_eq!(w.parked(), cap);
    assert!(w.m.node.stale_joined_ledgers.lock().unwrap().len() <= cap + 1);
}

/// A proof about a ledger we do not cosign is not kept, and found when we come to cosign it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_proofs_of_a_ledger_we_come_to_cosign_are_read() {
    let w = World::new().await;
    let p = w.proof(&kp(11), w.pay(9000), 9000);
    w.net.mine(80, &[&w.m]);
    let stranger = w.net.node(77).await;
    let b = FraudBroadcast {
        proof: p.clone(),
        embedding: None,
        causal_chain: vec![],
    };
    stranger.node.nostr.broadcast_fraud_proof(&b).await.unwrap();
    let id = hex::encode(w.chain.id);
    let take = |w: &World| w.m.node.handler.ledgers.lock().unwrap().remove(&id).unwrap();
    let replica = take(&w);
    w.m.node.parked_fraud_proofs.lock().unwrap().progress_rejudge = std::time::Duration::ZERO;
    w.m.node.rejudge_parked_fraud_proofs().await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(w.m.node.nostr.try_recv_fraud_proof().is_none(), "not ours yet");
    w.m.node.handler.ledgers.lock().unwrap().insert(id.clone(), replica);
    w.m.node.rejudge_parked_fraud_proofs().await;
    for _ in 0..100 {
        while let Some(fp) = w.m.node.nostr.try_recv_fraud_proof() {
            w.m.node.handle_fraud_proof(fp).await;
        }
        if w.disputing() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("not found");
}

/// Proofs that come faster than they are judged take bounded room, and a true one among those that
/// found none is read again and judged, though the crowd goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_true_proof_among_more_than_wait_is_found() {
    let mut w = World::new().await;
    let p = w.proof(&kp(11), w.pay(9000), 9000);
    w.net.mine(80, &[&w.m]);
    w.m.start().await;
    let stranger = w.net.node(77).await;
    let publish = |proof: FraudProof| {
        let b = FraudBroadcast {
            proof,
            embedding: None,
            causal_chain: vec![],
        };
        let nostr = &stranger.node.nostr;
        async move { nostr.broadcast_fraud_proof(&b).await.unwrap() }
    };
    // a false one: its ledger is nobody's
    let mut strange = p.clone();
    let mut crowd = 0u32;
    let mut more = |n: u32| {
        let made = (crowd..crowd + n).map(|i| {
            strange.ledger_id = format!("{i:064x}");
            strange.clone()
        });
        let made: Vec<FraudProof> = made.collect();
        crowd += n;
        made
    };
    for proof in more(300) {
        publish(proof).await;
    }
    let mut truth = String::new();
    for (i, proof) in more(100).into_iter().enumerate() {
        if i == 50 {
            truth = publish(p.clone()).await;
        }
        publish(proof).await;
    }
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    // what waits: the queue, and one page's worth of what is read again
    let mut waiting = std::collections::VecDeque::new();
    for _ in 0..128 + 32 {
        waiting.extend(w.m.node.nostr.try_recv_fraud_proof());
    }
    assert!(waiting.len() >= 128, "{}", waiting.len());
    // The first reading holds up to 400. If it began before the true one was published, the second
    // finds it, behind all that came during the first: some 4800 turns at worst.
    for _ in 0..8000 {
        // The crowd goes on faster than we judge, but slower than a relay's page a second: of one
        // second a relay gives its newest page and no more.
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        for proof in more(2) {
            publish(proof).await;
        }
        let next = waiting.pop_front().or_else(|| w.m.node.nostr.try_recv_fraud_proof());
        if let Some(fp) = next {
            let found = fp.event_id == truth;
            w.m.node.handle_fraud_proof(fp).await;
            if found {
                assert!(w.disputing());
                return;
            }
        }
    }
    panic!("not found");
}

/// Copies of a true proof take every place a proof of its hash has, before it comes, and more of them
/// come all the time. They put off neither the reading of the relays nor its judgement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_of_spoiled_copies_holds_off_no_true_proof() {
    use super::parked_proofs::PARK_VARIANTS;
    let mut w = World::new().await;
    let p = w.proof(&kp(11), w.pay(9000), 9000);
    w.net.mine(80, &[&w.m]);
    w.m.start().await;
    let stranger = w.net.node(77).await;
    // of the same hash, and waiting for an update that never comes
    let spoiled = |i: u64| {
        let mut f = p.clone();
        let FraudEvidence::UncreditedOnchain { proof_sequence, .. } = &mut f.evidence else {
            unreachable!()
        };
        *proof_sequence = 1_000_000 + i;
        assert_eq!(f.proof_hash(), p.proof_hash());
        f
    };
    let publish = |proof: FraudProof| {
        let b = FraudBroadcast {
            proof,
            embedding: None,
            causal_chain: vec![],
        };
        let nostr = &stranger.node.nostr;
        async move { nostr.broadcast_fraud_proof(&b).await.unwrap() }
    };
    let every = std::time::Duration::from_secs(1);
    {
        let ours = w.m.node.cosigned_replicas();
        let mut parked = w.m.node.parked_fraud_proofs.lock().unwrap();
        parked.note_members(ours, None);
        parked.progress_rejudge = every;
    }
    w.net.chain.blind.store(true, Ordering::Relaxed);
    let mut sent = 0;
    for _ in 0..PARK_VARIANTS {
        assert!(!w.receives(&spoiled(sent)).await);
        publish(spoiled(sent)).await;
        sent += 1;
    }
    let truth = publish(p.clone()).await;
    // it comes while the chain cannot show the payment, and is let go
    loop {
        w.m.node.nostr.process_events_with_timeout(200).await.unwrap();
        let Some(fp) = w.m.node.nostr.try_recv_fraud_proof() else { continue };
        let last = fp.event_id == truth;
        w.m.node.handle_fraud_proof(fp).await;
        if last {
            break;
        }
    }
    assert!(!w.disputing());
    assert_eq!(w.parked(), PARK_VARIANTS, "the true one found no room");
    w.net.chain.blind.store(false, Ordering::Relaxed);
    let began = std::time::Instant::now();
    while !w.disputing() {
        assert!(began.elapsed() < 20 * every, "held off by {sent} copies");
        publish(spoiled(sent)).await;
        sent += 1;
        w.m.node.nostr.process_events_with_timeout(20).await.unwrap();
        while let Some(fp) = w.m.node.nostr.try_recv_fraud_proof() {
            w.m.node.handle_fraud_proof(fp).await;
        }
        w.m.node.rejudge_parked_fraud_proofs().await;
    }
    eprintln!("judged after {:?}, {sent} copies", began.elapsed());
}

/// What a false proof costs the member that judges it, of each kind that anyone can make. By hand:
/// `cargo test --release -p deposits-node --lib what_a_false_proof_costs -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn what_a_false_proof_costs() {
    use base64::Engine;
    use deposits_core::TlvEncode;
    use nostr_sdk::prelude::*;
    for long in [10u64, 1_000, 5_000] {
        let mut w = World::new().await;
        // a ledger of somebody's, on the relay
        let mut other = Chain::open(&kp(50), "bcrt1qother", 0, 0);
        let pad = LedgerOperation::QuorumJoin {
            operator_id: kp(1).public_key(),
            ledger_id: "x".into(),
            membership_expires: 5000,
        };
        for i in 0..long {
            other.push(&kp(50), pad.clone(), 20 + i as u32 / 100, &[]);
        }
        let keys = Keys::generate();
        let events = other.updates.iter().map(|u| {
            let tag = hex::encode(&u.ledger_id[..8]);
            let body = base64::engine::general_purpose::STANDARD.encode(u.tlv_encode());
            EventBuilder::new(Kind::Custom(9100), body)
                .tag(Tag::custom(TagKind::custom("d"), [tag]))
                .custom_created_at(Timestamp::from(1_700_000_000 + u.sequence_number / 10))
                .sign_with_keys(&keys)
                .unwrap()
        });
        w.net = w.net.beside(events.collect()).await;
        let m = w.net.node(10).await;
        for _ in 0..long {
            w.chain.push(&kp(1), pad.clone(), 180, &[&w.m.kp, &kp(11), &kp(12)]);
        }
        m.hold(&w.chain);
        w.m = m;
        let payment = w.proof(&kp(11), OutPoint::new(Txid::from_byte_array([0xde; 32]), 0), 9000);
        let spend = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::ZERO,
                script_pubkey: bitcoin::ScriptBuf::new_op_return([7; 32]),
            }],
        };
        let spend = |spent: &Chain| FraudProof {
            proof_type: FraudProofType::UnauthorizedVaultSpend,
            evidence: FraudEvidence::UnauthorizedVaultSpend {
                spent_ledger_id: hex::encode(spent.id),
                governing_quorumbegin_seq: 1,
                spend_tx_hex: bitcoin::consensus::encode::serialize_hex(&spend),
                spend_block_hash: FakeChain::hash_at(100),
                prevouts: vec![],
                challenge_update: None,
                lapse_block_hash: None,
            },
            ..payment.clone()
        };
        let hex_of = |u: &deposits_core::SignedLedgerUpdate| hex::encode(u.tlv_encode());
        let carried: Vec<String> = other.updates.iter().take(300).map(hex_of).collect();
        let migration = FraudProof {
            proof_type: FraudProofType::UncreditedOnchainPayment,
            evidence: FraudEvidence::UncreditedMigration {
                source_notice_update: hex_of(&other.updates[0]),
                source_qb_update: hex_of(&other.updates[1]),
                proof_update: hex_of(&w.chain.updates[1]),
                confirmed_at_block_hash: FakeChain::hash_at(100),
                source_chain: carried,
            },
            ..payment.clone()
        };
        for (what, p) in [
            ("a payment that never was", payment.clone()),
            ("a spend that never was, of a ledger not held", spend(&other)),
            ("a migration that never was", migration),
        ] {
            let b = FraudBroadcast {
                proof: p,
                embedding: None,
                causal_chain: vec![],
            };
            let size = serde_json::to_vec(&b).unwrap().len();
            for turn in 1..=2 {
                let began = std::time::Instant::now();
                let said = w.m.node.verify_fraud_grounds(&b, u64::MAX).await;
                let took = began.elapsed().as_secs_f64() * 1000.0;
                let said = said.map_or_else(|e| e.chars().take(90).collect(), |_| "ok".to_string());
                eprintln!("COST {long:5} updates, {size:6} bytes, {what}, {turn}: {took:8.1} ms ({said})");
            }
        }
    }
}

/// `n` proofs, ten to a second from `from` on, as events: the ids tell them apart.
fn proof_events(p: &FraudProof, n: u64, from: u64) -> Vec<nostr_sdk::Event> {
    use nostr_sdk::prelude::*;
    let keys = Keys::generate();
    let made = (0..n).map(|i| {
        let mut proof = p.clone();
        proof.ledger_id = format!("{i:064x}");
        let b = FraudBroadcast {
            proof,
            embedding: None,
            causal_chain: vec![],
        };
        EventBuilder::new(Kind::Custom(9101), serde_json::to_string(&b).unwrap())
            .tag(Tag::custom(TagKind::SingleLetter(crate::nostr::TAG_LEDGER_ID), ["0".repeat(16)]))
            .custom_created_at(Timestamp::from(from + i / 10))
            .sign_with_keys(&keys)
            .unwrap()
    });
    made.collect()
}

/// However many came after it, a proof that found no room is read again: more than one reading's
/// pages (40 of 500) lie between here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_crowd_hides_a_proof_that_found_no_room() {
    let w = World::new().await;
    let p = w.proof(&kp(11), w.pay(9000), 9000);
    let events = proof_events(&p, 22_000, nostr_sdk::Timestamp::now().as_u64() + 60);
    let missed: std::collections::HashSet<String> =
        events[128..].iter().map(|e| e.id.to_hex()).collect();
    let url = super::test_net::spawn_relay_with(events).await;
    let nostr = crate::nostr::NostrTransport::new(kp(88).secret_key(), vec![url]).await.unwrap();
    nostr.start_listening().await.unwrap();
    nostr.subscribe_global().await.unwrap();
    // all have come before the first is judged
    let idle = std::time::Duration::from_secs(2);
    let mut asked = std::time::Instant::now();
    while asked.elapsed() < idle {
        asked = std::time::Instant::now();
        nostr.process_events_with_timeout(idle.as_millis() as u64).await.unwrap();
    }
    all_come(&nostr, missed).await;
}

/// `nostr` receives every one of `missed`.
async fn all_come(
    nostr: &crate::nostr::NostrTransport,
    mut missed: std::collections::HashSet<String>,
) {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(150);
    let all = missed.len();
    while !missed.is_empty() {
        assert!(std::time::Instant::now() < until, "{} of {all} did not come", missed.len());
        nostr.process_events_with_timeout(1).await.unwrap();
        while let Some(fp) = nostr.try_recv_fraud_proof() {
            missed.remove(&fp.event_id);
        }
    }
}

/// The judge of a confiscation reads so many proofs and no more, since it is waited for. Where
/// there are more, or the relay does not finish, it has no verdict: never that there is no proof.
/// One it verified before needs no relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confiscations_judge_that_has_not_read_every_proof_says_so() {
    let mut w = World::new().await;
    let p = w.proof(&kp(11), w.pay(9000), 9000);
    let crowded = hex::encode([0; 32]);
    let quiet = hex::encode([1; 32]);
    let crowd = proof_events(&p, 20_500, 1_800_000_000);
    w.net = w.net.beside(crowd).await;
    let m = w.net.node(10).await;
    m.hold(&w.chain);
    w.m = m;
    w.net.mine(80, &[&w.m]);
    let of = w.m.node.fetch_fraud_proof_type_for_ledger(&quiet).await;
    assert!(matches!(of, Err(None)), "{of:?}");
    let of = w.m.node.fetch_fraud_proof_type_for_ledger(&crowded).await;
    assert!(matches!(&of, Err(Some(why)) if why.contains("more fraud proofs")), "{of:?}");
    let (_, unread) = w.m.node.fetch_uncredited_payment_proofs(&crowded, &w.chain.updates).await;
    assert!(unread.is_some());

    // the relay, from now on, finishes no answer
    let (url, keep_back) = super::test_net::unfinishing(&w.net.relay, &[9100, 9101]).await;
    keep_back.store(1000, Ordering::SeqCst);
    w.net.relay = url;
    let cut_off = w.net.node(13).await;
    let of = cut_off.node.fetch_fraud_proof_type_for_ledger(&quiet).await;
    assert!(matches!(of, Err(Some(_))), "{of:?}");

    // what it verified itself it knows without one
    let ledger_id = hex::encode(w.chain.id);
    let b = FraudBroadcast {
        proof: p,
        embedding: None,
        causal_chain: vec![],
    };
    cut_off.hold(&w.chain);
    cut_off.node.verify_fraud_broadcast_locally(&b).await.unwrap();
    let of = cut_off.node.fetch_fraud_proof_type_for_ledger(&ledger_id).await;
    assert!(matches!(of, Ok(FraudProofType::UncreditedOnchainPayment)), "{of:?}");
}

/// Nor does a crowd at one ledger hide a proof about it, when the ledger's are read again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_crowd_at_a_ledger_hides_a_proof_about_it() {
    let w = World::new().await;
    let p = w.proof(&kp(11), w.pay(9000), 9000);
    let events = proof_events(&p, 22_000, 1_800_000_000);
    let all = events.iter().map(|e| e.id.to_hex()).collect();
    let url = super::test_net::spawn_relay_with(events).await;
    let nostr = crate::nostr::NostrTransport::new(kp(88).secret_key(), vec![url]).await.unwrap();
    assert!(nostr.receive_fraud_proofs_again(&hex::encode([0; 32])));
    all_come(&nostr, all).await;
}

/// When the owner's loop falls behind, the library drops the oldest of what came. The proofs among
/// them are read again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proofs_dropped_before_they_were_taken_in_are_read_again() {
    let w = World::new().await;
    let p = w.proof(&kp(11), w.pay(9000), 9000);
    let events = proof_events(&p, 3_000, nostr_sdk::Timestamp::now().as_u64() + 60);
    let all: std::collections::HashSet<String> = events.iter().map(|e| e.id.to_hex()).collect();
    let url = super::test_net::spawn_relay_with(events).await;
    let nostr = crate::nostr::NostrTransportBuilder::new(kp(88).secret_key())
        .relay(url)
        .event_room(512)
        .build()
        .await
        .unwrap();
    nostr.start_listening().await.unwrap();
    nostr.subscribe_global().await.unwrap();
    // all have come, and the first 2,488 are gone, before one is taken in
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    all_come(&nostr, all).await;
}

/// A reading cut far back and started again goes on to the end, and returns nothing twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reading_cut_far_back_is_finished_when_started_again() {
    let w = World::new().await;
    let p = w.proof(&kp(11), w.pay(9000), 9000);
    let events = proof_events(&p, 5_000, 1_800_000_000);
    let url = super::test_net::spawn_relay_with(events).await;
    let (url, keep_back) = super::test_net::unfinishing(&url, &[9100, 9101]).await;
    let nostr = crate::nostr::NostrTransport::new(kp(88).secret_key(), vec![url]).await.unwrap();
    let mut pages = nostr.fraud_proof_pages(&hex::encode([0; 32]));
    let mut came: Vec<String> = Vec::new();
    let mut cut = 0;
    for n in 0.. {
        if n == 6 {
            keep_back.store(1, std::sync::atomic::Ordering::SeqCst);
        }
        match pages.next().await {
            Ok(Some(page)) => came.extend(page.into_iter().map(|fp| fp.event_id)),
            Ok(None) => break,
            Err(_) => cut += 1,
        }
    }
    assert_eq!((cut, came.len()), (1, 5_000));
    came.sort();
    came.dedup();
    assert_eq!(came.len(), 5_000);
}

/// A proof that one member heard is judged by another, off the `DisputeEnter` it entered on: there is
/// no event of the proof itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proof_a_member_entered_on_is_judged_by_the_others() {
    let w = World::new().await;
    let p = w.proof(&kp(11), w.pay(9000), 9000);
    w.net.mine(80, &[&w.m]);
    let broadcast = FraudBroadcast {
        proof: p.clone(),
        embedding: None,
        causal_chain: vec![],
    };
    let last = w.chain.updates.last().unwrap();
    let enter = |by: &Keypair, fraud_proof: Option<String>| {
        let mut fork = w.chain.clone();
        let op = LedgerOperation::DisputeEnter {
            last_valid_sequence: last.sequence_number,
            reason: "uncredited_onchain_payment".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: Some(p.proof_hash()),
            fraud_proof,
        };
        fork.push(by, op, last.block_height, &[]);
        fork.updates.pop().unwrap()
    };
    let proof = serde_json::to_string(&broadcast).unwrap();
    let judged = |update: deposits_core::SignedLedgerUpdate| {
        let w = &w;
        async move {
            let update = super::verified_inbound_tests::arrived(&update);
            w.m.node.handle_ledger_update(update).await;
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            while let Some(fp) = w.m.node.nostr.try_recv_fraud_proof() {
                w.m.node.handle_fraud_proof(fp).await;
            }
            w.disputing()
        }
    };
    assert!(
        !judged(enter(&kp(66), Some(proof.clone()))).await,
        "a stranger's is nothing to us"
    );
    assert!(!judged(enter(&kp(12), None)).await, "no proof, no dispute");
    let mut other = broadcast.clone();
    other.proof.ledger_id = "ab".repeat(32);
    let other = serde_json::to_string(&other).unwrap();
    w.m.node.handle_ledger_update(super::verified_inbound_tests::arrived(&enter(&kp(12), Some(other)))).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(w.m.node.nostr.try_recv_fraud_proof().is_none(), "of another ledger");
    assert!(judged(enter(&kp(12), Some(proof))).await);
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
