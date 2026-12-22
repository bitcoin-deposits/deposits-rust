//! A spend challenge its challenger never published: the spend's signers had nothing to answer, and
//! its proof says that nobody answered. Run by whole nodes (test_net.rs), and no event is lost: the
//! operator of the spent ledger gave the rotation's `QuorumBegin` to the members that cosigned it and
//! to nobody else.

use super::acquisition_rules::VaultSpec;
use super::acquisition_tests::{begin, kp, with_vault};
use super::inbound::Judged;
use super::named_dispute_tests::state;
use super::test_net::{Chain, FakeChain, TestNet, TestNode};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::Keypair;
use bitcoin::{OutPoint, Transaction};
use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
use deposits_core::messages::LedgerOperation;
use deposits_core::tapscript_reserves::{anchor_script, ReservesSpendBuilder, TapscriptReservesBuilder};
use deposits_core::TlvEncode;
use std::time::Duration;

const RES: u64 = 20_000_000_000;
const COL: u64 = 30_000_000_000;

/// `signer` operates a ledger whose quorum `judges` are, and cosigned and signed the rotation `tx` of
/// the ledger `spent`, whose `QuorumBegin` the relay has not.
struct Hidden {
    net: TestNet,
    signer: TestNode,
    own: Chain,
    judges: Vec<TestNode>,
    spent: Chain,
    governing: u64,
    tx: Transaction,
    prevout: String,
    at: u32,
}

impl Hidden {
    async fn new() -> Hidden {
        let net = TestNet::new(1010).await;
        let mut nodes = Vec::new();
        // of even keys, the only ones a cl-deposits node has
        for seed in 60.. {
            let m = net.node(seed).await;
            if m.pk().serialize()[0] == 2 {
                nodes.push(m);
            }
            if nodes.len() == 4 {
                break;
            }
        }
        let mut signer = nodes.remove(0);
        let mut judges = nodes;
        let of = |t: &TestNode| Chain::open(&t.kp, "bcrt1qown", 0, 0);
        let quorum: Vec<_> = judges.iter().map(|j| (j.kp, hex::encode(of(j).id))).collect();
        let own = with_vault(&net, &signer.kp, "bcrt1qsigners", &quorum, 9000, RES, COL);
        // the ledger that rotates
        let op = kp(1);
        let seats: Vec<_> = [signer.kp, kp(31), kp(32)]
            .into_iter()
            .map(|k| (k, "cd".repeat(32)))
            .collect();
        let mut spent = with_vault(&net, &op, "bcrt1qrotates", &seats, 9000, RES, COL);
        let governing = spent.updates.last().unwrap().sequence_number;
        let qb = spent.ops().pop().unwrap();
        let LedgerOperation::QuorumBegin {
            new_outpoint_txid,
            new_outpoint_vout,
            quorum_members,
            ..
        } = &qb
        else {
            unreachable!()
        };
        let vault = OutPoint::new(
            bitcoin::Txid::from_byte_array(*new_outpoint_txid),
            *new_outpoint_vout,
        );
        let old = VaultSpec::of_quorum_begin(&qb).unwrap();
        let old = old.output(&op.public_key(), bitcoin::Network::Regtest).unwrap();
        let next = VaultSpec {
            ledger_hash: hex::encode(spent.tip()),
            quorum_expiry: 9500,
            ..VaultSpec::of_quorum_begin(&qb).unwrap()
        };
        let pays = next.output(&op.public_key(), bitcoin::Network::Regtest).unwrap();
        let mut tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: vault,
                sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..Default::default()
            }],
            output: vec![
                pays.to_tx_out((RES + COL) / 1000 - 300),
                bitcoin::TxOut {
                    value: bitcoin::Amount::ZERO,
                    script_pubkey: anchor_script(&spent.tip()),
                },
            ],
        };
        // signed as a rotation's rung is, by the operator and every member
        let leaf = TapscriptReservesBuilder::new(
            old.voter_set.clone(),
            old.config.clone(),
            bitcoin::Network::Regtest,
            old.ledger_hash,
        )
        .build_threshold_leaf(&old.config.tiers[0])
        .unwrap();
        let was = old.to_tx_out((RES + COL) / 1000);
        let digest = ReservesSpendBuilder::compute_sighash(
            &tx,
            0,
            was.value.to_sat(),
            &was.script_pubkey,
            &leaf,
        )
        .unwrap();
        let msg = bitcoin::secp256k1::Message::from_digest(digest.to_byte_array());
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let keys: Vec<Keypair> = [op].into_iter().chain(seats.iter().map(|s| s.0)).collect();
        let sigs: Vec<Option<[u8; 64]>> = (old.voter_set.sorted_x_only_pubkeys().iter())
            .map(|x| {
                let k = keys.iter().find(|k| k.x_only_public_key().0 == *x)?;
                Some(secp.sign_schnorr_no_aux_rand(&msg, k).serialize())
            })
            .collect();
        tx = ReservesSpendBuilder::finalize_spend_transaction(
            tx,
            &sigs,
            &leaf,
            &old.control_block_for_tier(0).unwrap(),
        );
        let mut rotation = begin(
            pays.address.to_string(),
            OutPoint::new(tx.compute_txid(), 0),
            &next,
            quorum_members.clone(),
            RES,
            COL - 300_000,
        );
        if let LedgerOperation::QuorumBegin { rotation_rungs, .. } = &mut rotation {
            *rotation_rungs = vec![tx.compute_txid().to_byte_array()];
        }
        // what everybody has, and what only the cosigners have
        let public = spent.clone();
        let signers: Vec<&Keypair> = seats.iter().map(|s| &s.0).collect();
        spent.push(&op, rotation, 1010, &signers);
        net.chain.confirm(tx.clone());
        let at = net.chain.tip();

        signer.hold(&own);
        signer.hold(&spent);
        signer.start().await;
        for j in &mut judges {
            net.chain.fund(j.script(), 60_000_000);
            let mut theirs = of(j);
            let join = LedgerOperation::QuorumJoin {
                operator_id: own.opener,
                ledger_id: hex::encode(own.id),
                membership_expires: 9000,
            };
            theirs.push(&j.kp, join, 1000, &[]);
            j.hold(&theirs);
            j.hold(&own);
            j.start().await;
            j.node.subscribe_to_ledger(&hex::encode(own.id)).await.unwrap();
        }
        for u in own.updates.iter().chain(&public.updates) {
            let n = &signer.node.nostr;
            n.broadcast_ledger_update_at(u, None).await.unwrap();
        }
        let h = Hidden {
            prevout: format!("{}:{}", was.value.to_sat(), was.script_pubkey.to_hex_string()),
            net,
            signer,
            own,
            judges,
            spent,
            governing,
            tx,
            at,
        };
        h.mine(1);
        h
    }

    fn mine(&self, n: u32) {
        let all: Vec<&TestNode> = self.judges.iter().chain([&self.signer]).collect();
        self.net.mine(n, &all);
    }

    /// The proof of the spend that a key with no ledger and no stake makes by itself, its challenge
    /// dated `dated`, the window it names closing at once.
    fn proof(&self, dated: u32) -> crate::nostr::FraudProofEvent {
        let challenger = kp(181);
        let mut theirs = Chain::open(&challenger, "bcrt1qchallenger", 0, 0);
        let challenge = LedgerOperation::QuorumChallenge {
            challenged_ledger_id: self.spent.id,
            challenged_txid: self.tx.compute_txid().to_byte_array(),
            challenged_anchor: deposits_core::tapscript_reserves::anchor_of(&self.tx).unwrap(),
        };
        theirs.push(&challenger, challenge, dated, &[]);
        let proof = FraudProof {
            proof_type: FraudProofType::UnauthorizedVaultSpend,
            accused: self.signer.pk().to_string(),
            ledger_id: hex::encode(self.own.id),
            evidence: FraudEvidence::UnauthorizedVaultSpend {
                spent_ledger_id: hex::encode(self.spent.id),
                governing_quorumbegin_seq: self.governing,
                spend_tx_hex: bitcoin::consensus::encode::serialize_hex(&self.tx),
                spend_block_hash: FakeChain::hash_at(self.at),
                prevouts: vec![self.prevout.clone()],
                challenge_update: Some(hex::encode(theirs.updates[1].tlv_encode())),
                lapse_block_hash: Some(FakeChain::hash_at(dated.max(self.at) + 72)),
            },
        };
        crate::nostr::FraudProofEvent {
            broadcast: FraudBroadcast {
                embedding: None,
                causal_chain: vec![],
                proof,
            },
            event_id: "ab".repeat(32),
            sender: String::new(),
        }
    }

    async fn judged(&self, i: usize, p: &crate::nostr::FraudProofEvent) -> Judged {
        self.judges[i].node.judge_fraud_proof(p.clone()).await
    }

    /// Why judge `i` cosigns nothing on the signer's ledger, if it does not.
    fn refuses(&self, i: usize) -> Option<String> {
        let id = hex::encode(self.own.id);
        let j = &self.judges[i];
        let base = j.ledger(&id);
        let ledgers = j.node.handler.ledgers.lock().unwrap();
        let us = hex::encode(j.pk().serialize());
        super::cosign_policy::refusal_for(&ledgers, &id, &base, &us)
    }

    fn vault_spent(&self) -> bool {
        let LedgerOperation::QuorumBegin {
            new_outpoint_txid,
            new_outpoint_vout,
            ..
        } = self
            .own
            .ops()
            .into_iter()
            .rfind(|o| matches!(o, LedgerOperation::QuorumBegin { .. }))
            .unwrap()
        else {
            unreachable!()
        };
        let txid = bitcoin::Txid::from_byte_array(new_outpoint_txid);
        let vault = OutPoint::new(txid, new_outpoint_vout);
        self.net.chain.spender(vault).is_some()
    }

    /// The judges go on as their main loop would: past the arm window, and confiscate if they will.
    async fn confiscation(&self) -> bool {
        tokio::time::sleep(Duration::from_millis(500)).await;
        self.mine(200);
        for _ in 0..40 {
            for j in &self.judges {
                j.node.initiate_confiscations().await;
                j.node.collect_confiscation_signatures().await;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            if self.vault_spent() {
                return true;
            }
        }
        false
    }

    /// The signer reads the challenges of the ledgers it follows, as it does once a minute.
    async fn signer_looks(&self) {
        let n = &self.signer.node;
        tokio::time::sleep(Duration::from_millis(300)).await;
        *n.handler.challenge_answer_pass.lock().unwrap() = None;
        n.answer_spend_challenges().await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    /// The rotation is a theft: its signer holds no `QuorumBegin` that names it.
    fn nobody_can_answer(&self) {
        let mut public = self.spent.clone();
        public.updates.pop();
        self.signer.hold(&public);
    }

    async fn pass(&self) {
        for j in &self.judges {
            j.node.drive_accusations().await;
        }
    }

    fn until(&self, i: usize) -> Option<u32> {
        let held = self.judges[i].node.answer_by.lock().unwrap();
        held.as_ref().and_then(|m| m.values().next().copied())
    }

    async fn vault_challenges(&self) -> usize {
        let id = hex::encode(self.spent.id);
        let n = &self.signer.node.nostr;
        n.fetch_spend_challenges(&id, None).await.unwrap().0.len()
    }

    /// What a node new to both ledgers makes of `judge`'s signature on the confiscation, once its
    /// challenge has lapsed.
    async fn convicts(&self, judge: usize, seed: u8) -> Result<(), String> {
        let LedgerOperation::QuorumBegin {
            new_outpoint_txid,
            new_outpoint_vout,
            ..
        } = self
            .own
            .ops()
            .into_iter()
            .rfind(|o| matches!(o, LedgerOperation::QuorumBegin { .. }))
            .unwrap()
        else {
            unreachable!()
        };
        let vault = OutPoint::new(
            bitcoin::Txid::from_byte_array(new_outpoint_txid),
            new_outpoint_vout,
        );
        let tx = self.net.chain.spender(vault).unwrap();
        let all = self.net.chain.confirmed();
        let at = all
            .iter()
            .find(|(t, _)| t.compute_txid() == tx.compute_txid())
            .unwrap()
            .1;
        let prevouts = tx.input.iter().map(|i| {
            let from = all
                .iter()
                .find(|(t, _)| t.compute_txid() == i.previous_output.txid);
            let o = &from.unwrap().0.output[i.previous_output.vout as usize];
            format!("{}:{}", o.value.to_sat(), o.script_pubkey.to_hex_string())
        });
        let challenger = kp(182);
        let mut theirs = Chain::open(&challenger, "bcrt1qchallenger", 0, 0);
        let challenge = LedgerOperation::QuorumChallenge {
            challenged_ledger_id: self.own.id,
            challenged_txid: tx.compute_txid().to_byte_array(),
            challenged_anchor: deposits_core::tapscript_reserves::anchor_of(&tx).unwrap(),
        };
        theirs.push(&challenger, challenge, at, &[]);
        self.mine(73);
        let who = &self.judges[judge];
        let proof = FraudProof {
            proof_type: FraudProofType::UnauthorizedVaultSpend,
            accused: who.pk().to_string(),
            ledger_id: hex::encode(Chain::open(&who.kp, "bcrt1qown", 0, 0).id),
            evidence: FraudEvidence::UnauthorizedVaultSpend {
                spent_ledger_id: hex::encode(self.own.id),
                governing_quorumbegin_seq: self.own.updates.last().unwrap().sequence_number,
                spend_tx_hex: bitcoin::consensus::encode::serialize_hex(&tx),
                spend_block_hash: FakeChain::hash_at(at),
                prevouts: prevouts.collect(),
                challenge_update: Some(hex::encode(theirs.updates[1].tlv_encode())),
                lapse_block_hash: Some(FakeChain::hash_at(at + 72)),
            },
        };
        let b = FraudBroadcast {
            embedding: None,
            causal_chain: vec![],
            proof,
        };
        let new = self.net.node(seed).await;
        new.node.note_own_challenge(
            &hex::encode(self.own.id),
            &tx.compute_txid().to_byte_array(),
            at,
        );
        new.node.note_own_challenge(
            &hex::encode(self.spent.id),
            &self.tx.compute_txid().to_byte_array(),
            at,
        );
        new.node.verify_fraud_grounds(&b, u64::MAX).await
    }
}

/// The challenge of an honest rotation, signed by a stranger, dated to suit it and shown to nobody:
/// each judge publishes it and leaves the signer its window from then, the signer answers, and nobody
/// enters. (Every judge entered at once and the signer's vault was confiscated; of an answer that came
/// after they had entered nothing was left but a ledger no member cosigns. 2026-12-17.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_challenge_nobody_was_shown_convicts_no_signer() {
    let w = Hidden::new().await;
    w.mine(80);
    let tip = w.net.chain.tip();
    for i in 0..3 {
        assert!(w.judged(i, &w.proof(w.at)).await == Judged::NotYet);
        assert_eq!((w.until(i), w.refuses(i)), (Some(tip + 72), None));
    }
    assert!(w.vault_challenges().await > 0, "the judges publish it");
    // neither another challenge of the spend nor a restart starts the window again
    w.mine(40);
    for i in 0..3 {
        assert!(w.judged(i, &w.proof(w.at + 1)).await == Judged::NotYet);
        let n = &w.judges[i].node;
        *n.answer_by.lock().unwrap() = None;
        *n.accusations.lock().unwrap() = None;
        assert!(w.judged(i, &w.proof(w.at + 2)).await == Judged::NotYet);
        assert_eq!(w.until(i), Some(tip + 72));
        assert_eq!(n.accusations.lock().unwrap().as_ref().unwrap().len(), 1);
    }
    w.signer_looks().await;
    w.mine(40);
    w.pass().await;
    for i in 0..3 {
        assert_eq!(w.refuses(i), None, "judge {i} entered");
        assert!(w.judged(i, &w.proof(w.at)).await == Judged::Refused);
    }
    assert!(!w.vault_spent());
}

/// The window ends: a spend nobody answers for costs its signer its vault, also where the judges heard
/// of it at different times. One that enters first brings nobody in before its own window has closed,
/// and nobody signs its confiscation before that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_theft_is_confiscated_by_judges_that_heard_of_it_apart() {
    let w = Hidden::new().await;
    w.nobody_can_answer();
    w.mine(80);
    let p = w.proof(w.at);
    assert!(w.judged(0, &p).await == Judged::NotYet);
    w.mine(50);
    for i in 1..3 {
        assert!(w.judged(i, &p).await == Judged::NotYet);
    }
    w.mine(22);
    w.signer_looks().await;
    w.pass().await;
    assert!(w.refuses(0).is_some(), "the first has waited");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let id = hex::encode(w.own.id);
    for i in 1..3 {
        let n = &w.judges[i].node;
        assert!(n.cited_grounds(&id).await.is_none(), "{i} joins early");
        assert_eq!(w.refuses(i), None, "judge {i} entered early");
    }
    w.mine(40);
    for _ in 0..5 {
        w.judges[0].node.initiate_confiscations().await;
        w.judges[0].node.collect_confiscation_signatures().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(!w.vault_spent(), "signed early");
    w.mine(10);
    w.pass().await;
    for i in 0..3 {
        assert!(w.refuses(i).is_some(), "judge {i} did not enter");
    }
    assert!(w.confiscation().await);
    w.mine(1);
    if std::env::var("DEPOSITS_OPEN_FINDINGS").is_ok() {
        // OPEN (docs/ADVERSARIAL.md, "A challenge nobody was shown"): the signer held the answer all
        // along, and an outsider now convicts the judges that confiscated in good faith
        w.signer.hold(&w.spent);
        w.signer_looks().await;
        assert!(w.convicts(1, 91).await.is_err());
    }
}

fn deposit(seed: u8) -> LedgerOperation {
    let descriptor = format!("pk({})", kp(seed).public_key());
    LedgerOperation::DepositOpen {
        deposit_id: deposits_core::compute_deposit_id(&descriptor),
        descriptor,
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
    }
}

impl Hidden {
    /// The operator of a second ledger, whose quorum seats the signer, signs an update beside an old one
    /// and shows it to one member, who signs an entry on it and dates it back. Neither shows anybody
    /// anything. The proof that the signer, which went on cosigning, did not dispute it.
    async fn accused_of_idling(&mut self) -> (String, crate::nostr::FraudProofEvent) {
        self.mine(200);
        let (op, accuser, third) = (kp(1), kp(31), kp(32));
        let seats: Vec<_> = [self.signer.kp, accuser, third]
            .into_iter()
            .map(|k| (k, "cd".repeat(32)))
            .collect();
        let mut d = with_vault(&self.net, &op, "bcrt1qdefrauds", &seats, 9000, RES, COL);
        let qb = d.updates.last().unwrap().clone();
        let honest = d.clone();
        let me = self.signer.kp;
        let cosign = [&me, &accuser, &third];
        let step = |c: &Chain, n: u8, h: u32| state(c).fill_balance_commitments_at(deposit(n), h);
        d.push(&op, step(&d, 99, 1000), 1000, &cosign);
        let before = d.updates.last().unwrap().clone();
        d.push(&op, step(&d, 98, 1005), 1005, &cosign);
        let vis = d.updates.last().unwrap().clone();
        let judges: Vec<Keypair> = self.judges.iter().map(|j| j.kp).collect();
        let judges: Vec<&Keypair> = judges.iter().collect();
        let join = LedgerOperation::QuorumJoin {
            operator_id: op.public_key(),
            ledger_id: hex::encode(d.id),
            membership_expires: 9000,
        };
        self.own.push(&me, join, 1001, &judges);
        self.own.push(&me, step(&self.own, 97, 1200), 1200, &judges);
        let active = self.own.updates.last().unwrap().clone();
        for j in &self.judges {
            j.hold(&self.own);
        }
        self.signer.hold(&self.own);
        self.signer.hold(&d);
        self.net.chain.fund(self.signer.script(), 60_000_000);
        for u in d.updates.iter().chain(&self.own.updates[self.own.updates.len() - 2..]) {
            let n = &self.signer.node.nostr;
            n.broadcast_ledger_update_at(u, None).await.unwrap();
        }
        let mut sib = honest.clone();
        sib.push(&op, step(&sib, 96, 1000), 1000, &[]);
        let of = |u: &deposits_core::SignedLedgerUpdate| hex::encode(u.tlv_encode());
        let fraud = FraudProof {
            proof_type: FraudProofType::Equivocation,
            accused: op.public_key().to_string(),
            ledger_id: hex::encode(d.id),
            evidence: FraudEvidence::Equivocation {
                sequence: before.sequence_number,
                update_a_hex: of(&before),
                update_b_hex: of(sib.updates.last().unwrap()),
            },
        };
        let mut fork = honest.clone();
        let whole = FraudBroadcast {
            embedding: None,
            causal_chain: vec![],
            proof: fraud.clone(),
        };
        let enter = LedgerOperation::DisputeEnter {
            last_valid_sequence: qb.sequence_number,
            reason: "equivocation".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: Some(fraud.proof_hash()),
            fraud_proof: Some(serde_json::to_string(&whole).unwrap()),
        };
        fork.push(&accuser, enter, 1001, &[]);
        let broadcast = deposits_core::fraud::make_dispute_dereliction_proof(
            &self.signer.pk(),
            &self.own.id,
            &fraud,
            fork.updates.last().unwrap(),
            &qb,
            &vis,
            active.sequence_number,
        );
        let event = crate::nostr::FraudProofEvent {
            broadcast,
            event_id: "ac".repeat(32),
            sender: String::new(),
        };
        (hex::encode(d.id), event)
    }

    async fn entries_on(&self, id: &str) -> usize {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let who = self.signer.pk().x_only_public_key().0.serialize();
        let n = &self.judges[0].node.nostr;
        let acts = n.fetch_dispute_acts(id, &[who]).await.unwrap();
        acts.iter().filter(|u| u.operator_id == self.signer.pk()).count()
    }
}

/// An operator and one member, who signed a fraud and a dispute of it in secret and dated both back,
/// convicted the other members of having seen it and sat idle: also one that disputed as soon as it
/// heard (found 2026-12-17). Each judge publishes both and leaves the accused its window from then;
/// what it signs in that time answers, whatever height it is at.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dispute_nobody_was_shown_convicts_no_member() {
    let mut w = Hidden::new().await;
    let (d, p) = w.accused_of_idling().await;
    let tip = w.net.chain.tip();
    for i in 0..3 {
        assert!(w.judged(i, &p).await == Judged::NotYet);
        assert_eq!((w.until(i), w.refuses(i)), (Some(tip + 144), None));
    }
    let accuser = kp(31).x_only_public_key().0.serialize();
    // under the judges' own names: whoever asks for the ledger's updates finds it
    let all = w.judges[0].node.fetch_settled_updates(&d).await;
    let by = |u: &deposits_core::SignedLedgerUpdate| {
        u.operator_id.x_only_public_key().0.serialize() == accuser
    };
    assert!(all.iter().any(by), "the judges publish the entry");
    w.mine(100);
    // the accused hears of it by the accusation, and disputes the fraud
    assert_eq!(w.entries_on(&d).await, 0);
    w.signer.node.judge_fraud_proof(p.clone()).await;
    assert!(w.entries_on(&d).await > 0);
    w.mine(50);
    w.pass().await;
    for i in 0..3 {
        assert_eq!(w.refuses(i), None, "judge {i} entered");
        assert!(w.judged(i, &p).await == Judged::Refused);
    }
    // an entry the relays lost goes out again, when its absence is what we are accused of
    super::test_net::lose(&w.net.relay, |e| e.kind.as_u16() == 9100);
    assert_eq!(w.entries_on(&d).await, 0);
    w.signer.node.dereliction_answered.lock().unwrap().clear();
    w.signer.node.judge_fraud_proof(p.clone()).await;
    assert!(w.entries_on(&d).await > 0);
}

/// One that does not dispute it then either is convicted, by judges that heard of it apart, and its
/// vault is confiscated; another copy of the accusation gives it no more time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_member_is_confiscated_by_judges_that_heard_of_it_apart() {
    let mut w = Hidden::new().await;
    let (d, p) = w.accused_of_idling().await;
    let tip = w.net.chain.tip();
    assert!(w.judged(0, &p).await == Judged::NotYet);
    w.mine(60);
    for i in 0..3 {
        assert!(w.judged(i, &p).await == Judged::NotYet);
    }
    assert_eq!((w.until(0), w.until(1)), (Some(tip + 144), Some(tip + 204)));
    w.mine(84);
    w.pass().await;
    assert!(w.refuses(0).is_some(), "the first has waited");
    for i in 1..3 {
        assert_eq!(w.refuses(i), None, "judge {i} entered early");
    }
    w.mine(60);
    w.pass().await;
    for i in 0..3 {
        assert!(w.refuses(i).is_some(), "judge {i} did not enter");
    }
    assert!(w.confiscation().await);
    assert_eq!(w.entries_on(&d).await, 0);
}

/// Judged by one whose window ended before the accused answered, and by two whose had not: the one has
/// entered, and nothing comes of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_between_two_judges_windows_ends_the_dispute() {
    let mut w = Hidden::new().await;
    let (d, p) = w.accused_of_idling().await;
    assert!(w.judged(0, &p).await == Judged::NotYet);
    w.mine(60);
    for i in 1..3 {
        assert!(w.judged(i, &p).await == Judged::NotYet);
    }
    w.mine(84);
    w.pass().await;
    assert!(w.refuses(0).is_some());
    w.signer.node.judge_fraud_proof(p.clone()).await;
    assert!(w.entries_on(&d).await > 0);
    w.mine(60);
    w.pass().await;
    for i in 0..3 {
        let e = w.judges[i].node.verify_fraud_grounds(&p.broadcast, u64::MAX).await;
        assert!(e.clone().is_err_and(|e| e.contains("disputed it")), "{i}: {e:?}");
        assert_eq!(w.refuses(i).is_some(), i == 0);
    }
    assert!(!w.confiscation().await);
}

/// A member that waits for the answer is not derelict for it: no dereliction is proven on a lapsed
/// challenge at all, its spent ledger being no part of what that proof is judged by.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_waits_is_not_derelict() {
    let w = Hidden::new().await;
    w.nobody_can_answer();
    w.mine(400);
    let fraud = w.proof(w.at).broadcast.proof;
    let judges: Vec<Keypair> = w.judges.iter().map(|j| j.kp).collect();
    let mut on = w.own.clone();
    let qb = on.updates.last().unwrap().clone();
    let mut fork = w.own.clone();
    let enter = LedgerOperation::DisputeEnter {
        last_valid_sequence: qb.sequence_number,
        reason: "unauthorized_vault_spend".into(),
        anchor_block_hash: None,
        anchor_block_height: None,
        fraud_proof_hash: Some(fraud.proof_hash()),
        fraud_proof: None,
    };
    fork.push(&judges[0], enter, 1100, &[]);
    let op = state(&on).fill_balance_commitments_at(deposit(97), 1101);
    on.push(&w.signer.kp, op, 1101, &judges.iter().collect::<Vec<_>>());
    let mut theirs = Chain::open(&judges[1], "bcrt1qown", 0, 0);
    let op = state(&theirs).fill_balance_commitments_at(deposit(95), 1400);
    theirs.push(&judges[1], op, 1400, &[]);
    let p = deposits_core::fraud::make_dispute_dereliction_proof(
        &judges[1].public_key(),
        &theirs.id,
        &fraud,
        fork.updates.last().unwrap(),
        &qb,
        on.updates.last().unwrap(),
        1,
    );
    let by = &w.judges[2];
    by.hold(&on);
    by.hold(&theirs);
    let e = by.node.verify_fraud_grounds(&p, u64::MAX).await.unwrap_err();
    assert!(e.contains("the original proof does not verify"), "{e}");
}

/// Decision 45 as ruled: a judge with a ledger of its own whose quorum is active records the challenge
/// there, cosigned, and counts the window from that update; each cosigner publishes the challenge as it
/// signs (decision 48).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_judge_records_the_challenge_and_its_cosigners_publish_it() {
    use deposits_core::TlvDecode;
    let w = Hidden::new().await;
    w.mine(80);
    let p = w.proof(w.at);
    let before = w.vault_challenges().await;
    let tip = w.net.chain.tip();
    let until = w.signer.node.may_still_answer(&p.broadcast.proof, 72).await;
    let id = hex::encode(w.own.id);
    let last = w.signer.ledger(&id).history.last().cloned().unwrap();
    let recorded = matches!(
        LedgerOperation::tlv_decode(&last.message),
        Ok(LedgerOperation::QuorumChallenge { challenged_txid, .. })
            if challenged_txid == w.tx.compute_txid().to_byte_array()
    );
    assert!(recorded, "it is recorded on the judge's ledger");
    assert!(last.cosignatures.len() >= 2, "cosigned by its quorum");
    assert_eq!(until, Some(last.block_height + 72), "the window runs from that update");
    assert_eq!(last.block_height, tip);
    w.signer.node.may_still_answer(&p.broadcast.proof, 72).await;
    let history = w.signer.ledger(&id).history;
    let challenges = history.iter().filter(|u| {
        matches!(
            LedgerOperation::tlv_decode(&u.message),
            Ok(LedgerOperation::QuorumChallenge { .. })
        )
    });
    assert_eq!(challenges.count(), 1, "asked again, it records no second one");
    tokio::time::sleep(Duration::from_millis(300)).await;
    // the judge's own and one from each cosigner
    let after = w.vault_challenges().await;
    assert!(after >= before + 1 + last.cosignatures.len(), "{before} -> {after}");
}

/// The fixture: holding a ledger again keeps the Arc its actor commits to (a new one hid every commit after it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ledger_held_again_still_shows_its_commits() {
    let w = Hidden::new().await;
    w.signer.hold(&w.own);
    for j in &w.judges {
        j.hold(&w.own);
    }
    let id = hex::encode(w.own.id);
    let before = w.signer.ledger(&id).history.len();
    let op = LedgerOperation::QuorumChallenge {
        challenged_ledger_id: [9; 32],
        challenged_txid: [9; 32],
        challenged_anchor: [9; 32],
    };
    w.signer.node.commit_operation(&id, op).await.unwrap();
    assert_eq!(w.signer.ledger(&id).history.len(), before + 1);
}
