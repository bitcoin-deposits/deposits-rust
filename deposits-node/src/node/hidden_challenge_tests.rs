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
    /// The rotating ledger's updates everybody has (published by [`Hidden::publish_spent`]).
    public: Vec<deposits_core::SignedLedgerUpdate>,
    net: TestNet,
    signer: TestNode,
    own: Chain,
    judges: Vec<TestNode>,
    spent: Chain,
    governing: u64,
    tx: Transaction,
    prevout: String,
    at: u32,
    /// The ledgers the judges operate, once [`Hidden::judges_operate`]: where each records its
    /// own challenges (decisions 45, 48).
    judged_on: Vec<Chain>,
}

/// Wait until the relay `n` reads holds `count` updates of `ledger`.
async fn relay_holds(n: &TestNode, ledger: &[u8; 32], count: usize) {
    let id = hex::encode(ledger);
    for _ in 0..400 {
        if n.node.fetch_all_ledger_updates_paginated(&id).await.len() >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the relay never held {count} updates of {}", &id[..8]);
}

impl Hidden {
    async fn new() -> Hidden {
        Self::build(true).await
    }

    /// The same; with `publish_spent` false the rotating ledger is not yet on the relay (see
    /// [`Self::publish_spent`]).
    async fn build(publish_spent: bool) -> Hidden {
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
        // the signer seated by its own ledger, on which it records its answers (decision 48)
        let seats: Vec<_> = [signer.kp, kp(31), kp(32)]
            .into_iter()
            .map(|k| (k, if k == signer.kp { hex::encode(own.id) } else { "cd".repeat(32) }))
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
        for u in &own.updates {
            let n = &signer.node.nostr;
            n.broadcast_ledger_update_at(u, None).await.unwrap();
        }
        let h = Hidden {
            public: public.updates.clone(),
            prevout: format!("{}:{}", was.value.to_sat(), was.script_pubkey.to_hex_string()),
            net,
            signer,
            own,
            judges,
            spent,
            governing,
            tx,
            at,
            judged_on: Vec::new(),
        };
        relay_holds(&h.signer, &h.own.id, h.own.updates.len()).await;
        if publish_spent {
            h.publish_spent().await;
        }
        h.mine(1);
        h
    }

    /// The rotating ledger's public updates onto the relay, waited for there: a judge's gap-fill reads
    /// the relay, and one that ran ahead of the publish parked the proof and noted no window (seen
    /// 8 of 48 under load, 2026-12-23).
    async fn publish_spent(&self) {
        for u in &self.public {
            let n = &self.signer.node.nostr;
            n.broadcast_ledger_update_at(u, None).await.unwrap();
        }
        relay_holds(&self.signer, &self.spent.id, self.public.len()).await;
    }

    /// Each judge operates a ledger of its own with an active quorum (the other judges and the
    /// signer), on which it records its challenges, cosigned.
    async fn judges_operate(&mut self) {
        let of = |t: &TestNode| Chain::open(&t.kp, "bcrt1qown", 0, 0);
        let everyone: Vec<&TestNode> = self.judges.iter().chain([&self.signer]).collect();
        for i in 0..self.judges.len() {
            let j = &self.judges[i];
            let seats: Vec<_> = (everyone.iter())
                .filter(|n| n.kp.public_key() != j.kp.public_key())
                .map(|n| (n.kp, hex::encode(of(n).id)))
                .collect();
            let name = format!("bcrt1qjudge{i}");
            let theirs = with_vault(&self.net, &j.kp, &name, &seats, 9000, RES, COL);
            for n in &everyone {
                n.hold(&theirs);
            }
            for u in &theirs.updates {
                j.node.nostr.broadcast_ledger_update_at(u, None).await.unwrap();
            }
            self.judged_on.push(theirs);
        }
        // each member's own ledger says it joined them (the judges' joined the signer's before)
        for n in &everyone {
            let mut mine = of(n);
            let mut joins: Vec<&Chain> = Vec::new();
            if n.kp.public_key() != self.signer.kp.public_key() {
                joins.push(&self.own);
            }
            joins.extend(self.judged_on.iter().filter(|c| c.opener != n.pk()));
            for c in joins {
                let join = LedgerOperation::QuorumJoin {
                    operator_id: c.opener,
                    ledger_id: hex::encode(c.id),
                    membership_expires: 9000,
                };
                mine.push(&n.kp, join, 1000, &[]);
            }
            n.hold(&mine);
            for c in &self.judged_on {
                let _ = n.node.subscribe_to_ledger(&hex::encode(c.id)).await;
            }
        }
        self.mine(1);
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

    /// Judge `i`'s own recorded challenge of the rotation.
    fn own_challenge(&self, i: usize) -> Option<deposits_core::SignedLedgerUpdate> {
        use deposits_core::TlvDecode;
        let id = hex::encode(self.judged_on.get(i)?.id);
        let txid = self.tx.compute_txid().to_byte_array();
        (self.judges[i].ledger(&id).history.into_iter()).find(|u| {
            matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::QuorumChallenge { challenged_txid, .. }) if challenged_txid == txid
            )
        })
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
        let accused_on = match self.judged_on.get(judge) {
            Some(c) => c.id,
            None => Chain::open(&who.kp, "bcrt1qown", 0, 0).id,
        };
        let proof = FraudProof {
            proof_type: FraudProofType::UnauthorizedVaultSpend,
            accused: who.pk().to_string(),
            ledger_id: hex::encode(accused_on),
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
    // decision 48 (c′): the signer records its answer on its own ledger, cosigned, and each of its
    // cosigners publishes the answer as it signs
    let id = hex::encode(w.own.id);
    let txid = w.tx.compute_txid().to_byte_array();
    let record = w.signer.ledger(&id).history.into_iter().find(|u| {
        matches!(
            deposits_core::TlvDecode::tlv_decode(&u.message),
            Ok(LedgerOperation::QuorumChallengeAnswer { challenged_txid, .. }) if challenged_txid == txid
        )
    });
    let record = record.expect("the answer is recorded on the signer's ledger");
    assert!(record.cosignatures.len() >= 2, "cosigned by its quorum");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let spent = hex::encode(w.spent.id);
    let read = (w.signer.node.nostr)
        .fetch_challenge_answers(&spent, &[], Some(&hex::encode(txid)))
        .await
        .unwrap();
    let judges: Vec<[u8; 32]> = w.judges.iter().map(|j| j.kp.x_only_public_key().0.serialize()).collect();
    let by_cosigners = (read.iter())
        .filter(|(by, a)| judges.contains(&by.to_bytes()) && a["updates"].as_array().is_some_and(|u| !u.is_empty()))
        .count();
    assert!(by_cosigners >= 2, "the cosigners publish the answer: {by_cosigners}");
    assert!(read.iter().any(|(_, a)| a["record"].is_string()), "and the signer its record");
    w.mine(40);
    w.pass().await;
    for i in 0..3 {
        assert_eq!(w.refuses(i), None, "judge {i} entered");
        assert!(w.judged(i, &w.proof(w.at)).await == Judged::Refused);
    }
    assert!(!w.vault_spent());
}

/// A proof that arrives before the spent ledger is readable is parked, and no window is noted: the
/// signers' window cannot be burnt by sending the proof early. The run loop's gap-fill runs at once
/// (the ledger not on the relay yet: the fetch fails and is queued again) and again 60 s and 20
/// blocks later, once it is: the parked proof is judged again without anyone sending it, and the
/// window runs from then, never from first sight. The challenge path then goes as when the ledger was
/// there from the start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proof_seen_before_its_ledger_counts_its_window_from_when_it_can_be_judged() {
    let w = Hidden::build(false).await;
    w.mine(80);
    let first_sight = w.net.chain.tip();
    for i in 0..3 {
        assert!(w.judged(i, &w.proof(w.at)).await == Judged::NotYet);
        assert_eq!(w.until(i), None, "judge {i}: no window while it cannot read the ledger");
        // the run loop's next pass, the ledger not on the relay yet
        w.judges[i].node.run_loop_gap_fill_cycle().await;
        assert_eq!(w.until(i), None, "judge {i}: still none");
    }
    tokio::time::sleep(Duration::from_secs(60)).await;
    w.mine(20);
    w.publish_spent().await;
    let readable = w.net.chain.tip();
    for i in 0..3 {
        w.judges[i].node.run_loop_gap_fill_cycle().await;
    }
    let rejudged = [w.until(0), w.until(1), w.until(2)];
    eprintln!("first sight {first_sight}, readable {readable}, rejudged without a resend: {rejudged:?}");
    for i in 0..3 {
        let u = w.until(i).unwrap_or_else(|| panic!("judge {i} did not judge the parked proof again"));
        assert_eq!(u, readable + 72, "judge {i}: the window runs from when it could judge, not {}", first_sight + 72);
    }
    assert!(w.vault_challenges().await > 0, "the judges publish it");
    // the challenge path: the signer answers in its window, and nobody enters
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
/// and nobody signs its confiscation before that, nor before its own challenge's H + w + 2t + 1
/// (decision 48). The judges' own challenges' dates, in order.
async fn confiscated_apart(w: &mut Hidden) -> Vec<u32> {
    w.judges_operate().await;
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
    let dates: Vec<u32> = (0..3).map(|i| w.own_challenge(i).unwrap().block_height).collect();
    // all have entered; their arms confirm and their arm windows close before H + w + 2t + 1, so
    // only the gate keeps them from signing before it (decision 48 (c′) point 4)
    let (w72, t) = (72, deposits_core::vault_spend::DATE_TOLERANCE);
    let from = dates[1] + w72 + 2 * t + 1;
    let rounds = |n: usize| {
        let w = &*w;
        async move {
            for _ in 0..n {
                w.pass().await;
                for j in &w.judges {
                    j.node.initiate_confiscations().await;
                    j.node.collect_confiscation_signatures().await;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
                if w.vault_spent() {
                    return true;
                }
            }
            false
        }
    };
    assert!(!rounds(5).await, "signed as it entered");
    w.mine(1);
    assert!(!rounds(5).await, "signed as its arms confirmed");
    w.mine(from.saturating_sub(w.net.chain.tip() + 1));
    let fork = w.judges[1].node.handler.find_our_fork(&id).expect("judge 1 entered");
    let closes = w.judges[1].node.arm_window_closes_for_us(&id, &w.judges[1].ledger(&fork).history);
    assert!(closes < w.net.chain.tip(), "the arm window closes at {closes}, after {}", w.net.chain.tip());
    let wait = w.judges[1].node.lapse_sign_wait(&id).await;
    let said = format!("{}{from} ", super::lapse_excuse::SIGNED_FROM);
    assert!(wait.as_deref().is_some_and(|why| why.starts_with(&said)), "{wait:?}");
    assert!(!rounds(10).await, "signed before H + w + 2t + 1 (at {})", w.net.chain.tip());
    w.mine(1);
    assert_eq!(w.judges[1].node.lapse_sign_wait(&id).await, None);
    assert!(rounds(40).await, "not signed at H + w + 2t + 1 ({from})");
    w.mine(1);
    dates
}

/// The signer held the answer all along and publishes it after the confiscation. Decision 48 (c′):
/// a judge that recorded the challenge, signed past its H + w + 2t + 1 and could have read no
/// answer record dated by H + w + t is excused (an outsider convicted all three in good faith,
/// 2026-12-22).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_theft_is_confiscated_by_judges_that_heard_of_it_apart() {
    let mut w = Hidden::new().await;
    confiscated_apart(&mut w).await;
    w.signer.hold(&w.spent);
    w.signer_looks().await;
    for i in 0..3 {
        let verdict = w.convicts(i, 91 + i as u8).await;
        assert!(verdict.is_err(), "judge {i} convicted: {verdict:?}");
    }
}

/// The attack (c) as first ruled let through: the signer answers in time, on its own ledger,
/// cosigned, and the judges confiscate regardless. An answer record dated by a judge's H + w + t
/// leaves it no excuse; one dated a block later, after its H + w + t, does. Here one record, dated
/// the first judge's H + w + t + 1: the first is excused, the two that challenged later are not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_majority_that_ignored_an_answer_in_time_is_convicted() {
    use base64::Engine;
    let mut w = Hidden::new().await;
    let dates = confiscated_apart(&mut w).await;
    let t = deposits_core::vault_spend::DATE_TOLERANCE;
    let dated = dates[0] + 72 + t + 1;
    assert!(dated <= dates[1] + 72 + t);
    let answer = w.spent.updates.last().unwrap().clone();
    let op = LedgerOperation::QuorumChallengeAnswer {
        challenged_ledger_id: w.spent.id,
        challenged_txid: w.tx.compute_txid().to_byte_array(),
        challenged_anchor: deposits_core::tapscript_reserves::anchor_of(&w.tx).unwrap(),
        challenge_answer: vec![answer.tlv_encode()],
    };
    let mut own = w.own.clone();
    let cosigners: Vec<&Keypair> = w.judges.iter().map(|j| &j.kp).collect();
    own.push(&w.signer.kp, op, dated, &cosigners);
    let record = own.updates.last().unwrap().clone();
    let b64 = |u: &deposits_core::SignedLedgerUpdate| base64::engine::general_purpose::STANDARD.encode(u.tlv_encode());
    let n = &w.signer.node.nostr;
    n.broadcast_ledger_update_at(&record, None).await.unwrap();
    let (id, txid) = (hex::encode(w.spent.id), hex::encode(w.tx.compute_txid().to_byte_array()));
    let anchor = hex::encode(deposits_core::tapscript_reserves::anchor_of(&w.tx).unwrap());
    n.publish_challenge_answer_record(&id, &txid, &anchor, &[b64(&answer)], &b64(&record)).await.unwrap();
    let verdicts: Vec<bool> = {
        let mut v = Vec::new();
        for i in 0..3 {
            v.push(w.convicts(i, 94 + i as u8).await.is_ok());
        }
        v
    };
    assert_eq!(verdicts, vec![false, true, true], "convicted, judge by judge");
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

/// A judge whose own quorum is past its expiry: it cosigns nothing any more, so no challenge is recorded
/// there; the judge publishes the proof's and counts from then, as one with no such ledger (review
/// 2026-12-24: it waited for good, and with every judge so, a thief was never convicted).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_judge_whose_quorum_expired_publishes_the_challenge_and_has_a_verdict() {
    let w = Hidden::new().await;
    w.mine(80);
    let p = w.proof(w.at);
    let expiry = w.signer.ledger(&hex::encode(w.own.id)).state.quorum_expiry.unwrap();
    w.mine(expiry.saturating_sub(w.net.chain.tip()));
    let (before, tip) = (w.vault_challenges().await, w.net.chain.tip());
    assert_eq!(w.signer.node.may_still_answer(&p.broadcast.proof, 72).await, Some(tip + 72));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(w.vault_challenges().await, before + 1, "the challenge is published");
    w.mine(40);
    assert_eq!(w.signer.node.may_still_answer(&p.broadcast.proof, 72).await, Some(tip + 72), "one window");
    w.mine(32);
    assert_eq!(w.signer.node.may_still_answer(&p.broadcast.proof, 72).await, None, "and then a verdict");
}

/// An answerer that cannot record its answer on its own ledger (here, its quorum has expired)
/// publishes it once, and only the record is tried again each pass (review 2026-12-24: every pass
/// published another, and they crowd out its older answers).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_cannot_be_recorded_is_published_once() {
    use nostr_sdk::prelude::*;
    let w = Hidden::new().await;
    w.mine(80);
    let p = w.proof(w.at);
    let own = w.signer.node.handler.ledgers.lock().unwrap()[&hex::encode(w.own.id)].clone();
    own.write().unwrap().state.quorum_state = deposits_core::QuorumState::Expired;
    w.judges[0].node.may_still_answer(&p.broadcast.proof, 72).await.expect("the judge shows the challenge");
    let client = Client::default();
    client.add_relay(&w.net.relay).await.unwrap();
    client.connect().await;
    let author = PublicKey::from_slice(&w.signer.pk().x_only_public_key().0.serialize()).unwrap();
    let mut answers = Vec::new();
    for _ in 0..4 {
        w.signer_looks().await;
        let f = Filter::new().kind(Kind::Custom(deposits_nostr::KIND_CHALLENGE_ANSWER)).author(author);
        answers.push(client.fetch_events(vec![f], Some(Duration::from_secs(5))).await.unwrap().len());
    }
    assert_eq!(answers, vec![1; 4], "answers published after each pass");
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
