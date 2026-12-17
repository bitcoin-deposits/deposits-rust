//! How long members wait past a quorum's expiry before they dispute it (DEP-05 §"The wait before an
//! expiry dispute"), and what they can still do once one signature is enough (DEP-03 §"When one
//! signature is enough"): by whole nodes (test_net.rs).

use std::sync::atomic::Ordering;

use super::acquisition_tests::kp;
use super::expiry_watch::{expiry_dispute_bound, expiry_dispute_wait};
use super::named_dispute_tests::Spread;
use super::test_net::{FakeChain, TestNode};
use crate::chain_backend::ChainBackend;
use bitcoin::hashes::Hash;
use bitcoin::Transaction;
use deposits_core::messages::LedgerOperation;

const EXPIRY: u32 = 1000;

async fn pause() {
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
}

impl Spread {
    /// To height `h`, mining.
    fn to(&self, h: u32) {
        self.mine(h - self.net.chain.tip());
    }

    /// One pass of member `m`'s own work on disputes, as its main loop runs it.
    async fn pass(&self, m: &TestNode) {
        m.node.wallet.fetch_block_info().unwrap();
        m.node.auto_dispute_expired_quorums().await;
        m.node.initiate_confiscations().await;
        m.node.collect_confiscation_signatures().await;
        m.node.send_prepared_confiscations().await;
    }

    /// Members 0 and 1, the honest ones, work for a while.
    async fn honest(&self) {
        for _ in 0..3 {
            for m in &self.ms[..2] {
                self.pass(m).await;
            }
            pause().await;
        }
    }

    /// Member 2 gone bad: the same key on a relay of its own, so what it signs stays with it until
    /// it has the vault. It has entered and armed ten blocks after the expiry.
    async fn thief(&self) -> TestNode {
        let theirs = self.net.beside(Vec::new()).await;
        let mut seed = 10;
        let mut thief = loop {
            let t = theirs.node(seed).await;
            if t.pk() == self.ms[2].pk() {
                break t;
            }
            seed += 1;
        };
        thief.hold(&super::test_net::Chain::open(&thief.kp, "bcrt1qown", 0, 0));
        thief.hold(&self.chain);
        thief.start().await;
        thief.node.subscribe_to_ledger(&self.id).await.unwrap();
        for u in &self.chain.updates {
            self.publish(&thief, u).await;
        }
        self.to(EXPIRY + 11);
        let at = thief.node.wallet.fetch_block_info().unwrap();
        thief
            .node
            .auto_arm_for_dispute_with_anchor(&self.id, self.tip, Some((at.1, at.0)))
            .await
            .unwrap();
        thief
    }

    fn taken(&self) -> Option<Transaction> {
        self.net.chain.spender(self.vault)
    }

    fn entered(&self, i: usize) -> bool {
        self.ms[i].node.handler.find_our_fork(&self.id).is_some()
    }
}

/// What `n` holds ready for the block at which one signature is enough.
fn ready(n: &TestNode, id: &str) -> Vec<Transaction> {
    let p = n.node.prepared_confiscations.lock().unwrap();
    p.get(id).map(|p| p.rungs.clone()).unwrap_or_default()
}

/// Both sides ready for + 720, which is one block away: three members, one of them dishonest and
/// silent. The majority is three of the four voters, so without it the other two, in the dispute
/// since + 145, could not confiscate sooner. (the world, the thief, its ladder)
async fn before_one_signature() -> (Spread, TestNode, Vec<Transaction>) {
    let s = Spread::new().await;
    let thief = s.thief().await;
    s.to(EXPIRY + 144);
    s.honest().await;
    assert!(!s.entered(0) && !s.entered(1), "the operator has 144 blocks");
    s.to(EXPIRY + 145);
    s.honest().await;
    assert!(s.entered(0) && s.entered(1), "and no more");
    s.to(EXPIRY + 719);
    s.honest().await;
    s.pass(&thief).await;
    assert_eq!(s.taken(), None);
    let ladder = ready(&thief, &s.id);
    assert_eq!(ladder.len(), 4);
    for i in 0..2 {
        assert_eq!(ready(&s.ms[i], &s.id).len(), 4, "member {i} has its spend ready");
    }
    (s, thief, ladder)
}

/// Every rung of `ladder`, against what confirmed.
fn one_of(ladder: &[Transaction], tx: &Transaction) -> bool {
    ladder.iter().any(|t| t.compute_txid() == tx.compute_txid())
}

/// What has been sent confirms; a judge who reads only the relay and the chain, the thief's entry
/// and arm on it by now, excuses it or not.
async fn settled(s: &Spread, thief: &TestNode) -> (Transaction, bool) {
    let tx = s.taken().expect("one signature was enough");
    s.mine(1);
    let h = s.net.chain.tip();
    for u in thief.node.fetch_settled_updates(&s.id).await {
        s.publish(&s.ms[0], &u).await;
    }
    pause().await;
    let judge = s.net.node(77).await;
    let excused = s.excused(&judge, &tx, h).await;
    (tx, excused)
}

/// The old wait of 720 blocks: at the height one signature opens the vault nobody else has entered.
/// The member that had, alone and in silence, takes it, and a judge excuses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_the_old_wait_a_member_that_armed_alone_takes_the_vault() {
    let s = Spread::new().await;
    let thief = s.thief().await;
    s.to(EXPIRY + 720);
    // the honest ones, waiting 720, do nothing at this height (`height > expiry + 720`)
    s.pass(&thief).await;
    let (_, excused) = settled(&s, &thief).await;
    assert!(excused, "omission is policy (DEP-03 §Arm manifests)");
}

/// With the wait of 144 the same theft is a race and no more. The thief's first rung, sent first, is
/// replaced by the spend the honest members hold ready, and theirs, sent first, is not replaced by
/// the thief's highest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_signature_is_a_race_the_prepared_spend_can_win() {
    for thief_first in [true, false] {
        let (s, thief, ladder) = before_one_signature().await;
        s.to(EXPIRY + 720);
        let sent = |r: &Transaction| thief.node.wallet.broadcast(r);
        if thief_first {
            sent(&ladder[0]).unwrap();
        }
        s.ms[0].node.send_prepared_confiscations().await;
        if !thief_first {
            sent(&ladder[3]).unwrap_err();
        }
        let (tx, excused) = settled(&s, &thief).await;
        assert!(!one_of(&ladder, &tx), "thief first: {thief_first}");
        assert!(excused);
    }
}

/// And it can lose it: DEP-03 has no defence against the thief's highest rung, sent first. Open,
/// docs/ADVERSARIAL.md "one member alone".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_signature_is_a_race_a_silent_member_can_win() {
    let (s, thief, ladder) = before_one_signature().await;
    s.to(EXPIRY + 720);
    thief.node.wallet.broadcast(&ladder[3]).unwrap();
    s.honest().await;
    let (tx, excused) = settled(&s, &thief).await;
    assert!(one_of(&ladder, &tx) && excused);
}

/// The prepared spend never outbids the operator's own late rotation, which spends the same vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prepared_spend_lets_the_operators_rotation_go_first() {
    let (s, _thief, ladder) = before_one_signature().await;
    s.to(EXPIRY + 720);
    let mut rotation = ladder[0].clone();
    rotation.output.remove(1);
    s.net.chain.accept(rotation.clone());
    s.honest().await;
    assert_eq!(s.taken(), Some(rotation.clone()));
    // it is gone from the mempool again: ours goes out
    s.net.chain.forget(rotation.compute_txid());
    s.honest().await;
    assert!(s.taken().is_some());
}

/// The spend held ready for + 720 is built over the dispute as it stands a block before. The operator
/// and the dishonest member date a quorum change at + 720, where its one cosignature is enough, and it
/// enters on that: from that block on the dispute starts one update later. What was prepared is sent all
/// the same, and a judge excuses it. The entry dated as it was signed, and as the change is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_dated_at_the_tier_moves_no_prepared_spend() {
    const LAST: u32 = EXPIRY + 720;
    for dated_as_the_change in [false, true] {
        let s = Spread::new().await;
        s.to(EXPIRY + 145);
        s.honest().await;
        assert!(s.entered(0) && s.entered(1));
        let colluder = &s.ms[2].kp;
        let mut beside = s.chain.clone();
        let out = LedgerOperation::QuorumRemoveMember {
            quorum_member: s.ms[0].pk(),
            operator_signature: [0; 64],
        };
        beside.push(&kp(1), out, LAST, &[colluder]);
        let enter = LedgerOperation::DisputeEnter {
            last_valid_sequence: s.tip + 1,
            reason: "quorum_expired".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: None,
            fraud_proof: None,
        };
        let at = if dated_as_the_change { LAST } else { s.net.chain.tip() };
        beside.push(colluder, enter, at, &[]);
        for u in &beside.updates[s.tip as usize + 1..] {
            s.publish(&s.ms[2], u).await;
        }
        s.to(LAST - 1);
        s.honest().await;
        assert_eq!(s.taken(), None);
        let ladder = ready(&s.ms[0], &s.id);
        println!("as the change: {dated_as_the_change}: {} rungs ready", ladder.len());
        assert!(!ladder.is_empty(), "as the change: {dated_as_the_change}");
        s.to(LAST);
        s.ms[0].node.send_prepared_confiscations().await;
        let tx = s.taken().expect("sent with the block that opens the tier");
        assert!(one_of(&ladder, &tx));
        s.mine(1);
        let h = s.net.chain.tip();
        let judge = s.net.node(77).await;
        let ups = judge.node.fetch_all_ledger_updates_paginated(&s.id).await;
        let start = |closes| {
            let r = deposits_core::fork_support::dispute_readings(&ups, None, Some(closes), None);
            r.unwrap()[0].fork.0
        };
        assert_eq!((start(LAST - 1), start(h)), (s.tip, s.tip + 1));
        assert!(s.excused(&judge, &tx, h).await, "as the change: {dated_as_the_change}");
    }
}

/// Two members enter for the expiry, the third on a proof that the operator signed two updates at one
/// sequence, and the third signs nothing. The spend the others hold ready for + 720 is nobody else's to
/// refuse: it has the dispute's shape, the punitive one, and not that of their own entries, or a judge
/// convicts them for it (cl-deposits' did not, 2026-12-17).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prepared_spend_has_the_disputes_shape_not_its_makers() {
    use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
    for proven in [true, false] {
        let s = Spread::new().await;
        s.to(EXPIRY + 145);
        s.honest().await;
        assert!(s.entered(0) && s.entered(1));
        if proven {
            let of = |n: u8| {
                let mut c = s.chain.clone();
                let join = LedgerOperation::QuorumJoin {
                    operator_id: kp(n).public_key(),
                    ledger_id: "ab".repeat(32),
                    membership_expires: 9000,
                };
                c.push(&kp(1), join, 990, &[]);
                hex::encode(deposits_core::TlvEncode::tlv_encode(c.updates.last().unwrap()))
            };
            let proof = FraudProof {
                proof_type: FraudProofType::Equivocation,
                accused: hex::encode(kp(1).public_key().serialize()),
                ledger_id: s.id.clone(),
                evidence: FraudEvidence::Equivocation {
                    sequence: s.tip + 1,
                    update_a_hex: of(50),
                    update_b_hex: of(51),
                },
            };
            let hash = proof.proof_hash();
            let of = FraudBroadcast { proof, embedding: None, causal_chain: vec![] };
            let mut c = s.chain.clone();
            let enter = LedgerOperation::DisputeEnter {
                last_valid_sequence: s.tip,
                reason: "equivocation".into(),
                anchor_block_hash: None,
                anchor_block_height: None,
                fraud_proof_hash: Some(hash),
                fraud_proof: Some(serde_json::to_string(&of).unwrap()),
            };
            c.push(&s.ms[2].kp, enter, s.net.chain.tip(), &[]);
            s.publish(&s.ms[2], c.updates.last().unwrap()).await;
        }
        s.to(EXPIRY + 719);
        s.honest().await;
        assert_eq!(s.taken(), None);
        let ladder = ready(&s.ms[0], &s.id);
        assert!(!ladder.is_empty(), "proven: {proven}");
        s.to(EXPIRY + 720);
        s.ms[0].node.send_prepared_confiscations().await;
        let tx = s.taken().expect("sent");
        assert!(one_of(&ladder, &tx));
        // the lottery and the anchor; the operator's change between them when nothing is proven
        assert_eq!(tx.output.len(), if proven { 2 } else { 3 }, "proven: {proven}");
        s.mine(1);
        let judge = s.net.node(77).await;
        assert!(s.excused(&judge, &tx, s.net.chain.tip()).await, "proven: {proven}");
    }
}

/// Who wins when both sides look for the block equally often and send at once: a measurement.
/// RUNS=100 cargo test -p deposits-node --lib -- race_at_one_signature --ignored --nocapture
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn race_at_one_signature() {
    let runs: u32 = std::env::var("RUNS").map_or(100, |r| r.parse().unwrap());
    let (s, thief, ladder) = before_one_signature().await;
    let first = |n: &TestNode| {
        let r = ready(n, &s.id);
        r[super::dispute::ladder_first_rung(&r)].clone()
    };
    let honest = [first(&s.ms[0]), first(&s.ms[1])];
    s.to(EXPIRY + 720);
    for (name, rung, polls) in [
        ("the thief sends its first rung", 0, 500u64),
        ("the thief sends its highest rung", 3, 500),
        ("the thief sends its highest rung and looks 10 times as often", 3, 50),
    ] {
        let mut won = 0;
        for _ in 0..runs {
            let at = std::time::Instant::now() + std::time::Duration::from_millis(5);
            let send = |n: &TestNode, tx: &Transaction, every: u64| {
                let (n, tx) = (n.node.clone(), tx.clone());
                // each looks for the block at its own phase
                let late = rand::random::<u64>() % (every * 1000);
                tokio::spawn(async move {
                    // a tenth of the real time: the order is all that counts
                    tokio::time::sleep_until((at + std::time::Duration::from_micros(late / 10)).into()).await;
                    let _ = n.wallet.broadcast(&tx);
                })
            };
            let all = [
                send(&s.ms[0], &honest[0], 500),
                send(&s.ms[1], &honest[1], 500),
                send(&thief, &ladder[rung], polls),
            ];
            for t in all {
                t.await.unwrap();
            }
            let tx = s.taken().unwrap();
            won += u32::from(!one_of(&ladder, &tx));
            s.net.chain.forget(tx.compute_txid());
        }
        println!("RACE {name}: the honest members win {won} of {runs}");
    }
}

/// The operator lets its quorum lapse and spends the vault by itself at + 720, where its signature is
/// as good as a member's (the scripts hold its key on every tier). With the old wait it has all of
/// it. With 144 the members, none of them silent, have confiscated long before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_alone_at_720_finds_the_vault_confiscated() {
    for wait in [720, 144] {
        let s = Spread::new().await;
        for past in [145, 160] {
            s.to(EXPIRY + past);
            for _ in 0..4 {
                for m in s.ms.iter().filter(|_| wait == 144) {
                    s.pass(m).await;
                }
                pause().await;
            }
        }
        s.to(EXPIRY + 720);
        let theft = operators_spend(&s);
        let sent = s.net.chain.broadcast_tx(&theft);
        println!("wait {wait}: the operator's spend {sent:?}");
        let tx = s.taken().unwrap();
        if wait == 144 {
            sent.unwrap_err();
            // respectful: what is owed to the lottery, the rest to the operator
            let paid: Vec<u64> = tx.output.iter().map(|o| o.value.to_sat()).collect();
            assert_eq!(paid[0], 8_000);
            assert_eq!(tx.output.len(), 3);
            println!("confiscated: {paid:?}");
            continue;
        }
        sent.unwrap();
        assert_eq!(tx.compute_txid(), theft.compute_txid());
        s.mine(1);
        // proven at once, on any other ledger of the operator's
        let judge = &s.ms[0].node;
        judge.verify_fraud_grounds(&operators_proof(&s, &theft, s.net.chain.tip()), u64::MAX).await.unwrap();
        assert!(!s.excused(&s.ms[0], &theft, s.net.chain.tip()).await);
    }
}

fn operators_begin(s: &Spread) -> (u64, LedgerOperation) {
    s.chain
        .updates
        .iter()
        .zip(s.chain.ops())
        .find(|(_, op)| matches!(op, LedgerOperation::QuorumBegin { .. }))
        .map(|(u, op)| (u.sequence_number, op))
        .unwrap()
}

/// The whole vault to a key of the operator's, on the tier open at + 720, with its signature alone.
fn operators_spend(s: &Spread) -> Transaction {
    use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
    use bitcoin::taproot::{LeafVersion, TapLeafHash};
    use deposits_core::tapscript_reserves::{TapscriptReservesBuilder, VoterSet};
    let (_, op) = operators_begin(s);
    let LedgerOperation::QuorumBegin { quorum_members, quorum_expiry, ledger_hash, protocol_version, .. } = op else {
        unreachable!()
    };
    let voters = VoterSet::new(kp(1).public_key(), quorum_members.iter().map(|m| m.pubkey).collect());
    let rules = deposits_core::ruleset::lookup(protocol_version.as_deref().unwrap()).unwrap();
    let config = (rules.tier_config_factory)(voters.total_count(), quorum_expiry);
    let builder = TapscriptReservesBuilder::new(voters, config.clone(), bitcoin::Network::Regtest, ledger_hash);
    let out = builder.build().unwrap();
    let leaf = builder.build_threshold_leaf(&config.tiers[1]).unwrap();
    let sats = s.net.chain.output(s.vault).value.to_sat();
    let mut tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::from_consensus(EXPIRY + 720),
        input: vec![bitcoin::TxIn {
            previous_output: s.vault,
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            ..Default::default()
        }],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(sats - 10_000),
            script_pubkey: bitcoin::ScriptBuf::new_p2tr(
                &bitcoin::secp256k1::Secp256k1::new(),
                kp(66).x_only_public_key().0,
                None,
            ),
        }],
    };
    let prevout = bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(sats),
        script_pubkey: out.script_pubkey(),
    };
    let sighash = SighashCache::new(&tx)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[prevout]),
            TapLeafHash::from_script(&leaf, LeafVersion::TapScript),
            TapSighashType::Default,
        )
        .unwrap();
    let msg = bitcoin::secp256k1::Message::from_digest(sighash.to_byte_array());
    let mut witness = bitcoin::Witness::new();
    let keys: Vec<Vec<u8>> = leaf
        .instructions()
        .filter_map(|i| match i {
            Ok(bitcoin::script::Instruction::PushBytes(b)) if b.len() == 32 => Some(b.as_bytes().to_vec()),
            _ => None,
        })
        .collect();
    assert_eq!(keys.len(), 4);
    for k in keys.iter().rev() {
        if *k == kp(1).x_only_public_key().0.serialize() {
            let secp = bitcoin::secp256k1::Secp256k1::new();
            witness.push(secp.sign_schnorr_no_aux_rand(&msg, &kp(1)).serialize());
        } else {
            witness.push([]);
        }
    }
    witness.push(leaf.as_bytes());
    witness.push(out.control_block_for_tier(1).unwrap().serialize());
    tx.input[0].witness = witness;
    tx
}

fn operators_proof(s: &Spread, tx: &Transaction, block: u32) -> deposits_core::fraud::FraudBroadcast {
    use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
    let vault = s.net.chain.output(s.vault);
    FraudBroadcast {
        embedding: None,
        causal_chain: vec![],
        proof: FraudProof {
            proof_type: FraudProofType::UnauthorizedVaultSpend,
            accused: kp(1).public_key().to_string(),
            ledger_id: hex::encode([0xaa; 32]),
            evidence: FraudEvidence::UnauthorizedVaultSpend {
                spent_ledger_id: s.id.clone(),
                governing_quorumbegin_seq: operators_begin(s).0,
                spend_tx_hex: bitcoin::consensus::encode::serialize_hex(tx),
                spend_block_hash: FakeChain::hash_at(block),
                prevouts: vec![format!("{}:{}", vault.value.to_sat(), hex::encode(vault.script_pubkey.as_bytes()))],
                challenge_update: None,
                lapse_block_hash: None,
            },
        },
    }
}

/// `m` has a ledger of its own, where it joined the quorum of ours: it acts on no proof or notice about
/// a ledger it did not join.
fn joined(s: &Spread, m: &TestNode) {
    let mut own = super::test_net::Chain::open(&m.kp, "bcrt1qjoined", 1_000_000_000, 1_000_000_000);
    let join = LedgerOperation::QuorumJoin {
        operator_id: kp(1).public_key(),
        ledger_id: s.id.clone(),
        membership_expires: EXPIRY + 4000,
    };
    own.push(&m.kp, join, 20, &[]);
    m.hold(&own);
    assert!(m.node.is_quorum_member_of_ledger(&s.id));
}

/// Member `to` is told of the expiry: by a `QuorumExpired` proof, as anyone can publish one, or by the
/// `DisputeEnter` of member 0, on the same old copy.
async fn told(s: &Spread, to: &TestNode, by_proof: bool) {
    use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
    let (height, anchor_block_hash) = to.node.wallet.fetch_block_info().unwrap();
    if by_proof {
        let proof = FraudProof {
            proof_type: FraudProofType::QuorumExpired,
            accused: kp(1).public_key().to_string(),
            ledger_id: s.id.clone(),
            evidence: FraudEvidence::QuorumExpired { anchor_block_hash, quorum_expiry: EXPIRY },
        };
        let event = crate::nostr::FraudProofEvent {
            broadcast: FraudBroadcast { embedding: None, causal_chain: vec![], proof },
            event_id: String::new(),
            sender: String::new(),
        };
        return to.node.handle_fraud_proof(event).await;
    }
    let mut fork = s.chain.clone();
    let enter = LedgerOperation::DisputeEnter {
        last_valid_sequence: s.tip,
        reason: "quorum_expired".into(),
        anchor_block_hash: Some(anchor_block_hash),
        anchor_block_height: Some(height),
        fraud_proof_hash: None,
        fraud_proof: None,
    };
    fork.push(&s.ms[0].kp, enter, height, &[]);
    let entry = super::verified_inbound_tests::arrived(fork.updates.last().unwrap());
    to.node.handle_ledger_update(entry).await;
}

/// The wait holds whatever prompts the entry: a peer's `DisputeEnter`, and a
/// `QuorumExpired` proof, which anyone can publish. And a setting past the quorum's bound is cut to
/// it, so the arm window still closes before + 720.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peers_early_entry_does_not_shorten_the_operators_time() {
    let s = Spread::new().await;
    s.ms[0].node.auto_dispute_grace_blocks.store(3, Ordering::Relaxed);
    s.ms[2].node.auto_dispute_grace_blocks.store(10_000, Ordering::Relaxed);
    s.ms[0].node.auto_dispute_expired_quorums().await;
    assert!(s.entered(0), "a setting of 3 stands");
    pause().await;
    joined(&s, &s.ms[1]);
    told(&s, &s.ms[1], true).await;
    told(&s, &s.ms[1], false).await;
    s.ms[1].node.auto_dispute_expired_quorums().await;
    assert!(!s.entered(1), "its own wait");
    s.to(EXPIRY + 145);
    s.ms[1].node.auto_dispute_expired_quorums().await;
    assert!(s.entered(1));
    s.to(EXPIRY + 712);
    s.ms[2].node.auto_dispute_expired_quorums().await;
    assert!(!s.entered(2));
    s.to(EXPIRY + 713);
    s.ms[2].node.auto_dispute_expired_quorums().await;
    assert!(s.entered(2), "cut to the bound");
}

/// Nor, the wait over, does anyone's proof or a peer's `DisputeEnter` have a member dispute on a copy it has
/// not asked the relays about: the operator's next update is there, and may be a rotation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_others_say_of_an_expiry_is_judged_by_our_own_watch() {
    for by_proof in [true, false] {
        let s = Spread::new().await;
        joined(&s, &s.ms[1]);
        let mut on = s.chain.clone();
        on.push(&kp(1), LedgerOperation::LedgerClose, s.net.chain.tip(), &[]);
        s.publish(&s.ms[0], on.updates.last().unwrap()).await;
        pause().await;
        s.to(EXPIRY + 145);
        told(&s, &s.ms[1], by_proof).await;
        pause().await;
        assert!(!s.entered(1), "by a proof: {by_proof}: its copy is old, and it has not asked");
        s.ms[1].node.auto_dispute_expired_quorums().await;
        assert!(!s.entered(1), "its own watch asks");
    }
}

/// DEP-05 §"The wait before an expiry dispute", against the vector both implementations read.
#[test]
fn expiry_dispute_wait_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/expiry_dispute_wait.json")).unwrap();
    for c in v["cases"].as_array().unwrap() {
        let n = |k: &str| c[k].as_u64().unwrap() as u32;
        let members: Vec<deposits_core::types::QuorumMember> = c["declared_arm_blocks"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .map(|(i, d)| {
                let mut m: deposits_core::types::QuorumMember =
                    serde_json::from_value(serde_json::json!({
                        "pubkey": kp(11 + i as u8).public_key().serialize().to_vec(),
                        "ledger_id": "cd".repeat(32),
                    }))
                    .unwrap();
                m.dispute_arm_blocks = d.as_u64().map(|x| x as u32);
                m
            })
            .collect();
        assert_eq!(members.len() as u32, n("members"));
        let rules = deposits_core::ruleset::CURRENT;
        assert_eq!(expiry_dispute_bound(rules, &members), Some(n("bound")), "{}", c["name"]);
        let (wait, cut) = expiry_dispute_wait(n("setting"), rules, &members);
        assert_eq!(wait, n("wait"), "{}", c["name"]);
        assert_eq!(cut.is_some(), n("setting") > n("bound"), "{}", c["name"]);
    }
    assert_eq!(expiry_dispute_bound("nope", &[]), None);
}

/// DEP-03 §"When one signature is enough", against the vector both implementations read.
#[test]
fn confiscation_first_rung_vector() {
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/vectors/confiscation_first_rung.json"
    ))
    .unwrap();
    for c in v["cases"].as_array().unwrap() {
        let signed = c["signatures"].as_u64().unwrap();
        let mut witness = bitcoin::Witness::new();
        for i in 0..4 {
            witness.push(if i < signed { vec![1u8; 64] } else { vec![] });
        }
        witness.push([2u8; 40]);
        witness.push([3u8; 33]);
        let rungs: Vec<Transaction> = c["outputs_sats"]
            .as_array()
            .unwrap()
            .iter()
            .map(|sats| Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![bitcoin::TxIn {
                    witness: witness.clone(),
                    ..Default::default()
                }],
                // in two outputs: their sum counts
                output: [1_000, sats.as_u64().unwrap() - 1_000]
                    .map(|v| bitcoin::TxOut {
                        value: bitcoin::Amount::from_sat(v),
                        script_pubkey: Default::default(),
                    })
                    .to_vec(),
            })
            .collect();
        let first = c["first"].as_u64().unwrap() as usize;
        assert_eq!(super::dispute::ladder_first_rung(&rungs), first, "{}", c["name"]);
    }
    assert_eq!(super::dispute::ladder_first_rung(&[]), 0);
}

/// A quorum of two deposits-rust members and one cl-deposits member, whose cl-deposits operator is
/// late: they enter at + 145, and 5 and 555 blocks later it asks them to re-establish. They consent,
/// cosign, and sign its rotation; once that confirms they withdraw, and the ledger is the operator's.
/// The operator's requests and updates, and the third member's entry and arm, are as cl-deposits
/// wrote them (its inspect/expiry-wait-test.lisp).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_operator_keeps_its_ledger_in_a_mixed_quorum() {
    use super::acquisition_tests::request;
    use super::test_net::{Chain, TestNet};
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/late_rotation.json")).unwrap();
    let bytes = |x: &serde_json::Value| hex::decode(x.as_str().unwrap()).unwrap();
    let updates = |x: &serde_json::Value| -> Vec<deposits_core::SignedLedgerUpdate> {
        x.as_array()
            .unwrap()
            .iter()
            .map(|u| deposits_core::TlvDecode::tlv_decode(&bytes(u)).unwrap())
            .collect()
    };
    let tx = |x: &serde_json::Value| -> Transaction {
        bitcoin::consensus::deserialize(&bytes(x)).unwrap()
    };
    for c in v["cases"].as_array().unwrap() {
        let late = c["late"].as_u64().unwrap() as u32;
        let expiry = c["quorum_expiry"].as_u64().unwrap() as u32;
        let id = c["ledger"].as_str().unwrap().to_string();
        let net = TestNet::new(expiry - 50).await;
        net.chain.confirm(tx(&c["funding"]));
        let (mut ms, mut seed) = (Vec::new(), 10);
        while ms.len() < 2 {
            let m = net.node(seed).await;
            if hex::encode(m.kp.secret_bytes()) == v["member_keys"][ms.len()].as_str().unwrap() {
                ms.push(m);
            }
            seed += 1;
        }
        let chain = Chain {
            id: bytes(&c["ledger"]).try_into().unwrap(),
            updates: updates(&c["updates"]),
            ..Chain::open(&kp(1), "unused", 0, 0)
        };
        let chain = Chain {
            opener: chain.updates[0].operator_id,
            ..chain
        };
        for m in &mut ms {
            net.chain.fund(m.script(), 60_000_000);
            let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
            let join = LedgerOperation::QuorumJoin {
                operator_id: chain.opener,
                ledger_id: id.clone(),
                membership_expires: expiry + 9000,
            };
            own.push(&m.kp, join, 20, &[]);
            m.hold(&own);
            m.hold(&chain);
            m.start().await;
            m.node.subscribe_to_ledger(&id).await.unwrap();
        }
        // a node does not read back what it published itself
        let mouth = net.node(77).await;
        let publish = |u: deposits_core::SignedLedgerUpdate| {
            let n = mouth.node.clone();
            async move { n.nostr.broadcast_ledger_update_at(&u, None).await.unwrap() }
        };
        for u in &chain.updates {
            publish(u.clone()).await;
        }
        let to = |h: u32| net.mine(h - net.chain.tip(), &ms.iter().collect::<Vec<_>>());
        let pass = || async {
            for m in &ms {
                m.node.auto_dispute_expired_quorums().await;
                m.node.initiate_confiscations().await;
                m.node.collect_confiscation_signatures().await;
            }
            pause().await;
        };
        to(expiry + 144);
        pass().await;
        let fork = |m: &TestNode| m.node.handler.find_our_fork(&id);
        assert!(ms.iter().all(|m| fork(m).is_none()));
        to(expiry + 145);
        for u in updates(&c["disputes"]) {
            publish(u).await;
        }
        pass().await;
        assert!(ms.iter().all(|m| fork(m).is_some()), "in the dispute");
        to(expiry + late);
        pass().await;

        let operator: bitcoin::secp256k1::PublicKey = c["operator"].as_str().unwrap().parse().unwrap();
        let mut waiting = updates(&c["late_updates"]).into_iter().peekable();
        for r in c["requests"].as_array().unwrap() {
            let action = r["action"].as_str().unwrap();
            let mut req = request(action, &id, r["params"].clone());
            req.sender = operator.x_only_public_key().0.to_string();
            for (i, m) in ms.iter().enumerate() {
                let (ok, _, e) = match action {
                    "cosign_update" => m.node.process_cosign_request(&req).await,
                    "rotation_sign" => m.node.process_rotation_sign_request(&req).await,
                    _ => continue, // its consents came with the updates
                };
                assert!(ok, "+{late}: member {i} refuses {action}: {e:?}");
            }
            if action == "cosign_update" {
                let u = waiting.next().unwrap();
                let seq = u.sequence_number;
                assert_eq!(r["params"]["sequence_number"].as_u64(), Some(seq));
                publish(u).await;
                for _ in 0..100 {
                    if ms.iter().all(|m| m.ledger(&id).state.sequence == seq) {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                assert!(ms.iter().all(|m| m.ledger(&id).state.sequence == seq), "+{late}: {seq}");
            }
        }
        assert!(waiting.next().is_none());
        let rotation = tx(&c["rotation"]);
        net.chain.broadcast_tx(&rotation).unwrap();
        to(expiry + late + 3);
        for m in &ms {
            // their own proposal, a signature short, is dropped after 120 seconds
            m.node.pending_confiscations.lock().unwrap().clear();
            m.node.stand_down_reestablished_expiry_disputes().await;
        }
        to(expiry + late + 80);
        pass().await;
        let vault = rotation.input[0].previous_output;
        assert_eq!(net.chain.spender(vault).map(|t| t.compute_txid()), Some(rotation.compute_txid()));
        assert_eq!(net.chain.spender(bitcoin::OutPoint::new(rotation.compute_txid(), 0)), None);
        for m in &ms {
            assert!(m.node.our_armed_forks(true).is_empty(), "+{late}: withdrawn");
            let l = m.ledger(&id);
            assert_eq!(l.state.operator_key, operator);
            assert!(l.state.quorum_expiry.unwrap() > net.chain.tip());
        }
    }
}

/// A ledger already far past its expiry when its members start, as signet's are: every wait on the
/// expiry is over, and one signature is enough. A member enters and arms in its first pass, and
/// confiscates only once the arm window has closed, with everyone who armed by then. (It did so in
/// that first pass, alone: the member that started first had the ledger to itself.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ledger_long_past_its_expiry_waits_for_the_other_members() {
    let s = Spread::new().await;
    s.to(EXPIRY + 9_000);
    s.pass(&s.ms[0]).await;
    assert!(s.entered(0), "in the first pass");
    pause().await;
    s.to(EXPIRY + 9_004);
    for _ in 0..2 {
        s.ms.iter().for_each(|m| assert!(m.node.wallet.fetch_block_info().is_ok()));
        for m in &s.ms {
            s.pass(m).await;
        }
        pause().await;
    }
    assert!(s.entered(1) && s.entered(2));
    s.to(EXPIRY + 9_005);
    s.honest().await;
    assert_eq!(s.taken(), None, "the arm window is open");
    s.to(EXPIRY + 9_006);
    s.honest().await;
    let tx = s.taken().expect("and closed");
    s.mine(1);
    assert!(s.excused(&s.ms[0], &tx, s.net.chain.tip()).await);
    let all = s.ms[0].node.judge_updates(&s.id).await;
    let arms = s.ms[0].node.arm_manifests(&s.id, 1, &all, None).await.unwrap();
    let of = |n: usize| arms.iter().any(|m| m.len() == n);
    assert!(of(3) && !of(1), "all three are in the lottery");
}
