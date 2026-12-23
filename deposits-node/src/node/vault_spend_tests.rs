//! DEP-06 proof 10 through a member's own handler: the spend is read from our own chain, in the
//! block the proof names. The verdicts themselves: deposits-core's `vault_spend_anchor_vector`.

use std::sync::atomic::Ordering;

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::{Amount, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Witness};
use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
use deposits_core::messages::LedgerOperation;
use deposits_core::tapscript_reserves::{TapscriptReservesBuilder, VoterSet};

use super::acquisition_tests::kp;
use super::offer_evidence_tests::World;
use super::test_net::{Chain, FakeChain, TestNet};

/// A spend of the vault of `w`'s ledger to a key of nobody's, signed on tier 0 by every voter, with
/// no anchor: theft on its face. (the spend, its prevouts as a proof carries them, the QuorumBegin's
/// sequence)
fn theft(w: &World) -> (Transaction, Vec<String>, u64) {
    spend(w, None)
}

/// [`theft`], or with `anchor` the same spend committed to a place on the ledger's chain.
fn spend(w: &World, anchor: Option<[u8; 32]>) -> (Transaction, Vec<String>, u64) {
    let (seq, qb) = w
        .chain
        .updates
        .iter()
        .zip(w.chain.ops())
        .find(|(_, op)| matches!(op, LedgerOperation::QuorumBegin { .. }))
        .map(|(u, op)| (u.sequence_number, op))
        .unwrap();
    let LedgerOperation::QuorumBegin {
        new_outpoint_txid,
        new_outpoint_vout,
        quorum_members,
        quorum_expiry,
        ledger_hash,
        protocol_version,
        ..
    } = qb
    else {
        unreachable!()
    };
    let voters = VoterSet::new(
        kp(1).public_key(),
        quorum_members.iter().map(|m| m.pubkey).collect(),
    );
    let rs = deposits_core::ruleset::lookup(protocol_version.as_deref().unwrap()).unwrap();
    let config = (rs.tier_config_factory)(voters.total_count(), quorum_expiry);
    let builder =
        TapscriptReservesBuilder::new(voters, config.clone(), Network::Bitcoin, ledger_hash);
    let out = builder.build().unwrap();
    let leaf = builder.build_threshold_leaf(&config.tiers[0]).unwrap();
    let vault = OutPoint::new(
        bitcoin::Txid::from_byte_array(new_outpoint_txid),
        new_outpoint_vout,
    );
    let prevout = TxOut {
        value: Amount::from_sat(50_000_000),
        script_pubkey: out.script_pubkey(),
    };
    let mut tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: vault,
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(49_990_000),
            script_pubkey: ScriptBuf::new_p2tr(
                &Secp256k1::new(),
                kp(66).x_only_public_key().0,
                None,
            ),
        }],
    };
    if let Some(h) = anchor {
        tx.output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return(h),
        });
    }
    let sighash = SighashCache::new(&tx)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[prevout.clone()]),
            TapLeafHash::from_script(&leaf, LeafVersion::TapScript),
            TapSighashType::Default,
        )
        .unwrap();
    let msg = Message::from_digest(sighash.to_byte_array());
    let secp = Secp256k1::new();
    let signers: Vec<Keypair> = vec![kp(1), w.m.kp, kp(11), kp(12)];
    // The leaf's keys in script order; the stack carries their signatures last key first.
    let keys: Vec<[u8; 32]> = leaf
        .instructions()
        .filter_map(|i| match i {
            Ok(bitcoin::script::Instruction::PushBytes(b)) if b.len() == 32 => {
                Some(b.as_bytes().try_into().unwrap())
            }
            _ => None,
        })
        .collect();
    let mut witness = Witness::new();
    for k in keys.iter().rev() {
        match signers
            .iter()
            .find(|s| s.x_only_public_key().0.serialize() == *k)
        {
            Some(s) => witness.push(secp.sign_schnorr_no_aux_rand(&msg, s).serialize()),
            None => witness.push([]),
        }
    }
    witness.push(leaf.as_bytes());
    witness.push(out.control_block_for_tier(0).unwrap().serialize());
    tx.input[0].witness = witness;
    let prevouts = vec![format!(
        "{}:{}",
        prevout.value.to_sat(),
        hex::encode(prevout.script_pubkey.as_bytes())
    )];
    (tx, prevouts, seq)
}

fn proof(w: &World, tx: &Transaction, prevouts: &[String], seq: u64, block: u32) -> FraudBroadcast {
    FraudBroadcast {
        embedding: None,
        causal_chain: vec![],
        proof: FraudProof {
            proof_type: FraudProofType::UnauthorizedVaultSpend,
            accused: kp(11).public_key().to_string(),
            ledger_id: hex::encode([0xaa; 32]),
            evidence: FraudEvidence::UnauthorizedVaultSpend {
                spent_ledger_id: hex::encode(w.chain.id),
                governing_quorumbegin_seq: seq,
                spend_tx_hex: bitcoin::consensus::encode::serialize_hex(tx),
                spend_block_hash: FakeChain::hash_at(block),
                prevouts: prevouts.to_vec(),
                challenge_update: None,
                lapse_block_hash: None,
            },
        },
    }
}

/// A member's signature on a theft convicts it where the theft confirmed, and nowhere else: a
/// block our chain holds without the spend, or a spend that never confirmed at all, proves nothing
/// (before, any block on our chain would do), and a chain that does not answer is no verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vault_spend_is_judged_in_the_block_our_chain_holds_it_in() {
    let w = World::new().await;
    let (tx, prevouts, seq) = theft(&w);
    let node = &w.m.node;

    // signed, and never confirmed
    let unmined = proof(&w, &tx, &prevouts, seq, 100);
    let e = node.verify_fraud_grounds(&unmined, u64::MAX).await.unwrap_err();
    assert!(e.contains("not in the block the proof names"), "{e}");

    w.net.mine(5, &[&w.m]);
    w.net.chain.confirm(tx.clone());
    let at = w.net.chain.tip();
    node.verify_fraud_grounds(&proof(&w, &tx, &prevouts, seq, at), u64::MAX)
        .await
        .unwrap();
    // confirmed, and a copy names another block of our chain
    let e = node
        .verify_fraud_grounds(&proof(&w, &tx, &prevouts, seq, at - 3), u64::MAX)
        .await
        .unwrap_err();
    assert!(e.contains("not in the block the proof names"), "{e}");
    // ... or a block our chain does not hold
    let e = node
        .verify_fraud_grounds(&proof(&w, &tx, &prevouts, seq, at + 1000), u64::MAX)
        .await
        .unwrap_err();
    assert!(e.contains("spend block not in our chain"), "{e}");

    w.net.chain.blind.store(true, Ordering::Relaxed);
    let e = node
        .verify_fraud_grounds(&proof(&w, &tx, &prevouts, seq, at), u64::MAX)
        .await
        .unwrap_err();
    assert!(deposits_core::fraud::is_no_verdict(&e), "{e}");
    w.net.chain.blind.store(false, Ordering::Relaxed);
    node.verify_fraud_grounds(&proof(&w, &tx, &prevouts, seq, at), u64::MAX)
        .await
        .unwrap();
}

/// A ledger longer than the in-memory history: its QuorumBegin is in the log only. Its vault is
/// watched all the same, a theft of it is found, and a proof of the theft holds. (Read from memory,
/// the watch saw no vault and the proof had no QuorumBegin to stand on.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_theft_is_seen_past_the_updates_kept_in_memory() {
    let w = World::new().await;
    let id = hex::encode(w.chain.id);
    let (tx, prevouts, seq) = theft(&w);
    w.m.keep_only_the_newest(&id);
    let held = w.m.node.handler.quorum_begins_held(&id);
    assert_eq!(held.iter().map(|u| u.sequence_number).collect::<Vec<_>>(), [seq]);
    for k in [kp(1), kp(11), kp(12), w.m.kp] {
        let x = k.x_only_public_key().0.serialize();
        assert!(w.m.node.parties_held(&id).contains(&x));
    }

    w.net.chain.confirm(tx.clone());
    let at = w.net.chain.tip();
    w.m.node
        .verify_fraud_grounds(&proof(&w, &tx, &prevouts, seq, at), u64::MAX)
        .await
        .unwrap();

    // the watch's own steps, as `drive_vault_watch` takes them
    use super::vault_watch::{find_vault_thefts, spent_ledgers, watched_vaults};
    let begins = w.m.node.all_quorum_begins().await.unwrap();
    let spend = crate::chain_backend::ScannedSpend {
        outpoint: tx.input[0].previous_output,
        height: at,
        block_hash: bitcoin::BlockHash::from_byte_array([1; 32]),
        prevouts: vec![TxOut {
            value: Amount::from_sat(50_000_000),
            script_pubkey: ScriptBuf::from_hex(prevouts[0].split_once(':').unwrap().1).unwrap(),
        }],
        tx,
    };
    assert!(watched_vaults(&begins).contains(&spend.outpoint));
    let spends = [spend];
    assert_eq!(spent_ledgers(&begins, &spends), [id.clone()]);
    let whole = w.m.node.whole_replica(&id).await;
    let thefts = find_vault_thefts(
        &[(id, whole)].into(),
        &spends,
        &Default::default(),
        &Default::default(),
    );
    assert_eq!(thefts.len(), 1);
}

/// `w`'s ledger with its vault rotated, by a spend the recorded `QuorumBegin` answers, and an update
/// after it; `w.m` holds the ledger with only that last one in memory. (the spend, its prevouts, the
/// first `QuorumBegin`'s sequence, the answer)
fn rotated_long_ago(
    w: &mut World,
) -> (Transaction, Vec<String>, u64, deposits_core::SignedLedgerUpdate) {
    let anchor = w.chain.tip();
    let (tx, prevouts, seq) = spend(w, Some(anchor));
    let mut op = w
        .chain
        .ops()
        .into_iter()
        .find(|o| matches!(o, LedgerOperation::QuorumBegin { .. }))
        .unwrap();
    if let LedgerOperation::QuorumBegin {
        spending_txid,
        new_outpoint_txid,
        new_outpoint_vout,
        ledger_hash,
        ..
    } = &mut op
    {
        *spending_txid = tx.compute_txid().to_byte_array();
        *new_outpoint_txid = tx.compute_txid().to_byte_array();
        *new_outpoint_vout = 0;
        *ledger_hash = anchor;
    }
    let seats = [w.m.kp, kp(11), kp(12)];
    let seats: Vec<&Keypair> = seats.iter().collect();
    w.chain.push(&kp(1), op, 190, &seats);
    let answer = w.chain.updates.last().unwrap().clone();
    let join = LedgerOperation::QuorumJoin {
        operator_id: kp(1).public_key(),
        ledger_id: "y".into(),
        membership_expires: 5000,
    };
    w.chain.push(&kp(1), join, 200, &[]); // the QuorumBegin promoted nobody: nobody is left to cosign
    w.m.hold(&w.chain);
    w.m.keep_only_the_newest(&hex::encode(w.chain.id));
    (tx, prevouts, seq, answer)
}

/// An honest rotation's spend is read before its `QuorumBegin` reaches us (the watch, 2026-12-23).
/// Anchored, as every authorised spend is: it is challenged, not reported; while nothing answers, a
/// lapse proof convicts its signers (the rule: they had the window to answer in); once the
/// `QuorumBegin` is here, late, the spend is answered and the same proof is refused. Without an
/// anchor it is theft on its face, whether or not a `QuorumBegin` names it: an honest rotation is
/// never without one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_honest_rotation_whose_quorum_begin_comes_late() {
    use super::confiscation_rebuild::Asker::Watch;
    for anchored in [true, false] {
        let mut w = World::new().await;
        let anchor = w.chain.tip();
        let (tx, prevouts, seq) = spend(&w, anchored.then_some(anchor));
        let first = w.chain.updates[0].clone();
        w.m.node.nostr.broadcast_ledger_update_at(&first, None).await.unwrap();
        w.net.chain.confirm(tx.clone());
        let at = w.net.chain.tip();
        let theft = super::vault_watch::VaultTheft {
            ledger_id: hex::encode(w.chain.id),
            governing_seq: seq,
            spend: crate::chain_backend::ScannedSpend {
                outpoint: tx.input[0].previous_output,
                height: at,
                block_hash: bitcoin::BlockHash::from_byte_array(FakeChain::hash_at(at)),
                prevouts: vec![],
                tx: tx.clone(),
            },
            signers: vec![],
            tier: 0,
        };
        // the proof a watcher publishes: at once without an anchor, after a lapsed challenge with one
        let challenger = kp(55);
        let mut own = super::test_net::Chain::open(&challenger, "bcrt1qlate", 0, 0);
        let op = LedgerOperation::QuorumChallenge {
            challenged_ledger_id: w.chain.id,
            challenged_txid: tx.compute_txid().to_byte_array(),
            challenged_anchor: anchor,
        };
        own.push(&challenger, op, at, &[]);
        w.net.mine(200, &[&w.m]);
        let mut b = proof(&w, &tx, &prevouts, seq, at);
        if anchored {
            if let FraudEvidence::UnauthorizedVaultSpend { challenge_update, lapse_block_hash, .. } = &mut b.proof.evidence {
                use deposits_core::TlvEncode;
                *challenge_update = Some(hex::encode(own.updates.last().unwrap().tlv_encode()));
                *lapse_block_hash = Some(FakeChain::hash_at(at + 190));
            }
        }
        // before the QuorumBegin is here
        let relay = vec![first.clone()];
        let before = w.m.node.spend_answered_read(&theft, &anchor, relay.clone(), Watch).await;
        let early = w.m.node.verify_fraud_grounds(&b, u64::MAX).await;
        println!("LATE anchored {anchored}: before the QuorumBegin: answered {before:?}, the proof: {early:?}");
        assert!(!before.0, "nothing answers it yet");
        assert!(early.is_ok(), "unanswered, its signers are convicted: {early:?}");
        // the rotation's QuorumBegin, late
        let mut op = (w.chain.ops().into_iter()).find(|o| matches!(o, LedgerOperation::QuorumBegin { .. })).unwrap();
        if let LedgerOperation::QuorumBegin { spending_txid, new_outpoint_txid, new_outpoint_vout, ledger_hash, .. } = &mut op {
            *spending_txid = tx.compute_txid().to_byte_array();
            *new_outpoint_txid = tx.compute_txid().to_byte_array();
            *new_outpoint_vout = 0;
            *ledger_hash = anchor;
        }
        let seats = [w.m.kp, kp(11), kp(12)];
        let seats: Vec<&Keypair> = seats.iter().collect();
        w.chain.push(&kp(1), op, 190, &seats);
        w.m.hold(&w.chain);
        let after = w.m.node.spend_answered_read(&theft, &anchor, relay, Watch).await;
        let late = w.m.node.verify_fraud_grounds(&b, u64::MAX).await;
        println!("LATE anchored {anchored}: with the QuorumBegin: answered {after:?}, the proof: {late:?}");
        if anchored {
            assert!(after.0, "the QuorumBegin answers it");
            let e = late.unwrap_err();
            assert!(e.contains("the spend is answered"), "{e}");
        } else {
            assert!(late.is_ok(), "no anchor: theft on its face, whatever names it: {late:?}");
        }
    }
}

/// A challenged spend is an honest rotation whose `QuorumBegin` we hold in the log only, and the
/// relay has lost it: it is answered all the same. (Read from memory, nothing answered it: the watch
/// let its challenge lapse into proofs against the rotation's honest signers.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_past_the_updates_kept_in_memory_answers_its_spend() {
    let mut w = World::new().await;
    let (tx, _, seq, answer) = rotated_long_ago(&mut w);
    let theft = super::vault_watch::VaultTheft {
        ledger_id: hex::encode(w.chain.id),
        governing_seq: seq,
        spend: crate::chain_backend::ScannedSpend {
            outpoint: tx.input[0].previous_output,
            height: 200,
            block_hash: bitcoin::BlockHash::from_byte_array([1; 32]),
            prevouts: vec![],
            tx,
        },
        signers: vec![],
        tier: 0,
    };
    let relay = vec![w.chain.updates[0].clone()];
    use super::confiscation_rebuild::Asker::Watch;
    let anchor = answer.previous_hash;
    let judged = |r: Vec<_>| w.m.node.spend_answered_read(&theft, &anchor, r, Watch);
    assert_eq!(judged(relay.clone()).await, (true, true));
    // and one that nothing of ours names is not
    let other = w
        .m
        .node
        .spend_answered_read(&theft, &[7; 32], relay, Watch).await;
    assert_eq!(other, (false, true));
}

/// The same for a proof that the challenge lapsed: we judge it answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lapse_proof_against_an_old_rotation_is_refused() {
    let mut w = World::new().await;
    let (tx, prevouts, seq, answer) = rotated_long_ago(&mut w);
    // The relay holds the ledger, without the answer.
    let first = w.chain.updates[0].clone();
    let nostr = &w.m.node.nostr;
    nostr.broadcast_ledger_update_at(&first, None).await.unwrap();
    w.net.chain.confirm(tx.clone());
    let at = w.net.chain.tip();
    let challenger = kp(55);
    let mut own = super::test_net::Chain::open(&challenger, "bcrt1qother", 0, 0);
    let op = LedgerOperation::QuorumChallenge {
        challenged_ledger_id: w.chain.id,
        challenged_txid: tx.compute_txid().to_byte_array(),
        challenged_anchor: answer.previous_hash,
    };
    own.push(&challenger, op, at, &[]);
    w.net.mine(200, &[&w.m]);
    let mut b = proof(&w, &tx, &prevouts, seq, at);
    if let FraudEvidence::UnauthorizedVaultSpend {
        challenge_update,
        lapse_block_hash,
        ..
    } = &mut b.proof.evidence
    {
        use deposits_core::TlvEncode;
        *challenge_update = Some(hex::encode(own.updates.last().unwrap().tlv_encode()));
        *lapse_block_hash = Some(FakeChain::hash_at(at + 190));
    }
    let e = w.m.node.verify_fraud_grounds(&b, u64::MAX).await.unwrap_err();
    assert!(e.contains("the spend is answered"), "{e}");
}

/// We hold the `QuorumBegin` that answers a challenge in the log only: we publish it. (Looked for in
/// memory, nobody who held the ledger that long answered for its honest signers.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_challenge_of_an_old_rotation_is_answered_from_the_log() {
    use base64::Engine;
    use deposits_core::TlvEncode;
    let mut w = World::new().await;
    let (tx, _, _, answer) = rotated_long_ago(&mut w);
    let id = hex::encode(w.chain.id);
    let other = w.net.node(70).await;
    let (txid, anchor) = (
        hex::encode(tx.compute_txid().to_byte_array()),
        hex::encode(answer.previous_hash),
    );
    let kind = deposits_nostr::KIND_SPEND_CHALLENGE;
    other
        .node
        .nostr
        .publish_spend_challenge_event(kind, &id, &txid, &anchor, &[])
        .await
        .unwrap();
    // a send does not wait for the relay to have it
    let soon = std::time::Duration::from_millis(50);
    let theirs = &other.node.nostr;
    for _ in 0..100 {
        if !theirs.fetch_spend_challenges(&id, None).await.unwrap().0.is_empty() {
            break;
        }
        tokio::time::sleep(soon).await;
    }
    w.m.node.answer_spend_challenges().await;
    let mut answers = Vec::new();
    for _ in 0..100 {
        answers = theirs.fetch_challenge_answers(&id, &[], None).await.unwrap();
        if !answers.is_empty() {
            break;
        }
        tokio::time::sleep(soon).await;
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(answer.tlv_encode());
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].1["updates"], serde_json::json!([b64]));
}

/// A spent ledger not held as far as the QuorumBegin the proof names is no verdict, whatever the
/// proof is worth: a relay that cut the ledger short made a true proof invalid for good, and took
/// the grounds of the dispute entered on it (found 2026-12-16). Shared with cl-deposits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spent_ledger_held_vector() {
    use deposits_core::TlvDecode;
    let text = include_str!("../../tests/vectors/spent_ledger_held.txt");
    let of = |k: &'static str| text.lines().filter_map(move |l| l.strip_prefix(k));
    let updates: Vec<deposits_core::SignedLedgerUpdate> = of("update ")
        .map(|h| deposits_core::SignedLedgerUpdate::tlv_decode(&hex::decode(h).unwrap()).unwrap())
        .collect();
    let broadcast: FraudBroadcast = serde_json::from_str(of("proof ").next().unwrap()).unwrap();
    let net = TestNet::new(1010).await;
    let mut cases = 0;
    for line in of("held ") {
        let (n, want) = line.split_once(' ').unwrap();
        let n: usize = n.parse().unwrap();
        let node = net.node(60 + n as u8).await;
        if n > 0 {
            node.hold(&Chain {
                id: updates[0].ledger_id,
                opener: updates[0].operator_id,
                reserves: String::new(),
                updates: updates[..n].to_vec(),
            });
        }
        let e = node
            .node
            .verify_fraud_grounds(&broadcast, u64::MAX)
            .await
            .unwrap_err();
        let unknown = e.contains("not available") || deposits_core::fraud::is_no_verdict(&e);
        assert_eq!(
            if unknown { "u" } else { "0" },
            want,
            "{n} updates held: {e}"
        );
        cases += 1;
    }
    assert_eq!(cases, updates.len() + 1);
}

/// A member that sees the theft disputes the robbed ledger, though its vault is spent: the dispute
/// is about that spend. An honest rotation's spend of the vault, or any other ground, opens none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_disputes_the_ledger_whose_vault_was_stolen() {
    let w = World::new().await;
    let (tx, _, _) = theft(&w);
    w.net.mine(5, &[&w.m]);
    w.net.chain.confirm(tx);
    w.net.mine(3, &[&w.m]);
    let id = hex::encode(w.chain.id);
    let tip = w.chain.updates.len() as u64 - 1;
    let node = &w.m.node;
    let forks = || {
        let l = node.handler.ledgers.lock().unwrap();
        l.keys().filter(|k| k.len() > 64 && k.starts_with(&id)).count()
    };
    let on = |reason| node.auto_arm_for_dispute_on_proof(&id, tip, [7; 32], reason);
    assert!(!on("equivocation").await.unwrap(), "it says it entered");
    assert_eq!(forks(), 0, "a spent vault's dispute is over");
    assert!(on("unauthorized_vault_spend").await.unwrap());
    assert_eq!(forks(), 1, "nobody disputes the theft");
}

/// The vault is stolen while a dispute of ours on the ledger is open. A punitive one, and an expiry
/// dispute that has armed, carry the theft. An expiry dispute that has not gives way to it at the
/// same sequence, and its yield names the entry that superseded it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vault_stolen_during_a_dispute() {
    for (open_on, arms) in [("equivocation", false), ("quorum_expired", true), ("quorum_expired", false)] {
        let w = World::new().await;
        let id = hex::encode(w.chain.id);
        let tip = w.chain.updates.len() as u64 - 1;
        let node = &w.m.node;
        super::verified_inbound_tests::publish_old(&w.net, &w.chain.updates).await;
        if arms {
            w.net.chain.fund(w.m.script(), 200_000_000);
        } else {
            std::fs::write(node.data_dir.join(".pause_auto_dispute_actions"), "").unwrap();
        }
        let on = |reason| node.auto_arm_for_dispute_on_proof(&id, tip, [7; 32], reason);
        let expiry = open_on == "quorum_expired";
        if expiry {
            let expiry = w.m.ledger(&id).state.quorum_expiry.unwrap();
            w.net.mine(expiry + 10 - w.net.chain.tip(), &[&w.m]);
            let (h, hash) = node.wallet.fetch_block_info().unwrap();
            let entered = node.auto_arm_for_dispute_with_anchor(&id, tip, Some((hash, h)));
            assert!(entered.await.unwrap());
        } else {
            assert!(on(open_on).await.unwrap());
        }
        let ours = || {
            let l = node.handler.ledgers.lock().unwrap();
            let mut f = l.iter().filter(|(k, _)| k.len() > 64 && k.starts_with(&id));
            let fork = f.next().unwrap().1.read().unwrap().history.clone();
            assert!(f.next().is_none(), "one fork");
            fork.into_iter().filter(|u| u.sequence_number > tip).collect::<Vec<_>>()
        };
        let before = ours();
        let has_armed = before.iter().any(|u| {
            let op = deposits_core::TlvDecode::tlv_decode(&u.message);
            matches!(op, Ok(LedgerOperation::DisputeArmed { .. }))
        });
        assert_eq!(has_armed, arms);
        w.net.chain.confirm(theft(&w).0);
        w.net.mine(3, &[&w.m]);
        assert!(on("unauthorized_vault_spend").await.unwrap());
        let after = ours();
        if !expiry || arms {
            assert_eq!(after, before, "the open dispute carries it: {open_on}");
            continue;
        }
        let enter = |u: &deposits_core::SignedLedgerUpdate| {
            match deposits_core::TlvDecode::tlv_decode(&u.message) {
                Ok(LedgerOperation::DisputeEnter { reason, fraud_proof_hash, .. }) => {
                    (reason, fraud_proof_hash)
                }
                op => panic!("{op:?}"),
            }
        };
        assert_eq!(after[0].sequence_number, before[0].sequence_number);
        assert_eq!(enter(&after[0]), ("unauthorized_vault_spend".into(), Some([7; 32])));
        // as everyone else reads it, and as the node does after a restart
        let seen = node.fetch_lottery_updates(&id).await;
        let yielded = seen.iter().find_map(|u| match deposits_core::TlvDecode::tlv_decode(&u.message) {
            Ok(LedgerOperation::DisputeYield { superseded_by, .. }) => {
                Some((superseded_by, u.previous_hash))
            }
            _ => None,
        });
        let last = before.last().unwrap().chain_hash();
        assert_eq!(yielded, Some((Some(after[0].content_hash), last)));
        let key = crate::handler::DepositsHandler::fork_tracking_key(&id, tip, &w.m.pk());
        let kept = node.handler.read_persisted_history(&key).unwrap();
        assert!(kept.contains(&after[0]) && !kept.contains(&before[0]));
        // and the same proof again changes nothing
        assert!(on("unauthorized_vault_spend").await.unwrap());
        assert_eq!(ours(), after);
    }
}

/// Where the punitive entry cannot be made, the expiry dispute stays as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expiry_dispute_is_put_back_when_nothing_supersedes_it() {
    let w = World::new().await;
    let id = hex::encode(w.chain.id);
    let tip = w.chain.updates.len() as u64 - 1;
    let node = &w.m.node;
    std::fs::write(node.data_dir.join(".pause_auto_dispute_actions"), "").unwrap();
    let expiry = w.m.ledger(&id).state.quorum_expiry.unwrap();
    w.net.mine(expiry + 10 - w.net.chain.tip(), &[&w.m]);
    let (h, hash) = node.wallet.fetch_block_info().unwrap();
    node.auto_arm_for_dispute_with_anchor(&id, tip, Some((hash, h))).await.unwrap();
    let key = crate::handler::DepositsHandler::fork_tracking_key(&id, tip, &w.m.pk());
    let held = || {
        let l = node.handler.ledgers.lock().unwrap()[&key].clone();
        let l = l.read().unwrap();
        (l.history.clone(), l.state.dispute_state)
    };
    let (before, disk) = (held(), node.handler.read_persisted_history(&key).unwrap());
    // the ledger to fork is gone
    let base = node.handler.ledgers.lock().unwrap().remove(&id).unwrap();
    let r = node.auto_arm_for_dispute_on_proof(&id, tip, [7; 32], "equivocation").await;
    node.handler.ledgers.lock().unwrap().insert(id.clone(), base);
    assert!(r.is_err(), "{r:?}");
    assert_eq!(held(), before);
    assert_eq!(node.handler.read_persisted_history(&key).unwrap(), disk);
}
