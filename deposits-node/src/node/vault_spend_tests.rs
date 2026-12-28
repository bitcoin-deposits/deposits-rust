//! DEP-06 proof 10 through a member's own handler: the spend is read from our own chain, in the
//! block the proof names. The verdicts themselves: deposits-core's `vault_spend_anchor_vector`.

use std::sync::atomic::Ordering;

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut};
use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
use deposits_core::messages::LedgerOperation;

use super::acquisition_tests::kp;
use super::offer_evidence_tests::World;
use super::test_net::{Chain, FakeChain, TestNet};

/// A spend of the vault of `w`'s ledger to a key of nobody's, signed by its three members, with
/// no anchor: theft on its face. (the spend, its prevouts as a proof carries them, the QuorumBegin's
/// sequence)
fn theft(w: &World) -> (Transaction, Vec<String>, u64) {
    spend(w, None)
}

/// [`theft`], or with `anchor` the same spend committed to a place on the ledger's chain.
fn spend(w: &World, anchor: Option<[u8; 32]>) -> (Transaction, Vec<String>, u64) {
    let seq = (w.chain.updates.iter().zip(w.chain.ops()))
        .find(|(_, op)| matches!(op, LedgerOperation::QuorumBegin { .. }))
        .map(|(u, _)| u.sequence_number)
        .unwrap();
    // DEP-23 §3: the one vault of the keys the QuorumBegin seats, the operator's not among them
    let made = deposits_core::vault_spend::spent_vault(&w.chain.updates, seq).unwrap();
    assert!(!made.keys().contains(&kp(1).x_only_public_key().0));
    let vault = OutPoint::new(bitcoin::Txid::from_byte_array(made.rungs[0]), made.vout);
    let prevout = TxOut {
        value: Amount::from_sat(50_000_000),
        script_pubkey: made.vault.script_pubkey(),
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
    let sighash = made.vault.sighash(&tx, 0, &[prevout.clone()]).unwrap();
    let msg = Message::from_digest(sighash);
    let secp = Secp256k1::new();
    let signers: Vec<Keypair> = vec![w.m.kp, kp(11), kp(12)];
    // parallel to the leaf's keys; the witness carries them last key first
    let signatures: Vec<Option<[u8; 64]>> = (made.keys().iter())
        .map(|k| {
            (signers.iter().find(|s| s.x_only_public_key().0 == *k))
                .map(|s| secp.sign_schnorr_no_aux_rand(&msg, s).serialize())
        })
        .collect();
    assert!(signatures.iter().flatten().count() >= made.threshold());
    tx.input[0].witness = made.vault.witness(&signatures);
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

