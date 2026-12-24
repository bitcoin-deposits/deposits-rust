//! How long members wait past a quorum's expiry before they dispute it (DEP-05 §"The wait before an
//! expiry dispute"), and what they can still do once one signature is enough (DEP-03 §"When one
//! signature is enough"): by whole nodes (test_net.rs).

use std::sync::atomic::Ordering;

use super::acquisition_tests::kp;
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

    fn taken(&self) -> Option<Transaction> {
        self.net.chain.spender(self.vault)
    }

    fn entered(&self, i: usize) -> bool {
        self.ms[i].node.handler.find_our_fork(&self.id).is_some()
    }
}

/// Every rung of `ladder`, against what confirmed.
fn one_of(ladder: &[Transaction], tx: &Transaction) -> bool {
    ladder.iter().any(|t| t.compute_txid() == tx.compute_txid())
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

