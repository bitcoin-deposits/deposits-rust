//! A confiscation over entries that name different sequences, by whole nodes (test_net.rs): the
//! proposer, the voters and every judge read the dispute the proposer's arm manifest names
//! (DEP-03 §Arm manifests). The builder and the voter each took the amount from their own fork
//! once, and nothing ran them.

use super::acquisition_tests::{kp, with_vault};
use super::test_net::{Chain, FakeChain, TestNet, TestNode};
use super::*;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::Keypair;
use bitcoin::{OutPoint, Transaction};
use deposits_core::messages::LedgerOperation;
use deposits_core::SignedLedgerUpdate;

const RES: u64 = 20_000_000_000;
const COL: u64 = 30_000_000_000;

/// `c`'s state at its tip.
pub(super) fn state(c: &Chain) -> deposits_core::types::LedgerState {
    deposits_core::ledger::Ledger::from_export(deposits_core::validation::LedgerExport::new(
        c.id,
        0,
        c.opener,
        c.reserves.clone(),
        c.updates.clone(),
        c.updates.last().unwrap().block_height,
    ))
    .unwrap()
    .state
}

/// An expired ledger owing 2,000 sats, then 8,000, all of it cosigned: its three members run
/// nodes, the first disputing it at the first credit and the others at its tip.
pub(super) struct Spread {
    pub net: TestNet,
    pub chain: Chain,
    pub id: String,
    pub ms: Vec<TestNode>,
    pub low: u64,
    pub tip: u64,
    pub vault: OutPoint,
}

impl Spread {
    pub async fn new() -> Spread {
        Self::with_behind(&[]).await
    }

    /// The same, where the members `behind` hold the chain only to `low`, and so does the relay:
    /// the operator has kept the finished credit from them.
    pub async fn with_behind(behind: &[usize]) -> Spread {
        Self::on_a_relay(behind, |_| {}).await
    }

    /// The same, `prepare` having had the relay's url before anything was published to it.
    pub async fn on_a_relay(behind: &[usize], prepare: impl FnOnce(&str)) -> Spread {
        Self::of_parity(2, behind, prepare).await
    }

    /// The same, its members' keys all of the parity byte `parity`.
    pub async fn of_parity(parity: u8, behind: &[usize], prepare: impl FnOnce(&str)) -> Spread {
        // A ledger and coins of its own each time: what a node published, what it excused and what it
        // found of a pledge are remembered by txid for the whole process, and two equal worlds would
        // answer for each other.
        static WORLDS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
        let n = WORLDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let net = TestNet::new(1010).await;
        prepare(&net.relay);
        net.chain
            .world
            .store(n, std::sync::atomic::Ordering::Relaxed);
        let mut ms = Vec::new();
        // of even keys, the only ones a cl-deposits node has (confiscation_proposal.json)
        for seed in 10.. {
            let m = net.node(seed).await;
            if m.pk().serialize()[0] == parity {
                ms.push(m);
            }
            if ms.len() == 3 {
                break;
            }
        }
        let op = kp(1);
        let own = |t: &TestNode| Chain::open(&t.kp, "bcrt1qown", 0, 0);
        let quorum: Vec<(Keypair, String)> =
            ms.iter().map(|m| (m.kp, hex::encode(own(m).id))).collect();
        let mut c = with_vault(
            &net,
            &op,
            &format!("bcrt1qspread{n}"),
            &quorum,
            1000,
            RES,
            COL,
        );
        let signers: Vec<&Keypair> = quorum.iter().map(|(k, _)| k).collect();
        let (mut low, mut h) = (0, 300);
        for (seed, sats) in [(99u8, 2_000u64), (98, 6_000)] {
            low = c.updates.len() as u64 - 1;
            let descriptor = format!("pk({})", kp(seed).public_key());
            let deposit_id = deposits_core::compute_deposit_id(&descriptor);
            for step in [
                LedgerOperation::DepositOpen {
                    deposit_id,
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
                },
                LedgerOperation::OnchainCredit {
                    txid: [seed; 32],
                    vout: 0,
                    deposit_id,
                    amount: sats * 1000,
                    funding_address: "bcrt1qfund".into(),
                    commitment: None,
                },
            ] {
                let step = state(&c).fill_balance_commitments_at(step, h);
                c.push(&op, step, h, &signers);
                h += 1;
            }
        }
        let vault = c
            .ops()
            .into_iter()
            .find_map(|o| match o {
                LedgerOperation::QuorumBegin {
                    new_outpoint_txid,
                    new_outpoint_vout,
                    ..
                } => Some(OutPoint::new(
                    bitcoin::Txid::from_byte_array(new_outpoint_txid),
                    new_outpoint_vout,
                )),
                _ => None,
            })
            .unwrap();
        let mut early = c.clone();
        early.updates.truncate(low as usize + 1);
        for (i, m) in ms.iter_mut().enumerate() {
            net.chain.fund(m.script(), 60_000_000);
            m.hold(&own(m));
            m.hold(if behind.contains(&i) { &early } else { &c });
            m.start().await;
            m.node
                .subscribe_to_ledger(&hex::encode(c.id))
                .await
                .unwrap();
        }
        let s = Spread {
            id: hex::encode(c.id),
            low,
            tip: c.updates.len() as u64 - 1,
            chain: c,
            net,
            ms,
            vault,
        };
        let out = if behind.is_empty() { &s.chain } else { &early };
        for u in &out.updates {
            s.publish(&s.ms[0], u).await;
        }
        s.mine(1);
        s
    }

    pub fn mine(&self, n: u32) {
        self.net.mine(n, &self.ms.iter().collect::<Vec<_>>());
    }

    pub async fn publish(&self, by: &TestNode, u: &SignedLedgerUpdate) {
        by.node
            .nostr
            .broadcast_ledger_update_at(u, None)
            .await
            .unwrap();
    }

}

impl Spread {

    async fn settle(&self) {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        self.mine(1);
    }

}

/// An event `by` publishes: a manifest of `arms` as a Challenge Answer.
async fn publish_manifest(s: &Spread, by: &Keypair, arms: serde_json::Value, n: u64) {
    use nostr_sdk::{EventBuilder, Keys, Kind, SecretKey, Tag, Timestamp};
    let content = serde_json::json!({
        "challenged_ledger_id": s.id, "txid": hex::encode([n as u8; 32]), "anchor": "",
        "updates": [], "round": 1, "arms": arms,
    });
    let keys = Keys::new(SecretKey::from_slice(&by.secret_bytes()).unwrap());
    let event = EventBuilder::new(
        Kind::Custom(deposits_nostr::KIND_CHALLENGE_ANSWER),
        content.to_string(),
    )
    .tags([
        Tag::parse(["l", &s.id]).unwrap(),
        Tag::parse(["d", &s.id[..16]]).unwrap(),
    ])
    // newer than anything an honest signer published
    .custom_created_at(Timestamp::from(Timestamp::now().as_u64() + 10 + n))
    .sign_with_keys(&keys)
    .unwrap();
    s.ms[0].node.nostr.client().send_event(event).await.unwrap();
}

/// The first member signs, after the fact, a lower entry dated before the confiscation.
pub(super) async fn enter_lower_late(s: &Spread, ups: &[SignedLedgerUpdate]) {
    let mallory = &s.ms[0].kp;
    let mut late = Chain {
        updates: ups
            .iter()
            .filter(|u| u.operator_id == s.chain.opener && u.sequence_number <= s.low)
            .cloned()
            .collect(),
        ..s.chain.clone()
    };
    late.updates.sort_by_key(|u| u.sequence_number);
    let enter = ups
        .iter()
        .find(|u| {
            u.operator_id == mallory.public_key()
                && matches!(
                    deposits_core::TlvDecode::tlv_decode(&u.message),
                    Ok(LedgerOperation::DisputeEnter { .. })
                )
        })
        .unwrap();
    let Ok(LedgerOperation::DisputeEnter {
        reason,
        anchor_block_hash,
        anchor_block_height,
        ..
    }) = deposits_core::TlvDecode::tlv_decode(&enter.message)
    else {
        unreachable!()
    };
    let op = LedgerOperation::DisputeEnter {
        last_valid_sequence: s.low,
        reason,
        anchor_block_hash,
        anchor_block_height,
        fraud_proof_hash: None,
        fraud_proof: None,
    };
    late.push(mallory, op, enter.block_height, &[]);
    // At a sequence above all it signed, so that it is its latest.
    let u = late.updates.last_mut().unwrap();
    u.sequence_number = s.tip + 10;
    u.operator_signature = bitcoin::secp256k1::Secp256k1::new()
        .sign_schnorr_no_aux_rand(
            &bitcoin::secp256k1::Message::from_digest(u.operator_digest()),
            mallory,
        )
        .serialize();
    u.content_hash = u.compute_hash();
    let late = late.updates.last().unwrap().clone();
    s.publish(&s.ms[0], &late).await;
    // A send does not wait for the relay to store it (it is kept until confirmed): a judge that
    // read at once could read without it (1 run in 5, batch 4, 2026-12-22).
    relay_holds(&s.ms[1], &s.id, |ups| {
        ups.iter().any(|u| u.content_hash == late.content_hash)
    })
    .await;
}

/// Until `by` reads, of `ledger_id` on the relay, what `holds` asks for (at most 30 s).
pub(super) async fn relay_holds(
    by: &TestNode,
    ledger_id: &str,
    holds: impl Fn(&[SignedLedgerUpdate]) -> bool,
) {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let ups = by.node.fetch_all_ledger_updates_paginated(ledger_id).await;
        if holds(&ups) {
            return;
        }
        assert!(std::time::Instant::now() < until, "the relay never held it");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// A recorded proposal: the chain it was made on and every update a node held.
struct Recorded {
    v: serde_json::Value,
    net: TestNet,
    ups: Vec<SignedLedgerUpdate>,
    height: u32,
}

impl Recorded {
    async fn read(text: &str) -> Recorded {
        let v: serde_json::Value = serde_json::from_str(text).unwrap();
        let bytes = |x: &serde_json::Value| hex::decode(x.as_str().unwrap()).unwrap();
        let height = v["height"].as_u64().unwrap() as u32;
        let net = TestNet::new(height).await;
        for c in v["transactions"].as_array().unwrap() {
            net.chain.confirm_at(
                bitcoin::consensus::deserialize(&bytes(&c["tx"])).unwrap(),
                c["height"].as_u64().unwrap() as u32,
            );
        }
        let ups = v["updates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| deposits_core::TlvDecode::tlv_decode(&bytes(u)).unwrap())
            .collect();
        Recorded {
            v,
            net,
            ups,
            height,
        }
    }

    /// The relay's events recorded under `key`.
    fn events(&self, key: &str) -> Vec<nostr_sdk::Event> {
        serde_json::from_value(self.v[key].clone()).unwrap()
    }

    fn rungs(&self) -> Vec<Transaction> {
        let rungs = self.v["request"]["unsigned_rungs"].as_array().unwrap();
        rungs
            .iter()
            .map(|r| {
                bitcoin::consensus::deserialize(&hex::decode(r.as_str().unwrap()).unwrap()).unwrap()
            })
            .collect()
    }

}

const PROPOSAL: &str = include_str!("../../tests/vectors/confiscation_proposal.json");
const PROPOSAL_CL: &str = include_str!("../../tests/vectors/confiscation_proposal_cl.json");
const PROPOSAL_UNPROVED: &str =
    include_str!("../../tests/vectors/confiscation_unproved_entry.json");
const PROPOSAL_BEFORE: &str = include_str!("../../tests/vectors/confiscation_proposal_before.json");
const PROPOSAL_UNARMED: &str = include_str!("../../tests/vectors/confiscation_unarmed_voter.json");

/// Member `i` enters at `lvs` on a fault it gives no proof of, and arms: it has no grounds.
async fn enter_unproved(s: &Spread, i: usize, lvs: u64) {
    let by = &s.ms[i].kp;
    let mut c = Chain {
        updates: s.chain.updates[..=lvs as usize].to_vec(),
        ..s.chain.clone()
    };
    let at = s.net.chain.tip();
    let coin = s.net.chain.fund(s.ms[i].script(), 70_000_000);
    c.push(
        by,
        LedgerOperation::DisputeEnter {
            last_valid_sequence: lvs,
            reason: "equivocation".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: None,
            fraud_proof: None,
        },
        at,
        &[],
    );
    c.push(
        by,
        LedgerOperation::DisputeArmed {
            armed_block: at,
            commitment_hash: [7; 20],
            target_reserves: "bcrt1qunproved".into(),
            replacement_collateral: Some(deposits_core::messages::ReplacementCollateral {
                txid: coin.txid.to_byte_array(),
                vout: coin.vout,
                amount: 70_000_000,
            }),
            rearm_round: None,
        },
        at,
        &[],
    );
    for u in &c.updates[lvs as usize + 1..] {
        s.publish(&s.ms[i], u).await;
    }
}

/// How the three members of a recorded dispute entered.
#[derive(PartialEq, Clone, Copy)]
enum Entries {
    OneAgain,
    OneUnproved,
    OneBackdated,
    OneUnarmed,
}

/// Member `i`'s `DisputeEnter` at the chain's last update, at the tip, and no arm.
async fn enter_unarmed(s: &Spread, i: usize) {
    let mut c = s.chain.clone();
    let enter = LedgerOperation::DisputeEnter {
        last_valid_sequence: s.tip,
        reason: "quorum_expired".into(),
        anchor_block_hash: None,
        anchor_block_height: None,
        fraud_proof_hash: None,
        fraud_proof: None,
    };
    c.push(&s.ms[i].kp, enter, s.net.chain.tip(), &[]);
    s.publish(&s.ms[i], c.updates.last().unwrap()).await;
}

/// Member `i`'s `DisputeEnter` at the chain's last update, dated below that update.
async fn enter_backdated(s: &Spread, i: usize) {
    let mut c = s.chain.clone();
    let below = c.updates[s.tip as usize].block_height - 1;
    let enter = LedgerOperation::DisputeEnter {
        last_valid_sequence: s.tip,
        reason: "quorum_expired".into(),
        anchor_block_hash: None,
        anchor_block_height: None,
        fraud_proof_hash: None,
        fraud_proof: None,
    };
    c.push(&s.ms[i].kp, enter, below, &[]);
    s.publish(&s.ms[i], c.updates.last().unwrap()).await;
}

/// Whether a lapsed challenge of `tx`, the confiscation confirmed at `h`, convicts `signer`: what
/// any node makes of the proof that a lapse publishes against each of its signers.
pub(super) async fn convicts(
    s: &Spread,
    judge: &TestNode,
    tx: &Transaction,
    h: u32,
    signer: &TestNode,
) -> bool {
    use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
    use deposits_core::TlvEncode;
    let challenger = kp(181);
    let mut own = Chain::open(&challenger, "bcrt1qchallenger", 0, 0);
    let challenge = LedgerOperation::QuorumChallenge {
        challenged_ledger_id: s.chain.id,
        challenged_txid: tx.compute_txid().to_byte_array(),
        challenged_anchor: deposits_core::tapscript_reserves::anchor_of(tx).unwrap(),
    };
    own.push(&challenger, challenge, h, &[]);
    let qb = s.chain.updates.iter().rfind(|u| {
        matches!(
            deposits_core::TlvDecode::tlv_decode(&u.message),
            Ok(LedgerOperation::QuorumBegin { .. })
        )
    });
    let spent = |i: &bitcoin::TxIn| {
        let o = i.previous_output;
        let (from, _) = (s.net.chain.confirmed().into_iter())
            .find(|(t, _)| t.compute_txid() == o.txid)
            .unwrap();
        let out = &from.output[o.vout as usize];
        format!(
            "{}:{}",
            out.value.to_sat(),
            out.script_pubkey.to_hex_string()
        )
    };
    s.mine(80);
    let proof = FraudProof {
        proof_type: FraudProofType::UnauthorizedVaultSpend,
        accused: signer.pk().to_string(),
        ledger_id: hex::encode(Chain::open(&signer.kp, "bcrt1qown", 0, 0).id),
        evidence: FraudEvidence::UnauthorizedVaultSpend {
            spent_ledger_id: s.id.clone(),
            governing_quorumbegin_seq: qb.unwrap().sequence_number,
            spend_tx_hex: bitcoin::consensus::encode::serialize_hex(tx),
            spend_block_hash: FakeChain::hash_at(h),
            prevouts: tx.input.iter().map(spent).collect(),
            challenge_update: Some(hex::encode(own.updates[1].tlv_encode())),
            lapse_block_hash: Some(FakeChain::hash_at(h + 79)),
        },
    };
    let broadcast = FraudBroadcast {
        embedding: None,
        causal_chain: vec![],
        proof,
    };
    let verdict = judge.node.verify_fraud_grounds(&broadcast, u64::MAX).await;
    eprintln!("the lapsed challenge against an honest signer: {verdict:?}");
    verdict.is_ok()
}

/// `tx` paying one satoshi less, signed anew by whoever signed it: a theft its signers really made.
pub(super) fn resigned(s: &Spread, tx: &Transaction) -> Transaction {
    use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
    use bitcoin::taproot::{LeafVersion, TapLeafHash};
    let mut theft = tx.clone();
    theft.output[0].value -= bitcoin::Amount::from_sat(1);
    let at = (tx.input.iter())
        .position(|i| i.previous_output == s.vault)
        .unwrap();
    let confirmed = s.net.chain.confirmed();
    let prevouts: Vec<bitcoin::TxOut> = (tx.input.iter())
        .map(|i| {
            let o = i.previous_output;
            let from = confirmed.iter().find(|(t, _)| t.compute_txid() == o.txid);
            from.unwrap().0.output[o.vout as usize].clone()
        })
        .collect();
    let stack: Vec<Vec<u8>> = tx.input[at].witness.iter().map(|w| w.to_vec()).collect();
    let n = stack.len();
    let leaf = bitcoin::ScriptBuf::from_bytes(stack[n - 2].clone());
    let keys: Vec<Vec<u8>> = (leaf.instructions())
        .filter_map(|i| match i {
            Ok(bitcoin::script::Instruction::PushBytes(b)) if b.len() == 32 => {
                Some(b.as_bytes().to_vec())
            }
            _ => None,
        })
        .collect();
    let digest = SighashCache::new(&theft)
        .taproot_script_spend_signature_hash(
            at,
            &Prevouts::All(&prevouts),
            TapLeafHash::from_script(&leaf, LeafVersion::TapScript),
            TapSighashType::Default,
        )
        .unwrap();
    let msg = bitcoin::secp256k1::Message::from_digest(digest.to_byte_array());
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let mut witness = bitcoin::Witness::new();
    for (key, sig) in keys.iter().rev().zip(&stack[..n - 2]) {
        let signer = (s.ms.iter())
            .map(|m| m.kp)
            .find(|k| k.x_only_public_key().0.serialize()[..] == key[..]);
        match signer.filter(|_| !sig.is_empty()) {
            Some(k) => witness.push(secp.sign_schnorr_no_aux_rand(&msg, &k).serialize()),
            None => witness.push([0u8; 0]),
        }
    }
    witness.push(&stack[n - 2]);
    witness.push(&stack[n - 1]);
    theft.input[at].witness = witness;
    theft
}

/// Nodes, each with a ledger, that a test lets judge every proof an entry there carries good, as
/// holders of its evidence would.
static HOLDERS: std::sync::Mutex<Vec<(bitcoin::secp256k1::PublicKey, [u8; 32])>> =
    std::sync::Mutex::new(Vec::new());

pub(super) fn holds_the_evidence(
    node: &bitcoin::secp256k1::PublicKey,
    updates: &[SignedLedgerUpdate],
) -> bool {
    let held = |u: &SignedLedgerUpdate| HOLDERS.lock().unwrap().contains(&(*node, u.ledger_id));
    updates.first().is_some_and(held)
}

/// Member `i` enters the lapsed quorum at `lvs` by hand and arms, both dated `at`.
async fn arms_by_hand(s: &Spread, i: usize, lvs: u64, at: u32) {
    let by = &s.ms[i].kp;
    let (tip, hash) = s.ms[i].node.wallet.fetch_block_info().unwrap();
    let coin = s.net.chain.fund(s.ms[i].script(), 70_000_000);
    let target = bitcoin::Address::from_script(&s.ms[i].script(), bitcoin::Network::Regtest);
    let mut c = Chain {
        updates: s.chain.updates[..=lvs as usize].to_vec(),
        ..s.chain.clone()
    };
    c.push(
        by,
        LedgerOperation::DisputeEnter {
            last_valid_sequence: lvs,
            reason: "quorum_expired".into(),
            anchor_block_hash: Some(hash),
            anchor_block_height: Some(tip),
            fraud_proof_hash: None,
            fraud_proof: None,
        },
        at,
        &[],
    );
    c.push(
        by,
        LedgerOperation::DisputeArmed {
            armed_block: at,
            commitment_hash: [7; 20],
            target_reserves: target.unwrap().to_string(),
            replacement_collateral: Some(deposits_core::messages::ReplacementCollateral {
                txid: coin.txid.to_byte_array(),
                vout: coin.vout,
                amount: 70_000_000,
            }),
            rearm_round: None,
        },
        at,
        &[],
    );
    for u in &c.updates[lvs as usize + 1..] {
        s.publish(&s.ms[i], u).await;
    }
    s.settle().await;
}

