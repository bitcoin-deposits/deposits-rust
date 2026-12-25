//! DEP-23 §5 as a key of the vault acts on it: a node that holds grounds records the
//! `QuorumRemoval`, the vault's other keys (nodes of their own, on one relay and one chain)
//! cosign it and sign its move, and every replica takes it. The flows are those of
//! cl-deposits' gates `inspect/onevault-node-test.lisp` and `removal-grounds-test.lisp`.

use super::acquisition_tests::{kp, with_vault};
use super::batch_rules_tests::open;
use super::built_on;
use super::named_dispute_tests::state;
use super::one_vault;
use super::test_net::{Chain, TestNet, TestNode};
use bitcoin::secp256k1::Keypair;
use deposits_core::messages::LedgerOperation;
use deposits_core::{SignedLedgerUpdate, TlvDecode};

const OP: u8 = 70;
const H: u32 = 100;
const EXPIRY: u32 = 400;
const RES: u64 = 20_000_000;
const COL: u64 = 30_000_000;

/// Three nodes that are the members of one vault (its two standbys are keys nobody runs, so
/// every record and every move needs all three), each with the ledger it declared when it
/// joined, and the ledger they serve: `good`, two cosigned updates past its `QuorumBegin`.
pub(super) struct World {
    pub net: TestNet,
    pub op: Keypair,
    pub m: Vec<TestNode>,
    pub good: Chain,
    pub id: String,
}

fn on(c: &Chain, by: &Keypair, seed: u8, height: u32, cosigners: &[&Keypair]) -> Chain {
    let mut c = c.clone();
    let op = state(&c).fill_balance_commitments_at(open(seed), height);
    c.push(by, op, height, cosigners);
    c
}

pub(super) async fn world() -> World {
    let net = TestNet::new(H).await;
    let op = kp(OP);
    let name = "bcrt1qrecorder";
    let id = hex::encode(Chain::open(&op, name, RES, COL).id);
    let mut m = Vec::new();
    let mut seats = Vec::new();
    for seed in [31u8, 32, 33] {
        let node = net.node(seed).await;
        let mut own = Chain::open(&node.kp, &format!("bcrt1qown{seed}"), 0, 0);
        let joined = LedgerOperation::QuorumJoin {
            operator_id: op.public_key(),
            ledger_id: id.clone(),
            membership_expires: 90_000,
        };
        own.push(&node.kp, joined, 20, &[]);
        node.hold(&own);
        seats.push((node.kp, hex::encode(own.id)));
        m.push(node);
    }
    let c = with_vault(&net, &op, name, &seats, EXPIRY, RES, COL);
    let keys: Vec<&Keypair> = seats.iter().map(|(k, _)| k).collect();
    let c = on(&c, &op, 1, H, &keys[..2]);
    let good = on(&c, &op, 2, H, &keys[..2]);
    assert_eq!(hex::encode(good.id), id);
    for node in &mut m {
        node.hold(&good);
        node.start().await;
        // a start queues every ledger for the gap-fill, which the main loop runs and a test
        // does not: here it has run and found the relays hold nothing newer
        node.node.stale_joined_ledgers.lock().unwrap().clear();
    }
    World { net, op, m, good, id }
}

impl World {
    fn nodes(&self) -> Vec<&TestNode> {
        self.m.iter().collect()
    }

    /// Wait until every node's copy ends on `tip`.
    async fn all_hold(&self, tip: [u8; 32]) -> bool {
        for _ in 0..200 {
            if (self.m.iter()).all(|n| n.ledger(&self.id).state.chain_tip_hash == tip) {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        false
    }

    /// The vault `good` names, on the chain.
    fn vault(&self) -> bitcoin::OutPoint {
        super::carried::current_vault(&self.good.updates).expect("a vault").0
    }
}

fn removal(u: &SignedLedgerUpdate) -> (Option<u8>, Option<u32>, Vec<bitcoin::secp256k1::PublicKey>) {
    match LedgerOperation::tlv_decode(&u.message).unwrap() {
        LedgerOperation::QuorumRemoval { vacate_reason, vacate_height, removed_keys, .. } => {
            (vacate_reason, vacate_height, removed_keys)
        }
        other => panic!("not a removal: {other:?}"),
    }
}

/// §5 reason 3. The quorum lapses; a member's own chain shows it, and that is its grounds.
/// When its turn has come it records the removal on the ledger's tip, the two other members
/// cosign it (T = 3 of the 5 keys) and sign its move, which returns the operator's stake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_records_the_removal_of_an_operator_whose_quorum_lapsed() {
    let w = world().await;
    let me = &w.m[0];
    assert!(me.node.note_absent_operators().is_empty(), "nothing lapsed yet");
    assert!(me.node.drive_removal(&w.id).await.is_none());
    // past quorum_expiry, on every node's chain
    w.net.mine(EXPIRY - H + 1, &w.nodes());
    assert_eq!(me.node.note_absent_operators(), vec![w.id.clone()]);
    let g = one_vault::removal_grounds(&me.node.data_dir, &w.id).expect("grounds");
    // (silent for longer than the inactivity period too: expiry is the reason recorded, as
    // cl-deposits' `pending-removal-terms` orders them)
    assert!(g.expired && g.inactive && g.proofs.is_empty());
    // one recorder at a time: every place has had its two blocks
    w.net.mine(10, &w.nodes());
    let u = me.node.drive_removal(&w.id).await.expect("the removal is recorded");
    assert_eq!(removal(&u), (Some(3), Some(EXPIRY), vec![]));
    assert_eq!(u.operator_id, me.pk(), "recorded by our key, not the operator's");
    assert_eq!(u.previous_hash, w.good.tip());
    assert_eq!(u.cosignatures.len(), 3, "T of the vault's keys, ours counted");
    assert!(w.all_hold(u.chain_hash()).await, "every replica takes it from the relay");
    let l = me.ledger(&w.id);
    assert!(l.state.vacant.is_some() && l.state.seated_operator().is_none());
    assert!(one_vault::removal_grounds(&me.node.data_dir, &w.id).is_none(), "the grounds are spent");
    // the move: the vault's three keys signed it, and it is the one the record names
    let spend = w.net.chain.spender(w.vault()).expect("the removal's move is broadcast");
    let rungs = one_vault::record_rungs(&LedgerOperation::tlv_decode(&u.message).unwrap());
    assert_eq!(*AsRef::<[u8; 32]>::as_ref(&spend.compute_txid()), rungs[0]);
    // the next vault, the operator's stake, the anchor
    assert_eq!(spend.output.len(), 3);
    assert_eq!(
        deposits_core::onevault::anchor_of(&spend),
        Some(u.previous_hash),
        "anchored at the update it extends"
    );
    // nothing more is asked: a second pass records nothing
    assert!(me.node.drive_removal(&w.id).await.is_none());
}

/// §5 reason 1, DEP-06 §Acting on a proof. The operator signs two updates at one sequence and
/// neither is built on: the ledger continues from the update before them. The key that holds
/// the proof records the removal there, in the place of the update its copy had taken; the
/// others judge the proof it carries and sign; the stake is split among the five keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_records_the_removal_of_an_operator_that_signed_twice() {
    let w = world().await;
    let keys: Vec<Keypair> = w.m.iter().map(|n| n.kp).collect();
    let n = w.good.updates.len() as u64;
    // every copy took the update at n; the operator signs a twin of it
    let taken = on(&w.good, &w.op, 3, H, &[&keys[0], &keys[1]]);
    let twin = on(&w.good, &w.op, 9, H, &[]);
    for node in &w.m {
        node.hold(&taken);
    }
    let me = &w.m[0];
    let proof = built_on::pair_proof(
        &w.id,
        &w.op.public_key(),
        taken.updates.last().unwrap(),
        twin.updates.last().unwrap(),
    );
    // as `report_conflict` leaves a node that found the two: the proof, and grounds on it
    super::inbound::remember_broadcast(&deposits_core::fraud::FraudBroadcast {
        proof: proof.clone(),
        embedding: None,
        causal_chain: Vec::new(),
    });
    built_on::note_signed_twice(&me.node.data_dir, &w.id, &proof);
    me.node
        .hold_removal_grounds_on_proof(&w.id, n - 1, proof.same_fault(), "equivocation")
        .await
        .unwrap();
    w.net.mine(10, &w.nodes());
    let u = me.node.drive_removal(&w.id).await.expect("the removal is recorded");
    let (reason, _, removed) = removal(&u);
    assert_eq!((reason, removed.len()), (Some(1), 0));
    assert_eq!(
        (u.sequence_number, u.previous_hash),
        (n, w.good.tip()),
        "it extends the update before the two, at the sequence the operator signed twice"
    );
    assert!(w.all_hold(u.chain_hash()).await, "every replica steps back and takes it");
    let spend = w.net.chain.spender(w.vault()).expect("the removal's move is broadcast");
    assert_eq!(spend.output.len(), 7, "the next vault, five stakes, the anchor");
}

/// §5 reason 2, §10. The operator records nothing for the inactivity period. A key attests it
/// only of a copy the relays show whole (asked by the operator's name), the recorder and each
/// signer alike; the removal names the height of the last update, and the stake returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_records_the_removal_of_an_operator_that_went_silent() {
    let w = world().await;
    let me = &w.m[1];
    w.net.mine(deposits_core::onevault::INACTIVITY_BLOCKS - 1, &w.nodes());
    assert!(me.node.note_absent_operators().is_empty(), "a block short of the period");
    w.net.mine(1, &w.nodes());
    assert_eq!(me.node.note_absent_operators(), vec![w.id.clone()]);
    let g = one_vault::removal_grounds(&me.node.data_dir, &w.id).expect("grounds");
    assert!(g.inactive && !g.expired);
    assert!(me.node.note_absent_operators().is_empty(), "noted once");
    w.net.mine(10, &w.nodes());
    // the whole pass, as the main loop runs it
    me.node.drive_vault_duties().await;
    let l = me.ledger(&w.id);
    let u = l.history.last().unwrap().clone();
    assert_eq!(removal(&u), (Some(2), Some(H), vec![]));
    assert_eq!(u.operator_id, me.pk());
    assert!(u.block_height >= H + deposits_core::onevault::INACTIVITY_BLOCKS);
    assert!(w.all_hold(u.chain_hash()).await);
    assert!(w.net.chain.spender(w.vault()).is_some(), "its move is broadcast");
}
