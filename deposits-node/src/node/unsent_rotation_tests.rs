//! DEP-23 §4, §5: a rotation recorded and never sent shields no operator. Its `QuorumBegin` is
//! final and its rungs are signed, and the operator keeps them: the vault it names never comes
//! to be, and the one before it stands unspent. A removal goes against the vault on chain: it
//! extends the ledger from before that `QuorumBegin`. Should a rung confirm after all, the
//! `QuorumBegin`'s branch is the ledger's again, on every copy. The flows are those of
//! cl-deposits' gate `inspect/unsent-rotation-test.lisp`.

use super::acquisition_tests::{add, begin, kp, stage_standbys, standbys, VaultSpec};
use super::named_dispute_tests::state;
use super::test_net::{Chain, TestNode};
use super::vault_recorder_tests::{on, removal, world, World};
use super::{built_on, one_vault, unsent};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::Keypair;
use deposits_core::messages::{LedgerOperation, QuorumMemberRef};
use deposits_core::onevault::INACTIVITY_BLOCKS;
use deposits_core::types::CosignData;
use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};

const RES: u64 = 20_000_000;
const COL: u64 = 30_000_000;

/// [`world`], whose operator records a rotation it never sends, and 20 blocks later an update
/// on it; every copy holds both, and so do the relays.
struct Unsent {
    w: World,
    /// The height of that update.
    last: u32,
    /// The ledger through the rotation, and what was recorded on it.
    rotated: Chain,
    /// The sequence of its `QuorumBegin`.
    qb: u64,
    /// The rungs it names, as the vault's keys would have signed them.
    rungs: Vec<bitcoin::Transaction>,
}

/// `c`, rotated at `at` to a vault of `members`, staged at 120; and its rungs.
fn rotated(w: &World, c: &Chain, members: &[Keypair], at: u32) -> (Chain, Vec<bitcoin::Transaction>) {
    let old: Vec<&Keypair> = w.m.iter().map(|n| &n.kp).collect();
    let mut c = c.clone();
    for m in members {
        let lid = (w.m.iter()).find(|n| n.pk() == m.public_key()).map_or("77".repeat(32), own);
        let op = add(&c, &w.op, m, &lid, None);
        c.push(&w.op, op, 120, &old);
    }
    stage_standbys(&mut c, &w.op, members.len(), 120, &old);
    let spec = VaultSpec {
        members: members.iter().map(|m| m.public_key().to_string()).collect(),
        quorum_expiry: 900,
        ledger_hash: hex::encode(c.tip()),
        protocol_version: deposits_core::ruleset::CURRENT.into(),
    };
    let next = spec.output(&w.op.public_key(), bitcoin::Network::Regtest).unwrap();
    let refs: Vec<QuorumMemberRef> = (members.iter())
        .map(|m| {
            let lid = (w.m.iter()).find(|n| n.pk() == m.public_key()).map_or("77".repeat(32), own);
            QuorumMemberRef::new(m.public_key(), lid)
        })
        .collect();
    let chain = w.m[0].node.chain();
    let st = state(&c);
    let build = |col: u64| {
        let mut op = begin(next.address.to_string(), w.vault(), &spec, refs.clone(), RES, col);
        if let LedgerOperation::QuorumBegin { exit_cutoff_height, .. } = &mut op {
            *exit_cutoff_height = Some(at);
        }
        let ladder =
            one_vault::rotation_ladder(&*chain, &c.updates, &st, &op, at, c.tip(), 1).unwrap();
        let txs: Vec<bitcoin::Transaction> = (ladder.rungs.iter())
            .map(|t| bitcoin::consensus::deserialize(&t.0).unwrap())
            .collect();
        (op, txs)
    };
    // the fee leaves the collateral
    let (_, txs) = build(COL);
    let held = txs[0].output[0].value.to_sat() * 1000;
    let (mut op, txs) = build(held - RES);
    assert_eq!(txs[0].output[0].value.to_sat() * 1000, held);
    if let LedgerOperation::QuorumBegin {
        spending_txid,
        new_outpoint_txid,
        new_outpoint_vout,
        rotation_rungs,
        ..
    } = &mut op
    {
        *rotation_rungs = txs.iter().map(|t| t.compute_txid().to_byte_array()).collect();
        *spending_txid = rotation_rungs[0];
        *new_outpoint_txid = rotation_rungs[0];
        *new_outpoint_vout = 0;
    }
    // (§4: one that seats a key new to the vault is signed by one more)
    let standby = standbys(3)[0].0;
    let signers: Vec<&Keypair> = old.into_iter().chain([&standby]).collect();
    c.push(&w.op, op, at, &signers);
    (c, txs)
}

/// The ledger `n` declared itself by.
fn own(n: &TestNode) -> String {
    let ledgers = n.node.handler.ledgers.lock().unwrap();
    let id = ledgers.iter().find(|(_, l)| l.read().unwrap().state.operator_key == n.pk());
    id.expect("its own ledger").0.clone()
}

async fn show(w: &World, updates: &[SignedLedgerUpdate]) {
    for u in updates {
        w.m[0].node.nostr.broadcast_ledger_update_at(u, None).await.unwrap();
    }
}

/// `leaves`: the rotation leaves the third key out, for one nobody here runs.
async fn unsent_world(leaves: bool) -> Unsent {
    let w = world().await;
    let mut members: Vec<Keypair> = w.m.iter().map(|n| n.kp).collect();
    if leaves {
        members[2] = kp(99);
    }
    // a key new to a vault has its notice
    let at = if leaves { 120 + deposits_core::onevault::KEY_NOTICE_BLOCKS } else { 120 };
    let (c, rungs) = rotated(&w, &w.good, &members, at);
    let qb = c.updates.last().unwrap().sequence_number;
    let c = on(&c, &w.op, 5, at + 20, &[&members[0], &members[1]]);
    for n in &w.m {
        n.hold(&c);
    }
    w.net.mine(at + 20 - w.net.chain.tip(), &w.nodes());
    show(&w, &c.updates).await;
    Unsent { w, last: at + 20, rotated: c, qb, rungs }
}

impl Unsent {
    /// The update the removal extends: the one before the `QuorumBegin`.
    fn before(&self) -> [u8; 32] {
        self.rotated.updates[self.qb as usize].previous_hash
    }

    fn unsent(&self, n: &TestNode) -> Option<u64> {
        unsent::unsent_in(&n.node.handler, &self.w.id, None).unwrap().map(|u| u.seq)
    }

    /// A rung of the rotation confirms in the next block, and no other spend of the vault.
    async fn rung_confirms(&self, i: usize) {
        if let Some(other) = self.w.net.chain.spender(self.w.vault()) {
            self.w.net.chain.evict(other.compute_txid());
        }
        self.w.net.chain.accept(self.rungs[i].clone());
        self.w.net.mine(1, &self.w.nodes());
        for n in &self.w.m {
            n.node.settle_by_chain().await;
        }
    }
}

fn tip_of(n: &TestNode, id: &str) -> SignedLedgerUpdate {
    n.ledger(id).history.last().unwrap().clone()
}

/// §5 reason 2. The operator records a rotation, sends no rung of it, records once more and is
/// silent. When it has been silent for the period since that newest update, the keys of the
/// vault on chain record its removal from before the rotation: one the rotation left out
/// records it, and its two fellows, which the rotation kept, sign. Its move spends the vault on
/// chain, every copy takes it, none goes back for the rotation the relays still show, and the
/// succession goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_that_sends_no_rung_of_its_rotation_is_removed_from_the_vault_on_chain() {
    let u = unsent_world(true).await;
    let (w, id) = (&u.w, &u.w.id);
    let me = &w.m[2];
    assert!(me.node.vault_key_in(&me.ledger(id).state).is_none(), "the rotation leaves it out");
    for n in &w.m {
        assert_eq!(n.ledger(id).state.chain_tip_hash, u.rotated.tip());
        assert_eq!(u.unsent(n), Some(u.qb));
    }
    // its silence is counted from the newest update, on the rotation or not
    w.net.mine(INACTIVITY_BLOCKS - 19, &w.nodes());
    for n in &w.m {
        assert!(n.node.note_absent_operators().is_empty(), "it recorded on the rotation");
    }
    w.net.mine(u.last + INACTIVITY_BLOCKS - 1 - w.net.chain.tip(), &w.nodes());
    assert!(me.node.note_absent_operators().is_empty(), "a block short of the period");
    w.net.mine(1, &w.nodes());
    assert_eq!(me.node.note_absent_operators(), vec![id.clone()]);
    w.net.mine(10, &w.nodes());
    me.node.drive_vault_duties().await;
    let r = tip_of(me, id);
    assert_eq!(r.operator_id, me.pk(), "a key the rotation left out records");
    assert_eq!((r.sequence_number, r.previous_hash), (u.qb, u.before()), "from before the rotation");
    let last = u.rotated.updates[u.qb as usize - 1].block_height;
    assert_eq!(removal(&r), (Some(2), Some(last), vec![]));
    assert_eq!(r.cosignatures.len(), 3, "T of the keys of the vault on chain");
    assert!(w.all_hold(r.chain_hash()).await, "every copy takes it, below its tip");
    let spend = w.net.chain.spender(w.vault()).expect("its move spends the vault on chain");
    let rungs = one_vault::record_rungs(&LedgerOperation::tlv_decode(&r.message).unwrap());
    assert_eq!(spend.compute_txid().to_byte_array(), rungs[0]);
    // its move not sent, the removal stands all the same: nobody records another in its place
    w.net.chain.evict(spend.compute_txid());
    assert_eq!(u.unsent(me), Some(u.qb));
    me.node.note_removal_grounds(id, u.qb, None, Some("operator_inactive"));
    w.net.mine(30, &w.nodes());
    assert!(me.node.drive_removal(id).await.is_none());
    assert_eq!(me.ledger(id).state.chain_tip_hash, r.chain_hash());
    w.net.chain.accept(spend.clone());
    // what was dropped is kept, over a restart too, and nothing more is signed on it
    for n in &w.m {
        let p = unsent::passed(&n.node.data_dir, id).expect("kept");
        assert_eq!((p.seq, p.taken, p.updates.len()), (u.qb, true, 2));
        assert!(unsent::bound(&n.node.data_dir, id).is_some());
    }
    // the relays show the rotation still: nobody goes back to it
    show(w, &u.rotated.updates[u.qb as usize..]).await;
    for n in &w.m {
        n.node.catch_up_ledger_from_event_store(id);
        let _ = n.node.reimport_joined_ledger(id).await;
        n.node.drive_vault_duties().await;
        assert_eq!(n.ledger(id).state.chain_tip_hash, r.chain_hash());
    }
    w.net.mine(1, &w.nodes());
    let chain = me.node.chain();
    let (history, st) = me.node.replica_now(id).unwrap();
    let round = me.node.succession_on(id, &history, &st, chain.height().unwrap()).unwrap();
    assert_eq!(round.expect("a succession is under way").removal_hash, r.content_hash);
    // buried, its move leaves the rotation void for good
    w.net.mine(chain.final_depth(), &w.nodes());
    for n in &w.m {
        n.node.settle_by_chain().await;
        assert!(unsent::passed(&n.node.data_dir, id).is_none());
    }
    for _ in 0..40 {
        for n in &w.m {
            n.node.drive_vault_duties().await;
        }
        if me.ledger(id).state.seated.is_some() {
            break;
        }
        w.net.mine(1, &w.nodes());
    }
    assert!(me.ledger(id).state.seated.is_some(), "a key takes the seat on it");
}

/// §5 reason 1. The operator signs twice on a rotation it never sent. The removal the proof
/// asks for goes against the vault on chain. Then a rung of the rotation confirms after all:
/// the removal is void and every copy goes back to the rotation, where the proof still stands,
/// and the operator is removed from the vault it made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_that_cheats_on_a_rotation_it_never_sent_is_removed_from_either_vault() {
    let u = unsent_world(false).await;
    let (w, id) = (&u.w, &u.w.id);
    let me = &w.m[0];
    let keys: Vec<&Keypair> = w.m.iter().map(|n| &n.kp).collect();
    let taken = on(&u.rotated, &w.op, 6, 140, &keys[..2]);
    let twin = on(&u.rotated, &w.op, 9, 140, &[]);
    for n in &w.m {
        n.hold(&taken);
    }
    let n = taken.updates.last().unwrap().sequence_number;
    let proof = built_on::pair_proof(
        id,
        &w.op.public_key(),
        taken.updates.last().unwrap(),
        twin.updates.last().unwrap(),
    );
    super::inbound::remember_broadcast(&deposits_core::fraud::FraudBroadcast {
        proof: proof.clone(),
        embedding: None,
        causal_chain: Vec::new(),
    });
    built_on::note_signed_twice(&me.node.data_dir, id, &proof);
    me.node
        .hold_removal_grounds_on_proof(id, n - 1, proof.same_fault(), "equivocation")
        .await
        .unwrap();
    w.net.mine(10, &w.nodes());
    let r = me.node.drive_removal(id).await.expect("the removal is recorded");
    assert_eq!((r.sequence_number, r.previous_hash), (u.qb, u.before()));
    assert_eq!(removal(&r).0, Some(1));
    assert!(w.all_hold(r.chain_hash()).await);
    assert!(w.net.chain.spender(w.vault()).is_some(), "its move is broadcast");

    u.rung_confirms(0).await;
    w.net.mine(10, &w.nodes());
    let mut again = None;
    for _ in 0..10 {
        for m in &w.m {
            m.node.drive_vault_duties().await;
        }
        let t = tip_of(me, id);
        if matches!(LedgerOperation::tlv_decode(&t.message), Ok(LedgerOperation::QuorumRemoval { .. })) {
            again = Some(t);
            break;
        }
        w.net.mine(2, &w.nodes());
    }
    let again = again.expect("the proof still asks for its removal");
    assert_ne!(again.chain_hash(), r.chain_hash());
    assert_eq!(
        (again.sequence_number, again.previous_hash),
        (n, u.rotated.tip()),
        "from its last update before the fault, in the rotation's ledger"
    );
    assert_eq!(removal(&again).0, Some(1));
    assert!(w.all_hold(again.chain_hash()).await);
    let made = bitcoin::OutPoint::new(u.rungs[0].compute_txid(), 0);
    assert!(w.net.chain.spender(made).is_some(), "its move spends the vault the rotation made");
}

/// §4 "Two records for one vault … The one whose move confirms is the ledger's". Every copy
/// took the removal; the rotation's second rung confirms instead. Every copy goes back to the
/// rotation and what was recorded on it, and takes the removal no more when it is shown again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rung_that_confirms_after_the_removal_brings_every_copy_back_to_the_rotation() {
    let u = unsent_world(false).await;
    let (w, id) = (&u.w, &u.w.id);
    assert!(u.rungs.len() > 1);
    w.net.mine(150 + INACTIVITY_BLOCKS - w.net.chain.tip(), &w.nodes());
    let me = &w.m[0];
    me.node.note_absent_operators();
    w.net.mine(10, &w.nodes());
    me.node.drive_vault_duties().await;
    let r = tip_of(me, id);
    assert_eq!(removal(&r).0, Some(2));
    assert!(w.all_hold(r.chain_hash()).await);
    // one never heard of it, and one kept nothing of the rotation
    w.m[1].hold(&u.rotated);
    unsent::forget(&w.m[1].node.data_dir, id);
    unsent::forget(&w.m[2].node.data_dir, id);

    u.rung_confirms(1).await;
    assert!(w.all_hold(u.rotated.tip()).await, "every copy is the rotation's");
    show(w, &[r.clone()]).await;
    for n in &w.m {
        assert!(one_vault::judge_vault_record(&n.node.handler, id, &r).is_err());
        n.node.settle_by_chain().await;
        let _ = n.node.reimport_joined_ledger(id).await;
        assert_eq!(n.ledger(id).state.chain_tip_hash, u.rotated.tip());
        assert!(unsent::bound(&n.node.data_dir, id).is_none(), "and it may sign on it again");
        assert_eq!(u.unsent(n), None);
    }
}

/// §5: a signer holds the removal to its own chain. It signs one that passes over the rotation
/// while its chain shows no rung of it, and is bound by it; not once a rung is in its mempool,
/// and not when it knows an update of the operator's within the period.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_signs_no_removal_that_passes_over_a_rotation_its_chain_shows() {
    let u = unsent_world(false).await;
    let (w, id) = (&u.w, &u.w.id);
    w.net.mine(150 + INACTIVITY_BLOCKS - w.net.chain.tip(), &w.nodes());
    let (me, signer) = (&w.m[0], &w.m[1]);
    me.node.note_absent_operators();
    let grounds = one_vault::removal_grounds(&me.node.data_dir, id).expect("grounds");
    let over = unsent::unsent_in(&me.node.handler, id, None).unwrap();
    let (history, base) = me.node.removal_base(id, over.as_ref()).await.unwrap();
    assert_eq!(base.chain_tip_hash, u.before());
    assert_eq!(me.ledger(id).state.chain_tip_hash, u.rotated.tip(), "our copy stays as it is");
    let chain = me.node.chain();
    let height = chain.height().unwrap();
    let terms = super::vault_recorder::removal_terms(&base, &grounds, &[], height);
    let op = super::vault_recorder::with_move(
        &*chain,
        &history,
        &base,
        super::vault_recorder::removal_draft(&base, &terms),
        1,
    )
    .unwrap();
    let draft = SignedLedgerUpdate {
        message_type: op.message_type(),
        message: op.tlv_encode(),
        operator_signature: [0; 64],
        cosignatures: Vec::new(),
        operator_id: me.pk(),
        ledger_id: base.ledger_id,
        sequence_number: u.qb,
        previous_hash: base.chain_tip_hash,
        content_hash: [0; 32],
        block_height: height,
        block_hash: chain.block_hash(height).unwrap().unwrap(),
    };
    let data = draft.cosign_data();
    let fields = CosignData::parse(&data).unwrap();
    let ask = || signer.node.check_vault_record(id, &fields, &op, Some(me.pk()), false, None);
    ask().await.expect("its chain shows no rung");
    assert!(unsent::bound(&signer.node.data_dir, id).is_some(), "it is bound to what it signs");
    unsent::forget(&signer.node.data_dir, id);

    // an update of the operator's it knows, within the period
    let keys: Vec<&Keypair> = w.m.iter().map(|n| &n.kp).collect();
    signer.hold(&on(&u.rotated, &w.op, 6, 200, &keys[..2]));
    let e = ask().await.unwrap_err();
    assert!(e.contains("the operator recorded at height 200"), "{e}");
    signer.hold(&u.rotated);

    // a rung in its mempool
    w.net.chain.accept(u.rungs[0].clone());
    let e = ask().await.unwrap_err();
    assert!(e.contains("does not show unsent"), "{e}");
    assert!(unsent::bound(&signer.node.data_dir, id).is_none());
    w.net.chain.evict(u.rungs[0].compute_txid());
    ask().await.expect("and none again");
}

/// A `QuorumBegin` whose vault is spent by a move no record of ours names, or whose own move our
/// chain holds, is not unsent; nor is anything when the chain does not answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_is_unsent_only_while_the_vault_before_it_is_unspent() {
    let u = unsent_world(false).await;
    let n = &u.w.m[0];
    assert_eq!(u.unsent(n), Some(u.qb));
    // the ledger's first vault counts whatever the chain says
    n.hold(&u.w.good);
    assert_eq!(u.unsent(n), None);
    n.hold(&u.rotated);
    for i in [0, 1] {
        u.w.net.chain.accept(u.rungs[i].clone());
        assert_eq!(u.unsent(n), None, "rung {i} is in the mempool");
        u.w.net.chain.evict(u.rungs[i].compute_txid());
    }
    let mut other = u.rungs[0].clone();
    other.output.pop();
    u.w.net.chain.accept(other.clone());
    assert_eq!(u.unsent(n), None, "the vault before it is spent");
    u.w.net.chain.evict(other.compute_txid());
    u.w.net.chain.flaky.store(100, std::sync::atomic::Ordering::Relaxed);
    assert!(unsent::unsent_in(&n.node.handler, &u.w.id, None).is_err());
    u.w.net.chain.flaky.store(0, std::sync::atomic::Ordering::Relaxed);
}
