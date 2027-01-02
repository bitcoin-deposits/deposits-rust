//! DEP-23 §5 as a key of the vault acts on it: a node that holds grounds records the
//! `QuorumRemoval`, the vault's other keys (nodes of their own, on one relay and one chain)
//! cosign it and sign its move, and every replica takes it. The flows are those of
//! cl-deposits' gates `inspect/onevault-node-test.lisp` and `removal-grounds-test.lisp`.

use super::acquisition_tests::kp;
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

pub(super) fn on(c: &Chain, by: &Keypair, seed: u8, height: u32, cosigners: &[&Keypair]) -> Chain {
    let mut c = c.clone();
    let op = state(&c).fill_balance_commitments_at(open(seed), height);
    c.push(by, op, height, cosigners);
    c
}

/// [`with_vault`], each member having named what it would take over (§8.2): enough for this
/// vault, so all three can be drawn.
pub(super) fn vault_of_successors(
    net: &TestNet,
    by: &Keypair,
    name: &str,
    members: &[(Keypair, String)],
    col: u64,
) -> Chain {
    use super::acquisition_tests::{add, begin, stage_standbys};
    use super::acquisition_tests::VaultSpec;
    use deposits_core::messages::QuorumMemberRef;
    let mut c = Chain::open(by, name, RES, col);
    for (m, lid) in members {
        let mut op = add(&c, by, m, lid, None);
        if let LedgerOperation::QuorumAddMember { succession_max_msats, .. } = &mut op {
            *succession_max_msats = Some(10 * RES);
        }
        c.push(by, op, 20, &[]);
    }
    stage_standbys(&mut c, by, members.len(), 20, &[]);
    let spec = VaultSpec {
        members: members.iter().map(|(m, _)| m.public_key().to_string()).collect(),
        quorum_expiry: EXPIRY,
        ledger_hash: hex::encode(c.tip()),
        protocol_version: deposits_core::ruleset::CURRENT.into(),
    };
    let out = spec.output(&by.public_key(), bitcoin::Network::Regtest).unwrap();
    let vault = net.chain.fund(out.script_pubkey(), (RES + col) / 1000);
    let refs = (members.iter())
        .map(|(m, l)| QuorumMemberRef::new(m.public_key(), l.clone()))
        .collect();
    let op = begin(out.address.to_string(), vault, &spec, refs, RES, col);
    let signers: Vec<&Keypair> = members.iter().map(|(m, _)| m).collect();
    c.push(by, op, 21, &signers);
    c
}

pub(super) async fn world() -> World {
    world_with(COL, 0).await
}

/// [`world`] with a vault whose collateral is `col`, and whose first deposit holds `held`.
async fn world_with(col: u64, held: u64) -> World {
    let net = TestNet::new(H).await;
    let op = kp(OP);
    let name = "bcrt1qrecorder";
    let id = hex::encode(Chain::open(&op, name, RES, col).id);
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
    let c = vault_of_successors(&net, &op, name, &seats, col);
    let keys: Vec<&Keypair> = seats.iter().map(|(k, _)| k).collect();
    let c = on(&c, &op, 1, H, &keys[..2]);
    let mut good = on(&c, &op, 2, H, &keys[..2]);
    if held > 0 {
        let paid = super::batch_rules_tests::credit(1, held, "paid-in");
        let paid = state(&good).fill_balance_commitments_at(paid, H);
        good.push(&op, paid, H, &keys[..2]);
    }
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
    pub(super) fn nodes(&self) -> Vec<&TestNode> {
        self.m.iter().collect()
    }

    /// Wait until every node's copy ends on `tip`.
    pub(super) async fn all_hold(&self, tip: [u8; 32]) -> bool {
        for _ in 0..200 {
            if (self.m.iter()).all(|n| n.ledger(&self.id).state.chain_tip_hash == tip) {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        false
    }

    /// The vault `good` names, on the chain.
    pub(super) fn vault(&self) -> bitcoin::OutPoint {
        super::carried::current_vault(&self.good.updates).expect("a vault").0
    }
}

pub(super) fn removal(u: &SignedLedgerUpdate) -> (Option<u8>, Option<u32>, Vec<bitcoin::secp256k1::PublicKey>) {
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
    // §5 "Where a proof is entered": on our own ledger, once, whatever form the proof comes in
    let own = one_vault::owed_entries(&me.node.data_dir)[0].declared.clone();
    let entries = || {
        (me.ledger(&own).history.iter())
            .filter_map(deposits_core::fraud_one_vault::disclosed_proof)
            .collect::<Vec<_>>()
    };
    assert!(entries().is_empty());
    me.node.drive_owed_entries().await;
    assert_eq!(entries().len(), 1);
    assert_eq!(entries()[0].proof_hash(), proof.proof_hash());
    assert!(one_vault::owed_entries(&me.node.data_dir).is_empty(), "nothing is owed any more");
    let mut form = proof.clone();
    form.accused = format!(
        "{}{}",
        if form.accused.starts_with("02") { "03" } else { "02" },
        &form.accused[2..]
    );
    assert_ne!(form.proof_hash(), proof.proof_hash());
    super::inbound::remember_broadcast(&deposits_core::fraud::FraudBroadcast {
        proof: form.clone(),
        embedding: None,
        causal_chain: Vec::new(),
    });
    me.node
        .hold_removal_grounds_on_proof(&w.id, n - 1, form.same_fault(), "equivocation")
        .await
        .unwrap();
    me.node.drive_owed_entries().await;
    assert_eq!(entries().len(), 1, "one fault, one entry");
    assert_eq!(me.ledger(&own).state.dispute_state, deposits_core::types::DisputeState::Normal);
    // the grounds and the proof they stand on are on disk: a node started on these files
    // (here, a copy of them in another directory) holds them as this one does
    let kept = me.node.data_dir.join("removal_grounds.json");
    let on_disk: serde_json::Value = serde_json::from_slice(&std::fs::read(&kept).unwrap()).unwrap();
    let b: deposits_core::fraud::FraudBroadcast =
        serde_json::from_str(on_disk[0]["broadcasts"][0].as_str().expect("the proof is kept")).unwrap();
    assert_eq!(b.proof.same_fault(), proof.same_fault());
    let other = tempfile::tempdir().unwrap();
    std::fs::copy(&kept, other.path().join("removal_grounds.json")).unwrap();
    let (mine, read) = (
        one_vault::removal_grounds(&me.node.data_dir, &w.id).unwrap(),
        one_vault::removal_grounds(other.path(), &w.id).expect("grounds read from the file"),
    );
    assert_eq!(
        (read.since, read.last_valid_seq, read.held_tip, &read.proofs, &read.reason),
        (mine.since, mine.last_valid_seq, mine.held_tip, &mine.proofs, &mine.reason)
    );
    assert_eq!(read.proofs, vec![proof.same_fault()]);
    w.net.mine(10, &w.nodes());
    let u = me.node.drive_removal(&w.id).await.expect("the removal is recorded");
    assert!(!kept.exists(), "a recorded removal leaves no grounds on disk");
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
    // a reader of the whole chain, given both the operator's updates and the removal beside
    // them at one sequence, reads the removal: a vault key's record stands at a fork
    let mut read = taken.updates.clone();
    read.push(twin.updates.last().unwrap().clone());
    read.push(u.clone());
    let l = deposits_core::chain::verified_ledger(&read, &w.id).expect("a ledger");
    assert_eq!(l.state.chain_tip_hash, u.chain_hash());
    assert!(l.state.vacant.is_some());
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

impl World {
    /// Vacate the ledger: its quorum lapses, `m[0]` records the removal, every copy takes it.
    async fn vacated(&self) -> SignedLedgerUpdate {
        let me = &self.m[0];
        self.net.mine(EXPIRY - H + 1, &self.nodes());
        me.node.note_absent_operators();
        self.net.mine(10, &self.nodes());
        let u = me.node.drive_removal(&self.id).await.expect("the removal is recorded");
        assert!(self.all_hold(u.chain_hash()).await);
        u
    }

    /// The node that holds `key`, if one of ours does.
    fn holder(&self, key: &bitcoin::secp256k1::PublicKey) -> Option<&TestNode> {
        (self.m.iter()).find(|n| deposits_core::acceptance::same_party(&n.pk(), key))
    }
}

/// §8. The ledger is vacant and its removal's move confirmed: every key reads the deciding
/// block of its own chain and the one it draws records `OperatorSeat`, which the others
/// cosign only for that key and that block. A winner that stages nothing is passed over at
/// `D + s` (so is a key nobody runs), and the next round's winner takes the seat from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_drawn_key_takes_the_seat_and_a_passed_over_one_loses_it() {
    let w = world().await;
    let removal = w.vacated().await;
    let s = deposits_core::onevault::SUCCESSION_BLOCKS;
    let chain = w.m[0].node.chain();
    // before the move confirms there is no round to read
    let (history, st) = w.m[0].node.replica_now(&w.id).unwrap();
    assert_eq!(w.m[0].node.succession_on(&w.id, &history, &st, chain.height().unwrap()), Ok(None));
    assert!(w.m[0].node.take_seat(&w.id).await.is_err());
    w.net.mine(1, &w.nodes());
    let moved = chain.height().unwrap();
    let mut seats: Vec<(u32, bitcoin::secp256k1::PublicKey)> = Vec::new();
    let mut last_round = 0;
    for _ in 0..40 {
        if seats.len() == 2 {
            break;
        }
        let height = chain.height().unwrap();
        let (history, st) = w.m[0].node.replica_now(&w.id).unwrap();
        let round = (w.m[0].node.succession_on(&w.id, &history, &st, height).unwrap())
            .expect("a succession is under way");
        assert_eq!(round.removal_hash, removal.content_hash);
        if round.round == 1 {
            assert_eq!(round.deciding, moved + chain.final_depth(), "D_1 = h + final_depth");
        }
        assert!(round.round >= last_round);
        last_round = round.round;
        let Some((hash, winner)) = round.drawn else {
            // the deciding block is not final yet
            w.net.mine(1, &w.nodes());
            continue;
        };
        assert_eq!(Some(hash), chain.block_hash(round.deciding).unwrap());
        let drawn = w.holder(&winner).expect("every candidate is a key of ours");
        if (st.seated.as_ref()).is_some_and(|x| x.height == round.deciding) {
            // its seat is taken and it stages nothing: passed over at D + s
            w.net.mine(s, &w.nodes());
            continue;
        }
        // a key the block does not draw takes no seat, and none signs one for it
        let other = w.m.iter().find(|n| n.pk() != drawn.pk()).unwrap();
        let e = other.node.take_seat(&w.id).await.unwrap_err();
        assert!(e.contains("not us"), "{e}");
        if seats.is_empty() {
            let op = LedgerOperation::OperatorSeat {
                removal_hash: round.removal_hash,
                deciding_block_hash: hash,
                deciding_block_height: round.deciding,
            };
            let e = other.node.commit_vault_record(&w.id, &history, &st, op, &[]).await.unwrap_err();
            assert!(e.starts_with("0 of the 2 other signatures"), "{e}");
            assert_eq!(drawn.ledger(&w.id).state.chain_tip_hash, st.chain_tip_hash);
        }
        // the watch's step, on every node: only the drawn one records
        for n in &w.m {
            n.node.drive_vault_duties().await;
        }
        let l = drawn.ledger(&w.id);
        let u = l.history.last().unwrap().clone();
        assert!(
            matches!(
                LedgerOperation::tlv_decode(&u.message).unwrap(),
                LedgerOperation::OperatorSeat { deciding_block_height, .. }
                    if deciding_block_height == round.deciding
            ),
            "round {}: the drawn key's seat is the tip",
            round.round
        );
        assert_eq!(u.operator_id, drawn.pk());
        assert_eq!(u.cosignatures.len(), 3);
        assert!(w.all_hold(u.chain_hash()).await, "every replica takes the seat");
        assert!(l.state.vacant.is_none());
        assert_eq!(l.state.seated.as_ref().map(|x| x.height), Some(round.deciding));
        assert_eq!(l.state.seated_operator(), Some(drawn.pk()));
        assert_eq!(l.role, deposits_core::ledger::LedgerRole::Operator, "it operates from here");
        assert_eq!(other.ledger(&w.id).role, deposits_core::ledger::LedgerRole::Partner);
        assert!(drawn.node.is_operator_of_ledger(&w.id), "and answers as its operator");
        assert!(!other.node.is_operator_of_ledger(&w.id));
        // a restart reads the same ledger back from its log: the removal and the seat fold by
        // the keys that recorded them
        let disk = crate::handler::DepositsHandler::load_ledgers_from_disk(&drawn.node.data_dir.join("wallet"));
        let read = disk[&w.id].read().unwrap();
        assert_eq!(read.state.chain_tip_hash, u.chain_hash());
        assert!(read.state.vacant.is_none(), "the removal and the seat were replayed");
        assert_eq!(read.state.seated, l.state.seated);
        assert_eq!(read.state.reserves_key, l.state.reserves_key);
        assert_eq!(read.state.seated_operator(), Some(drawn.pk()));
        drop(read);
        // the seat held is not taken twice
        drawn.node.drive_vault_duties().await;
        assert_eq!(drawn.ledger(&w.id).state.chain_tip_hash, u.chain_hash());
        if let Some((_, before)) = seats.last() {
            let lost = w.holder(before).unwrap();
            assert_eq!(
                lost.ledger(&w.id).role,
                deposits_core::ledger::LedgerRole::Partner,
                "the key passed over operates it no more"
            );
            assert!(
                !lost.node.is_operator_of_ledger(&w.id),
                "nor does it answer as the operator it was"
            );
        }
        seats.push((round.round, winner));
    }
    eprintln!("seats taken: {seats:?}");
    assert_eq!(seats.len(), 2, "two of our keys were drawn in turn");
    assert!(seats[1].0 > seats[0].0 && seats[0].1 != seats[1].1);
}

/// §6: "A removal that cannot meet a MUST above needs a splice-in, and its recorder supplies it."
/// The vault holds what its depositors are owed and nothing more, so nothing pays the fee of
/// the move that removes its lapsed operator. With no outpoint named the key whose turn it is
/// records nothing and says why. With one named (its own, confirmed) the removal it records
/// names the outpoint and its value, the vault's keys sign the record and input 0 of its move,
/// the recorder signs input 1, and what the splice-in brought beyond the fee stays in the
/// move's outputs. The outpoint named is spent with it. The flow is that of cl-deposits' gate
/// "a vacant ledger with no stake: a key is removed by a removal with a splice-in".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_that_cannot_pay_its_way_takes_the_splice_in_its_recorder_named() {
    use bitcoin::hashes::Hash;
    let w = world_with(0, RES).await;
    let me = &w.m[0];
    let chain = me.node.chain();
    let before = me.ledger(&w.id).state;
    assert_eq!(before.total_deposit_balance(), before.reserves_amount, "all of the vault is owed");
    assert_eq!(before.collateral_amount, 0);
    w.net.mine(EXPIRY - H + 1, &w.nodes());
    assert_eq!(me.node.note_absent_operators(), vec![w.id.clone()]);
    w.net.mine(10, &w.nodes());
    assert!(me.node.drive_removal(&w.id).await.is_none(), "nothing pays the fee: not recorded");
    let (history, base) = me.node.removal_base(&w.id, None).await.unwrap();
    let grounds = one_vault::removal_grounds(&me.node.data_dir, &w.id).expect("grounds");
    let terms = super::vault_recorder::removal_terms(&base, &grounds, &[], chain.height().unwrap());
    let e = me.node.record_removal(&w.id, &history, &base, &terms).await.unwrap_err();
    assert!(
        e.contains("it needs a splice-in, and we were named no outpoint to splice in"),
        "{e}"
    );
    assert_eq!(me.ledger(&w.id).state.chain_tip_hash, w.good.tip());

    // an outpoint of the recorder's own
    let splice = w.net.chain.fund(me.script(), 2_000);
    w.net.mine(1, &w.nodes());
    let outpoint = (splice.txid.to_byte_array(), splice.vout);
    // one our chain does not show, and one that pays another key, are refused when named
    let e = me.node.set_removal_splice(&w.id, (outpoint.0, outpoint.1 + 7)).unwrap_err();
    assert!(e.contains("is not an unspent output our chain shows"), "{e}");
    let other = w.nodes().into_iter().find(|n| !std::ptr::eq(*n, me)).unwrap().script();
    let others = w.net.chain.fund(other, 2_000);
    w.net.mine(1, &w.nodes());
    let e = me.node.set_removal_splice(&w.id, (others.txid.to_byte_array(), others.vout)).unwrap_err();
    assert!(e.contains("does not pay our own key"), "{e}");
    assert!(me.node.removal_splice(&w.id).is_none());
    me.node.set_removal_splice(&w.id, outpoint).expect("a key of the vault names a splice-in");
    let u = me.node.drive_removal(&w.id).await.expect("the removal is recorded");
    let LedgerOperation::QuorumRemoval {
        splice_in_outpoint,
        splice_in_amount,
        amount,
        collateral_amount,
        vacate_reason,
        rotation_rungs,
        ..
    } = LedgerOperation::tlv_decode(&u.message).unwrap()
    else {
        panic!("not a removal")
    };
    assert_eq!(vacate_reason, Some(3));
    assert_eq!(splice_in_outpoint, Some(outpoint), "the record names the splice-in");
    assert_eq!(splice_in_amount, Some(2_000_000), "and its value");
    assert_eq!(u.cosignatures.len(), 3, "T of the vault's keys, ours counted");
    assert!(w.all_hold(u.chain_hash()).await, "every replica takes it");
    assert_eq!(collateral_amount, 0);
    assert!(amount >= before.total_deposit_balance(), "reserves cover what is owed");
    assert!(amount >= before.reserves_amount, "reserves fall in no case");

    // the move: the vault and the splice-in, each signed by its own
    let tx = w.net.chain.spender(w.vault()).expect("the removal's move is broadcast");
    assert_eq!(tx.compute_txid().to_byte_array(), rotation_rungs[0]);
    assert_eq!(tx.input.len(), 2);
    assert_eq!(tx.input[1].previous_output, splice);
    assert!(tx.input.iter().all(|i| i.sequence.0 == 0xffff_fffd), "both replaceable");
    assert_eq!(tx.input[0].witness.iter().filter(|i| i.len() == 64).count(), 3, "T signatures on chain");
    assert_eq!(tx.input[1].witness.len(), 2, "the recorder signs its splice-in");
    assert_eq!(tx.output[0].value.to_sat() * 1000, amount, "output 0 is the next vault");
    assert_eq!(deposits_core::onevault::anchor_of(&tx), Some(u.previous_hash));
    let out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    let fee = before.reserves_amount / 1000 + 2_000 - out;
    assert!(fee > 0 && fee < 2_000, "the splice-in paid the fee ({fee} sats), and the rest stays in the move");
    assert!(me.node.removal_splice(&w.id).is_none(), "the outpoint named is spent with the removal");
    let l = me.ledger(&w.id).state;
    assert!(l.vacant.is_some() && l.reserves_amount == amount);
    assert!(me.node.drive_removal(&w.id).await.is_none());
}

/// §6 and §4: a key that signs a `QuorumRemoval` is bound to it, so it signs one with a
/// splice-in only when the recorder's witness for input 1, for every rung, came with the
/// request and verifies against the rung the key rebuilds and the outpoint its own chain
/// shows. A recorder that sends none, or signatures that are not its own, gathers no
/// signature: nothing is recorded and no key is bound. With them, the record is signed and
/// the move is assembled with the very witness the request carried. The flow is that of
/// cl-deposits' gate "a vacant ledger with no stake: a key is removed by a removal with a
/// splice-in".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_sign_a_removal_with_a_splice_in_only_when_its_recorder_signed_input_1() {
    use super::vault_recorder::{splice_faults, SpliceFault};
    use bitcoin::hashes::Hash;
    let w = world_with(0, RES).await;
    let me = &w.m[0];
    let chain = me.node.chain();
    w.net.mine(EXPIRY - H + 1, &w.nodes());
    assert_eq!(me.node.note_absent_operators(), vec![w.id.clone()]);
    w.net.mine(10, &w.nodes());
    let splice = w.net.chain.fund(me.script(), 2_000);
    w.net.mine(1, &w.nodes());
    let outpoint = (splice.txid.to_byte_array(), splice.vout);
    me.node.set_removal_splice(&w.id, outpoint).expect("a key of the vault names a splice-in");
    let tip = w.good.tip();

    for fault in [SpliceFault::Withheld, SpliceFault::Forged] {
        splice_faults().lock().unwrap().insert(me.node.data_dir.clone(), fault);
        let (history, base) = me.node.removal_base(&w.id, None).await.unwrap();
        let grounds = one_vault::removal_grounds(&me.node.data_dir, &w.id).expect("grounds");
        let terms =
            super::vault_recorder::removal_terms(&base, &grounds, &[], chain.height().unwrap());
        let e = me.node.record_removal(&w.id, &history, &base, &terms).await.unwrap_err();
        assert!(
            e.starts_with("0 of the 2 other signatures the record needs"),
            "{fault:?}: no key signs the record: {e}"
        );
        for m in &w.m {
            assert_eq!(m.ledger(&w.id).state.chain_tip_hash, tip, "{fault:?}: nothing is recorded");
        }
        assert!(w.net.chain.spender(w.vault()).is_none(), "{fault:?}: and nothing spends the vault");
        assert!(me.node.removal_splice(&w.id).is_some(), "the outpoint is still named");
    }
    splice_faults().lock().unwrap().remove(&me.node.data_dir);

    let u = me.node.drive_removal(&w.id).await.expect("with its witnesses the removal is recorded");
    assert_eq!(u.cosignatures.len(), 3, "T of the vault's keys, ours counted");
    assert!(w.all_hold(u.chain_hash()).await, "every replica takes it");
    let LedgerOperation::QuorumRemoval { splice_in_outpoint, rotation_rungs, .. } =
        LedgerOperation::tlv_decode(&u.message).unwrap()
    else {
        panic!("not a removal")
    };
    assert_eq!(splice_in_outpoint, Some(outpoint));
    let tx = w.net.chain.spender(w.vault()).expect("the removal's move is broadcast");
    assert_eq!(tx.compute_txid().to_byte_array(), rotation_rungs[0]);
    let sent = super::vault_recorder::sent_splice_witnesses(&me.node, &rotation_rungs[0])
        .expect("the recorder kept what its request carried");
    assert_eq!(
        tx.input[1].witness.iter().map(|i| i.to_vec()).collect::<Vec<_>>(),
        sent[0],
        "input 1 carries the witness the keys verified before they signed the record"
    );
}

/// §6, the vector both implementations read (`removal_splice_witnesses.json`, written by
/// cl-deposits): what a key verifies of a removal's splice-in before it signs the record. The
/// script is an output of the recorder's own key, and every rung has a witness that spends it
/// with a signature over the whole move.
#[test]
fn a_key_verifies_the_recorders_witness_for_every_rung_of_a_splice_in() {
    use crate::vault_chain::{BitcoinChain, MoveTx, SpentOutput};
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../../deposits-protocol/tests/vectors/removal_splice_witnesses.json"
    ))
    .unwrap();
    // No call below reaches the backend.
    let chain = BitcoinChain::new(
        bitcoin::Network::Regtest,
        std::sync::Arc::new(crate::esplora_backend::EsploraBackend::new("http://127.0.0.1:9")),
    );
    let bytes = |x: &serde_json::Value| hex::decode(x.as_str().unwrap()).unwrap();
    let rungs: Vec<MoveTx> = (v["rungs"].as_array().unwrap().iter()).map(|h| MoveTx(bytes(h))).collect();
    assert_eq!(rungs.len(), 2, "the move has two rungs");
    let recorder = bitcoin::secp256k1::PublicKey::from_slice(&bytes(&v["recorder"])).unwrap();
    let tx: bitcoin::Transaction = bitcoin::consensus::encode::deserialize(&rungs[0].0).unwrap();
    let (mut signs, mut refuses) = (0, 0);
    for c in v["cases"].as_array().unwrap() {
        let spent = vec![
            SpentOutput {
                txid: bitcoin::hashes::Hash::to_byte_array(tx.input[0].previous_output.txid),
                amount: v["spent_vault"]["sats"].as_u64().unwrap(),
                destination: bytes(&v["spent_vault"]["script"]),
            },
            SpentOutput {
                txid: bitcoin::hashes::Hash::to_byte_array(tx.input[1].previous_output.txid),
                amount: v["splice_in_sats"].as_u64().unwrap(),
                destination: bytes(&c["splice_in_script"]),
            },
        ];
        let said = one_vault::check_splice_witnesses(
            &chain,
            &rungs,
            &spent,
            &recorder,
            Some(&c["splice_witnesses"]),
        );
        let verdict = if said.is_ok() { "signs" } else { "refuses" };
        assert_eq!(verdict, c["verdict"].as_str().unwrap(), "{}: {said:?}", c["name"]);
        if said.is_ok() {
            signs += 1
        } else {
            refuses += 1
        }
    }
    assert_eq!((signs, refuses), (3, 9), "every case, and both verdicts among them");
}


/// DEP-20 §4, DEP-23 §6: a splice-in is confirmed to the policy depth of DEP-03 §QuorumBegin
/// (6 on mainnet, 3 on testnet and signet, 1 on regtest) on the chain of whoever records or
/// signs the record that names it, as cl-deposits asks (`splice-prevout`). At signet's depth
/// an outpoint two blocks deep is refused by the recorder; a recorder that asks less gathers
/// no signature from keys that ask the depth; a block later the record is signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_splice_in_is_asked_for_the_policy_depth_before_a_record_names_it() {
    use super::carried::TEST_CONFS;
    use bitcoin::hashes::Hash;
    let w = world_with(0, RES).await;
    let me = &w.m[0];
    let chain = me.node.chain();
    w.net.mine(EXPIRY - H + 1, &w.nodes());
    assert_eq!(me.node.note_absent_operators(), vec![w.id.clone()]);
    w.net.mine(10, &w.nodes());
    let splice = w.net.chain.fund(me.script(), 2_000);
    w.net.mine(1, &w.nodes());
    let outpoint = (splice.txid.to_byte_array(), splice.vout);
    me.node.set_removal_splice(&w.id, outpoint).expect("a key of the vault names a splice-in");
    let tip = w.good.tip();
    let depth = |nodes: &[&TestNode], n: Option<u32>| {
        let mut confs = TEST_CONFS.lock().unwrap();
        for node in nodes {
            match n {
                Some(n) => confs.insert(node.node.data_dir.clone(), n),
                None => confs.remove(&node.node.data_dir),
            };
        }
    };
    let attempt = || async {
        let (history, base) = me.node.removal_base(&w.id, None).await.unwrap();
        let grounds = one_vault::removal_grounds(&me.node.data_dir, &w.id).expect("grounds");
        let terms =
            super::vault_recorder::removal_terms(&base, &grounds, &[], chain.height().unwrap());
        me.node.record_removal(&w.id, &history, &base, &terms).await
    };

    // the recorder itself asks the depth
    depth(&w.nodes(), Some(3));
    let e = attempt().await.unwrap_err();
    assert!(e.contains("the splice-in outpoint has 2 of 3 confirmations"), "{e}");
    // and so does every key asked to sign
    depth(&[me], None);
    let e = attempt().await.unwrap_err();
    assert!(e.starts_with("0 of the 2 other signatures the record needs"), "{e}");
    for m in &w.m {
        assert_eq!(m.ledger(&w.id).state.chain_tip_hash, tip, "nothing is recorded");
    }
    depth(&[me], Some(3));
    w.net.mine(1, &w.nodes());
    let u = attempt().await.expect("three blocks deep, the removal is recorded");
    assert_eq!(u.cosignatures.len(), 3, "T of the vault's keys, ours counted");
    depth(&w.nodes(), None);

    // DEP-06 §Spend challenge: the move confirms, and its splice-in is spent with it. A key
    // that judges the spend afterwards rebuilds it from the record and from the spend itself.
    me.node.drive_vault_duties().await;
    let tx = w.net.chain.spender(w.vault()).expect("the removal's move is broadcast");
    assert_eq!(tx.input[1].previous_output, splice);
    w.net.mine(1, &w.nodes());
    assert!(chain.unspent_output(&crate::vault_chain::Outpoint { txid: outpoint.0, vout: outpoint.1 }).unwrap().is_none());
    assert_eq!(
        me.node.answer_rebuilds(&w.id, &u, &tx),
        Ok(true),
        "the removal's record answers for its move once the splice-in is spent"
    );
    // a spend of the vault that does not spend the splice-in the record names is not its move
    let mut other = tx.clone();
    other.input[1].previous_output.vout += 1;
    assert_eq!(me.node.answer_rebuilds(&w.id, &u, &other), Ok(false));
}

/// DEP-23 §5: a key that holds a proof against a winner seated and not yet passed over asks
/// for a removal for fraud (`vacate_reason` 1) that removes the winner's key, and the record
/// it drafts is the one of the shared vector (`record_faults.json`). Once the winner is passed
/// over the same proof asks for its key alone.
#[test]
fn a_convicted_seated_winner_is_removed_for_fraud_with_its_key() {
    use deposits_core::fraud::FraudProof;
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../../deposits-protocol/tests/vectors/record_faults.json"
    ))
    .unwrap();
    let update = |x: &serde_json::Value| {
        SignedLedgerUpdate::tlv_decode(&hex::decode(x.as_str().unwrap()).unwrap()).unwrap()
    };
    let c = (v["cases"].as_array().unwrap().iter())
        .find(|c| c["name"].as_str().unwrap().starts_with("a QuorumRemoval for fraud (vacate_reason 1)"))
        .unwrap();
    let prefix: Vec<SignedLedgerUpdate> =
        v["prefixes"]["seated"].as_array().unwrap().iter().map(update).collect();
    let state = deposits_core::chain::verified_ledger(&prefix, &hex::encode(prefix[0].ledger_id))
        .expect("the prefix is a ledger")
        .state;
    let winner = state.seated.clone().expect("a winner is seated").key;
    let record = update(&c["update"]);
    let LedgerOperation::QuorumRemoval {
        removal_proofs: Some(text),
        removed_keys,
        vacate_reason,
        quorum_members,
        quorum_standbys,
        ..
    } = LedgerOperation::tlv_decode(&record.message).unwrap()
    else {
        panic!("a removal that carries its proofs");
    };
    let proofs: Vec<FraudProof> = serde_json::from_str(&text).unwrap();
    let grounds = one_vault::RemovalGrounds {
        since: record.block_height,
        last_valid_seq: state.sequence,
        held_tip: state.sequence,
        proofs: proofs.iter().map(|p| p.same_fault()).collect(),
        reason: None,
        expired: false,
        inactive: false,
    };
    let terms =
        super::vault_recorder::removal_terms(&state, &grounds, &proofs, record.block_height);
    assert_eq!((terms.reason, terms.removed.clone()), (Some(1), vec![winner]));
    assert_eq!((vacate_reason, removed_keys), (Some(1), vec![winner]));
    let LedgerOperation::QuorumRemoval {
        quorum_members: members,
        quorum_standbys: standbys,
        vacate_reason: reason,
        removal_proofs: carried,
        ..
    } = super::vault_recorder::removal_draft(&state, &terms)
    else {
        panic!("a removal");
    };
    let keys = |set: &[deposits_core::messages::QuorumMemberRef]| -> Vec<_> {
        set.iter().map(|m| m.pubkey).collect()
    };
    assert_eq!(
        (keys(&members), keys(&standbys), reason),
        (keys(&quorum_members), keys(&quorum_standbys), Some(1)),
        "the keys left are the vector's"
    );
    assert_eq!(carried, Some(text), "the proofs it carries are the vector's, byte for byte");
    // passed over at D + s (it staged nothing): the operator no longer, a key like any other
    let d = state.seated.as_ref().unwrap().height;
    let late = d + deposits_core::onevault::SUCCESSION_BLOCKS;
    let terms = super::vault_recorder::removal_terms(&state, &grounds, &proofs, late);
    assert_eq!((terms.reason, terms.removed), (None, vec![winner]));
}

/// DEP-23 §5 check 1: a key neither records nor signs a removal on a lapsed spend proof below
/// the end of the window the proof states, and tells that window by its own whole copy of the
/// spent ledger. Holding none it signs nothing; a removal with no such proof waits for nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_signs_no_removal_on_a_lapsed_proof_whose_window_it_cannot_tell() {
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../../deposits-protocol/tests/vectors/record_faults.json"
    ))
    .unwrap();
    let record = |start: &str| {
        let c = (v["cases"].as_array().unwrap().iter())
            .find(|c| c["name"].as_str().unwrap().starts_with(start))
            .unwrap();
        let u = SignedLedgerUpdate::tlv_decode(&hex::decode(c["update"].as_str().unwrap()).unwrap())
            .unwrap();
        (LedgerOperation::tlv_decode(&u.message).unwrap(), u.block_height)
    };
    let net = TestNet::new(H).await;
    let node = net.node(41).await;
    let (lapsed, at) = record("a QuorumRemoval of key 3 on a proof that a challenge");
    let e = node.node.removal_not_early(&lapsed, at).await.unwrap_err();
    assert!(e.contains("no whole copy of the spent ledger"), "{e}");
    let (plain, at) = record("a QuorumRemoval of the inactive operator, signed at 264");
    node.node.removal_not_early(&plain, at).await.expect("no lapsed proof, no window");
}
