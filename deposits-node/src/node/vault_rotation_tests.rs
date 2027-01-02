//! DEP-23 §8.4-8.5 between nodes: the key a succession draws takes the seat, stages a quorum
//! without itself, and rotates the vault away from its own key with the collateral it splices
//! in; then it operates the ledger, the quorum it seated cosigning. Every key of the vault is
//! a node of its own, on one relay and one chain. The flow is that of cl-deposits' gate
//! `inspect/first-rotation-test.lisp`.

use super::acquisition_tests::{add, begin, kp, VaultSpec};
use super::batch_rules_tests::{credit, deposit_of, open};
use super::named_dispute_tests::state;
use super::test_net::{Chain, TestNet, TestNode};
use bitcoin::secp256k1::{Keypair, PublicKey};
use deposits_core::acceptance::same_party;
use deposits_core::ledger::LedgerRole;
use deposits_core::messages::{LedgerOperation, QuorumMemberRef};
use deposits_core::{SignedLedgerUpdate, TlvDecode};

const OP: u8 = 71;
const H: u32 = 100;
const EXPIRY: u32 = 400;
const RES: u64 = 20_000_000;
const COL: u64 = 30_000_000;
const CAP: u64 = 10 * RES;
/// What the first deposit holds, msats.
const HELD: u64 = 5_000_000;

/// Five nodes that are the keys of one vault (`keys[..3]` its members, `keys[3..]` its
/// standbys) and a sixth that is none (`fresh`), each with the ledger it declared when it
/// joined; and the ledger they serve, two cosigned updates past its `QuorumBegin`.
pub(super) struct World {
    pub net: TestNet,
    pub keys: Vec<TestNode>,
    fresh: TestNode,
    /// Every node's declared ledger, by its key.
    own: Vec<(PublicKey, String)>,
    pub good: Chain,
    pub id: String,
}

fn staged(c: &Chain, by: &Keypair, m: &Keypair, lid: &str, role: u8) -> LedgerOperation {
    let mut op = add(c, by, m, lid, None);
    if let LedgerOperation::QuorumAddMember { role: r, succession_max_msats, .. } = &mut op {
        *r = Some(role);
        *succession_max_msats = Some(CAP);
    }
    op
}

pub(super) async fn world() -> World {
    world_where(None).await
}

/// [`world`], where the first deposit has asked to leave with `leaving` (msats, and the script
/// to pay) before any node starts.
async fn world_where(leaving: Option<(u64, Vec<u8>)>) -> World {
    let net = TestNet::new(H).await;
    let op = kp(OP);
    let name = "bcrt1qfirstrotation";
    let id = hex::encode(Chain::open(&op, name, RES, COL).id);
    let mut nodes = Vec::new();
    let mut own = Vec::new();
    for seed in [41u8, 42, 43, 44, 45, 46] {
        let node = net.node(seed).await;
        let mut c = Chain::open(&node.kp, &format!("bcrt1qown{seed}"), 0, 0);
        let joined = LedgerOperation::QuorumJoin {
            operator_id: op.public_key(),
            ledger_id: id.clone(),
            membership_expires: 90_000,
        };
        c.push(&node.kp, joined, 20, &[]);
        node.hold(&c);
        own.push((node.pk(), hex::encode(c.id)));
        nodes.push(node);
    }
    let fresh = nodes.pop().unwrap();
    let mut c = Chain::open(&op, name, RES, COL);
    for (i, n) in nodes.iter().enumerate() {
        let op_ = staged(&c, &op, &n.kp, &own[i].1, u8::from(i >= 3));
        c.push(&op, op_, 20, &[]);
    }
    let all: Vec<PublicKey> = nodes.iter().map(|n| n.pk()).collect();
    let spec = VaultSpec {
        members: all[..3].iter().map(|k| k.to_string()).collect(),
        quorum_expiry: EXPIRY,
        ledger_hash: hex::encode(c.tip()),
        protocol_version: deposits_core::ruleset::CURRENT.into(),
    };
    let vault = deposits_core::onevault::Vault::build(&all, c.tip()).unwrap();
    let address = vault.address(bitcoin::Network::Regtest);
    let funded = net.chain.fund(address.script_pubkey(), (RES + COL) / 1000);
    let refs = |r: std::ops::Range<usize>| -> Vec<QuorumMemberRef> {
        r.map(|i| QuorumMemberRef::new(all[i], own[i].1.clone())).collect()
    };
    let mut qb = begin(address.to_string(), funded, &spec, refs(0..3), RES, COL);
    if let LedgerOperation::QuorumBegin { quorum_standbys, .. } = &mut qb {
        *quorum_standbys = refs(3..5);
    }
    let signers: Vec<&Keypair> = nodes[..3].iter().map(|n| &n.kp).collect();
    c.push(&op, qb, 21, &signers);
    for seed in [1u8, 2] {
        let o = state(&c).fill_balance_commitments_at(open(seed), H);
        c.push(&op, o, H, &signers[..2]);
    }
    // the first deposit holds money: what it exits with
    let paid = state(&c).fill_balance_commitments_at(credit(1, HELD, "paid-in"), H);
    c.push(&op, paid, H, &signers[..2]);
    if let Some((asked, to)) = leaving {
        let request = state(&c).fill_balance_commitments_at(exit_request(asked, &to, H), H);
        c.push(&op, request, H, &signers[..2]);
    }
    assert_eq!(hex::encode(c.id), id);
    let mut fresh = fresh;
    for node in nodes.iter_mut().chain(std::iter::once(&mut fresh)) {
        node.hold(&c);
        node.start().await;
        node.node.stale_joined_ledgers.lock().unwrap().clear();
    }
    World { net, keys: nodes, fresh, own, good: c, id }
}

impl World {
    pub fn nodes(&self) -> Vec<&TestNode> {
        self.keys.iter().chain(std::iter::once(&self.fresh)).collect()
    }

    async fn all_hold(&self, tip: [u8; 32]) -> bool {
        for _ in 0..200 {
            if (self.nodes().iter()).all(|n| n.ledger(&self.id).state.chain_tip_hash == tip) {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        false
    }

    fn holder(&self, key: &PublicKey) -> &TestNode {
        (self.nodes().into_iter())
            .find(|n| same_party(&n.pk(), key))
            .expect("a node holds every key")
    }

    fn own_ledger(&self, key: &PublicKey) -> String {
        (self.own.iter()).find(|(k, _)| k == key).unwrap().1.clone()
    }

    /// The quorum lapses, a key records the operator's removal, its move confirms, and the
    /// first key a round draws takes the seat. Returns that key's node.
    pub async fn seated(&self) -> &TestNode {
        let me = &self.keys[0];
        self.net.mine(EXPIRY - H + 1, &self.nodes());
        me.node.note_absent_operators();
        self.net.mine(10, &self.nodes());
        let u = me.node.drive_removal(&self.id).await.expect("the removal is recorded");
        assert!(self.all_hold(u.chain_hash()).await);
        self.net.mine(1, &self.nodes());
        for _ in 0..6 {
            for n in &self.keys {
                n.node.drive_vault_duties().await;
            }
            // the key that took it holds its seat at once; the others when the relay
            // brings it
            let took = (self.keys.iter()).map(|n| n.ledger(&self.id).state).find(|s| s.seated.is_some());
            if let Some(state) = took {
                assert!(self.all_hold(state.chain_tip_hash).await, "every replica takes the seat");
                return self.holder(&state.seated.unwrap().key);
            }
            self.net.mine(1, &self.nodes());
        }
        let mut why = Vec::new();
        for n in &self.keys {
            why.push(n.node.take_seat(&self.id).await.err());
        }
        panic!("no key took the seat: {why:?}");
    }

    /// `winner` stages `key` in `role`, with the consent `key`'s node would give.
    async fn stage(&self, winner: &TestNode, key: &TestNode, role: u8) -> Result<String, crate::Error> {
        let lid = self.own_ledger(&key.pk());
        let LedgerOperation::QuorumAddMember {
            quorum_member,
            quorum_member_signature,
            member_ledger_id,
            member_response,
            member_signature,
            ..
        } = add(&self.good, &winner.kp, &key.kp, &lid, None)
        else {
            unreachable!()
        };
        winner
            .node
            .add_quorum_member(
                &self.id,
                quorum_member,
                &member_ledger_id,
                quorum_member_signature,
                None,
                None,
                None,
                None,
                member_response,
                member_signature,
                (None, None),
                (Some(role), Some(CAP)),
            )
            .await
    }
}

fn tip_of(n: &TestNode, id: &str) -> SignedLedgerUpdate {
    n.ledger(id).history.last().unwrap().clone()
}

/// §8.4, §8.5, and the ledger in service again. The drawn key stages the vault's other four
/// keys and one new to it, in their seats; the update that completes the staging carries the
/// signatures of T keys of the vault, the winner's own among them. With the splice-in named,
/// the watch records the rotation once the new key's notice has run and not before: T + 1
/// keys of the old vault sign the record, T sign its move, and the winner signs the input
/// that brings its collateral. From then on it is the ledger's operator like any other, its
/// updates cosigned by the members it seated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_seated_key_stages_a_quorum_rotates_with_its_collateral_and_operates() {
    let w = world().await;
    let winner = w.seated().await;
    let id = &w.id;
    let chain = winner.node.chain();
    let notice = deposits_core::onevault::KEY_NOTICE_BLOCKS;
    let before = winner.ledger(id);
    // the vault the removal's move made
    let named = super::one_vault::named_vault(&*chain, &before.history).expect("a vault").outpoint;
    let old_vault = bitcoin::OutPoint {
        txid: bitcoin::hashes::Hash::from_byte_array(named.txid),
        vout: named.vout,
    };
    assert!(w.net.chain.spender(old_vault).is_none());
    let old_keys = before.state.vault_keys();
    assert_eq!(before.role, LedgerRole::Operator);
    assert!(old_keys.iter().any(|k| same_party(k, &winner.pk())), "it holds a key of the vault");
    assert_eq!(before.state.collateral_amount, 0, "a vacant ledger has no collateral");

    // §8.4: a quorum of 3 + 2 without its own key, one key new to the vault
    let members: Vec<&TestNode> = (w.keys[..3].iter())
        .filter(|n| n.pk() != winner.pk())
        .chain(std::iter::once(&w.fresh))
        .collect();
    let standbys: Vec<&TestNode> = w.keys[3..].iter().collect();
    for n in &members {
        w.stage(winner, n, 0).await.expect("a member is staged");
    }
    w.stage(winner, standbys[0], 1).await.expect("a standby is staged");
    let partly = tip_of(winner, id);
    assert!(partly.cosignatures.len() >= 2, "a majority of the members cosigns a staging");
    assert!(
        !partly.cosignatures.iter().any(|c| same_party(&c.cosigner_pubkey, &winner.pk())),
        "the winner's own signature counts only where the vault's keys sign"
    );
    assert!(!winner.ledger(id).state.seated.unwrap().staged);
    w.stage(winner, standbys[1], 1).await.expect("the staging is completed");
    let full = tip_of(winner, id);
    let signed_by = |u: &SignedLedgerUpdate| -> Vec<PublicKey> {
        u.cosignatures.iter().map(|c| c.cosigner_pubkey).collect()
    };
    assert_eq!(full.cosignatures.len(), 3, "T of the vault's keys sign the completed staging");
    assert!(signed_by(&full).iter().all(|k| old_keys.iter().any(|o| same_party(o, k))));
    assert!(signed_by(&full).iter().any(|k| same_party(k, &winner.pk())), "its own among them");
    assert!(w.all_hold(full.chain_hash()).await, "every replica takes the staging");
    let st = winner.ledger(id).state;
    assert!(st.seated.as_ref().unwrap().staged);
    assert_eq!(st.next_quorum_members.len(), 5);
    assert!(deposits_core::types::staged_full(&st.next_quorum_members, &winner.pk()));

    // §8.5: without a splice-in named the watch records nothing
    winner.node.drive_vault_duties().await;
    assert_eq!(tip_of(winner, id).chain_hash(), full.chain_hash());
    let e = winner
        .node
        .rotate_one_vault(id, super::vault_rotation::RotationAsk::default())
        .await
        .unwrap_err();
    // a vacant ledger's vault holds what is owed and no more: nothing to pay a fee with
    assert!(e.contains("below dust") || e.contains("splice funds in"), "{e}");
    assert_eq!(tip_of(winner, id).chain_hash(), full.chain_hash());
    // the collateral: an output of its own
    let splice = w.net.chain.fund(winner.script(), 200_000);
    w.net.mine(1, &w.nodes());
    let outpoint = (bitcoin::hashes::Hash::to_byte_array(splice.txid), splice.vout);
    assert_eq!(
        winner.node.set_seat_splice(id, outpoint, Some(150_000_000)),
        Ok(false),
        "named, and not due before the new key's notice has run"
    );
    assert!(w.keys.iter().find(|n| n.pk() != winner.pk()).unwrap().node
        .set_seat_splice(id, outpoint, None)
        .is_err(), "a key that holds no seat names no splice");
    winner.node.drive_vault_duties().await;
    assert_eq!(tip_of(winner, id).chain_hash(), full.chain_hash(), "nor does the watch record one");
    assert!(w.net.chain.spender(old_vault).is_none());

    // the notice runs: the watch records the rotation and gathers its move's signatures
    w.net.mine(notice, &w.nodes());
    let height = chain.height().unwrap();
    assert!(winner.node.first_rotation_due(&winner.ledger(id).state, height));
    winner.node.drive_vault_duties().await;
    let qb = tip_of(winner, id);
    let LedgerOperation::QuorumBegin {
        quorum_members,
        quorum_standbys,
        splice_in_outpoint,
        splice_in_amount,
        amount,
        collateral_amount,
        rotation_rungs,
        new_outpoint_txid,
        ..
    } = LedgerOperation::tlv_decode(&qb.message).unwrap()
    else {
        panic!("the watch recorded no QuorumBegin: seq {}", qb.sequence_number)
    };
    assert_eq!(qb.sequence_number, full.sequence_number + 1);
    assert_eq!(qb.operator_id, winner.pk());
    let seated = st.seated.as_ref().unwrap().height;
    let s = deposits_core::onevault::SUCCESSION_BLOCKS;
    assert!(qb.block_height < seated + 2 * s + notice, "before D + 2s + w");
    assert_eq!(
        (signed_by(&qb).iter())
            .filter(|k| old_keys.iter().any(|o| same_party(o, k)))
            .count(),
        4,
        "T + 1 keys of the old vault sign a rotation that seats a new key"
    );
    assert!(signed_by(&qb).iter().any(|k| same_party(k, &winner.pk())), "the winner's own counts");
    let pks = |ns: &[&TestNode]| ns.iter().map(|n| n.pk()).collect::<Vec<_>>();
    assert_eq!(quorum_members.iter().map(|m| m.pubkey).collect::<Vec<_>>(), pks(&members));
    assert_eq!(quorum_standbys.iter().map(|m| m.pubkey).collect::<Vec<_>>(), pks(&standbys));
    assert_eq!(splice_in_outpoint, Some(outpoint));
    assert_eq!(splice_in_amount, Some(200_000_000));
    assert!(amount >= before.state.total_deposit_balance(), "reserves cover what is owed");
    assert!(amount >= before.state.reserves_amount, "reserves did not fall");
    assert!(collateral_amount > 0 && collateral_amount <= 150_000_000, "the collateral it named, less the fee");
    assert!(5 * collateral_amount >= amount + collateral_amount, "it meets the floor (DEP-05)");
    assert!(w.all_hold(qb.chain_hash()).await, "every replica takes the rotation");

    // the move: both inputs signed, rung 0 broadcast
    let tx = w.net.chain.spender(old_vault).expect("rung 0 is broadcast");
    use bitcoin::hashes::Hash;
    assert_eq!(tx.compute_txid().to_byte_array(), new_outpoint_txid);
    assert_eq!(rotation_rungs.first(), Some(&new_outpoint_txid));
    assert_eq!(tx.input.len(), 2);
    assert_eq!(tx.input[1].previous_output, splice);
    assert_eq!(tx.input[0].witness.iter().filter(|i| i.len() == 64).count(), 3, "T signatures on chain");
    assert_eq!(tx.input[1].witness.len(), 2, "the winner signs its splice-in");
    assert_eq!(tx.output[0].value.to_sat(), (amount + collateral_amount) / 1000);
    w.net.mine(1, &w.nodes());

    // DEP-06 §Spend challenge: the move has confirmed, and its splice-in is spent with it. A
    // key that judges the spend afterwards rebuilds it all the same: from the record and from
    // the spend, with what the proof's evidence says its inputs held or with none.
    assert!(w.net.chain.spender(splice).is_some(), "the splice-in is spent");
    let held = |o: bitcoin::OutPoint| {
        let out = w.net.chain.output(o);
        format!("{}:{}", out.value.to_sat(), hex::encode(out.script_pubkey.as_bytes()))
    };
    let prevouts = vec![held(old_vault), held(splice)];
    for n in w.nodes() {
        assert_eq!(
            n.node.answer_rebuilds(id, &qb, &tx),
            Ok(true),
            "the rotation's record answers for its move once the splice-in is spent"
        );
        assert_eq!(n.node.answer_rebuilds_spending(id, &qb, &tx, &prevouts), Ok(true));
    }
    // a spend of the vault that does not spend the splice-in the record names is not its move
    let mut other = tx.clone();
    other.input[1].previous_output.vout += 1;
    assert_eq!(winner.node.answer_rebuilds(id, &qb, &other), Ok(false));
    // each key that signed the move knows its own signature on it, and no other key does: such
    // a key takes no proof over the spend (DEP-06 §Spend challenge)
    let history = winner.ledger(id).history.clone();
    let before: Vec<_> =
        history.iter().filter(|u| u.sequence_number < qb.sequence_number).cloned().collect();
    let made = super::one_vault::latest_vault_record(&before).expect("a vault").0.sequence_number;
    let spent = deposits_core::vault_spend::spent_vault(&history, made).expect("the spent vault");
    let own = |n: &TestNode| super::inbound::own_signature_on(&n.pk(), &tx, &prevouts, &spent);
    assert_eq!(w.nodes().iter().filter(|n| own(n)).count(), 3, "the three keys that signed it");
    assert!(!w.nodes().iter().any(|n| super::inbound::own_signature_on(&n.pk(), &other, &prevouts, &spent)));

    // the succession is over
    for n in w.nodes() {
        let l = n.ledger(id);
        assert!(l.state.seated.is_none() && l.state.vacant.is_none());
        assert_eq!(l.state.seated_operator(), Some(winner.pk()));
        assert_eq!(l.state.vault_keys().len(), 5);
        assert!(!l.state.vault_keys().iter().any(|k| same_party(k, &winner.pk())));
        assert_eq!(l.state.collateral_amount, collateral_amount);
    }
    assert!(winner.node.seat_splice(id).is_none(), "the splice-in is named no more");
    winner.node.drive_vault_duties().await;
    assert_eq!(tip_of(winner, id).chain_hash(), qb.chain_hash(), "and nothing is recorded twice");

    // it operates: an ordinary update, cosigned by a majority of the members it seated
    let op = winner.ledger(id).state.fill_balance_commitments_at(open(9), chain.height().unwrap());
    winner.node.commit_operation(id, op).await.expect("the seated operator serves the ledger");
    let served = tip_of(winner, id);
    assert_eq!(served.sequence_number, qb.sequence_number + 1);
    assert_eq!(served.operator_id, winner.pk());
    assert!(served.cosignatures.len() >= 2);
    assert!(
        signed_by(&served).iter().all(|k| pks(&members).iter().any(|m| same_party(m, k))),
        "an ordinary update is the members' to cosign"
    );
    assert!(w.all_hold(served.chain_hash()).await);
    // a restart reads the same ledger back from its log
    let disk = crate::handler::DepositsHandler::load_ledgers_from_disk(&winner.node.data_dir.join("wallet"));
    let read = disk[id].read().unwrap();
    assert_eq!(read.state.chain_tip_hash, served.chain_hash());
    assert_eq!(read.role, LedgerRole::Operator);
    assert!(read.state.seated.is_none());
}

/// What is left of the succession once a key holds the seat, with nothing asserted that the
/// test above does not: `winner` stages three members (one new to the vault) and two
/// standbys, splices in 200000 sats, `collateral` msats of them as collateral (`None`: all),
/// and rotates once the notice has run. Returns the members and standbys it seated.
pub(super) async fn rotate_first<'a>(
    w: &'a World,
    winner: &TestNode,
    collateral: Option<u64>,
) -> (Vec<&'a TestNode>, Vec<&'a TestNode>) {
    let members: Vec<&TestNode> = (w.keys[..3].iter())
        .filter(|n| n.pk() != winner.pk())
        .chain(std::iter::once(&w.fresh))
        .collect();
    let standbys: Vec<&TestNode> = w.keys[3..].iter().collect();
    for n in &members {
        w.stage(winner, n, 0).await.expect("a member is staged");
    }
    for n in &standbys {
        w.stage(winner, n, 1).await.expect("a standby is staged");
    }
    assert!(w.all_hold(tip_of(winner, &w.id).chain_hash()).await);
    let splice = w.net.chain.fund(winner.script(), 200_000);
    w.net.mine(1, &w.nodes());
    let outpoint = (bitcoin::hashes::Hash::to_byte_array(splice.txid), splice.vout);
    winner.node.set_seat_splice(&w.id, outpoint, collateral).expect("the splice is named");
    w.net.mine(deposits_core::onevault::KEY_NOTICE_BLOCKS, &w.nodes());
    winner.node.drive_vault_duties().await;
    let qb = tip_of(winner, &w.id);
    assert!(
        matches!(LedgerOperation::tlv_decode(&qb.message), Ok(LedgerOperation::QuorumBegin { .. })),
        "the first rotation is recorded: seq {}",
        qb.sequence_number
    );
    assert!(w.all_hold(qb.chain_hash()).await);
    (members, standbys)
}

/// The first deposit's signed request, made at `height`, to leave with `asked` msats paid
/// to `to`.
fn exit_request(asked: u64, to: &[u8], height: u32) -> LedgerOperation {
    deposits_core::signing::sign_op(
        LedgerOperation::ExitRequest {
            skipped: Vec::new(),
            deposit_id: deposit_of(1).1,
            amount: asked,
            exit_address: to.to_vec(),
            expires_at_height: None,
            nonce: 1,
            expiry: height + 1_000,
            witness: deposits_core::types::DescriptorWitness { stack: Vec::new() },
        },
        &kp(1).secret_key(),
    )
    .unwrap()
}

/// DEP-20 §3, DEP-23 §4 and §11.2 under an operator the succession seated: a depositor asks
/// to leave with part of its balance, and the operator's next rotation pays it. The request
/// is an ordinary update, the members' to cosign. The rotation seats the keys the vault
/// already has, so it needs no notice and T signatures of them; its record names the exit, its
/// move's second output pays the depositor's script what it asked less that output's own
/// cost, reserves fall by exactly what left, and collateral by the move's fee.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_of_the_seated_operator_pays_the_exit_a_depositor_asked_for() {
    use bitcoin::hashes::Hash;
    let w = world().await;
    let winner = w.seated().await;
    let (members, standbys) = rotate_first(&w, winner, Some(150_000_000)).await;
    w.net.mine(1, &w.nodes());
    let id = &w.id;
    let chain = winner.node.chain();
    let height = chain.height().unwrap();
    let before = winner.ledger(id);
    let deposit = deposit_of(1).1;
    assert_eq!(before.state.deposits[&deposit].balance, HELD);
    let vault = super::one_vault::named_vault(&*chain, &before.history).expect("a vault").outpoint;
    let vault = bitcoin::OutPoint { txid: Hash::from_byte_array(vault.txid), vout: vault.vout };

    // the request: 3000 sats to a script of the depositor's own
    let asked = 3_000_000;
    let to = [&[0, 20][..], &[9; 20]].concat();
    let request = before.state.fill_balance_commitments_at(exit_request(asked, &to, height), height);
    winner.node.commit_operation(id, request).await.expect("the operator takes the request");
    let asked_at = tip_of(winner, id);
    assert!(w.all_hold(asked_at.chain_hash()).await);
    let st = winner.ledger(id).state;
    assert_eq!(st.pending_exits.len(), 1);
    assert_eq!(st.due_exits(height, height).len(), 1, "it is due at the next rotation");
    assert!(w.net.chain.spender(vault).is_none());

    // the vault's own keys are staged again, each in its seat: no key is new, no notice runs
    for n in &members {
        w.stage(winner, n, 0).await.expect("a member is staged again");
    }
    for n in &standbys {
        w.stage(winner, n, 1).await.expect("a standby is staged again");
    }
    let owed = winner.ledger(id).state;
    let (qb, rung0) = winner
        .node
        .rotate_one_vault(id, super::vault_rotation::RotationAsk::default())
        .await
        .expect("the rotation is recorded");
    let LedgerOperation::QuorumBegin {
        exit_outputs,
        exit_cutoff_height,
        amount,
        collateral_amount,
        splice_in_outpoint,
        new_outpoint_txid,
        ..
    } = LedgerOperation::tlv_decode(&qb.message).unwrap()
    else {
        panic!("no QuorumBegin")
    };
    assert_eq!(exit_cutoff_height, Some(height));
    assert_eq!(splice_in_outpoint, None);
    assert_eq!(exit_outputs.len(), 1, "the record names the exit it pays");
    assert_eq!(
        (exit_outputs[0].deposit_id, exit_outputs[0].amount, exit_outputs[0].vout),
        (deposit, asked, 1)
    );
    let old_keys = owed.vault_keys();
    assert!(qb.cosignatures.len() >= 3, "T keys of the vault sign a rotation that seats no new key");
    assert!((qb.cosignatures.iter())
        .all(|c| old_keys.iter().any(|k| same_party(k, &c.cosigner_pubkey))));
    assert!(!qb.cosignatures.iter().any(|c| same_party(&c.cosigner_pubkey, &winner.pk())));
    assert!(w.all_hold(qb.chain_hash()).await, "every replica takes the rotation");

    // the move: the vault, then the exit
    let tx = w.net.chain.spender(vault).expect("rung 0 is broadcast");
    assert_eq!(Some(tx.compute_txid().to_byte_array()), rung0);
    assert_eq!(tx.compute_txid().to_byte_array(), new_outpoint_txid);
    assert_eq!(tx.input.len(), 1);
    assert_eq!(tx.input[0].witness.iter().filter(|i| i.len() == 64).count(), 3, "T signatures on chain");
    let cost = owed.exit_cost(&to);
    assert!(cost > 0);
    assert_eq!(tx.output[1].script_pubkey.as_bytes(), &to[..]);
    assert_eq!(tx.output[1].value.to_sat(), asked / 1000 - cost, "the exit bears its own output's cost");
    assert_eq!(tx.output[0].value.to_sat(), (amount + collateral_amount) / 1000);
    assert_eq!(amount, owed.reserves_amount - asked, "reserves fall by the exit and no more");
    let fee = (owed.reserves_amount + owed.collateral_amount) / 1000
        - tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>();
    assert_eq!(
        collateral_amount,
        owed.collateral_amount - 1000 * (fee - cost),
        "collateral pays the move's fee, less what the exit paid of it"
    );
    w.net.mine(1, &w.nodes());
    for n in w.nodes() {
        let s = n.ledger(id).state;
        assert!(s.pending_exits.is_empty(), "the exit is settled");
        let d = &s.deposits[&deposit];
        assert_eq!((d.balance, d.locked_balance), (HELD - asked, 0));
        assert_eq!(s.reserves_amount, amount);
        assert_eq!(s.total_deposit_balance(), owed.total_deposit_balance() - asked);
        assert_eq!(s.seated_operator(), Some(winner.pk()));
        assert_eq!(s.vault_keys().len(), 5);
    }
    // a restart reads the same ledger back from its log
    let disk = crate::handler::DepositsHandler::load_ledgers_from_disk(&winner.node.data_dir.join("wallet"));
    let read = disk[id].read().unwrap();
    assert_eq!(read.state.chain_tip_hash, qb.chain_hash());
    assert!(read.state.pending_exits.is_empty());
}

/// DEP-23 §4: "Every exit requested by the cutoff is paid by that rotation, so a depositor
/// that does not accept the new keys leaves under the old ones." A request made under the
/// operator that was removed waits through the vacancy, when the vault holds exactly what is
/// owed and the seated key records nothing but its establishment. The seated key brings its
/// splice-in as collateral, all of it, and its first rotation pays the exit: reserves fall by
/// it, to exactly what is still owed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_rotation_pays_who_asked_to_leave_under_the_old_keys() {
    use bitcoin::hashes::Hash;
    let (asked, to) = (3_000_000, [&[0, 20][..], &[9; 20]].concat());
    let w = world_where(Some((asked, to.clone()))).await;
    let winner = w.seated().await;
    let id = &w.id;
    let chain = winner.node.chain();
    let owed = winner.ledger(id);
    assert_eq!(owed.state.pending_exits.len(), 1, "the request outlives the removal");
    assert_eq!(
        owed.state.reserves_amount,
        owed.state.total_deposit_balance(),
        "the removal left reserves of what is owed"
    );
    let another = owed.state.fill_balance_commitments_at(
        exit_request(1_000_000, &to, chain.height().unwrap()),
        chain.height().unwrap(),
    );
    let e = winner.node.commit_operation(id, another).await.unwrap_err().to_string();
    assert!(e.contains("awaiting_first_rotation"), "a seated key takes no request before it rotates: {e}");
    let vault = super::one_vault::named_vault(&*chain, &owed.history).expect("a vault").outpoint;
    let vault = bitcoin::OutPoint { txid: Hash::from_byte_array(vault.txid), vout: vault.vout };
    let owed = owed.state;

    rotate_first(&w, winner, None).await;
    let qb = tip_of(winner, id);
    let LedgerOperation::QuorumBegin { exit_outputs, amount, collateral_amount, .. } =
        LedgerOperation::tlv_decode(&qb.message).unwrap()
    else {
        unreachable!()
    };
    assert_eq!(exit_outputs.len(), 1);
    assert_eq!(amount, owed.reserves_amount - asked, "reserves fall by the exit");
    assert_eq!(amount, owed.total_deposit_balance() - asked, "to what is still owed");
    assert!(collateral_amount > 0 && collateral_amount < 200_000_000);
    let tx = w.net.chain.spender(vault).expect("rung 0 is broadcast");
    assert_eq!(tx.output[1].script_pubkey.as_bytes(), &to[..]);
    assert_eq!(tx.output[1].value.to_sat(), asked / 1000 - owed.exit_cost(&to));
    assert_eq!(tx.output[0].value.to_sat(), (amount + collateral_amount) / 1000);
    w.net.mine(1, &w.nodes());
    for n in w.nodes() {
        let s = n.ledger(id).state;
        assert!(s.pending_exits.is_empty() && s.seated.is_none());
        assert_eq!(s.deposits[&deposit_of(1).1].balance, HELD - asked);
        assert_eq!(s.reserves_amount, s.total_deposit_balance());
    }
}

/// DEP-20 §8: the seated operator gives a dormancy notice, and its rotation past the notice's
/// height consumes it: the record names the notice (`consumed_notice`, without which no
/// replica takes it), and pays every dormant deposit it spins out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_past_a_dormancy_notice_names_the_notice_it_consumes() {
    use bitcoin::hashes::{sha256, Hash};
    let w = world().await;
    let winner = w.seated().await;
    let (members, standbys) = rotate_first(&w, winner, Some(150_000_000)).await;
    w.net.mine(1, &w.nodes());
    let id = &w.id;
    let chain = winner.node.chain();
    let height = chain.height().unwrap();
    let wait = winner.ledger(id).state.dormancy_notice_blocks;
    let notice = LedgerOperation::DormancyNotice {
        skipped: Vec::new(),
        rotation_height: height + wait,
        migration_receiver: None,
        manifest_hash: None,
        migration_manifest: Vec::new(),
        dormancy_accept: None,
        premium: None,
        receiver_quorum_begin: None,
    };
    winner.node.commit_operation(id, notice).await.expect("the notice is recorded");
    let noticed = tip_of(winner, id);
    let notice_id = sha256::Hash::hash(&noticed.message).to_byte_array();
    assert!(w.all_hold(noticed.chain_hash()).await);
    for n in &members {
        w.stage(winner, n, 0).await.expect("a member is staged again");
    }
    for n in &standbys {
        w.stage(winner, n, 1).await.expect("a standby is staged again");
    }
    assert_eq!(winner.ledger(id).state.consumed_notice_id(height + wait - 1), None);
    w.net.mine(wait, &w.nodes());
    let owed = winner.ledger(id).state;
    assert_eq!(owed.consumed_notice_id(height + wait), Some(notice_id));
    let (qb, rung0) = winner
        .node
        .rotate_one_vault(id, super::vault_rotation::RotationAsk::default())
        .await
        .expect("the rotation is recorded");
    let LedgerOperation::QuorumBegin { consumed_notice, dormancy_outputs, amount, .. } =
        LedgerOperation::tlv_decode(&qb.message).unwrap()
    else {
        panic!("no QuorumBegin")
    };
    assert_eq!(consumed_notice, Some(notice_id), "the record names the notice it consumes");
    assert!(w.all_hold(qb.chain_hash()).await, "every replica takes the rotation");
    assert!(rung0.is_some(), "its move is signed and broadcast");
    let spun: u64 = dormancy_outputs.iter().map(|o| o.amount).sum();
    assert_eq!(amount, owed.reserves_amount - spun, "reserves fall by what is spun out");
    for n in w.nodes() {
        let s = n.ledger(id).state;
        assert!(s.dormancy_notice.is_none() && s.notice_id.is_none(), "the notice is consumed");
        assert_eq!(s.total_deposit_balance(), owed.total_deposit_balance() - spun);
    }
}

/// DEP-20 §4: a recorded rotation must be broadcastable, so a key signs a rotating
/// `QuorumBegin` with a splice-in only when the operator's witness for input 1, for every
/// rung, came with the request and verifies against the rungs the key rebuilds and the
/// outpoint its own chain shows. An operator that sends none, or signatures that are not its
/// own, gathers no signature: nothing is recorded and the vault is not spent. With them, the
/// record is signed and the move is assembled with the very witness the request carried. The
/// flow is that of cl-deposits' gate "the drawn winner stages a quorum without itself…".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_sign_a_rotation_with_a_splice_in_only_when_its_operator_signed_input_1() {
    use super::vault_recorder::{splice_faults, SpliceFault};
    let w = world().await;
    let winner = w.seated().await;
    let id = &w.id;
    let chain = winner.node.chain();
    let named = super::one_vault::named_vault(&*chain, &winner.ledger(id).history)
        .expect("a vault")
        .outpoint;
    let old_vault = bitcoin::OutPoint {
        txid: bitcoin::hashes::Hash::from_byte_array(named.txid),
        vout: named.vout,
    };
    let members: Vec<&TestNode> = (w.keys[..3].iter())
        .filter(|n| n.pk() != winner.pk())
        .chain(std::iter::once(&w.fresh))
        .collect();
    for n in &members {
        w.stage(winner, n, 0).await.expect("a member is staged");
    }
    for n in &w.keys[3..] {
        w.stage(winner, n, 1).await.expect("a standby is staged");
    }
    let staged = tip_of(winner, id);
    assert!(w.all_hold(staged.chain_hash()).await);
    let splice = w.net.chain.fund(winner.script(), 200_000);
    w.net.mine(1, &w.nodes());
    let outpoint = (bitcoin::hashes::Hash::to_byte_array(splice.txid), splice.vout);
    winner.node.set_seat_splice(id, outpoint, None).expect("the splice is named");
    w.net.mine(deposits_core::onevault::KEY_NOTICE_BLOCKS, &w.nodes());

    for fault in [SpliceFault::Withheld, SpliceFault::Forged] {
        splice_faults().lock().unwrap().insert(winner.node.data_dir.clone(), fault);
        winner.node.drive_vault_duties().await;
        for n in w.nodes() {
            assert_eq!(
                tip_of(n, id).chain_hash(),
                staged.chain_hash(),
                "{fault:?}: no rotation is recorded"
            );
        }
        assert!(w.net.chain.spender(old_vault).is_none(), "{fault:?}: and nothing spends the vault");
    }
    splice_faults().lock().unwrap().remove(&winner.node.data_dir);

    winner.node.drive_vault_duties().await;
    let qb = tip_of(winner, id);
    let Ok(LedgerOperation::QuorumBegin { splice_in_outpoint, rotation_rungs, .. }) =
        LedgerOperation::tlv_decode(&qb.message)
    else {
        panic!("with its witnesses the rotation is recorded: seq {}", qb.sequence_number)
    };
    assert_eq!(splice_in_outpoint, Some(outpoint));
    assert!(w.all_hold(qb.chain_hash()).await, "every replica takes it");
    let tx = w.net.chain.spender(old_vault).expect("the rotation's move is broadcast");
    assert_eq!(bitcoin::hashes::Hash::to_byte_array(tx.compute_txid()), rotation_rungs[0]);
    assert_eq!(tx.input[1].previous_output, splice);
    let sent = super::vault_recorder::sent_splice_witnesses(&winner.node, &rotation_rungs[0])
        .expect("the operator kept what its request carried");
    assert_eq!(sent.len(), rotation_rungs.len(), "a witness for every rung");
    assert_eq!(
        tx.input[1].witness.iter().map(|i| i.to_vec()).collect::<Vec<_>>(),
        sent[0],
        "input 1 carries the witness the keys verified before they signed the record"
    );
}

/// Six blocks pass over `rung0` unconfirmed, the operator's watch sends the next rung, and
/// that one confirms. Returns the confirmed rung.
fn confirm_rung_1(w: &World, operator: &TestNode, rungs: &[[u8; 32]]) -> bitcoin::Transaction {
    use bitcoin::hashes::Hash;
    use crate::chain_backend::ChainBackend as _;
    assert!(rungs.len() > 1, "the rotation has a ladder");
    let id = |i: usize| bitcoin::Txid::from_byte_array(rungs[i]);
    assert!(w.net.chain.get_tx(&id(0)).unwrap().is_some(), "rung 0 is broadcast");
    w.net.chain.skip(6);
    for n in w.nodes() {
        n.node.wallet.fetch_block_info().unwrap();
    }
    operator.node.rebroadcast_held_rotations();
    let tx = w.net.chain.get_tx(&id(1)).unwrap().expect("rung 1 replaces rung 0 after six blocks");
    assert!(w.net.chain.get_tx(&id(0)).unwrap().is_none());
    w.net.mine(1, &w.nodes());
    assert!(w.net.chain.get_tx_block_height(&id(1)).unwrap().is_some());
    tx
}

/// DEP-03 §Fee ladder, DEP-23 §6: "Every move of a vault is built from the rung that made
/// it." A rotation's rung 0 never confirms and its rung 1 does, so the vault holds less than
/// the record's amounts by that rung's extra fee. The operator's next rotation spends that
/// vault, its collateral bearing the difference; a key that judges that spend afterwards
/// rebuilds it from the rung the chain holds. That rotation too confirms on rung 1; then the
/// operator goes absent and a key records its removal: the move spends the vault as the chain
/// holds it, the vault's keys cosign and sign it, it confirms, and every node folds the same
/// amounts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_vault_a_higher_rung_made_is_rotated_and_its_operator_removed() {
    use bitcoin::hashes::Hash;
    let w = world().await;
    let winner = w.seated().await;
    let (members, standbys) = rotate_first(&w, winner, Some(150_000_000)).await;
    let id = &w.id;
    let chain = winner.node.chain();
    let rungs_of = |u: &SignedLedgerUpdate| -> Vec<[u8; 32]> {
        super::one_vault::record_rungs(&LedgerOperation::tlv_decode(&u.message).unwrap())
    };
    let first = tip_of(winner, id);
    let made = confirm_rung_1(&w, winner, &rungs_of(&first));
    let books = winner.ledger(id).state;
    let on_books = (books.reserves_amount + books.collateral_amount) / 1000;
    let held = made.output[0].value.to_sat();
    assert!(held < on_books, "rung 1 paid more fee than the record's amounts allow for");
    let bumped = bitcoin::OutPoint::new(made.compute_txid(), 0);
    let named = super::one_vault::named_vault(&*chain, &winner.ledger(id).history).unwrap();
    assert_eq!((named.outpoint.txid, named.amount), (made.compute_txid().to_byte_array(), held));

    // (b) the next ordinary rotation, from the vault rung 1 made
    for n in &members {
        w.stage(winner, n, 0).await.expect("a member is staged again");
    }
    for n in &standbys {
        w.stage(winner, n, 1).await.expect("a standby is staged again");
    }
    let (qb, rung0) = winner
        .node
        .rotate_one_vault(id, super::vault_rotation::RotationAsk::default())
        .await
        .expect("the rotation from the bumped vault is recorded");
    assert!(w.all_hold(qb.chain_hash()).await, "every replica takes it");
    let LedgerOperation::QuorumBegin { amount, collateral_amount, .. } =
        LedgerOperation::tlv_decode(&qb.message).unwrap()
    else {
        panic!("no QuorumBegin")
    };
    let tx = w.net.chain.spender(bumped).expect("its rung 0 spends the bumped vault");
    assert_eq!(Some(tx.compute_txid().to_byte_array()), rung0);
    assert_eq!(tx.output[0].value.to_sat(), (amount + collateral_amount) / 1000);
    assert_eq!(amount, books.reserves_amount, "reserves do not pay for the higher rung");
    let fee = held - tx.output[0].value.to_sat();
    assert_eq!(
        collateral_amount,
        books.collateral_amount - 1000 * (on_books - held) - 1000 * fee,
        "collateral bears what rung 1 took and this move's fee"
    );
    // and this one confirms on its rung 1 as well
    let second = confirm_rung_1(&w, winner, &rungs_of(&qb));
    let vault = bitcoin::OutPoint::new(second.compute_txid(), 0);
    let holds = second.output[0].value.to_sat();
    assert_eq!(second.input[0].previous_output, bumped);
    // the bumped vault is spent now: whoever judges the spend rebuilds it all the same
    for n in w.nodes() {
        assert_eq!(
            n.node.answer_rebuilds(id, &qb, &second),
            Ok(true),
            "the rotation's record answers for the spend of the vault rung 1 made"
        );
    }

    // (a) the operator goes absent; a key of the vault records its removal
    let before = winner.ledger(id).state;
    assert!(holds < (before.reserves_amount + before.collateral_amount) / 1000);
    let keys: Vec<&TestNode> = members.iter().chain(&standbys).copied().collect();
    w.net.mine(deposits_core::onevault::INACTIVITY_BLOCKS + EXPIRY, &w.nodes());
    for n in &keys {
        n.node.note_absent_operators();
    }
    w.net.mine(10, &w.nodes());
    let mut removal = None;
    let mut recorder = None;
    'turns: for _ in 0..12 {
        for n in &keys {
            if let Some(u) = n.node.drive_removal(id).await {
                removal = Some(u);
                recorder = Some(*n);
                break 'turns;
            }
        }
        w.net.mine(1, &w.nodes());
    }
    let removal = removal.expect("a key records the removal from the bumped vault");
    let recorder = recorder.unwrap();
    assert!(w.all_hold(removal.chain_hash()).await, "every replica folds the removal");
    let LedgerOperation::QuorumRemoval { amount, collateral_amount, .. } =
        LedgerOperation::tlv_decode(&removal.message).unwrap()
    else {
        panic!("no QuorumRemoval")
    };
    let rungs = rungs_of(&removal);
    let mut mv = w.net.chain.spender(vault);
    for _ in 0..6 {
        if mv.is_some() {
            break;
        }
        recorder.node.drive_vault_duties().await;
        mv = w.net.chain.spender(vault);
    }
    let mv = mv.expect("the removal's move is signed and broadcast");
    assert!(rungs.contains(&mv.compute_txid().to_byte_array()), "it is a rung the record names");
    assert_eq!(mv.output[0].value.to_sat(), (amount + collateral_amount) / 1000);
    assert!(
        mv.output.iter().map(|o| o.value.to_sat()).sum::<u64>() < holds,
        "it spends what the vault holds on chain, and pays a fee out of it"
    );
    assert_eq!(amount, before.total_deposit_balance(), "the removal leaves reserves of what is owed");
    assert_eq!(collateral_amount, 0, "and the absent operator's stake leaves the vault");
    assert!(
        mv.output.len() == 3 && mv.output[1].value.to_sat() > 0,
        "its stake returns, less the fee and what rung 1 took: {:?}",
        mv.output
    );
    w.net.mine(1, &w.nodes());
    let folded = recorder.ledger(id).state;
    assert!(folded.vacant.is_some());
    for n in w.nodes() {
        let s = n.ledger(id).state;
        assert_eq!(s.chain_tip_hash, folded.chain_tip_hash);
        assert_eq!(
            (s.reserves_amount, s.collateral_amount, s.vacant.is_some()),
            (amount, collateral_amount, true),
            "every node folds the removal's amounts alike"
        );
        assert_eq!(
            n.node.answer_rebuilds(id, &removal, &mv),
            Ok(true),
            "the removal's record answers for the spend of the vault rung 1 made"
        );
    }
}
