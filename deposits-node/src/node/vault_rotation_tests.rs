//! DEP-23 §8.4-8.5 between nodes: the key a succession draws takes the seat, stages a quorum
//! without itself, and rotates the vault away from its own key with the collateral it splices
//! in; then it operates the ledger, the quorum it seated cosigning. Every key of the vault is
//! a node of its own, on one relay and one chain. The flow is that of cl-deposits' gate
//! `inspect/first-rotation-test.lisp`.

use super::acquisition_tests::{add, begin, kp, VaultSpec};
use super::batch_rules_tests::open;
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

/// Five nodes that are the keys of one vault (`keys[..3]` its members, `keys[3..]` its
/// standbys) and a sixth that is none (`fresh`), each with the ledger it declared when it
/// joined; and the ledger they serve, two cosigned updates past its `QuorumBegin`.
struct World {
    net: TestNet,
    keys: Vec<TestNode>,
    fresh: TestNode,
    /// Every node's declared ledger, by its key.
    own: Vec<(PublicKey, String)>,
    good: Chain,
    id: String,
}

fn staged(c: &Chain, by: &Keypair, m: &Keypair, lid: &str, role: u8) -> LedgerOperation {
    let mut op = add(c, by, m, lid, None);
    if let LedgerOperation::QuorumAddMember { role: r, succession_max_msats, .. } = &mut op {
        *r = Some(role);
        *succession_max_msats = Some(CAP);
    }
    op
}

async fn world() -> World {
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
    fn nodes(&self) -> Vec<&TestNode> {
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
    async fn seated(&self) -> &TestNode {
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
            if let Some(s) = me.ledger(&self.id).state.seated {
                let tip = me.ledger(&self.id).state.chain_tip_hash;
                assert!(self.all_hold(tip).await, "every replica takes the seat");
                return self.holder(&s.key);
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
