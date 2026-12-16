//! DEP-05 §When a rotation takes effect (`confirmed-vault-v10`) over whole nodes (test_net.rs): an
//! operator and its three members rotate a vault, and until a rung of the rotation confirms the old
//! quorum and the old vault govern, on every one of them. Mirrors cl-deposits'
//! `inspect/rotation-node-test.lisp`.

use super::acquisition_tests::{kp, with_vault_under};
use super::test_net::{Chain, FakeChain, TestNet, TestNode};
use super::vault_watch::{current_vault, recent_vaults};
use super::*;
use crate::chain_backend::ChainBackend as _;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::Keypair;
use bitcoin::{OutPoint, Txid};
use deposits_core::custody::{spendable_vaults, Custody};
use deposits_core::messages::LedgerOperation;

const V9: &str = "yield-evidence-v9";
const V10: &str = "confirmed-vault-v10";

/// The operator (first) and its members, each holding the ledger, whose rotation is recorded and its
/// rung 0 broadcast, nothing mined since.
pub(super) struct Rotated {
    pub(super) net: TestNet,
    pub(super) id: String,
    pub(super) all: Vec<TestNode>,
    pub(super) first: (OutPoint, u64),
    next: Vec<PublicKey>,
}

impl Rotated {
    pub(super) async fn new(ruleset: &str) -> Rotated {
        Self::to(ruleset, &[22, 23, 24]).await
    }

    /// From the quorum of 22, 23 and 24 to the one of `next`.
    pub(super) async fn to(ruleset: &str, next: &[u8]) -> Rotated {
        // A ledger of its own for each test: some of what a node remembers is the process's.
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("bcrt1qrotates{n}");
        let net = TestNet::new(2000).await;
        let mut all = vec![net.node(21).await];
        for seed in 22..=*next.iter().max().unwrap().max(&24) {
            all.push(net.node(seed).await);
        }
        let own = |k: &Keypair| Chain::open(k, "bcrt1qown", 0, 0);
        let op = all[0].kp;
        let quorum: Vec<(Keypair, String)> = all[1..4]
            .iter()
            .map(|t| (t.kp, hex::encode(own(&t.kp).id)))
            .collect();
        let c = with_vault_under(
            ruleset,
            &net,
            &op,
            &name,
            &quorum,
            4000,
            3_000_000_000,
            2_000_000_000,
        );
        let id = hex::encode(c.id);
        for t in &mut all {
            net.chain.fund(t.script(), 60_000_000);
            let mut o = own(&t.kp);
            if t.pk() != op.public_key() {
                let join = LedgerOperation::QuorumJoin {
                    operator_id: op.public_key(),
                    ledger_id: id.clone(),
                    membership_expires: 2050,
                };
                o.push(&t.kp, join, 1999, &[]);
            }
            t.hold(&o);
            t.hold(&c);
            t.start().await;
        }
        let first = current_vault(&c.updates).unwrap();
        // The operator's wallet holds the vault's record, as its first `quorum begin` left it.
        let vault = deposits_core::custody::Custody::of(&c.updates)
            .and_then(|o| o.quorum_begin_at(&c.updates, first.1).cloned())
            .map(|u| LedgerOperation::tlv_decode(&u.message).unwrap());
        if let Some(LedgerOperation::QuorumBegin {
            quorum_expiry,
            ledger_hash,
            quorum_members,
            ..
        }) = vault
        {
            let members: Vec<_> = quorum_members.iter().map(|m| m.pubkey).collect();
            let script = net.chain.get_tx(&first.0.txid).unwrap().unwrap().output[0]
                .script_pubkey
                .clone();
            all[0]
                .node
                .ensure_ledger_wallet(&id)
                .unwrap()
                .adopt_taproot_from_chain(
                    first.0,
                    script,
                    5_000_000,
                    members,
                    ledger_hash,
                    ruleset,
                    &[quorum_expiry],
                )
                .unwrap();
        }
        let next = next.iter().map(|s| all[*s as usize - 21].pk()).collect();
        let r = Rotated {
            net,
            id,
            all,
            first,
            next,
        };
        r.consents().await;
        let node = r.all[0].node.clone();
        let wait = std::time::Duration::from_secs(90);
        let rotation = node.rotate_reserves_to_quorum(&r.id, None, None, None, None);
        tokio::time::timeout(wait, rotation)
            .await
            .expect("the rotation is recorded with nothing mined")
            .unwrap();
        r.in_step().await;
        r
    }

    /// The members' consents to the next quorum, the one they are.
    async fn consents(&self) {
        let own = |t: &TestNode| hex::encode(Chain::open(&t.kp, "bcrt1qown", 0, 0).id);
        let seated: Vec<_> = self
            .all
            .iter()
            .filter(|t| self.next.contains(&t.pk()))
            .map(|t| (t.pk(), own(t)))
            .collect();
        let node = self.all[0].node.clone();
        node.ask_consents(&self.id, &seated, self.net.chain.tip())
            .await
            .unwrap();
        self.in_step().await;
    }

    pub(super) async fn in_step(&self) {
        let tip = |t: &TestNode| t.ledger(&self.id).hash();
        for _ in 0..500 {
            if self.all[1..].iter().all(|m| tip(m) == tip(&self.all[0])) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("the members did not catch up");
    }

    pub(super) fn mine(&self, n: u32) {
        self.net.mine(n, &self.all.iter().collect::<Vec<_>>());
    }

    /// The rotation's QuorumBegin sequence and vault rungs.
    pub(super) fn second(&self) -> (u64, Vec<OutPoint>) {
        let h = self.all[0].ledger(&self.id).history;
        let u = h
            .iter()
            .rfind(|u| {
                matches!(
                    LedgerOperation::tlv_decode(&u.message),
                    Ok(LedgerOperation::QuorumBegin { .. })
                )
            })
            .unwrap();
        let op = LedgerOperation::tlv_decode(&u.message).unwrap();
        let rungs = deposits_core::custody::vault_outpoints(&op).unwrap();
        assert!(u.sequence_number > self.first.1);
        (u.sequence_number, rungs)
    }

    /// On every node: the QuorumBegin in effect is the one at `seq`, its vault `vault`.
    fn governs(&self, seq: u64, vault: &[OutPoint]) {
        for t in &self.all {
            let l = t.ledger(&self.id);
            let h = &l.history;
            let tip = l.state.sequence;
            assert_eq!(l.state.quorum_begin_sequence, Some(seq), "the fold");
            let (outpoint, at) = current_vault(h).unwrap();
            assert!(vault.contains(&outpoint) && at == seq, "the vault");
            let custody = Custody::of(h).unwrap();
            let qb = custody.quorum_begin_at(h, tip).unwrap();
            assert_eq!(qb.sequence_number, seq, "a confiscation's");
            assert_eq!(
                deposits_core::rotation_order::rotating_quorum_begin_seq(h),
                Some(seq),
                "the next rotation's"
            );
            assert!(vault.contains(&deposits_core::rotation_order::vault_at_fork(h).unwrap()));
        }
    }
}

/// The rung the operator broadcast, by the vault it spends.
pub(super) fn rung_of(r: &Rotated) -> Txid {
    r.net.chain.spender(r.first.0).unwrap().compute_txid()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_governs_nothing_until_its_rung_confirms() {
    let r = Rotated::new(V10).await;
    let (seq, rungs) = r.second();
    r.governs(r.first.1, &[r.first.0]);
    let rung = rung_of(&r);
    assert!(rungs.iter().any(|o| o.txid == rung));
    for t in &r.all {
        let l = t.ledger(&r.id);
        assert_eq!(l.state.pending_rotations.len(), 1);
        // both vaults are watched, and an acquire may name a confiscation of either
        let watched: Vec<OutPoint> = recent_vaults(&l.history).into_iter().map(|v| v.0).collect();
        let custody = Custody::of(&l.history).unwrap();
        let qb = custody
            .quorum_begin_at(&l.history, l.state.sequence)
            .unwrap();
        let spendable = spendable_vaults(&l.history, qb, l.state.sequence).unwrap();
        assert_eq!(spendable[0], r.first.0, "the one in effect first");
        for o in rungs.iter().chain([&r.first.0]) {
            assert!(watched.contains(o) && spendable.contains(o));
        }
        // nothing to confirm while the rung waits in the mempool
        assert_eq!(t.node.confirmable_rotation(&l.state), None);
    }
    let confirm = |txid: Txid, height: u32| LedgerOperation::RotationConfirm {
        confirmed_quorum_begin: r.all[0].ledger(&r.id).state.pending_rotations[0].hash,
        confirmed_rung_txid: txid.to_byte_array(),
        confirmed_block_height: height,
        confirmed_block_hash: FakeChain::hash_at(height),
    };
    let verdict = |t: &TestNode, op: &LedgerOperation| {
        t.node.check_rotation_confirm(&t.ledger(&r.id).state, op)
    };
    let early = confirm(rung, r.net.chain.tip());
    for m in &r.all[1..] {
        let e = verdict(m, &early).unwrap_err();
        assert!(e.contains("not yet"), "unconfirmed: {e}");
    }
    r.all[0].node.drive_rotation_confirms().await;
    assert_eq!(r.all[0].ledger(&r.id).state.pending_rotations.len(), 1);

    r.mine(1);
    let at = r.net.chain.tip();
    for m in &r.all[1..] {
        verdict(m, &confirm(rung, at)).unwrap();
        // another block than our chain's, and a transaction that is no rung
        let mut elsewhere = confirm(rung, at);
        if let LedgerOperation::RotationConfirm {
            confirmed_block_hash,
            ..
        } = &mut elsewhere
        {
            *confirmed_block_hash = [9; 32];
        }
        for op in [elsewhere, confirm(r.first.0.txid, at)] {
            let e = verdict(m, &op).unwrap_err();
            assert!(!e.contains("not yet"), "refused for good: {e}");
        }
    }
    // Confirmed but not yet recorded: the fold still holds the old quorum.
    r.governs(r.first.1, &[r.first.0]);
    r.all[0].node.drive_rotation_confirms().await;
    r.in_step().await;
    for t in &r.all {
        assert!(t.ledger(&r.id).state.pending_rotations.is_empty());
    }
    r.governs(seq, &rungs);
}

/// A rotation whose rungs never confirm is superseded from the vault in effect, not from the one it
/// would have made, and only after its ladder's window. Whichever rung confirms then governs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pending_rotation_is_superseded_from_the_vault_in_effect() {
    let r = Rotated::new(V10).await;
    let (seq, rungs) = r.second();
    let node = r.all[0].node.clone();
    let early = node
        .rotate_reserves_to_quorum(&r.id, None, None, None, None)
        .await;
    let e = early.err().expect("too early").to_string();
    assert!(e.contains("not yet"), "{e}");
    r.net.chain.skip(6 * rungs.len() as u32);
    for t in &r.all {
        t.node.wallet.fetch_block_info().unwrap();
    }
    r.consents().await;
    node.rotate_reserves_to_quorum(&r.id, None, None, None, None)
        .await
        .unwrap();
    r.in_step().await;
    let (third, rungs3) = r.second();
    assert!(third > seq && rungs3.iter().all(|o| !rungs.contains(o)));
    r.governs(r.first.1, &[r.first.0]);
    for t in &r.all {
        assert_eq!(t.ledger(&r.id).state.pending_rotations.len(), 2);
    }
    // The members signed the new ladder though a rung of the old one spent the vault in the mempool;
    // once that one is gone, or outbid, the new one is broadcast and lands.
    for o in &rungs {
        r.net.chain.forget(o.txid);
    }
    node.rebroadcast_inflight_rotations().await;
    r.mine(1);
    assert!(rungs3.contains(&OutPoint::new(rung_of(&r), 0)));
    node.drive_rotation_confirms().await;
    r.in_step().await;
    r.governs(third, &rungs3);
    for t in &r.all {
        assert!(t.ledger(&r.id).state.pending_rotations.is_empty());
    }
    // and the one after that spends what governs now
    r.net.chain.skip(1);
    for t in &r.all {
        t.node.wallet.fetch_block_info().unwrap();
    }
    let v = node.vault_in_effect(&r.id).unwrap().unwrap();
    let at = current_vault(&r.all[0].ledger(&r.id).history).unwrap();
    assert_eq!(v.outpoint, at.0);
}

/// Control: before `confirmed-vault-v10` the same rotation governs from the moment it is recorded,
/// with its rung still unconfirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_v9_a_rotation_governs_once_recorded() {
    let r = Rotated::new(V9).await;
    let (seq, rungs) = r.second();
    assert_eq!(
        r.net.chain.get_tx_block_height(&rung_of(&r)).unwrap(),
        None,
        "unconfirmed"
    );
    r.governs(seq, &rungs);
    assert!(r.all[0].ledger(&r.id).state.pending_rotations.is_empty());
}
