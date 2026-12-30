//! DEP-23 §2-§4 as an operator opens its ledger: the first `QuorumBegin`, on the one vault of
//! the keys it staged. What is refused is refused before anything is spent; what is funded is
//! funded once, whatever cuts the opening off; and the keys seated, nodes of their own on one
//! relay and one chain, sign the record over the vault they rebuild from it.

use super::acquisition_tests::{add, kp};
use super::named_dispute_tests::state;
use super::test_net::{Chain, TestNet, TestNode};
use super::vault_opening::{
    keep_opening, opening_amounts, plan_opening, read_openings, Opening, OpeningAsk,
};
use crate::chain_backend::ChainBackend;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Keypair, PublicKey};
use deposits_core::acceptance::same_party;
use deposits_core::messages::LedgerOperation;
use deposits_core::types::LedgerState;
use deposits_core::{QuorumState, TlvDecode};
use std::sync::atomic::Ordering::Relaxed;

const OP: u8 = 81;
const H: u32 = 100;
const RES: u64 = 20_000_000_000;
const COL: u64 = 30_000_000_000;
/// What the ledger's wallet holds, sats.
const HELD: u64 = 50_010_000;

fn staged(c: &Chain, by: &Keypair, m: &Keypair, lid: &str, role: u8, until: Option<u32>) -> LedgerOperation {
    let mut op = add(c, by, m, lid, until);
    if let LedgerOperation::QuorumAddMember { role: r, .. } = &mut op {
        *r = Some(role);
    }
    op
}

/// A ledger of `kp(OP)`'s with `members` + `standbys` keys staged in those roles, and nothing
/// else: no node holds it.
fn staged_chain(members: usize, standbys: usize) -> (Chain, Vec<Keypair>) {
    let op = kp(OP);
    let mut c = Chain::open(&op, "bcrt1qopening", RES, COL);
    let keys: Vec<Keypair> = (0..members + standbys).map(|i| kp(101 + i as u8)).collect();
    for (i, k) in keys.iter().enumerate() {
        let o = staged(&c, &op, k, &hex::encode([i as u8 + 1; 32]), u8::from(i >= members), None);
        c.push(&op, o, 20, &[]);
    }
    (c, keys)
}

fn ask() -> OpeningAsk {
    OpeningAsk { collateral_bps: Some(6000), ..Default::default() }
}

fn planned(s: &LedgerState) -> Result<super::vault_opening::OpeningPlan, String> {
    plan_opening(s, &kp(OP).public_key(), H, &ask())
}

/// §2: the staged keys are seated in the roles they were staged in, members then standbys each
/// in staged order, in every shape the ruleset has; the vault they make has `T = N / 2 + 1`.
#[test]
fn the_staged_keys_are_seated_by_their_roles_in_every_shape() {
    for (q, s, t) in [(3usize, 2usize, 3usize), (5, 4, 5), (7, 4, 6)] {
        let (c, keys) = staged_chain(q, s);
        let st = state(&c);
        let plan = planned(&st).unwrap_or_else(|e| panic!("{q} + {s}: {e}"));
        let pks = |ks: &[Keypair]| ks.iter().map(|k| k.public_key()).collect::<Vec<_>>();
        let seated = |refs: &[deposits_core::messages::QuorumMemberRef]| {
            refs.iter().map(|m| m.pubkey).collect::<Vec<_>>()
        };
        assert_eq!(seated(&plan.members), pks(&keys[..q]));
        assert_eq!(seated(&plan.standbys), pks(&keys[q..]));
        // each with the ledger it was staged with (§2: parallel to members, then standbys)
        for (i, m) in plan.members.iter().chain(&plan.standbys).enumerate() {
            assert_eq!(m.member_ledger_id, hex::encode([i as u8 + 1; 32]));
        }
        assert_eq!(plan.ruleset, deposits_core::ruleset::CURRENT);
        assert_eq!(plan.quorum_expiry, H + super::DEFAULT_QUORUM_EXPIRY_BLOCKS);
        let vault = deposits_core::onevault::Vault::build(&pks(&keys), c.tip()).unwrap();
        assert_eq!(vault.threshold, t, "{q} + {s}");
        // and the record that seats them is one the ledger takes
        let chain_vault = crate::vault_chain::ChainVault {
            voters: pks(&keys),
            keys: Vec::new(),
            threshold: t,
            destination: vault.script_pubkey().to_bytes(),
            reserves_id: vault.address(bitcoin::Network::Regtest).to_string(),
            ledger_hash: c.tip(),
        };
        let outpoint = crate::vault_chain::Outpoint { txid: [9; 32], vout: 1 };
        let op = super::vault_opening::opening_record(&st, &plan, &chain_vault, &outpoint, 50_000_000, Some(6000));
        super::vault_opening::opening_conforms(&st, &op, H).unwrap_or_else(|e| panic!("{q} + {s}: {e}"));
        let LedgerOperation::QuorumBegin {
            quorum_members,
            quorum_standbys,
            amount,
            collateral_amount,
            ledger_hash,
            reserves_id,
            rotation_rungs,
            exit_cutoff_height,
            ..
        } = op
        else {
            unreachable!()
        };
        assert_eq!((quorum_members.len(), quorum_standbys.len()), (q, s));
        assert_eq!((amount, collateral_amount), (20_000_000_000, 30_000_000_000));
        assert_eq!(ledger_hash, c.tip());
        assert_eq!(reserves_id, chain_vault.reserves_id);
        assert!(rotation_rungs.is_empty() && exit_cutoff_height.is_none(), "it rotates nothing");
    }
}

/// What cannot be seated is refused by the ledger alone, before any wallet or chain is asked.
#[test]
fn what_cannot_be_seated_is_refused_from_the_ledger_alone() {
    let op = kp(OP);
    // not a shape of §2: five members and no standby (what the node staged before it knew of
    // roles), four and one, three and none
    for (q, s) in [(5, 0), (4, 1), (3, 0), (3, 3), (7, 2)] {
        let (c, _) = staged_chain(q, s);
        let why = planned(&state(&c)).unwrap_err();
        assert!(why.contains("quorum_size_invalid") && why.contains("nothing was spent"), "{q} + {s}: {why}");
    }
    let (c, keys) = staged_chain(3, 2);
    let good = state(&c);
    assert!(planned(&good).is_ok());
    // nothing staged
    let mut st = good.clone();
    st.next_quorum_members.clear();
    assert!(planned(&st).unwrap_err().contains("Add quorum members first"));
    // a role that is neither
    let mut st = good.clone();
    st.next_quorum_members[4].role = Some(2);
    assert!(planned(&st).unwrap_err().contains("quorum_size_invalid"));
    // a key that declared no one-vault ruleset (§1), or none at all
    let mut st = good.clone();
    st.next_quorum_members[3].supported_rulesets = vec!["strict-lottery-v8".into()];
    let why = planned(&st).unwrap_err();
    assert!(why.contains("did not declare support") || why.contains("only under a one-vault ruleset"), "{why}");
    let mut st = good.clone();
    st.next_quorum_members[1].supported_rulesets.clear();
    let why = planned(&st).unwrap_err();
    assert!(why.contains("did not declare support") && why.contains(&hex::encode(keys[1].public_key().serialize())), "{why}");
    // a ruleset asked for that this node does not enforce
    let named = OpeningAsk { ruleset: Some("strict-lottery-v8".into()), ..ask() };
    let why = plan_opening(&good, &op.public_key(), H, &named).unwrap_err();
    assert!(why.contains("only under a one-vault ruleset"), "{why}");
    // the operator's own key among them, under either parity byte
    let mut st = good.clone();
    let mut other = op.public_key().serialize();
    other[0] ^= 1;
    st.next_quorum_members[2].pubkey = PublicKey::from_slice(&other).unwrap();
    assert!(planned(&st).unwrap_err().contains("operator_holds_vault_key"));
    // two keys of one x
    let mut st = good.clone();
    let mut twin = st.next_quorum_members[0].pubkey.serialize();
    twin[0] ^= 1;
    st.next_quorum_members[4].pubkey = PublicKey::from_slice(&twin).unwrap();
    assert!(planned(&st).unwrap_err().contains("quorum_key_repeated"));
    // born expired: a key's commitment ends at or below the height (DEP-05)
    let mut st = good.clone();
    st.next_quorum_members[0].membership_until = Some(H);
    assert!(planned(&st).unwrap_err().contains("quorum_expiry_not_after_block"));
    // shortened to the shortest commitment otherwise, and to what is asked
    let mut st = good.clone();
    st.next_quorum_members[0].membership_until = Some(H + 50);
    assert_eq!(planned(&st).unwrap().quorum_expiry, H + 50);
    let short = OpeningAsk { expiry_blocks: Some(30), ..ask() };
    assert_eq!(plan_opening(&good, &op.public_key(), H, &short).unwrap().quorum_expiry, H + 30);
    // somebody else's ledger, and one that has a quorum
    assert!(plan_opening(&good, &kp(99).public_key(), H, &ask()).unwrap_err().contains("not our ledger"));
    let mut st = good.clone();
    st.quorum_state = QuorumState::Active;
    assert!(planned(&st).unwrap_err().contains("a rotation"));
}

/// The record's amounts are the vault's value, split as asked or as the books have it; and
/// reserves that would not cover what the ledger owes are refused (§11.1).
#[test]
fn the_amounts_are_the_vaults_value() {
    let (c, _) = staged_chain(3, 2);
    let st = state(&c);
    assert_eq!(opening_amounts(&st, 50_000_000, Some(6000)), (20_000_000_000, 30_000_000_000));
    assert_eq!(opening_amounts(&st, 50_000_000, Some(0)), (50_000_000_000, 0));
    assert_eq!(opening_amounts(&st, 50_000_000, Some(10_000)), (0, 50_000_000_000));
    // none asked: the books' share (20 to 30 here)
    assert_eq!(opening_amounts(&st, 10_000_001, None), (4_000_000_400, 6_000_000_600));
    let mut bare = st.clone();
    (bare.reserves_amount, bare.collateral_amount) = (0, 0);
    assert_eq!(opening_amounts(&bare, 7, None), (7000, 0));
    for (sats, bps) in [(1u64, Some(3333u16)), (999_999, Some(1)), (123_456_789, None)] {
        let (r, col) = opening_amounts(&st, sats, bps);
        assert_eq!(r + col, sats * 1000, "a key checks the outpoint's value against the sum");
    }
}

fn an_opening(tag: u8) -> Opening {
    Opening {
        txid: hex::encode([tag; 32]),
        vout: 1,
        amount_sats: 50_000_000,
        members: vec![hex::encode(kp(1).public_key().serialize())],
        standbys: vec![hex::encode(kp(2).public_key().serialize())],
        ledger_hash: hex::encode([7u8; 32]),
        reserves_id: "bcrt1pvault".into(),
        tx: "00".into(),
    }
}

/// What is kept of an opening is read back as written, per ledger; and a file that does not
/// read is an error, never "nothing funded".
#[test]
fn an_opening_is_kept_until_it_is_forgotten() {
    let dir = tempfile::tempdir().unwrap();
    assert!(read_openings(dir.path()).unwrap().is_empty());
    keep_opening(dir.path(), "aa", &an_opening(1)).unwrap();
    keep_opening(dir.path(), "bb", &an_opening(2)).unwrap();
    let all = read_openings(dir.path()).unwrap();
    assert_eq!((all.len(), &all["aa"], &all["bb"]), (2, &an_opening(1), &an_opening(2)));
    assert_eq!(all["aa"].outpoint().unwrap().txid, [1; 32]);
    super::vault_opening::forget_opening(dir.path(), "aa");
    let all = read_openings(dir.path()).unwrap();
    assert!(all.len() == 1 && all.contains_key("bb"));
    std::fs::write(dir.path().join("vault_openings.json"), b"{ not json").unwrap();
    assert!(read_openings(dir.path()).unwrap_err().contains("may be a funded vault"));
    assert!(keep_opening(dir.path(), "cc", &an_opening(3)).is_err(), "nor is it written over");
}

/// An operator, the five nodes whose keys it staged (`keys[..3]` as members, `keys[3..]` as
/// standbys), each with the ledger it declared, and the operator's ledger with no quorum yet.
struct World {
    net: TestNet,
    op: TestNode,
    keys: Vec<TestNode>,
    id: String,
    staged_tip: [u8; 32],
}

/// `roles[i]` is the role key `i` is staged in.
async fn world(roles: &[u8]) -> World {
    let net = TestNet::new(H).await;
    let mut op = net.node(OP).await;
    let name = "bcrt1qopening";
    let mut c = Chain::open(&op.kp, name, RES, COL);
    let id = hex::encode(c.id);
    let mut keys = Vec::new();
    for (i, role) in roles.iter().enumerate() {
        let node = net.node(51 + i as u8).await;
        let mut own = Chain::open(&node.kp, &format!("bcrt1qown{i}"), 0, 0);
        let joined = LedgerOperation::QuorumJoin {
            operator_id: op.pk(),
            ledger_id: id.clone(),
            membership_expires: 90_000,
        };
        own.push(&node.kp, joined, 20, &[]);
        node.hold(&own);
        let o = staged(&c, &op.kp, &node.kp, &hex::encode(own.id), *role, None);
        c.push(&op.kp, o, 20, &[]);
        keys.push(node);
    }
    for node in keys.iter_mut().chain(std::iter::once(&mut op)) {
        node.hold(&c);
        node.start().await;
        node.node.stale_joined_ledgers.lock().unwrap().clear();
    }
    World { net, op, keys, id, staged_tip: c.tip() }
}

impl World {
    fn nodes(&self) -> Vec<&TestNode> {
        self.keys.iter().chain(std::iter::once(&self.op)).collect()
    }

    /// The ledger's own wallet holds one confirmed coin of `sats`.
    fn fund_wallet(&self, sats: u64) -> bitcoin::OutPoint {
        let wallet = self.op.node.ensure_ledger_wallet(&self.id).unwrap();
        let address = wallet.get_new_address().unwrap();
        let coin = self.net.chain.fund(address.script_pubkey(), sats);
        let tx = self.net.chain.get_tx(&coin.txid).unwrap().unwrap();
        wallet.see_confirmed(tx, self.net.chain.tip());
        coin
    }

    fn handed(&self) -> Vec<bitcoin::Txid> {
        self.net.chain.handed.lock().unwrap().clone()
    }

    /// `quorum begin` as the daemon runs it, a block mined once a funding is in the mempool.
    async fn begin(&self, node: &std::sync::Arc<super::Node>, bps: Option<u16>) -> Result<super::RotateReservesResult, crate::Error> {
        let before = self.handed().len();
        let miner = async {
            for _ in 0..600 {
                if self.handed().len() > before {
                    self.net.mine(1, &self.nodes());
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        };
        let (r, _) = tokio::join!(node.rotate_reserves_to_quorum(&self.id, bps, None, None, None), miner);
        r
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

    /// The record at the operator's tip, checked for all that an opening must have made true.
    async fn opened(&self, op: &TestNode, spent: bitcoin::OutPoint) -> (bitcoin::OutPoint, u64) {
        let l = op.ledger(&self.id);
        let u = l.history.last().unwrap().clone();
        let Ok(LedgerOperation::QuorumBegin {
            quorum_members,
            quorum_standbys,
            reserves_id,
            new_outpoint_txid,
            new_outpoint_vout,
            amount,
            collateral_amount,
            ledger_hash,
            protocol_version,
            ..
        }) = LedgerOperation::tlv_decode(&u.message)
        else {
            panic!("the tip is no QuorumBegin")
        };
        let pks = |ns: &[TestNode]| ns.iter().map(|n| n.pk()).collect::<Vec<_>>();
        let seated = |refs: &[deposits_core::messages::QuorumMemberRef]| {
            refs.iter().map(|m| m.pubkey).collect::<Vec<_>>()
        };
        assert_eq!(seated(&quorum_members), pks(&self.keys[..3]), "members by their staged role");
        assert_eq!(seated(&quorum_standbys), pks(&self.keys[3..]), "standbys by theirs");
        assert_eq!(protocol_version.as_deref(), Some(deposits_core::ruleset::CURRENT));
        assert_eq!(ledger_hash, self.staged_tip, "the tip the vault was built on");
        // §3: the funding pays the vault of exactly those keys and that hash
        let all: Vec<PublicKey> = pks(&self.keys);
        let vault = deposits_core::onevault::Vault::build(&all, ledger_hash).unwrap();
        assert_eq!(reserves_id, vault.address(bitcoin::Network::Regtest).to_string());
        let outpoint = bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array(new_outpoint_txid), new_outpoint_vout);
        let paid = self.net.chain.output(outpoint);
        assert_eq!(paid.script_pubkey, vault.script_pubkey(), "what the chain holds");
        assert_eq!(paid.value.to_sat() * 1000, amount + collateral_amount);
        let funding = self.net.chain.get_tx(&outpoint.txid).unwrap().unwrap();
        assert_eq!(funding.input.len(), 1);
        assert_eq!(funding.input[0].previous_output, spent, "from the ledger's own wallet");
        // §4: T = 3 of the five keys it seats signed it, each once, nobody else
        assert!(u.cosignatures.len() >= 3, "{} cosignatures", u.cosignatures.len());
        for cs in &u.cosignatures {
            assert!(all.iter().any(|k| same_party(k, &cs.cosigner_pubkey)));
        }
        // the node's own state treats the vault as current: later moves are DEP-23's
        assert_eq!(l.state.quorum_state, QuorumState::Active);
        assert!(l.state.vault_current && l.state.is_one_vault());
        assert_eq!((l.state.quorum_members.len(), l.state.quorum_standbys.len()), (3, 2));
        assert_eq!(l.state.reserves_key, reserves_id);
        assert!(op.node.rotates_one_vault(&self.id));
        assert_eq!(op.node.opening_kept(&self.id).unwrap(), None, "nothing is in flight any more");
        assert!(self.all_hold(u.chain_hash()).await, "every seated key folds the record");
        for n in &self.keys {
            let s = n.ledger(&self.id).state;
            assert_eq!((s.quorum_members.len(), s.quorum_standbys.len(), s.vault_current), (3, 2, true));
        }
        (outpoint, paid.value.to_sat())
    }
}

/// The whole opening between nodes: the operator funds the vault of the 3 + 2 it staged from
/// the ledger's own wallet, waits for depth, and records the `QuorumBegin`; the keys rebuild
/// the vault from the record, find it on their chain, and sign. Afterwards the ledger takes
/// cosigned updates, and its next `QuorumBegin` is a rotation of that vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_opens_its_ledger_on_the_vault_of_the_keys_it_staged() {
    let w = world(&[0, 0, 0, 1, 1]).await;
    let coin = w.fund_wallet(HELD);
    let r = w.begin(&w.op.node, Some(6000)).await.expect("the ledger is opened");
    assert_eq!(w.handed().len(), 1, "one funding");
    let (vault, sats) = w.opened(&w.op, coin).await;
    assert_eq!(r.amount_sats, sats);
    assert_eq!(r.quorum_member_count, 5);
    assert_eq!(r.txid, vault.txid.to_string());
    assert!(sats < HELD && sats > HELD - 2_000, "everything the wallet held, less a fee: {sats}");
    let st = w.op.ledger(&w.id).state;
    assert_eq!(st.collateral_amount, (sats as u128 * 1000 * 6000 / 10_000) as u64);
    assert_eq!(st.reserves_amount + st.collateral_amount, sats * 1000);

    // an ordinary update: the members' majority cosigns it
    let open = st.fill_balance_commitments_at(super::batch_rules_tests::open(1), H + 1);
    w.op.node.commit_operation(&w.id, open).await.expect("a deposit is opened");
    let u = w.op.ledger(&w.id).history.last().unwrap().clone();
    assert!(u.cosignatures.len() >= 2);
    assert!(w.all_hold(u.chain_hash()).await);

    // asked to begin again, it rotates the vault it has: nothing is funded a second time
    let again = w.op.node.rotate_reserves_to_quorum(&w.id, Some(6000), None, None, None).await;
    assert!(again.is_err(), "the ledger wallet funds no second vault: {again:?}");
    assert_eq!(w.handed().len(), 1);
    let ask = super::acquisition_tests::request("quorum_begin", &w.id, serde_json::json!({}));
    let (ok, _, why) = w.op.node.process_quorum_begin_request(&ask).await;
    let why = why.unwrap_or_default();
    assert!(!ok && why.contains("no staged members"), "a rotation, which needs a staging: {why}");
    assert!(w.net.chain.spender(vault).is_none(), "the vault is unspent");
}

/// A staged set that is no shape of §2, or that seats a key in a role it was not staged in,
/// is refused with the wallet untouched: nothing is signed, kept or broadcast.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_spent_on_a_quorum_that_cannot_be_seated() {
    // five members and no standby: what this node staged before DEP-23's roles
    let w = world(&[0, 0, 0, 0, 0]).await;
    let coin = w.fund_wallet(HELD);
    let why = w.begin(&w.op.node, Some(6000)).await.unwrap_err().to_string();
    assert!(why.contains("quorum_size_invalid") && why.contains("5 members and 0 standbys"), "{why}");
    assert!(w.handed().is_empty());
    assert_eq!(w.op.node.opening_kept(&w.id).unwrap(), None);
    assert!(w.net.chain.spender(coin).is_none());
    let l = w.op.ledger(&w.id);
    assert_eq!((l.state.quorum_state, l.next_sequence()), (QuorumState::PreQuorum, 6));
    // by the daemon's door too
    let ask = super::acquisition_tests::request("quorum_begin", &w.id, serde_json::json!({"collateral_bps": 6000}));
    let (ok, _, why) = w.op.node.process_quorum_begin_request(&ask).await;
    assert!(!ok && why.unwrap_or_default().contains("quorum_size_invalid"));
    assert!(w.handed().is_empty());
}

/// The ledger's own rules are held to the record before its funding is sent: collateral under
/// the keys' floor (DEP-05) is refused with the wallet untouched, and so is a wallet that
/// holds too little.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_spent_on_a_record_the_ledger_would_not_take() {
    let w = world(&[0, 0, 0, 1, 1]).await;
    // an empty wallet
    let why = w.begin(&w.op.node, Some(6000)).await.unwrap_err().to_string();
    assert!(why.contains("nothing was spent") && why.contains("Pre-fund"), "{why}");
    let coin = w.fund_wallet(HELD);
    // no collateral at all
    let why = w.begin(&w.op.node, Some(0)).await.unwrap_err().to_string();
    assert!(why.contains("would not conform") && why.contains("nothing was spent"), "{why}");
    assert!(w.handed().is_empty());
    assert_eq!(w.op.node.opening_kept(&w.id).unwrap(), None);
    assert!(w.net.chain.spender(coin).is_none());
    // and with it, the same wallet opens the ledger
    w.begin(&w.op.node, Some(6000)).await.expect("the ledger is opened");
    w.opened(&w.op, coin).await;
}

/// Cut off before or after its broadcast, the node restarted, the opening goes on from what
/// was kept: one funding transaction is ever handed to the network, and the vault recorded is
/// the one it made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_opening_cut_off_at_its_broadcast_is_resumed_not_funded_again() {
    for dies in [1u8, 2] {
        let mut w = world(&[0, 0, 0, 1, 1]).await;
        let coin = w.fund_wallet(HELD);
        w.net.chain.dies.store(dies, Relaxed);
        let (node, id) = (w.op.node.clone(), w.id.clone());
        let cut = tokio::spawn(async move {
            node.rotate_reserves_to_quorum(&id, Some(6000), None, None, None).await.map(|_| ())
        });
        assert!(cut.await.unwrap_err().is_panic(), "the process dies at its broadcast");
        let sent = usize::from(dies == 2);
        assert_eq!(w.handed().len(), sent, "dies {dies}");
        let kept = w.op.node.opening_kept(&w.id).unwrap().expect("kept before it was sent");
        assert_eq!(kept.ledger_hash, hex::encode(w.staged_tip));
        assert_eq!(w.op.ledger(&w.id).state.quorum_state, QuorumState::PreQuorum);

        // the process is gone; another starts on the same data directory
        let config = w.net.config(OP);
        drop(std::mem::replace(&mut w.op, w.net.node_of(config).await));
        w.op.start().await;
        assert_eq!(w.op.node.opening_kept(&w.id).unwrap().as_ref(), Some(&kept));
        // It signs nothing on a ledger of its own before it has read it back from the relays,
        // and says so before it would spend. (This one was written by hand and no relay has
        // it: the test lets it through.)
        let why = w.begin(&w.op.node, Some(6000)).await.unwrap_err().to_string();
        assert!(why.contains("not signing on our ledger"), "{why}");
        assert_eq!(w.handed().len(), sent);
        w.op.node.handler.own_unread.lock().unwrap().remove(&w.id);
        // staged otherwise in the meantime, it funds nothing and says what the vault is of
        {
            let arc = w.op.node.handler.ledgers.lock().unwrap()[&w.id].clone();
            let removed = arc.write().unwrap().state.next_quorum_members.pop().unwrap();
            let why = w.begin(&w.op.node, Some(6000)).await.unwrap_err().to_string();
            assert!(why.contains("quorum_size_invalid") || why.contains("no second vault"), "{why}");
            arc.write().unwrap().state.next_quorum_members.push(removed);
            assert_eq!(w.handed().len(), sent);
        }
        if dies == 2 {
            // the funding it sent before it died is in the mempool: a block takes it
            w.net.mine(1, &w.nodes());
        }
        let r = w.begin(&w.op.node, Some(6000)).await.expect("the opening is resumed");
        let handed = w.handed();
        assert!(!handed.is_empty() && handed.iter().all(|t| *t == handed[0]), "one transaction, however often: {handed:?}");
        let (vault, sats) = w.opened(&w.op, coin).await;
        assert_eq!(hex::encode(vault.txid.to_byte_array()), kept.txid, "the vault that was kept");
        assert_eq!((vault.vout, sats, r.amount_sats), (kept.vout, kept.amount_sats, kept.amount_sats));
        assert_eq!(vault.txid, handed[0]);
    }
}

/// A vault funded for other keys than those staged now is not replaced by a second: the
/// operator is told which keys it is of.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vault_funded_for_other_keys_is_not_funded_again() {
    let w = world(&[0, 0, 0, 1, 1]).await;
    let coin = w.fund_wallet(HELD);
    keep_opening(&w.op.node.data_dir, &w.id, &an_opening(5)).unwrap();
    let why = w.begin(&w.op.node, Some(6000)).await.unwrap_err().to_string();
    assert!(why.contains("no second vault is funded") && why.contains("bcrt1pvault"), "{why}");
    assert!(w.handed().is_empty());
    assert!(w.net.chain.spender(coin).is_none());
    assert_eq!(w.op.node.opening_kept(&w.id).unwrap(), Some(an_opening(5)), "and it is kept");
}
