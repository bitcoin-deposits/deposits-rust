//! DEP-06 §Acting on a proof, *Two updates at one sequence* (spec 58ceccc): where a ledger
//! continues from after its operator signed two updates at one sequence. The cases are those of
//! cl-deposits' gate `inspect/equivocation-fork-test.lisp` (a, b, c, d, g, h, and what a key of
//! the vault that signs, and does not record, sees of e and f), on real updates signed with the
//! keys that would have signed them.

use super::acquisition_tests::{kp, with_vault};
use super::batch_rules_tests::open;
use super::built_on::{self, standing_chain, window, Standing};
use super::named_dispute_tests::state;
use super::test_net::{Chain, TestNet, TestNode};
use bitcoin::secp256k1::Keypair;
use deposits_core::fraud::{FraudBroadcast, FraudProof};
use deposits_core::messages::LedgerOperation;
use deposits_core::SignedLedgerUpdate;

const OP: u8 = 70;
const H: u32 = 100;

/// A ledger of `op`'s with the one vault of `m` and their standbys, and two cosigned updates
/// past its `QuorumBegin`: `good` is its tip then, and the fault will be at the next sequence.
fn ledger(net: &TestNet, op: &Keypair, m: &[Keypair; 3]) -> Chain {
    let seats: Vec<_> = m.iter().map(|k| (*k, "cd".repeat(32))).collect();
    let c = with_vault(net, op, "bcrt1qbuilton", &seats, 9000, 20_000_000, 30_000_000);
    let c = on(&c, op, 1, &[&m[0], &m[1]]);
    on(&c, op, 2, &[&m[0], &m[1]])
}

/// `c` and one more update of `by`'s (a deposit opened, `seed` telling one from another),
/// cosigned by `cosigners`.
fn on(c: &Chain, by: &Keypair, seed: u8, cosigners: &[&Keypair]) -> Chain {
    let mut c = c.clone();
    let op = state(&c).fill_balance_commitments_at(open(seed), H);
    c.push(by, op, H, cosigners);
    c
}

fn tip(c: &Chain) -> SignedLedgerUpdate {
    c.updates.last().unwrap().clone()
}

fn seqs(s: &Standing) -> Vec<u64> {
    s.chain.iter().map(|u| u.sequence_number).collect()
}

/// The world of every case: the ledger at `good`, the operator's key and the members'.
struct World {
    net: TestNet,
    op: Keypair,
    m: [Keypair; 3],
    good: Chain,
    /// The sequence of the fault.
    n: u64,
}

async fn world() -> World {
    let net = TestNet::new(H).await;
    let (op, m) = (kp(OP), [kp(11), kp(12), kp(13)]);
    let good = ledger(&net, &op, &m);
    let n = good.updates.len() as u64;
    World { net, op, m, good, n }
}

impl World {
    /// What stands past `good` by `pool`, and the sequences a removal may extend for a copy
    /// that holds `copy` and held `held_tip` when it took the proof.
    fn settle(
        &self,
        copy: &Chain,
        pool: &[&SignedLedgerUpdate],
        held_tip: u64,
    ) -> (Standing, u64, u64) {
        let mut all: Vec<SignedLedgerUpdate> = copy.updates[self.n as usize..].to_vec();
        all.extend(pool.iter().map(|u| (*u).clone()));
        let s = standing_chain(&tip(&self.good), &state(&self.good), &all);
        let ours =
            |u: &SignedLedgerUpdate| copy.updates.iter().any(|o| o.chain_hash() == u.chain_hash());
        let (low, high, _) = window(&s, self.n, self.n, held_tip, ours);
        (s, low, high)
    }

    fn proof(&self, a: &SignedLedgerUpdate, b: &SignedLedgerUpdate) -> FraudProof {
        built_on::pair_proof(&hex::encode(self.good.id), &self.op.public_key(), a, b)
    }
}

/// a. THE ATTACK. A transfer completes, cosigned, after sequence n. Later the operator signs a
/// twin of its update at n, with no cosignature. By the rule before, the ledger went back to
/// n − 1 and the transfer with it. Now the version that was built on stands to its tip, and the
/// removal extends that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bare_twin_of_an_update_that_was_built_on_takes_nothing_back() {
    let w = world().await;
    let both = [&w.m[0], &w.m[1]];
    let a = on(&w.good, &w.op, 3, &both);
    let done = on(&on(&a, &w.op, 4, &both), &w.op, 5, &both);
    let twin = tip(&on(&w.good, &w.op, 9, &[]));
    let proof = w.proof(&a.updates[w.n as usize], &twin);
    deposits_core::fraud::verify_equivocation(&proof, &done.updates)
        .expect("the operator signed twice at n");
    let (s, low, high) = w.settle(&done, &[&twin], w.n + 2);
    assert_eq!(seqs(&s), [w.n, w.n + 1, w.n + 2], "the cosigned branch stands, update by update");
    assert!(s.double.is_empty());
    assert_eq!((low, high), (w.n + 2, w.n + 2), "the removal extends its tip");
    // by the rule before: the update before the fault, whatever followed
    assert_eq!(super::inbound::equivocation_fork_point(w.n, w.n + 2, false), w.n - 1);
}

/// b. A twin cosigned by a minority changes nothing; nor does one cosigned to the threshold
/// that nobody built on (the operator asks honest members for two drafts at one sequence and
/// signs both). Its cosigners are not at fault: the proof convicts the operator alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_twin_nobody_built_on_is_evidence_only() {
    let w = world().await;
    let both = [&w.m[0], &w.m[1]];
    let a = on(&w.good, &w.op, 3, &both);
    let done = on(&a, &w.op, 4, &both);
    for cosigners in [&[&w.m[2]][..], &both[..], &[&w.m[1], &w.m[2]][..]] {
        let twin = tip(&on(&w.good, &w.op, 9, cosigners));
        let (s, low, high) = w.settle(&done, &[&twin], w.n + 1);
        assert_eq!(seqs(&s), [w.n, w.n + 1]);
        assert_eq!((low, high), (w.n + 1, w.n + 1));
        let proof = w.proof(&a.updates[w.n as usize], &twin);
        assert_eq!(
            proof.accused_keys(),
            [w.op.x_only_public_key().0],
            "members that cosigned two drafts on one update are convicted of nothing"
        );
        // a copy that took the spare draft finds the same branch standing, and leaves its own
        if cosigners.len() == 2 {
            let spare = on(&w.good, &w.op, 9, cosigners);
            let rest: Vec<&SignedLedgerUpdate> = done.updates[w.n as usize..].iter().collect();
            let (s, low, high) = w.settle(&spare, &rest, w.n);
            assert_eq!(s.chain.last().unwrap().chain_hash(), done.tip());
            assert_eq!((low, high), (w.n + 1, w.n + 1));
        }
    }
}

/// c. Both versions were built on: a member cosigned on top of both, an honest one was kept on
/// the second branch. Neither stands; the ledger continues from n − 1. The proof of the two
/// updates at n + 1 convicts the operator and the member on both, nobody else, and is read
/// after the proof of the two versions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_versions_built_on_leave_the_update_before_them() {
    let w = world().await;
    let (first, second) = ([&w.m[0], &w.m[1]], [&w.m[1], &w.m[2]]);
    let a = on(&on(&w.good, &w.op, 3, &first), &w.op, 4, &first);
    let b = on(&on(&w.good, &w.op, 8, &second), &w.op, 9, &second);
    let rest: Vec<&SignedLedgerUpdate> = b.updates[w.n as usize..].iter().collect();
    let (s, low, high) = w.settle(&a, &rest, w.n + 1);
    assert!(s.chain.is_empty(), "neither stands");
    assert_eq!(s.double.len(), 2);
    assert_eq!((low, high), (w.n - 1, w.n - 1));
    let proofs = built_on::double_proofs(&hex::encode(w.good.id), &w.op.public_key(), &s.double);
    assert_eq!(proofs.len(), 2, "the proof of the versions, then of what follows them");
    assert_eq!(proofs[0].accused_keys(), [w.op.x_only_public_key().0]);
    let mut convicted = vec![w.op.x_only_public_key().0, w.m[1].x_only_public_key().0];
    convicted.sort_by_key(|k| k.serialize());
    assert_eq!(proofs[1].accused_keys(), convicted, "the member on both branches, and no other");
    // read in that order by a copy on either branch, and by one short of the fault
    for (copy, other) in [(&a, &b), (&b, &a), (&w.good, &a)] {
        use deposits_core::fraud::verify_equivocation_beside as verify;
        verify(&proofs[0], &copy.updates, None, &[]).unwrap();
        assert!(verify(&proofs[1], &copy.updates, None, &[]).is_err(), "not before the first");
        let mut shown = built_on::proof_updates(&proofs[0]).unwrap().to_vec();
        shown.push(other.updates[w.n as usize].clone());
        verify(&proofs[1], &copy.updates, None, &shown).unwrap();
    }
    // the operator and ONE member cannot build on a twin: its child is short of the threshold
    let lone = on(&on(&w.good, &w.op, 8, &second), &w.op, 9, &[&w.m[2]]);
    let rest: Vec<&SignedLedgerUpdate> = lone.updates[w.n as usize..].iter().collect();
    let (s, low, high) = w.settle(&a, &rest, w.n + 1);
    assert_eq!((seqs(&s), low, high), (vec![w.n, w.n + 1], w.n + 1, w.n + 1));
}

/// d. Neither version is cosigned to the threshold. g. The fault is at the tip: one version is
/// cosigned and nothing follows it. Either way no version was built on, and the last conforming
/// update is the one before the fault.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_version_built_on_leaves_the_update_before_the_fault() {
    let w = world().await;
    let both = [&w.m[0], &w.m[1]];
    // d
    let x = tip(&on(&w.good, &w.op, 3, &[&w.m[0]]));
    let y = tip(&on(&w.good, &w.op, 9, &[]));
    let (s, low, high) = w.settle(&w.good, &[&x, &y], w.n - 1);
    assert!(s.chain.is_empty() && s.double.is_empty());
    assert_eq!((low, high), (w.n - 1, w.n - 1));
    // g: on the copy that took the cosigned version
    let a = on(&w.good, &w.op, 3, &both);
    let twin = tip(&on(&w.good, &w.op, 9, &[]));
    let (s, low, high) = w.settle(&a, &[&twin], w.n);
    assert!(s.chain.is_empty() && s.double.is_empty());
    assert_eq!((low, high), (w.n - 1, w.n - 1));
    // g': both cosigned to the threshold, neither built on
    let spare = tip(&on(&w.good, &w.op, 9, &both));
    let (_, low, high) = w.settle(&a, &[&spare], w.n);
    assert_eq!((low, high), (w.n - 1, w.n - 1));
    // what follows a version counts only cosigned: a bare child builds on nothing
    let bare = on(&a, &w.op, 4, &[]);
    let (_, low, high) = w.settle(&bare, &[&twin], w.n);
    assert_eq!((low, high), (w.n - 1, w.n - 1));
}

/// e, as a key that signs sees it. A copy on the standing branch applies nothing more that the
/// operator signs, "except the updates up to the one a removal it is asked to sign extends":
/// a key that took the proof an update before the others signs a removal that extends theirs,
/// and nothing below the tip it held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_on_the_standing_branch_signs_from_the_tip_it_held() {
    let w = world().await;
    let both = [&w.m[0], &w.m[1]];
    let early = on(&on(&w.good, &w.op, 3, &both), &w.op, 4, &both);
    let done = on(&early, &w.op, 5, &both);
    let twin = tip(&on(&w.good, &w.op, 9, &[]));
    // it held n + 1 when it took the proof; the others cosigned n + 2, not knowing
    let (_, low, high) = w.settle(&done, &[&twin], w.n + 1);
    assert_eq!((low, high), (w.n + 1, w.n + 2));
    // a copy that stopped at n + 1 and holds the rest beside it
    let (s, low, high) = w.settle(&early, &[&twin, &done.updates[w.n as usize + 2]], w.n + 1);
    assert_eq!(seqs(&s), [w.n, w.n + 1, w.n + 2]);
    assert_eq!((low, high), (w.n + 1, w.n + 2));
}

/// A member node of the ledger, holding `copy`.
async fn member(w: &World, copy: &Chain) -> (TestNode, String) {
    let node = w.net.node(31).await;
    node.hold(copy);
    (node, hex::encode(copy.id))
}

fn held(node: &TestNode, id: &str, proof: &FraudProof) {
    built_on::note_signed_twice(&node.node.data_dir, id, proof);
}

/// The node's view, by its copy and what it holds beside it: a and c again. f: keys that learn
/// of the versions in different orders find different last conforming updates until they hold
/// the same evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_finds_what_stands_by_all_it_holds() {
    let w = world().await;
    let (first, second) = ([&w.m[0], &w.m[1]], [&w.m[1], &w.m[2]]);
    let a = on(&on(&on(&w.good, &w.op, 3, &first), &w.op, 4, &first), &w.op, 5, &first);
    let b = on(&on(&w.good, &w.op, 8, &second), &w.op, 9, &second);
    let (an, bn) = (a.updates[w.n as usize].clone(), b.updates[w.n as usize].clone());
    let (node, id) = member(&w, &a).await;
    let view = || built_on::view(&node.node.handler, &id, None, None).unwrap();
    // no proof: the tip
    let v = view();
    assert_eq!((v.low, v.high, v.standing.is_some()), (w.n + 2, w.n + 2, false));
    // a: the twin alone. Our branch stands to its tip; a removal that extends n − 1 is refused.
    held(&node, &id, &w.proof(&an, &bn));
    let v = view();
    assert_eq!((v.low, v.high, v.twice_at), (w.n + 2, w.n + 2, Some(w.n)));
    assert_eq!(v.anchor(w.n + 2, &a.tip()).unwrap(), None, "on our copy as it is");
    let why = v.anchor(w.n - 1, &w.good.tip()).unwrap_err();
    assert!(why.contains("the version that was built on stands to seq"), "{why}");
    let why = v.anchor(w.n + 2, &[7; 32]).unwrap_err();
    assert!(why.contains("another update"), "{why}");
    // f, c: what was built on the twin arrives. Now neither stands.
    built_on::keep_beside(&node.node.data_dir, &id, [b.updates[w.n as usize + 1].clone()]);
    let v = view();
    assert_eq!((v.low, v.high), (w.n - 1, w.n - 1));
    assert_eq!(v.standing.as_ref().unwrap().double.len(), 2);
    assert_eq!(v.anchor(w.n - 1, &w.good.tip()).unwrap(), None);
    let why = v.anchor(w.n + 2, &a.tip()).unwrap_err();
    assert!(why.contains("were both built on"), "{why}");
    // an update that is not authentic is no evidence
    let mut forged = b.updates[w.n as usize + 1].clone();
    forged.operator_signature[0] ^= 1;
    built_on::forget(&node.node.data_dir, &id);
    held(&node, &id, &w.proof(&an, &bn));
    built_on::keep_beside(&node.node.data_dir, &id, [forged]);
    assert_eq!(view().high, w.n + 2);
    built_on::forget(&node.node.data_dir, &id);
}

/// "A key whose copy holds the other version, or stops below the fault, takes the standing
/// branch." The copy took the draft the operator did not go on from; the branch that was built
/// on is beside it. A removal that extends that branch's tip is the one it may sign, and its
/// copy takes the branch; what it held is kept, as evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_on_the_other_version_takes_the_standing_branch() {
    let w = world().await;
    let both = [&w.m[0], &w.m[1]];
    let a = on(&on(&on(&w.good, &w.op, 3, &both), &w.op, 4, &both), &w.op, 5, &both);
    let spare = on(&w.good, &w.op, 9, &[&w.m[1], &w.m[2]]);
    for copy in [&spare, &w.good] {
        let (node, id) = member(&w, copy).await;
        held(&node, &id, &w.proof(&a.updates[w.n as usize], &tip(&spare)));
        built_on::keep_beside(&node.node.data_dir, &id, a.updates[w.n as usize..].to_vec());
        let v = built_on::view(&node.node.handler, &id, None, None).unwrap();
        assert_eq!((v.low, v.high, v.off_at), (w.n + 2, w.n + 2, w.n));
        assert!(v.anchor(w.n - 1, &w.good.tip()).is_err());
        assert!(v.anchor(w.n, &tip(&spare).chain_hash()).is_err());
        let path = v.anchor(w.n + 2, &a.tip()).unwrap().expect("a branch to take");
        assert_eq!(path.len(), 3);
        assert_eq!(built_on::take_branch(&node.node.handler, &id, &path), Ok(w.n + 2));
        let l = node.ledger(&id);
        assert_eq!(l.state.chain_tip_hash, a.tip());
        assert_eq!(l.history.len(), a.updates.len());
        assert_eq!(l.state.sequence, w.n + 2);
        let kept = built_on::beside(&node.node.data_dir, &id);
        if copy.updates.len() > w.good.updates.len() {
            assert!(kept.iter().any(|u| u.chain_hash() == spare.tip()), "the draft it left");
        }
        // and it is on the branch now
        let v = built_on::view(&node.node.handler, &id, None, None).unwrap();
        assert_eq!((v.low, v.high, v.off_at), (w.n + 2, w.n + 2, w.n + 3));
        built_on::forget(&node.node.data_dir, &id);
    }
}

/// A published removal that extends a branch our copy did not take is judged on the ledger as
/// it stood there, when we hold that branch cosigned and conforming link by link from an update
/// of ours (`branch_to`). A branch with a link that does not stand leads nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_on_a_branch_we_hold_beside_is_judged_there() {
    let w = world().await;
    let both = [&w.m[0], &w.m[1]];
    let a = on(&on(&w.good, &w.op, 3, &both), &w.op, 4, &both);
    let spare = on(&w.good, &w.op, 9, &[&w.m[1], &w.m[2]]);
    let (node, id) = member(&w, &spare).await;
    let removal = {
        let mut c = a.clone();
        c.push(&w.m[0], super::vault_keys_tests::removal(), H, &[]);
        tip(&c)
    };
    let why = built_on::branch_to(&node.node.handler, &id, &removal).unwrap_err();
    assert!(why.contains("no branch"), "{why}");
    built_on::keep_beside(&node.node.data_dir, &id, a.updates[w.n as usize..].to_vec());
    let (history, st) = built_on::branch_to(&node.node.handler, &id, &removal).unwrap();
    assert_eq!(st.chain_tip_hash, a.tip());
    assert_eq!(history.last().unwrap().chain_hash(), a.tip());
    // the replica's own judge reads it there, and refuses this removal for what it is (it
    // removes nothing and no threshold signed it), not for where it stands
    let why = super::one_vault::judge_vault_record(&node.node.handler, &id, &removal).unwrap_err();
    assert!(!why.contains("our replica holds"), "{why}");
    // a branch whose second link nobody cosigned
    let bare = on(&on(&w.good, &w.op, 3, &both), &w.op, 6, &[]);
    let on_bare = {
        let mut c = bare.clone();
        c.push(&w.m[0], super::vault_keys_tests::removal(), H, &[]);
        tip(&c)
    };
    built_on::keep_beside(&node.node.data_dir, &id, [tip(&bare)]);
    let why = built_on::branch_to(&node.node.handler, &id, &on_bare).unwrap_err();
    assert!(why.contains("does not stand"), "{why}");
    built_on::forget(&node.node.data_dir, &id);
}

/// h. The floor, and a stray update. An equivocation at or below the record that made the
/// vault steps nothing back; evidence that arrives after a removal is recorded moves nothing
/// below it. And a faulty update the copy never took (signed today onto an old update,
/// provable with no cosignature) undoes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_steps_back_below_the_vaults_record_or_for_an_update_no_copy_took() {
    let w = world().await;
    let both = [&w.m[0], &w.m[1]];
    let done = on(&on(&w.good, &w.op, 3, &both), &w.op, 4, &both);
    let begin = built_on::record_floor(&done.updates, None);
    assert!(matches!(
        done.ops()[begin as usize],
        LedgerOperation::QuorumBegin { .. }
    ));
    let (node, id) = member(&w, &done).await;
    // two updates at the sequence of the vault's record, or below it
    for at in [begin, begin - 1] {
        built_on::note_signed_twice_at(&node.node.data_dir, &id, at);
        let v = built_on::view(&node.node.handler, &id, None, None).unwrap();
        assert_eq!((v.floor, v.low, v.high), (begin, w.n + 1, w.n + 1), "at {at}");
        assert!(v.standing.is_none());
        assert!(v.anchor(begin - 1, &[0; 32]).is_err());
    }
    // a removal makes the vault anew: the floor is its sequence
    let mut removed = done.clone();
    removed.push(&w.m[0], super::vault_keys_tests::removal(), H, &[]);
    assert_eq!(built_on::record_floor(&removed.updates, None), w.n + 2);
    // and taking one drops what was held beside the ledger
    built_on::keep_beside(&node.node.data_dir, &id, [tip(&on(&w.good, &w.op, 9, &[]))]);
    assert_eq!(built_on::beside(&node.node.data_dir, &id).len(), 1);
    // (the ledger's actor clears by the node's directory, which the handler's is the wallet of)
    assert_eq!(node.node.handler.node_dir(), node.node.data_dir.as_path());
    super::one_vault::clear_removal_grounds(node.node.handler.node_dir(), &id);
    assert!(built_on::beside(&node.node.data_dir, &id).is_empty());
    assert!(built_on::signed_twice(&node.node.data_dir, &id).is_empty());

    // the stray: an update signed onto an old update, at a sequence the copy holds another at
    use deposits_core::TlvEncode;
    let stray = tip(&on(&w.good, &w.op, 9, &[]));
    let hex_of = |u: &SignedLedgerUpdate| hex::encode(u.tlv_encode());
    assert!(!built_on::took_fault(&node.node.handler, &id, &hex_of(&stray)));
    assert!(built_on::took_fault(&node.node.handler, &id, &hex_of(&done.updates[w.n as usize])));
    let v = built_on::view(&node.node.handler, &id, None, None).unwrap();
    assert_eq!((v.low, v.high), (w.n + 1, w.n + 1), "the tip");
    // one the copy did take ends the ledger before it
    let v = built_on::view(&node.node.handler, &id, Some(w.n), None).unwrap();
    assert_eq!((v.low, v.high), (w.n - 1, w.n - 1));
}

/// What a removal's recorder asks a key to cosign: `removal` extending `on`, recorded by `by`.
fn asked(on: &Chain, by: &Keypair, removal: LedgerOperation) -> crate::nostr::LedgerRequest {
    let mut c = on.clone();
    c.push(by, removal, H, &[]);
    let u = tip(&c);
    let mut request = super::acquisition_tests::request(
        "cosign_update",
        &hex::encode(on.id),
        serde_json::json!({
            "sequence_number": u.sequence_number,
            "cosign_data_hex": hex::encode(u.cosign_data()),
            "content_hash_hex": hex::encode(u.content_hash),
            "message_type": u.message_type,
            "recorder": by.public_key().to_string(),
        }),
    );
    request.sender = hex::encode(by.x_only_public_key().0.serialize());
    request.event_id = "cd".repeat(32);
    request.timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    request
}

/// A removal for fraud that carries `proofs`. Its amounts and its move are nobody's: what is
/// asked here is which update it may extend, which is judged first.
fn removal_for(proofs: &[FraudProof]) -> LedgerOperation {
    let mut o = super::vault_keys_tests::removal();
    if let LedgerOperation::QuorumRemoval {
        removal_proofs,
        vacate_reason,
        ..
    } = &mut o
    {
        *removal_proofs = Some(serde_json::to_string(proofs).unwrap());
        *vacate_reason = Some(1);
    }
    o
}

/// The whole of it on a node, asked as a recorder asks: the relays hold the operator's
/// updates, the node's copy took the draft the operator did not go on from, and a recorder
/// asks it to cosign a removal that carries the proof. The removal that extends the update
/// before the fault is refused with the reason; the one that extends the tip of the branch
/// that was built on is heard, and the copy has taken that branch, read from the relays by the
/// operator's name. With what was built on the other version on the relays too, it is the
/// other way round, and the node holds the proof that convicts the member on both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_signs_only_the_removal_that_extends_what_stands() {
    let net = TestNet::new(H).await;
    let mut operator = net.node(1).await;
    let me = net.node(31).await;
    let (op, m) = (operator.kp, [me.kp, kp(12), kp(13)]);
    let good = ledger(&net, &op, &m);
    let n = good.updates.len() as u64;
    let id = hex::encode(good.id);
    let others = [&m[1], &m[2]];
    let a = on(&on(&on(&good, &op, 3, &others), &op, 4, &others), &op, 5, &others);
    // the draft our key cosigned with another member, which the operator signed too
    let spare = on(&good, &op, 9, &[&m[0], &m[1]]);
    me.hold(&spare);
    operator.hold(&a);
    operator.start_unread().await;
    for u in &a.updates {
        operator.node.nostr.broadcast_ledger_update_at(u, None).await.unwrap();
    }
    let proof = built_on::pair_proof(&id, &op.public_key(), &a.updates[n as usize], &tip(&spare));
    let ask = |on: &Chain, proofs: &[FraudProof]| {
        let request = asked(on, &m[1], removal_for(proofs));
        let node = me.node.clone();
        async move {
            let (ok, _, why) = node.process_cosign_request(&request).await;
            assert!(!ok, "a removal nobody could fold was cosigned");
            why.unwrap_or_default()
        }
    };
    // by the rule before, this is the removal every key signed: the transfer is gone with it
    let why = ask(&good, std::slice::from_ref(&proof)).await;
    assert!(
        why.contains("the last conforming update by what we hold is seq")
            && why.contains("the version that was built on stands"),
        "{why}"
    );
    assert_eq!(me.ledger(&id).state.chain_tip_hash, spare.tip(), "refused: our copy stays");
    // nor one that extends the draft we hold
    let why = ask(&spare, std::slice::from_ref(&proof)).await;
    assert!(why.contains("the last conforming update by what we hold"), "{why}");
    // the one that extends the tip of the standing branch is heard: our copy is on it
    let why = ask(&a, std::slice::from_ref(&proof)).await;
    assert!(!why.contains("last conforming") && !why.contains("does not verify"), "{why}");
    let l = me.ledger(&id);
    assert_eq!((l.state.sequence, l.state.chain_tip_hash), (n + 2, a.tip()));
    let kept = built_on::beside(&me.node.data_dir, &id);
    assert!(kept.iter().any(|u| u.chain_hash() == spare.tip()));

    // c: the operator and a member build on the draft as well, where the relays show it
    let b = on(&spare, &op, 8, &[&m[0], &m[1]]);
    for u in [tip(&spare), tip(&b)] {
        operator.node.nostr.broadcast_ledger_update_at(&u, None).await.unwrap();
    }
    let why = ask(&a, std::slice::from_ref(&proof)).await;
    assert!(why.contains("were both built on"), "{why}");
    let upper = built_on::pair_proof(&id, &op.public_key(), &a.updates[n as usize + 1], &tip(&b));
    let grounds = super::one_vault::removal_grounds(&me.node.data_dir, &id).expect("grounds");
    assert!(grounds.proofs.contains(&upper.same_fault()), "the proof of the two at n + 1");
    assert!(upper.accused_keys().contains(&m[1].x_only_public_key().0));
    assert!(!upper.accused_keys().contains(&m[2].x_only_public_key().0));
    // the removal that extends the update before the fault, carrying both proofs: read lowest
    // sequence first, in whatever order they came
    let why = ask(&good, &[upper.clone(), proof.clone()]).await;
    assert!(!why.contains("last conforming") && !why.contains("does not verify"), "{why}");
    // a broadcast of the upper proof verifies on what is beside the copy
    let b = FraudBroadcast { proof: upper, embedding: None, causal_chain: Vec::new() };
    me.node.verify_fraud_grounds(&b, n - 1).await.expect("read after the one below");
    super::one_vault::clear_removal_grounds(&me.node.data_dir, &id);
}

/// What an operator asks a member to cosign: the tip of `c`, a draft.
fn draft(c: &Chain, op: &Keypair) -> crate::nostr::LedgerRequest {
    let u = tip(c);
    let mut request = super::acquisition_tests::request(
        "cosign_update",
        &hex::encode(c.id),
        serde_json::json!({
            "sequence_number": u.sequence_number,
            "cosign_data_hex": hex::encode(u.cosign_data()),
            "content_hash_hex": hex::encode(u.content_hash),
            "message_type": u.message_type,
        }),
    );
    request.sender = op.x_only_public_key().0.to_string();
    request
}

/// `me` is a member of the quorum of the world's ledger, as a member is: its own ledger
/// records that it joined, and it holds the operator's.
fn seated(net: TestNet, me: &TestNode) -> World {
    use super::verified_inbound_tests as v;
    let good = v::ledger(&net, &[me.kp, kp(11), kp(12)], 2);
    let mut own = Chain::open(&me.kp, "bcrt1qown", 0, 0);
    let joined = LedgerOperation::QuorumJoin {
        operator_id: good.opener,
        ledger_id: v::id(&good),
        membership_expires: 90_000,
    };
    own.push(&me.kp, joined, 20, &[]);
    me.hold(&own);
    me.hold(&good);
    let n = good.updates.len() as u64;
    World { net, op: kp(v::OP), m: [me.kp, kp(11), kp(12)], good, n }
}

/// DEP-06 §What a signature covers: "A member cosigns every draft that chains onto the tip of
/// its copy, and an operator may ask for more than one at a sequence (DEP-05 §Cosign Rounds)."
/// A node that holds its own key does: two drafts at one sequence on one update, and either
/// again. Once its copy holds an update at that sequence it signs that one there and no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_cosigns_every_draft_on_its_tip() {
    let net = TestNet::new(H).await;
    let me = net.node(31).await;
    let w = seated(net, &me);
    let (first, second) = (on(&w.good, &w.op, 3, &[]), on(&w.good, &w.op, 9, &[]));
    for c in [&first, &second, &first] {
        let (ok, _, why) = me.node.process_cosign_request(&draft(c, &w.op)).await;
        assert!(ok, "{why:?}");
    }
    // its copy takes the first: the other draft is a second update at a sequence it holds
    let taken = on(&w.good, &w.op, 3, &[&w.m[0], &w.m[1]]);
    me.hold(&taken);
    let (ok, _, why) = me.node.process_cosign_request(&draft(&second, &w.op)).await;
    assert!(!ok, "{why:?}");
    let (ok, _, why) = me.node.process_cosign_request(&draft(&first, &w.op)).await;
    assert!(ok, "the update it holds there, again: {why:?}");
}

/// The same member with its key in a `deposits-signer` process does the same: the signer's
/// record keeps the highest sequence cosigned for a ledger, signs there again whatever the
/// draft (an operator that stamps its update with a later block and asks again, DEP-05 §Cosign
/// Rounds), and refuses only a sequence below it. Which update a draft extends is the node's
/// check, as above: the signer is told the sequence and no parent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signer_process_cosigns_every_draft_at_its_last_sequence() {
    let net = TestNet::new(H).await;
    let me = net.node_with_signer(31).await;
    let w = seated(net, &me);
    let (first, second) = (on(&w.good, &w.op, 3, &[]), on(&w.good, &w.op, 9, &[]));
    for c in [&first, &second, &first] {
        let (ok, _, why) = me.node.process_cosign_request(&draft(c, &w.op)).await;
        assert!(ok, "{why:?}");
    }
    // its copy takes the first: the node refuses the other there, and signs the one it holds
    let taken = on(&w.good, &w.op, 3, &[&w.m[0], &w.m[1]]);
    me.hold(&taken);
    let (ok, _, why) = me.node.process_cosign_request(&draft(&second, &w.op)).await;
    assert!(!ok, "{why:?}");
    let (ok, _, why) = me.node.process_cosign_request(&draft(&first, &w.op)).await;
    assert!(ok, "the update it holds there, again: {why:?}");
    // the signer itself: nothing below the sequence it last cosigned
    use deposits_signer_api::SignContext;
    let id: [u8; 32] = hex::decode(super::verified_inbound_tests::id(&w.good)).unwrap().try_into().unwrap();
    let signer = me.node.handler.signer.clone();
    let below = signer.bip340_sign(&SignContext::cosign_update(id, w.n - 1, [0; 32]), &[7; 32]);
    assert!(below.is_err_and(|e| e.to_string().contains("seq regression")));
}
