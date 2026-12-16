//! One confirmation is not final: a reorganisation takes a transaction back out of its block.
//! What was decided on one confirmation is decided again while the block may still be replaced.

use super::acquire_rotation::TEST_CONFS;
use super::acquisition_tests::{kp, with_vault};
use super::test_net::{TestNet, TestNode};
use crate::chain_backend::ChainBackend as _;
use bitcoin::hashes::Hash as _;
use bitcoin::{OutPoint, ScriptBuf};
use std::sync::atomic::Ordering;

/// A spend of `from` that the test chain's mempool takes.
fn spend(from: OutPoint, sats: u64) -> bitcoin::Transaction {
    bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: from,
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            ..Default::default()
        }],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(sats),
            script_pubkey: ScriptBuf::new(),
        }],
    }
}

/// DEP-03 §Fee ladder: a held rotation's bytes are kept until a rung has the confirmations a
/// QuorumBegin's spend is asked for. One block deep, the block is replaced by one without it:
/// the rung goes out again. (It was dropped at one confirmation, and nothing was left to send.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_one_block_deep_is_kept_and_sent_again_after_a_reorganisation() {
    let net = TestNet::new(2000).await;
    let n = net.node(40).await;
    // Signet's and testnet's depth: regtest's single confirmation leaves nothing to reorganise.
    TEST_CONFS
        .lock()
        .unwrap()
        .insert(n.node.data_dir.clone(), 3);
    let tx = spend(net.chain.fund(n.script(), 100_000), 90_000);
    let rung0 = tx.compute_txid();
    n.node.handler.inflight_rotations.lock().unwrap().insert(
        rung0,
        crate::handler::InflightRotation {
            rungs: vec![Some(tx.clone())],
            qb_height: net.chain.tip(),
        },
    );
    let pass = || {
        n.node.wallet.fetch_block_info().unwrap();
        n.node.rebroadcast_held_rotations();
    };
    let held = || {
        n.node
            .handler
            .inflight_rotations
            .lock()
            .unwrap()
            .contains_key(&rung0)
    };
    let known = || net.chain.get_tx(&rung0).unwrap().is_some();
    let block = || net.chain.get_tx_block_height(&rung0).unwrap();

    pass();
    assert!(known() && block().is_none(), "the rung was not broadcast");

    // One confirmation.
    net.chain.mine(1);
    pass();
    assert!(block().is_some());
    assert!(held(), "one confirmation let go of the rotation's bytes");

    // Reorganised: another block at that height, without the rung, and no mempool has it.
    net.chain.forget(rung0);
    net.chain.reorg(net.chain.tip(), None);
    assert!(!known());
    pass();
    assert!(
        known(),
        "the rung was not sent again after the reorganisation"
    );
    assert!(held());

    // Three deep: nothing more to keep it for.
    net.chain.mine(3);
    assert!(block().is_some());
    pass();
    assert!(!held(), "a rotation with its confirmations is still held");
    TEST_CONFS.lock().unwrap().remove(&n.node.data_dir);
}

/// DEP-03 §"Rotation ordering": a replica that first saw a rotation one block deep looked no
/// further, for good. That block replaced by one without it, the replica takes the published
/// rung (Kind 9107) on its next pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_seen_one_block_deep_is_looked_up_after_a_reorganisation() {
    let net = TestNet::new(2000).await;
    let mut n = net.node(41).await;
    n.start().await;
    TEST_CONFS
        .lock()
        .unwrap()
        .insert(n.node.data_dir.clone(), 3);
    let op = kp(1);
    let quorum: Vec<_> = [kp(11), kp(12), kp(13)]
        .into_iter()
        .map(|k| (k, "cd".repeat(32)))
        .collect();
    // Its QuorumBegin names one rung, the transaction that funds the vault, in the tip's block.
    let c = with_vault(
        &net,
        &op,
        "bcrt1qopen",
        &quorum,
        9000,
        20_000_000_000,
        30_000_000_000,
    );
    let id = hex::encode(c.id);
    n.hold(&c);
    let (seq, rung0) = c
        .updates
        .iter()
        .zip(c.ops())
        .find_map(|(u, op)| match op {
            deposits_core::messages::LedgerOperation::QuorumBegin {
                new_outpoint_txid, ..
            } => Some((
                u.sequence_number,
                bitcoin::Txid::from_byte_array(new_outpoint_txid),
            )),
            _ => None,
        })
        .unwrap();
    let tx = net.chain.get_tx(&rung0).unwrap().unwrap();
    assert!(net.chain.get_tx_block_height(&rung0).unwrap().is_some());
    n.node
        .nostr
        .publish_rotation_tx(&id, seq, 0, &bitcoin::consensus::encode::serialize_hex(&tx))
        .await
        .unwrap();
    let held = || {
        n.node
            .handler
            .inflight_rotations
            .lock()
            .unwrap()
            .contains_key(&rung0)
    };

    // One block deep: nothing to take.
    n.node.wallet.fetch_block_info().unwrap();
    n.node.rebroadcast_inflight_rotations().await;
    assert!(!held());
    assert!(
        !n.node
            .handler
            .rotation_lookups
            .lock()
            .unwrap()
            .contains(&rung0),
        "one confirmation, and the rotation is never looked up again"
    );

    // Reorganised out.
    net.chain.forget(rung0);
    net.chain.reorg(net.chain.tip(), None);
    n.node.wallet.fetch_block_info().unwrap();
    n.node.rebroadcast_inflight_rotations().await;
    assert!(
        held(),
        "the published rung was not taken after the reorganisation"
    );
    TEST_CONFS.lock().unwrap().remove(&n.node.data_dir);
}

/// DEP-05 §"When a quorum_expired dispute ends" (strict-lottery-v8): the re-establishment's
/// spend in a block of the best chain as it is now. Each stand-down pass answers afresh, so a
/// reorganisation un-answers the dispute for the fork choice; an unanswering chain changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reestablishment_reorganised_out_no_longer_answers_the_dispute() {
    use super::dispute::{own_expiry_fork_kind, OwnForkKind};
    use super::expiry_watch::{note_reestablishment, rotation_spend_confirmed_now};
    let net = TestNet::new(2000).await;
    let tx = spend(net.chain.fund(ScriptBuf::new(), 100_000), 90_000);
    let txid = tx.compute_txid();
    // The fork's re-establishing QuorumBegin, and its one rung.
    let rungs = vec![vec![txid.to_byte_array()]];
    let mut confirmed = std::collections::HashSet::new();
    let fork = "fork";
    let pass = |set: &mut std::collections::HashSet<String>| {
        let now = rotation_spend_confirmed_now(&rungs, |t| net.chain.get_tx_block_height(&t));
        note_reestablishment(set, fork, true, now);
    };
    // Our un-armed expiry fork at 5, the base's QuorumBegin at 7, as the fork choice reads it.
    let kind = |set: &std::collections::HashSet<String>| {
        own_expiry_fork_kind(
            deposits_core::ruleset::CURRENT,
            5,
            false,
            Some(7),
            set.contains(fork),
        )
    };

    net.chain.broadcast_tx(&tx).unwrap();
    pass(&mut confirmed);
    assert_eq!(kind(&confirmed), OwnForkKind::ExpiryUnarmed, "unconfirmed");

    net.chain.mine(1);
    pass(&mut confirmed);
    assert_eq!(kind(&confirmed), OwnForkKind::ExpiryAnswered);

    // A chain that does not answer says nothing either way.
    let unknown = rotation_spend_confirmed_now(&rungs, |_| Err::<Option<u32>, ()>(()));
    assert_eq!(unknown, None);
    note_reestablishment(&mut confirmed, fork, true, unknown);
    assert_eq!(kind(&confirmed), OwnForkKind::ExpiryAnswered);

    // Reorganised: another block at that height, without the spend.
    let at = net.chain.tip();
    net.chain.forget(txid);
    net.chain.reorg(at, None);
    pass(&mut confirmed);
    assert_eq!(
        kind(&confirmed),
        OwnForkKind::ExpiryUnarmed,
        "a re-establishment no longer in a block still answers the dispute"
    );

    // And in the block that replaced it after all.
    net.chain.reorg(at, Some(tx));
    pass(&mut confirmed);
    assert_eq!(kind(&confirmed), OwnForkKind::ExpiryAnswered);
}

/// A ledger `n` holds whose latest QuorumBegin records a rotation of one rung, `rung0`.
fn recorded(net: &TestNet, n: &TestNode, rung0: bitcoin::Txid) -> String {
    recorded_of(net, n, [kp(11), kp(12), kp(13)], rung0)
}

/// The same, of the quorum `members`.
fn recorded_of(
    net: &TestNet,
    n: &TestNode,
    members: [bitcoin::secp256k1::Keypair; 3],
    rung0: bitcoin::Txid,
) -> String {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::{TlvDecode as _, TlvEncode as _};
    let quorum: Vec<_> = members
        .into_iter()
        .map(|k| (k, "cd".repeat(32)))
        .collect();
    let c = with_vault(
        net,
        &kp(1),
        "bcrt1qopen",
        &quorum,
        9000,
        20_000_000_000,
        30_000_000_000,
    );
    let id = hex::encode(c.id);
    n.hold(&c);
    let ledger = n.node.handler.ledgers.lock().unwrap()[&id].clone();
    let mut ledger = ledger.write().unwrap();
    let qb = ledger.history.last_mut().unwrap();
    let mut op = LedgerOperation::tlv_decode(&qb.message).unwrap();
    match &mut op {
        LedgerOperation::QuorumBegin { rotation_rungs, .. } => {
            *rotation_rungs = vec![rung0.to_byte_array()]
        }
        _ => panic!("the chain ends with its QuorumBegin"),
    }
    qb.message = op.tlv_encode();
    id
}

/// DEP-03 §Confiscation ladder: a confiscation's signed rungs are kept until one has the
/// confirmations a QuorumBegin's spend is asked for. One block deep, the block is replaced by one
/// without it: the rung goes out again. (The ladder was dropped at one confirmation, and nothing
/// pushed the confiscation after that.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confiscation_one_block_deep_is_kept_and_sent_again_after_a_reorganisation() {
    let net = TestNet::new(2000).await;
    let n = net.node(42).await;
    TEST_CONFS
        .lock()
        .unwrap()
        .insert(n.node.data_dir.clone(), 3);
    let tx = spend(net.chain.fund(n.script(), 100_000), 90_000);
    let rung0 = tx.compute_txid();
    n.node
        .confiscation_ladders
        .lock()
        .unwrap()
        .insert("ladder".to_string(), (vec![tx.clone()], net.chain.tip()));
    let held = || {
        n.node
            .confiscation_ladders
            .lock()
            .unwrap()
            .contains_key("ladder")
    };
    let known = || net.chain.get_tx(&rung0).unwrap().is_some();
    let block = || net.chain.get_tx_block_height(&rung0).unwrap();
    let sent = || net.chain.broadcasts.load(Ordering::Relaxed);

    n.node.bump_confiscations().await;
    assert!(known() && block().is_none(), "the rung was not broadcast");
    assert_eq!(sent(), 1);

    // One confirmation, then two: in a block, and nothing is sent while it is.
    for deep in 1..=2 {
        net.chain.mine(1);
        n.node.bump_confiscations().await;
        assert!(block().is_some());
        assert!(
            held(),
            "{deep} confirmation(s) let go of the confiscation's rungs"
        );
        assert_eq!(
            sent(),
            1,
            "a rung {deep} block(s) deep was broadcast again"
        );
    }

    // Reorganised: another block at that height, without the rung, and no mempool has it.
    net.chain.forget(rung0);
    net.chain.reorg(net.chain.tip(), None);
    assert!(!known());
    n.node.bump_confiscations().await;
    assert!(
        known(),
        "the rung was not sent again after the reorganisation"
    );
    assert!(held());

    // Three deep: nothing more to keep it for.
    net.chain.mine(3);
    assert!(block().is_some());
    let before = sent();
    n.node.bump_confiscations().await;
    assert_eq!(sent(), before, "a settled rung was broadcast again");
    assert!(
        !held(),
        "a confiscation with its confirmations is still held"
    );
    TEST_CONFS.lock().unwrap().remove(&n.node.data_dir);
}

/// DEP-03 §"Rotation ordering": a recorded rotation is executed while the chain knows a rung of
/// it, and for good only once a rung has its confirmations. (A rung once seen in a mempool made
/// it executed for good: evicted, replaced or reorganised out, it was never completed.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recorded_rotation_is_executed_for_good_only_with_its_confirmations() {
    use super::rung_recovery::RecordedRotation;
    let net = TestNet::new(2000).await;
    let n = net.node(44).await;
    TEST_CONFS
        .lock()
        .unwrap()
        .insert(n.node.data_dir.clone(), 3);
    let tx = spend(net.chain.fund(n.script(), 100_000), 90_000);
    let rung0 = tx.compute_txid();
    let id = recorded(&net, &n, rung0);
    let executed = || match n.node.recorded_rotation(&id) {
        RecordedRotation::Executed => true,
        RecordedRotation::Unexecuted(_) => false,
        RecordedRotation::NotRotating => panic!("the QuorumBegin records a rotation"),
    };
    let remembered = || {
        n.node
            .handler
            .executed_rotations
            .lock()
            .unwrap()
            .contains(&rung0)
    };
    assert!(!executed());

    // In a mempool: executed, as it was.
    net.chain.broadcast_tx(&tx).unwrap();
    assert!(executed());
    // And out of it again, never mined.
    net.chain.forget(rung0);
    assert!(
        !executed(),
        "a rung once in a mempool, and the rotation is executed for good"
    );

    // One block deep, then that block replaced by one without it.
    net.chain.broadcast_tx(&tx).unwrap();
    net.chain.mine(1);
    assert!(executed());
    net.chain.forget(rung0);
    net.chain.reorg(net.chain.tip(), None);
    assert!(
        !executed(),
        "a rung once in a block, and the rotation is executed for good"
    );

    // Three deep: executed, and not asked again.
    net.chain.confirm(tx);
    net.chain.mine(1);
    assert!(executed() && !remembered(), "two confirmations");
    net.chain.mine(1);
    assert!(executed() && remembered());
    TEST_CONFS.lock().unwrap().remove(&n.node.data_dir);
}

/// A rung whose new vault (its output 0) is spent before the rung has its confirmations still
/// settles with them: a confirmed spend of that vault at the threshold settles it too. (Read by
/// its unspent output it was unconfirmed for good: held, and sent again every pass.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rung_whose_vault_is_spent_since_settles_with_its_confirmations() {
    use super::rung_recovery::RecordedRotation;
    let net = TestNet::new(2000).await;
    let n = net.node(43).await;
    TEST_CONFS
        .lock()
        .unwrap()
        .insert(n.node.data_dir.clone(), 3);
    let rotation = spend(net.chain.fund(n.script(), 100_000), 90_000);
    let confiscation = spend(net.chain.fund(n.script(), 200_000), 190_000);
    let (rung0, c0) = (rotation.compute_txid(), confiscation.compute_txid());
    let id = recorded(&net, &n, rung0);
    n.node.handler.inflight_rotations.lock().unwrap().insert(
        rung0,
        crate::handler::InflightRotation {
            rungs: vec![Some(rotation.clone())],
            qb_height: net.chain.tip(),
        },
    );
    n.node.confiscation_ladders.lock().unwrap().insert(
        "ladder".to_string(),
        (vec![confiscation.clone()], net.chain.tip()),
    );
    let rotation_held = || {
        n.node
            .handler
            .inflight_rotations
            .lock()
            .unwrap()
            .contains_key(&rung0)
    };
    let ladder_held = || {
        n.node
            .confiscation_ladders
            .lock()
            .unwrap()
            .contains_key("ladder")
    };
    let remembered = || {
        matches!(n.node.recorded_rotation(&id), RecordedRotation::Executed)
            && n.node
                .handler
                .executed_rotations
                .lock()
                .unwrap()
                .contains(&rung0)
    };

    n.node.wallet.fetch_block_info().unwrap();
    n.node.rebroadcast_held_rotations();
    n.node.bump_confiscations().await;
    net.chain.mine(2);
    // Two deep, and each one's output 0 spent in the tip's block.
    for (t, sats) in [(rung0, 80_000), (c0, 180_000)] {
        assert_eq!(
            net.chain.get_tx_block_height(&t).unwrap(),
            Some(net.chain.tip() - 1)
        );
        net.chain.confirm(spend(OutPoint::new(t, 0), sats));
        assert_eq!(
            n.node.wallet.get_outpoint_value_and_confs(t, 0).unwrap(),
            None
        );
    }
    n.node.wallet.fetch_block_info().unwrap();
    n.node.rebroadcast_held_rotations();
    n.node.bump_confiscations().await;
    assert!(rotation_held() && ladder_held(), "let go two blocks deep");
    assert!(!remembered());

    // Three deep.
    net.chain.mine(1);
    n.node.wallet.fetch_block_info().unwrap();
    n.node.rebroadcast_held_rotations();
    n.node.bump_confiscations().await;
    assert!(
        !rotation_held(),
        "a rotation whose vault was spent since is held for good"
    );
    assert!(
        !ladder_held(),
        "a confiscation whose lottery output was spent since is held for good"
    );
    assert!(
        remembered(),
        "a rotation whose vault was spent since is asked of the chain for good"
    );
    TEST_CONFS.lock().unwrap().remove(&n.node.data_dir);
}

/// DEP-03 §Confiscation ladder: another disputant's confiscation of the same vault confirmed,
/// ours spends a spent output. Once that spend has the confirmations a QuorumBegin's spend is
/// asked for, our ladder is let go, and not before. (It was held, sent and refused every pass,
/// for good.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confiscation_whose_vault_another_confiscated_is_let_go_once_that_settles() {
    let net = TestNet::new(2000).await;
    let n = net.node(45).await;
    TEST_CONFS
        .lock()
        .unwrap()
        .insert(n.node.data_dir.clone(), 3);
    let vault = net.chain.fund(n.script(), 100_000);
    let (ours, theirs) = (spend(vault, 90_000), spend(vault, 80_000));
    let rung0 = ours.compute_txid();
    n.node
        .confiscation_ladders
        .lock()
        .unwrap()
        .insert("ladder".to_string(), (vec![ours.clone()], net.chain.tip()));
    let held = || {
        n.node
            .confiscation_ladders
            .lock()
            .unwrap()
            .contains_key("ladder")
    };
    n.node.bump_confiscations().await;
    assert!(net.chain.get_tx(&rung0).unwrap().is_some());

    // Theirs is mined instead, and ours leaves the mempool with it.
    net.chain.forget(rung0);
    net.chain.mine(1);
    let t = net.chain.confirm(theirs);
    for deep in 1..=2 {
        assert_eq!(
            net.chain.get_tx_block_height(&t).unwrap(),
            Some(net.chain.tip() + 1 - deep)
        );
        n.node.bump_confiscations().await;
        assert!(
            held(),
            "another's confiscation {deep} block(s) deep let go of ours"
        );
        net.chain.mine(1);
    }

    // Three deep.
    n.node.bump_confiscations().await;
    assert!(
        !held(),
        "a confiscation whose vault another's has spent for good is still held"
    );
    assert!(net.chain.get_tx(&rung0).unwrap().is_none());
    TEST_CONFS.lock().unwrap().remove(&n.node.data_dir);
}

/// While another's confiscation of the vault is in a block short of its confirmations, ours is
/// kept and not sent (it is refused while that block stands). That block replaced by one
/// without it, our rung goes out again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confiscation_is_sent_again_when_anothers_is_reorganised_out() {
    let net = TestNet::new(2000).await;
    let n = net.node(46).await;
    TEST_CONFS
        .lock()
        .unwrap()
        .insert(n.node.data_dir.clone(), 3);
    let vault = net.chain.fund(n.script(), 100_000);
    let (ours, theirs) = (spend(vault, 90_000), spend(vault, 80_000));
    let rung0 = ours.compute_txid();
    n.node
        .confiscation_ladders
        .lock()
        .unwrap()
        .insert("ladder".to_string(), (vec![ours.clone()], net.chain.tip()));
    let held = || {
        n.node
            .confiscation_ladders
            .lock()
            .unwrap()
            .contains_key("ladder")
    };
    let known = || net.chain.get_tx(&rung0).unwrap().is_some();
    let sent = || net.chain.broadcasts.load(Ordering::Relaxed);

    // Theirs, one block deep, before ours was ever sent.
    net.chain.mine(1);
    let t = net.chain.confirm(theirs);
    n.node.bump_confiscations().await;
    assert!(held(), "another's confiscation one block deep let go of ours");
    assert_eq!(sent(), 0, "ours was sent against a vault spent in a block");
    assert!(!known());

    // Reorganised: another block at that height, without theirs, and no mempool has it.
    net.chain.forget(t);
    net.chain.reorg(net.chain.tip(), None);
    n.node.bump_confiscations().await;
    assert!(held());
    assert!(
        known(),
        "our rung was not sent after another's was reorganised out"
    );
    TEST_CONFS.lock().unwrap().remove(&n.node.data_dir);
}

/// DEP-03 §"Rotation ordering": a replica looks a rotation up again while its rung is in a block
/// short of its confirmations, and no more once it has them, its new vault (output 0) spent
/// since or not. (Read by that unspent output, a rung whose vault was spent read as unconfirmed:
/// the published rung was taken and held, to be sent every pass.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_whose_vault_is_spent_since_is_looked_up_until_its_confirmations() {
    let net = TestNet::new(2000).await;
    let mut n = net.node(47).await;
    n.start().await;
    TEST_CONFS
        .lock()
        .unwrap()
        .insert(n.node.data_dir.clone(), 3);
    let quorum: Vec<_> = [kp(11), kp(12), kp(13)]
        .into_iter()
        .map(|k| (k, "cd".repeat(32)))
        .collect();
    // Its QuorumBegin names one rung, the transaction that funds the vault, in the tip's block.
    let c = with_vault(
        &net,
        &kp(1),
        "bcrt1qopen",
        &quorum,
        9000,
        20_000_000_000,
        30_000_000_000,
    );
    let id = hex::encode(c.id);
    n.hold(&c);
    let (seq, rung0) = c
        .updates
        .iter()
        .zip(c.ops())
        .find_map(|(u, op)| match op {
            deposits_core::messages::LedgerOperation::QuorumBegin {
                new_outpoint_txid, ..
            } => Some((
                u.sequence_number,
                bitcoin::Txid::from_byte_array(new_outpoint_txid),
            )),
            _ => None,
        })
        .unwrap();
    let tx = net.chain.get_tx(&rung0).unwrap().unwrap();
    n.node
        .nostr
        .publish_rotation_tx(&id, seq, 0, &bitcoin::consensus::encode::serialize_hex(&tx))
        .await
        .unwrap();
    // The new vault is spent in the block after the rung's.
    net.chain.mine(1);
    net.chain.confirm(spend(OutPoint::new(rung0, 0), 1_000));
    assert_eq!(
        n.node.wallet.get_outpoint_value_and_confs(rung0, 0).unwrap(),
        None
    );
    let held = || {
        n.node
            .handler
            .inflight_rotations
            .lock()
            .unwrap()
            .contains_key(&rung0)
    };
    let looked_up = || {
        n.node
            .handler
            .rotation_lookups
            .lock()
            .unwrap()
            .contains(&rung0)
    };

    // Two deep: in a block, nothing to take, and to be looked at again.
    assert_eq!(
        net.chain.get_tx_block_height(&rung0).unwrap(),
        Some(net.chain.tip() - 1)
    );
    n.node.wallet.fetch_block_info().unwrap();
    n.node.rebroadcast_inflight_rotations().await;
    assert!(
        !held(),
        "a rung two blocks deep, its vault spent since, was taken to be sent"
    );
    assert!(
        !looked_up(),
        "two confirmations, and the rotation is never looked up again"
    );

    // Three deep: settled, and looked up no more.
    net.chain.mine(1);
    n.node.wallet.fetch_block_info().unwrap();
    n.node.rebroadcast_inflight_rotations().await;
    assert!(
        !held(),
        "a settled rung whose vault was spent since was taken to be sent"
    );
    assert!(
        looked_up(),
        "a settled rung whose vault was spent since is looked up for ever"
    );
    TEST_CONFS.lock().unwrap().remove(&n.node.data_dir);
}

/// A signature that answers a `rotation_sign` after its round ended the backoff: the next pass
/// counts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_rung_signature_ends_the_wait_for_the_next_attempt() {
    use crate::node::rung_signatures::{RungSigAccumulator, RungSigKey};
    let net = TestNet::new(2000).await;
    let n = net.node(1).await;
    let id = "ab".repeat(32);
    let mut acc = RungSigAccumulator::new(RungSigKey {
        ledger_id: id.clone(),
        qb_seq: 7,
        rungs: vec![[1; 32]],
    });
    acc.note_request("req".into(), 1);
    n.node
        .handler
        .rung_signatures
        .lock()
        .unwrap()
        .insert(id.clone(), acc);
    n.node.note_rotation_attempt(&id, false);
    assert!(n.node.rotation_backing_off(&id));
    let answer = |request_id: &str, success| crate::nostr::LedgerResponse {
        request_id: request_id.into(),
        success,
        result: success.then(|| serde_json::json!({"signer": "x"})),
        error: None,
        ledger_id: String::new(),
        event_id: String::new(),
        timestamp: 0,
        responder_pubkey: None,
        delegation: None,
    };
    n.node.handle_ledger_response(answer("req", false)).await;
    assert!(n.node.rotation_backing_off(&id), "a refusal adds nothing");
    n.node.handle_ledger_response(answer("req", true)).await;
    assert!(!n.node.rotation_backing_off(&id));
}

/// DEP-05 §"After a late rotation", against the vector both implementations read.
#[test]
fn expiry_wait_vector() {
    use super::expiry_watch::{expiry_wait_until, seated_service_response_blocks};
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/expiry_wait.json")).unwrap();
    let n = |c: &serde_json::Value, k: &str| c[k].as_u64().map(|x| x as u32);
    for c in v["cases"].as_array().unwrap() {
        assert_eq!(
            expiry_wait_until(
                n(c, "confirmed_at"),
                n(c, "first_seen").unwrap_or(0),
                n(c, "service_response_blocks").unwrap()
            ),
            n(c, "from").unwrap(),
            "{}",
            c["name"]
        );
    }
    for c in v["terms"].as_array().unwrap() {
        let members: Vec<_> = c["declared"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .map(|(i, d)| {
                let mut m: deposits_core::types::QuorumMember =
                    serde_json::from_value(serde_json::json!({
                        "pubkey": kp(11 + i as u8).public_key().serialize().to_vec(),
                        "ledger_id": "cd".repeat(32),
                    }))
                    .unwrap();
                m.service_response_blocks = d.as_u64().map(|x| x as u32);
                m
            })
            .collect();
        assert_eq!(
            seated_service_response_blocks(&members),
            n(c, "service_response_blocks").unwrap(),
            "{}",
            c["name"]
        );
    }
}

/// An operator's lost rotation completes long past the expiry it records (signet B, H and J): a
/// member neither enters nor arms on that expiry, nor signs a confiscation on it, until
/// `service_response_blocks` after the block that confirmed it, whoever proposes; while none has
/// confirmed it, until as long after it first found so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_rotation_gives_the_operator_time_before_its_expiry_is_acted_on() {
    let net = TestNet::new(2000).await;
    let n = net.node(11).await;
    let tx = spend(net.chain.fund(ScriptBuf::new(), 100_000), 90_000);
    let txid = tx.compute_txid();
    let id = recorded_of(&net, &n, [n.kp, kp(12), kp(13)], txid);
    let entered = || n.node.handler.find_our_fork(&id);
    net.chain.skip(10_000 - net.chain.tip());
    net.chain.broadcast_tx(&tx).unwrap();

    n.node.auto_dispute_expired_quorums().await;
    assert_eq!(entered(), None, "a rotation in the mempool");
    net.chain.skip(71);
    assert!(n.node.expiry_wait(&id).await.is_some());
    net.chain.skip(1);
    assert_eq!(n.node.expiry_wait(&id).await, None, "the bound");

    net.chain.confirm(tx.clone());
    let at = net.chain.get_tx_block_height(&txid).unwrap().unwrap();
    n.node.auto_dispute_expired_quorums().await;
    assert_eq!(entered(), None, "just confirmed at {at}");
    net.chain.skip(at + 71 - net.chain.tip());
    let why = n.node.expiry_wait(&id).await.unwrap();
    assert!(why.contains(&format!("until {}", at + 72)), "{why}");
    net.chain.skip(1);
    assert_eq!(n.node.expiry_wait(&id).await, None);
    n.node.auto_dispute_expired_quorums().await;
    let fork = entered().expect("the wait over, the expiry is disputed");
    assert!(n.node.our_dispute_is_expiry(&id));

    // The rotation is reorganised into a later block: its wait is counted from there, for a member
    // that entered before it too.
    {
        let l = n.node.handler.ledgers.lock().unwrap()[&fork].clone();
        l.write().unwrap().state.dispute_state = deposits_core::types::DisputeState::Armed;
    }
    let ask = super::acquisition_tests::request(
        "confiscation_sign",
        &id,
        serde_json::json!({"sighash": "00".repeat(32)}),
    );
    let (_, _, before) = n.node.process_confiscation_sign_request(&ask).await;
    assert!(!before.unwrap().contains("not yet"));
    net.chain.forget(txid);
    net.chain.confirm(tx);
    let (signed, _, why) = n.node.process_confiscation_sign_request(&ask).await;
    let why = why.unwrap();
    assert!(!signed && why.contains("to answer until"), "{why}");
}

/// The vault an acquire is judged against, on a ledger whose latest `QuorumBegin` lies below the
/// window of history kept in memory (signet H: 133 000 updates below the tip, 50 000 kept).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_vault_of_a_quorum_begun_below_the_window_is_found() {
    use super::acquire_binding::{replica_vault_at, vault_at};
    let net = TestNet::new(2000).await;
    let n = net.node(43).await;
    let id = recorded(&net, &n, bitcoin::Txid::from_byte_array([7; 32]));
    let arc = n.node.handler.ledgers.lock().unwrap()[&id].clone();
    let (q, in_window) = {
        let mut l = arc.write().unwrap();
        // as the log has it: `recorded` changed only the copy in memory
        let on_disk = n.node.handler.read_persisted_history_prefix(&id, 100);
        l.history = on_disk.unwrap();
        let q = l.state.quorum_begin_sequence.unwrap();
        (q, vault_at(&l.history, u64::MAX))
    };
    assert!(in_window.is_some());
    {
        let mut l = arc.write().unwrap();
        let mut later = l.history.pop().unwrap();
        later.sequence_number = q + 1;
        later.message = vec![0, 1, 43];
        l.history = vec![later];
    }
    n.node.remember_deep_vault(&id);
    let l = arc.read().unwrap();
    assert_eq!(vault_at(&l.history, u64::MAX), None);
    assert_eq!(replica_vault_at(&id, &l, u64::MAX), in_window);
    assert_eq!(replica_vault_at(&id, &l, q), in_window);
    assert_eq!(replica_vault_at(&id, &l, q - 1), None, "not a later quorum's");
}

/// Where a member's walk back over the relay ends once custody has moved: at the winner's branch,
/// held whole, and not at the deposed operator's next update, which never comes (signet: walks of
/// 300 000 updates cut off at two minutes, every time, and no winner could seat its former quorum).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_walk_ends_at_the_winners_branch() {
    use super::main_loop::{reimport_reached_tip, whole_branches};
    use deposits_core::messages::LedgerOperation;
    use deposits_core::TlvEncode as _;
    let net = TestNet::new(2000).await;
    let n = net.node(44).await;
    let id = recorded(&net, &n, bitcoin::Txid::from_byte_array([7; 32]));
    let ours = n.node.handler.ledgers.lock().unwrap()[&id]
        .read()
        .unwrap()
        .history
        .clone();
    let operator = ours[0].operator_id;
    let (winner, fork_point) = (kp(11).public_key(), &ours[ours.len() - 2]);
    // three of the winner's own above the fork point; the third takes custody
    let mut branch = Vec::new();
    let mut prev = fork_point.clone();
    for i in 0..3 {
        let mut u = prev.clone();
        u.operator_id = winner;
        u.sequence_number = prev.sequence_number + 1;
        u.previous_hash = prev.chain_hash();
        u.message = vec![0, 1, 54 + i];
        if i == 2 {
            u.message = LedgerOperation::DisputeAcquire {
                claim_txid: [9; 32],
                new_custodian: winner,
                new_reserves_address: "bcrt1qwinner".into(),
                confiscation_txid: Some([8; 32]),
            }
            .tlv_encode();
        }
        u.content_hash = u.compute_hash();
        branch.push(u.clone());
        prev = u;
    }
    let holds = |seq: u64, hash: &[u8; 32]| {
        ours.iter()
            .any(|u| u.sequence_number == seq && u.chain_hash() == *hash)
    };
    let next = ours.last().unwrap().sequence_number + 1;
    assert!(!reimport_reached_tip(&branch, next, &operator), "it never comes");
    let at = |us: &[deposits_core::SignedLedgerUpdate]| -> Vec<u64> {
        let found = whole_branches(us, &operator, holds);
        found.into_iter().map(|(_, seq)| seq).collect()
    };
    assert_eq!(at(&branch), [fork_point.sequence_number]);
    // newest first: not before the branch is whole
    assert!(at(&branch[1..]).is_empty());
    assert!(at(&branch[..2]).is_empty());
    // nor for one that stands on what we do not hold, on another's update, or for our operator's own
    assert!(whole_branches(&branch, &operator, |_, _| false).is_empty());
    assert!(whole_branches(&branch, &winner, holds).is_empty());
    let mut stitched = branch.clone();
    stitched[0].operator_id = kp(12).public_key();
    assert!(at(&stitched).is_empty());
}
