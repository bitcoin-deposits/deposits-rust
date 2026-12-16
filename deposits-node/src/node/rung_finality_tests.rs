//! One confirmation is not final: a reorganisation takes a transaction back out of its block.
//! What was decided on one confirmation is decided again while the block may still be replaced.

use super::acquire_rotation::TEST_CONFS;
use super::acquisition_tests::{kp, with_vault};
use super::test_net::TestNet;
use crate::chain_backend::ChainBackend as _;
use bitcoin::hashes::Hash as _;
use bitcoin::{OutPoint, ScriptBuf};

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
