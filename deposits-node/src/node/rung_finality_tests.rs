//! One confirmation is not final: a reorganisation takes a transaction back out of its block.
//! What was decided on one confirmation is decided again while the block may still be replaced.

use super::carried::TEST_CONFS;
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


/// DEP-03 §"Rotation ordering" step 4: a higher rung waits on the one below it. A rotation
/// whose record is thirteen blocks old and whose rung 0 nobody has broadcast goes out as rung
/// 0, not as the rung its record's age names; rung 1 follows only once rung 0 has been in a
/// mempool for six blocks without confirming, and rung 2 six blocks after rung 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_higher_rung_waits_six_blocks_on_the_rung_below_it() {
    let net = TestNet::new(2000).await;
    let n = net.node(42).await;
    let coin = net.chain.fund(n.script(), 100_000);
    let rungs: Vec<bitcoin::Transaction> =
        [90_000, 80_000, 60_000].into_iter().map(|sats| spend(coin, sats)).collect();
    let ids: Vec<bitcoin::Txid> = rungs.iter().map(|t| t.compute_txid()).collect();
    net.chain.skip(13);
    n.node.handler.inflight_rotations.lock().unwrap().insert(
        ids[0],
        crate::handler::InflightRotation {
            rungs: rungs.iter().cloned().map(Some).collect(),
            qb_height: net.chain.tip() - 13,
        },
    );
    let pass = || {
        n.node.wallet.fetch_block_info().unwrap();
        n.node.rebroadcast_held_rotations();
    };
    let waiting = || net.chain.spender(coin).map(|t| t.compute_txid());
    let handed = || net.chain.handed.lock().unwrap().clone();

    pass();
    assert_eq!(handed().first(), Some(&ids[0]), "rung 0 goes first, whatever the record's age");
    assert_eq!(waiting(), Some(ids[0]));

    // five blocks without it: rung 0 still
    net.chain.skip(5);
    pass();
    assert_eq!(waiting(), Some(ids[0]), "rung 1 went before rung 0 had six blocks");
    assert!(!handed().contains(&ids[1]));

    // the sixth
    net.chain.skip(1);
    pass();
    assert_eq!(waiting(), Some(ids[1]), "rung 0 had its six blocks and rung 1 did not go");
    assert!(!handed().contains(&ids[2]));

    // rung 1's own six blocks, not the record's age, bring rung 2
    net.chain.skip(5);
    pass();
    assert_eq!(waiting(), Some(ids[1]));
    net.chain.skip(1);
    pass();
    assert_eq!(waiting(), Some(ids[2]));
    net.chain.mine(1);
    assert!(net.chain.get_tx_block_height(&ids[2]).unwrap().is_some());
}

/// The same clock where another node broadcast the rung: a rung our mempool shows is one that
/// was broadcast, and the next waits six blocks from when we first saw it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rung_seen_in_the_mempool_starts_the_clock_of_the_next() {
    let net = TestNet::new(2000).await;
    let n = net.node(43).await;
    let coin = net.chain.fund(n.script(), 100_000);
    let rungs: Vec<bitcoin::Transaction> =
        [90_000, 80_000].into_iter().map(|sats| spend(coin, sats)).collect();
    let ids: Vec<bitcoin::Txid> = rungs.iter().map(|t| t.compute_txid()).collect();
    n.node.handler.inflight_rotations.lock().unwrap().insert(
        ids[0],
        crate::handler::InflightRotation {
            rungs: rungs.iter().cloned().map(Some).collect(),
            qb_height: net.chain.tip(),
        },
    );
    let pass = || {
        n.node.wallet.fetch_block_info().unwrap();
        n.node.rebroadcast_held_rotations();
    };
    let waiting = || net.chain.spender(coin).map(|t| t.compute_txid());
    // another node's broadcast of rung 1, twenty blocks on
    net.chain.skip(20);
    net.chain.accept(rungs[1].clone());
    pass();
    assert_eq!(waiting(), Some(ids[1]));
    net.chain.skip(6);
    pass();
    assert_eq!(waiting(), Some(ids[1]), "the top rung is sent again, and nothing above it");
    assert!(!net.chain.handed.lock().unwrap().contains(&ids[0]), "no rung under the one a mempool holds");
}
