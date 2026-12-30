//! A deposit whose descriptor reads the ledger's state, on whole nodes. The evaluator had no ledger
//! to read and panicked: the first withdrawal from such a deposit ended every member that looked at
//! it (updates are handled in the node's main task), and again whenever it came back.

use super::acquisition_tests::with_vault;
use super::named_dispute_tests::state;
use super::test_net::{Chain, TestNet, TestNode};
use super::verified_inbound_tests::{arrived, id, kp, OP};
use super::*;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use deposits_core::messages::LedgerOperation;
use deposits_core::types::DescriptorWitness;
use std::sync::Arc;

/// `c` with a deposit of `descriptor` opened and credited, cosigned by `all`.
pub(super) fn opened(c: &mut Chain, by: &Keypair, all: &[&Keypair], descriptor: &str) -> [u8; 16] {
    let deposit_id = deposits_core::compute_deposit_id(descriptor);
    for step in [
        LedgerOperation::DepositOpen {
            deposit_id,
            descriptor: descriptor.into(),
            fees: None,
            transfer_fees: None,
            payment_hash: None,
            invoice: None,
            cosigner_guarantee_signature: None,
            receive_requires_sig: false,
            fee_change_after_blocks: None,
            fee_change_notice_blocks: None,
            fee_change_limit_bps: None,
            commitment: None,
        },
        LedgerOperation::OnchainCredit {
            txid: [77; 32],
            vout: 0,
            deposit_id,
            amount: 5_000_000,
            funding_address: "bcrt1qfund".into(),
            commitment: None,
        },
    ] {
        let step = state(c).fill_balance_commitments_at(step, 30);
        c.push(by, step, 30, all);
    }
    deposit_id
}

pub(super) fn exit(deposit_id: [u8; 16], stack: Vec<Vec<u8>>) -> LedgerOperation {
    LedgerOperation::ExitRequest {
        skipped: Vec::new(),
        deposit_id,
        amount: 1_000_000,
        exit_address: [&[0, 20][..], &[5; 20]].concat(),
        expires_at_height: None,
        nonce: 1,
        expiry: 5_000,
        witness: DescriptorWitness { stack },
    }
}

struct Anyone;
impl deposits_core::types::Authorizer for Anyone {
    fn authorize(&self, _: &str, _: &LedgerOperation) -> bool {
        true
    }
}

/// `what`, as the node's main task would run it: whether the task lived.
async fn lives(what: impl std::future::Future<Output = ()> + Send + 'static) -> bool {
    tokio::spawn(what).await.is_ok()
}

/// What `m` holds of the ledger, or `None` if its locks cannot be taken any more.
fn tip(m: &TestNode, id: &str) -> Option<u64> {
    let (h, id) = (m.node.handler.clone(), id.to_string());
    std::thread::spawn(move || {
        let l = h.ledgers.lock().unwrap()[&id].clone();
        let l = l.read().unwrap();
        l.history.last().unwrap().sequence_number
    })
    .join()
    .ok()
}

/// `m` holds `c`, and its own ledger, where it joined `c`'s quorum.
fn join(m: &TestNode, c: &Chain) {
    let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
    let joined = LedgerOperation::QuorumJoin {
        operator_id: c.opener,
        ledger_id: id(c),
        membership_expires: 90_000,
    };
    own.push(&m.kp, joined, 20, &[]);
    m.hold(&own);
    m.hold(c);
}

async fn a_withdrawal_takes_no_member_down(descriptor: &str) {
    let net = TestNet::new(100).await;
    let mut op = net.node(1).await;
    let mut ms = vec![net.node(10).await, net.node(11).await, net.node(12).await];
    let keys: Vec<Keypair> = ms.iter().map(|m| m.kp).collect();
    let quorum: Vec<_> = keys
        .iter()
        .map(|k| (*k, hex::encode(Chain::open(k, "bcrt1qown", 0, 0).id)))
        .collect();
    let mut c = with_vault(
        &net,
        &op.kp,
        "bcrt1qopen",
        &quorum,
        1000,
        20_000_000,
        30_000_000,
    );
    let mut all: Vec<&Keypair> = keys.iter().collect();
    all.sort_by_key(|k| k.public_key().serialize());
    let d = opened(&mut c, &op.kp, &all, descriptor);
    let lid = id(&c);
    for m in &mut ms {
        join(m, &c);
        m.start().await;
    }
    let held = c.updates.last().unwrap().sequence_number;
    // Only the descriptor can stand in its way: the evaluator is reached.
    let applied = state(&c).check_speculative_at(
        &state(&c).fill_balance_commitments_at(exit(d, vec![vec![7; 64]]), 100),
        &Anyone,
        100,
        100,
    );
    assert!(applied.is_empty(), "{applied:?}");
    let mut went = Vec::new();

    // The operator asks for cosignatures on it.
    op.hold(&c);
    op.start().await;
    let mut asked = c.clone();
    asked.push(&op.kp, exit(d, vec![vec![7; 64]]), 100, &[]);
    let u = asked.updates.last().unwrap().clone();
    let got = tokio::time::timeout(
        std::time::Duration::from_secs(40),
        op.node.request_cosign_typed(&lid, &u),
    )
    .await;
    if matches!(got, Ok(Ok(_))) {
        went.push("the members cosigned a withdrawal nobody signed".to_string());
    }
    for (i, m) in ms.iter().enumerate() {
        if tip(m, &lid) != Some(held) {
            went.push(format!(
                "asked to cosign: member {i} holds {:?}",
                tip(m, &lid)
            ));
        }
    }

    // It is published, with cosignatures (of members of another implementation, or colluding).
    c.push(&op.kp, exit(d, vec![vec![7; 64]]), 100, &all);
    let u = c.updates.last().unwrap().clone();
    for (i, m) in ms.iter().enumerate() {
        let (node, u) = (m.node.clone(), u.clone());
        if !lives(async move { node.handle_ledger_update(arrived(&u)).await }).await {
            went.push(format!("update published: member {i}'s main task died"));
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        if tip(m, &lid).is_none() {
            went.push(format!(
                "update published: member {i} cannot read its ledgers"
            ));
        }
    }

    // Started again, with the update on disk or coming in once more.
    drop((ms, op));
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    for seed in [10, 11, 12] {
        let config = net.config(seed);
        match tokio::spawn(async move { Node::new(config).await.map(Arc::new) }).await {
            Err(_) => went.push(format!("restart: member {seed} does not start")),
            Ok(n) => {
                let (n, u) = (n.unwrap(), u.clone());
                if !lives(async move { n.handle_ledger_update(arrived(&u)).await }).await {
                    went.push(format!("restart: member {seed}'s main task died"));
                }
            }
        }
    }
    assert!(went.is_empty(), "{descriptor}:\n{}", went.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawal_nobody_can_judge_takes_no_member_down() {
    let k = kp(50).public_key();
    for d in [
        format!("and(older(1),pk({k}))"),
        format!("or(pk({k}),older())"),
        format!("or(pk({k}),rolling_amount_below(5,10))"),
    ] {
        a_withdrawal_takes_no_member_down(&d).await;
    }
}

/// The same in a release condition, which is any depositor's to choose.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_completion_nobody_can_judge_takes_no_member_down() {
    let net = TestNet::new(100).await;
    let m = net.node(10).await;
    let (op, payer) = (kp(OP), kp(60));
    // DEP-23's smallest shape: the member and two keys nobody runs a node for
    let (k1, k2) = (kp(11), kp(12));
    let quorum = vec![
        (m.kp, hex::encode(Chain::open(&m.kp, "bcrt1qown", 0, 0).id)),
        (k1, "cd".repeat(32)),
        (k2, "cd".repeat(32)),
    ];
    let all = [&m.kp, &k1, &k2];
    let mut c = with_vault(
        &net,
        &op,
        "bcrt1qopen",
        &quorum,
        1000,
        20_000_000,
        30_000_000,
    );
    let from = opened(
        &mut c,
        &op,
        &all,
        &format!("pk({})", payer.public_key()),
    );
    let to = opened(
        &mut c,
        &op,
        &all,
        &format!("pk({})", kp(61).public_key()),
    );
    let transfer_nonce = [3; 32];
    let mut lock = LedgerOperation::TransferLock {
        transfer_nonce,
        source_deposit_id: from,
        destination_deposit_id: to,
        amount: 1_000,
        fee: 0,
        completion_script: "after(1)".into(),
        timeout_height: 200,
        transfer_id: [4; 32],
        nonce: 1,
        expiry: 5_000,
        witness: DescriptorWitness { stack: vec![] },
        commitment: None,
    };
    let digest = deposits_core::dep16::operations::operation_sighash(&lock).unwrap();
    let sig = Secp256k1::new().sign_ecdsa(&Message::from_digest(digest), &payer.secret_key());
    if let LedgerOperation::TransferLock { witness, .. } = &mut lock {
        witness.stack = vec![sig.serialize_compact().to_vec()];
    }
    let lock = state(&c).fill_balance_commitments_at(lock, 100);
    c.push(&op, lock, 100, &all);
    join(&m, &c);
    let complete = LedgerOperation::TransferComplete {
        fee: None,
        transfer_id: [4; 32],
        script_witness: DescriptorWitness { stack: vec![] },
        commitment: None,
        dest_commitment: None,
    };
    let complete = state(&c).fill_balance_commitments_at(complete, 100);
    c.push(&op, complete, 100, &all);
    let (node, u) = (m.node.clone(), c.updates.last().unwrap().clone());
    assert!(
        lives(async move { node.handle_ledger_update(arrived(&u)).await }).await,
        "the member's main task died"
    );
    let at = c.updates.last().unwrap().sequence_number;
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while tip(&m, &id(&c)) != Some(at) && std::time::Instant::now() < end {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(tip(&m, &id(&c)), Some(at));
}
