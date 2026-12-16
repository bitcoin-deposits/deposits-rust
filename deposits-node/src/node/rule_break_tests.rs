//! A replica and an update that its operator signed, its quorum cosigned, and that breaks a rule.

use super::ledger_actor::LedgerEvent;
use super::test_net::TestNet;
use super::verified_inbound_tests::{disputed, id, kp, member, request, until, OP};
use deposits_core::messages::LedgerOperation;
use deposits_core::types::{compute_deposit_id, FeeStructure, TransferFeeSchedule};

/// A DepositOpen that states no balance after it (`MissingBalanceCommitment`, balance-commit-v4).
fn bare_open(descriptor: &str) -> LedgerOperation {
    LedgerOperation::DepositOpen {
        deposit_id: compute_deposit_id(descriptor),
        descriptor: descriptor.to_string(),
        fees: Some(FeeStructure::default()),
        transfer_fees: Some(TransferFeeSchedule {
            fixed_msats: 0,
            rate_bps: 0,
        }),
        payment_hash: None,
        invoice: None,
        cosigner_guarantee_signature: None,
        receive_requires_sig: false,
        fee_change_after_blocks: None,
        fee_change_notice_blocks: None,
        fee_change_limit_bps: None,
        commitment: None,
    }
}

/// What this replica does today, pinned so that a change is a decision: it APPLIES the update
/// (its state then holds a deposit no rule-abiding chain has), notes where the chain went wrong
/// (a dispute forks before it), and goes on applying what the operator builds on it.
/// cl-deposits refuses the same update and stops there (inspect/node-test.lisp, "a cosigned update
/// that breaks a rule"), so the two hold different states for one ledger. DEP-05 §Co-signing
/// ("a non-conforming update that the member rejected ... the member will refuse") and DEP-06
/// §Verify before publishing ("the replica state that refused the update") read as cl does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_applies_a_cosigned_update_that_breaks_a_rule() {
    let net = TestNet::new(100).await;
    let (m, mut c) = member(&net, 3, 0).await;
    let lid = id(&c);
    let before = m.ledger(&lid).state.sequence;
    let descriptor = |seed: u8| format!("pk({})", hex::encode(kp(seed).public_key().serialize()));
    let deliver = |u: &deposits_core::SignedLedgerUpdate| {
        let actors = m.node.ledger_actors.lock().unwrap();
        assert!(actors[&lid].try_send(LedgerEvent::Inbound(Box::new(u.clone()))));
    };

    c.push(&kp(OP), bare_open(&descriptor(40)), 31, &[&kp(11), &kp(12)]);
    deliver(c.updates.last().unwrap());
    assert!(until(10, || m.ledger(&lid).state.sequence == before + 1).await);
    let l = m.ledger(&lid);
    assert!(l
        .state
        .deposits
        .contains_key(&compute_deposit_id(&descriptor(40))));
    assert_eq!(m.node.handler.first_non_conforming(&lid), Some(before + 1));
    assert_eq!(
        deposits_core::chain::first_rule_break(&l.history)
            .unwrap()
            .map(|b| b.0),
        Some(before + 1)
    );
    assert!(!disputed(&m, &c));

    // What is built on it is applied too.
    let mut good = bare_open(&descriptor(41));
    if let LedgerOperation::DepositOpen { commitment, .. } = &mut good {
        *commitment = Some(deposits_core::messages::BalanceCommitment {
            balance_after: 0,
            locked_after: 0,
        });
    }
    c.push(&kp(OP), good, 31, &[&kp(11), &kp(12)]);
    deliver(c.updates.last().unwrap());
    assert!(until(10, || m.ledger(&lid).state.sequence == before + 2).await);
}

/// DEP-05 §Co-signing: "if the operator has published a non-conforming update that the member
/// rejected, subsequent updates ... the member will refuse". This replica applied it, so its tip
/// is the bad update and continuity alone would let the next one through: it refuses on the
/// flag. (Before: `ok=true`, a member's signature on a chain built on a rule break.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_cosigns_nothing_built_on_a_rule_break() {
    let net = TestNet::new(100).await;
    let (m, mut c) = member(&net, 3, 0).await;
    let lid = id(&c);
    m.node.start().await.unwrap();
    let before = m.ledger(&lid).state.sequence;
    let descriptor = |seed: u8| format!("pk({})", hex::encode(kp(seed).public_key().serialize()));
    let committed = |seed: u8| {
        let mut op = bare_open(&descriptor(seed));
        if let LedgerOperation::DepositOpen { commitment, .. } = &mut op {
            *commitment = Some(deposits_core::messages::BalanceCommitment {
                balance_after: 0,
                locked_after: 0,
            });
        }
        op
    };
    let ask = |c: &super::test_net::Chain| {
        let u = c.updates.last().unwrap();
        let mut req = request(
            "cosign_update",
            c,
            serde_json::json!({
                "sequence_number": u.sequence_number,
                "cosign_data_hex": hex::encode(u.cosign_data()),
                "content_hash_hex": hex::encode(u.content_hash),
                "message_type": u.message_type,
            }),
        );
        req.sender = kp(OP).x_only_public_key().0.to_string();
        req
    };

    // On a chain that breaks no rule it signs.
    let mut clean = c.clone();
    clean.push(&kp(OP), committed(42), 100, &[]);
    let (ok, _, why) = m.node.process_cosign_request(&ask(&clean)).await;
    assert!(ok, "{why:?}");

    c.push(
        &kp(OP),
        bare_open(&descriptor(40)),
        100,
        &[&kp(11), &kp(12)],
    );
    {
        let actors = m.node.ledger_actors.lock().unwrap();
        let bad = c.updates.last().unwrap().clone();
        assert!(actors[&lid].try_send(LedgerEvent::Inbound(Box::new(bad))));
    }
    assert!(until(10, || m.ledger(&lid).state.sequence == before + 1).await);
    c.push(&kp(OP), committed(41), 100, &[]);
    let (ok, _, why) = m.node.process_cosign_request(&ask(&c)).await;
    assert!(
        !ok && why.as_deref().is_some_and(|w| w.contains("breaks a rule")),
        "{why:?}"
    );
}

/// The whole node, restarted: its log holds the rule break and what its tip says is "the next
/// update chains". The flag is read back from disk (`ledgers/<id>.rulebreak`) and the member
/// still refuses to cosign on that chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_member_still_cosigns_nothing_built_on_a_rule_break() {
    let net = TestNet::new(100).await;
    let (m, mut c) = member(&net, 3, 0).await;
    let lid = id(&c);
    m.node.start().await.unwrap();
    let before = m.ledger(&lid).state.sequence;
    let descriptor = |seed: u8| format!("pk({})", hex::encode(kp(seed).public_key().serialize()));
    c.push(
        &kp(OP),
        bare_open(&descriptor(40)),
        100,
        &[&kp(11), &kp(12)],
    );
    {
        let actors = m.node.ledger_actors.lock().unwrap();
        let bad = c.updates.last().unwrap().clone();
        assert!(actors[&lid].try_send(LedgerEvent::Inbound(Box::new(bad))));
    }
    assert!(until(10, || m.ledger(&lid).state.sequence == before + 1).await);
    // on disk before the node goes away
    assert!(
        until(10, || m
            .node
            .handler
            .read_persisted_history_prefix(&lid, 100)
            .is_some_and(|h| h.len() == c.updates.len()))
        .await
    );
    drop(m);

    let m = net.node(10).await;
    m.node.start().await.unwrap();
    // it came back holding the rule break, with nothing in memory but what it read
    assert_eq!(m.ledger(&lid).state.sequence, before + 1);
    assert_eq!(
        m.node.handler.flagged_non_conforming(&lid),
        Some(before + 1)
    );

    let mut next = bare_open(&descriptor(41));
    if let LedgerOperation::DepositOpen { commitment, .. } = &mut next {
        *commitment = Some(deposits_core::messages::BalanceCommitment {
            balance_after: 0,
            locked_after: 0,
        });
    }
    c.push(&kp(OP), next, 100, &[]);
    let u = c.updates.last().unwrap();
    let mut req = request(
        "cosign_update",
        &c,
        serde_json::json!({
            "sequence_number": u.sequence_number,
            "cosign_data_hex": hex::encode(u.cosign_data()),
            "content_hash_hex": hex::encode(u.content_hash),
            "message_type": u.message_type,
        }),
    );
    req.sender = kp(OP).x_only_public_key().0.to_string();
    let (ok, _, why) = m.node.process_cosign_request(&req).await;
    assert!(
        !ok && why.as_deref().is_some_and(|w| w.contains("breaks a rule")),
        "{why:?}"
    );
}

/// The same update arriving as updates do, off the relay, at an honest member with a coin to
/// pledge: it enters a dispute that forks BEFORE the update, arms it, and publishes the
/// NonConformingUpdate proof. (The proof was not published before: only the dispute went out,
/// and each reader was left to find the fault in the history.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_disputes_arms_and_proves_a_rule_break_off_the_relay() {
    use super::verified_inbound_tests::publisher;
    use deposits_core::tlv::TlvDecode;
    let net = TestNet::new(100).await;
    let (mut m, mut c) = member(&net, 3, 0).await;
    let lid = id(&c);
    net.chain.fund(m.script(), 1_000_000_000);
    m.start().await;
    let before = m.ledger(&lid).state.sequence;
    let descriptor = |seed: u8| format!("pk({})", hex::encode(kp(seed).public_key().serialize()));
    c.push(
        &kp(OP),
        bare_open(&descriptor(40)),
        100,
        &[&kp(11), &kp(12)],
    );
    let fault = c.updates.last().unwrap().clone();
    let p = publisher(&net).await;
    p.broadcast_ledger_update(&fault).await.unwrap();

    let fork_ops = || -> Option<Vec<LedgerOperation>> {
        let ledgers = m.node.handler.ledgers.lock().unwrap();
        // forked at the last valid sequence, not at the tip that holds the fault
        let prefix = format!("{lid}_{:06}_", before);
        let l = ledgers
            .iter()
            .find(|(k, _)| k.starts_with(&prefix))?
            .1
            .read()
            .unwrap();
        Some(
            l.history
                .iter()
                .filter(|u| u.sequence_number > before)
                .filter_map(|u| LedgerOperation::tlv_decode(&u.message).ok())
                .collect(),
        )
    };
    let has =
        |want: fn(&LedgerOperation) -> bool| fork_ops().is_some_and(|ops| ops.iter().any(want));
    assert!(
        until(60, || has(|o| matches!(
            o,
            LedgerOperation::DisputeEnter { .. }
        )))
        .await,
        "no dispute forked before the rule break"
    );
    assert!(
        until(60, || has(|o| matches!(
            o,
            LedgerOperation::DisputeArmed { .. }
        )))
        .await,
        "the dispute was not armed"
    );
    // nothing of the fault is on the fork
    assert!(!has(|o| matches!(o, LedgerOperation::DepositOpen { .. })));

    let mut proved = false;
    for _ in 0..30 {
        let events = p
            .client()
            .fetch_events(
                vec![nostr_sdk::Filter::new()
                    .kind(nostr_sdk::Kind::Custom(deposits_nostr::KIND_FRAUD_PROOF))],
                Some(std::time::Duration::from_secs(5)),
            )
            .await
            .unwrap();
        proved = events.iter().any(|e| {
            serde_json::from_str::<deposits_core::fraud::FraudBroadcast>(&e.content).is_ok_and(|b| {
                b.proof.ledger_id == lid
                    && matches!(
                        b.proof.evidence,
                        deposits_core::fraud::FraudEvidence::NonConformingUpdate { fault_sequence, .. }
                            if fault_sequence == fault.sequence_number
                    )
            })
        });
        if proved {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    assert!(proved, "no NonConformingUpdate proof on the relay");
}
