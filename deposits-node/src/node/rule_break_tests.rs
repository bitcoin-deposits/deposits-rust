//! A replica and an update that its operator signed, its quorum cosigned, and that breaks a rule.

use super::ledger_actor::LedgerEvent;
use super::test_net::{Chain, TestNet, TestNode};
use super::verified_inbound_tests::{disputed, id, kp, member, request, until, OP};
use bitcoin::secp256k1::Keypair;
use deposits_core::messages::LedgerOperation;
use deposits_core::types::{compute_deposit_id, FeeStructure, TransferFeeSchedule};
use deposits_core::SignedLedgerUpdate;
use std::time::Duration;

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

fn descriptor(seed: u8) -> String {
    format!("pk({})", hex::encode(kp(seed).public_key().serialize()))
}

/// A DepositOpen that breaks no rule.
fn good_open(seed: u8) -> LedgerOperation {
    let mut op = bare_open(&descriptor(seed));
    if let LedgerOperation::DepositOpen { commitment, .. } = &mut op {
        *commitment = Some(deposits_core::messages::BalanceCommitment {
            balance_after: 0,
            locked_after: 0,
        });
    }
    op
}

/// The whole state, in an order of its own (some of its lists are sets).
fn state_of(m: &TestNode, lid: &str) -> serde_json::Value {
    fn in_order(v: serde_json::Value) -> serde_json::Value {
        use serde_json::Value;
        match v {
            Value::Array(a) => {
                let mut a: Vec<Value> = a.into_iter().map(in_order).collect();
                a.sort_by_cached_key(|v| v.to_string());
                Value::Array(a)
            }
            Value::Object(o) => o.into_iter().map(|(k, v)| (k, in_order(v))).collect(),
            v => v,
        }
    }
    in_order(serde_json::to_value(&m.ledger(lid).state).unwrap())
}

fn hand(m: &TestNode, lid: &str, u: &SignedLedgerUpdate) {
    let actors = m.node.ledger_actors.lock().unwrap();
    assert!(actors[lid].try_send(LedgerEvent::Inbound(Box::new(u.clone()))));
}

/// The operator asks `m` to cosign the last update of `c`.
async fn asked_to_cosign(m: &TestNode, c: &Chain) -> (bool, Option<String>) {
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
    let (ok, _, why) = m.node.process_cosign_request(&req).await;
    (ok, why)
}

/// DEP-02 §Co-signing, An update that breaks a rule. The replica does NOT apply it: its
/// sequence, tip, history and whole state are as they were, the update is kept as evidence, and
/// what the operator builds on it is not applied either. cl-deposits does the same
/// (inspect/node-test.lisp, "a cosigned update that breaks a rule"). Until 2026-12 this replica
/// applied the update and followed the chain past it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_refuses_a_cosigned_update_that_breaks_a_rule() {
    let net = TestNet::new(100).await;
    let (m, mut c) = member(&net, 3, 0).await;
    let lid = id(&c);
    let before = m.ledger(&lid);
    let state = state_of(&m, &lid);

    c.push(&kp(OP), bare_open(&descriptor(40)), 31, &[&kp(11), &kp(12)]);
    let fault = c.updates.last().unwrap().clone();
    hand(&m, &lid, &fault);
    assert!(
        until(10, || !m
            .node
            .handler
            .refused_at(&lid, fault.sequence_number)
            .is_empty())
        .await
    );
    // and what is built on it
    c.push(&kp(OP), good_open(41), 31, &[&kp(11), &kp(12)]);
    hand(&m, &lid, c.updates.last().unwrap());
    hand(&m, &lid, &fault);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let l = m.ledger(&lid);
    assert_eq!(l.state.sequence, before.state.sequence);
    assert_eq!(l.state.chain_tip_hash, before.state.chain_tip_hash);
    assert_eq!(l.history.len(), before.history.len());
    assert!(!l
        .state
        .deposits
        .contains_key(&compute_deposit_id(&descriptor(40))));
    assert_eq!(state_of(&m, &lid), state, "a refusal leaves no trace");
    assert_eq!(
        m.node.handler.refused_at(&lid, fault.sequence_number),
        vec![fault.clone()]
    );
    assert_eq!(
        m.node.handler.stopped_before(&lid),
        Some(fault.sequence_number)
    );
    // nothing says the log holds a fault: it does not
    assert_eq!(m.node.handler.flagged_non_conforming(&lid), None);
    assert_eq!(
        deposits_core::chain::first_rule_break(&l.history).unwrap(),
        None
    );
    assert!(!disputed(&m, &c));
}

/// DEP-05 §Co-signing: "if the operator has published a non-conforming update that the member
/// rejected, subsequent updates ... the member will refuse". It says why, at once, with no
/// catch-up from the relay; and a restart changes nothing (the evidence is on disk).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_cosigns_nothing_built_on_a_rule_break() {
    let net = TestNet::new(100).await;
    let (m, mut c) = member(&net, 3, 0).await;
    let lid = id(&c);
    m.node.start().await.unwrap();
    let before = m.ledger(&lid).state.sequence;

    // On a chain that breaks no rule it signs.
    let mut clean = c.clone();
    clean.push(&kp(OP), good_open(42), 100, &[]);
    let (ok, why) = asked_to_cosign(&m, &clean).await;
    assert!(ok, "{why:?}");

    c.push(
        &kp(OP),
        bare_open(&descriptor(40)),
        100,
        &[&kp(11), &kp(12)],
    );
    let fault = c.updates.last().unwrap().clone();
    hand(&m, &lid, &fault);
    assert!(
        until(10, || m.node.handler.stopped_before(&lid)
            == Some(before + 1))
        .await
    );
    c.push(&kp(OP), good_open(41), 100, &[]);
    let (ok, why) = asked_to_cosign(&m, &c).await;
    assert!(
        !ok && why.as_deref().is_some_and(|w| w.contains("breaks a rule")),
        "{why:?}"
    );
    drop(m);

    // The whole node, started again from its data directory.
    let m = net.node(10).await;
    m.node.start().await.unwrap();
    assert_eq!(m.ledger(&lid).state.sequence, before);
    assert_eq!(m.node.handler.refused_at(&lid, before + 1), vec![fault]);
    let (ok, why) = asked_to_cosign(&m, &c).await;
    assert!(
        !ok && why.as_deref().is_some_and(|w| w.contains("breaks a rule")),
        "{why:?}"
    );
    assert_eq!(
        m.node
            .stopped_rechecks
            .load(std::sync::atomic::Ordering::Relaxed),
        0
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

/// Whether this process has built the equivocation proof of `a` against `b` (either order):
/// it goes out as the grounds of a DisputeEnter, never as an event of its own.
async fn equivocation_proved(a: &SignedLedgerUpdate, b: &SignedLedgerUpdate) -> bool {
    use deposits_core::TlvEncode;
    let hash = |x: &SignedLedgerUpdate, y: &SignedLedgerUpdate| {
        deposits_core::fraud::FraudProof {
            proof_type: deposits_core::fraud::FraudProofType::Equivocation,
            accused: hex::encode(x.operator_id.serialize()),
            ledger_id: x.ledger_id_hex(),
            evidence: deposits_core::fraud::FraudEvidence::Equivocation {
                sequence: x.sequence_number,
                update_a_hex: hex::encode(x.tlv_encode()),
                update_b_hex: hex::encode(y.tlv_encode()),
            },
        }
        .proof_hash()
    };
    until(20, || {
        [hash(a, b), hash(b, a)]
            .iter()
            .any(|h| super::inbound::known_broadcast_json(h).is_some())
    })
    .await
}

/// The update a replica refused is still its operator's word at that sequence: another update
/// the operator signed there is an equivocation against it, and is proved, though the refused
/// one is in no history. Also after a restart, when only the evidence on disk remembers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_update_at_a_refused_sequence_is_an_equivocation() {
    use super::verified_inbound_tests::arrived;
    for restarted in [false, true] {
        let net = TestNet::new(100).await;
        let (mut m, c) = member(&net, 3, 0).await;
        let lid = id(&c);
        let before = m.ledger(&lid).state.sequence;
        let mut bad = c.clone();
        bad.push(
            &kp(OP),
            bare_open(&descriptor(40)),
            100,
            &[&kp(11), &kp(12)],
        );
        let fault = bad.updates.last().unwrap().clone();
        let mut other = c.clone();
        // (a proof is remembered process-wide: each case gets updates of its own)
        other.push(
            &kp(OP),
            good_open(if restarted { 43 } else { 41 }),
            100,
            &[&kp(11), &kp(12)],
        );
        let second = other.updates.last().unwrap().clone();

        if restarted {
            hand(&m, &lid, &fault);
            assert!(
                until(10, || m.node.handler.stopped_before(&lid)
                    == Some(before + 1))
                .await
            );
            drop(m);
            m = net.node(10).await;
            m.start().await;
        } else {
            m.start().await;
            m.node.handle_ledger_update(arrived(&fault)).await;
            assert!(
                until(10, || m.node.handler.stopped_before(&lid)
                    == Some(before + 1))
                .await
            );
        }
        assert_eq!(m.ledger(&lid).state.sequence, before);
        m.node.handle_ledger_update(arrived(&second)).await;
        assert!(
            equivocation_proved(&fault, &second).await,
            "no equivocation proof (restarted: {restarted})"
        );
    }
}

/// "The relay is ahead of us" is not "we are behind": a replica stopped before an update it
/// refused does not walk the chain the operator went on building, however long it grows and
/// however often it is asked to. One query for the one sequence, then nothing for
/// `STOPPED_RECHECK_SECS`. A replica that is merely behind still catches up
/// (`verified_inbound_tests::fetched_to_answer_a_cosign`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_replica_does_not_chase_the_chain_built_on_a_rule_break() {
    use super::verified_inbound_tests::publish_old;
    let net = TestNet::new(100).await;
    let (mut m, mut c) = member(&net, 3, 0).await;
    let lid = id(&c);
    let before = m.ledger(&lid).state.sequence;
    let held = c.updates.len();
    c.push(
        &kp(OP),
        bare_open(&descriptor(40)),
        100,
        &[&kp(11), &kp(12)],
    );
    for seed in 0..60u8 {
        c.push(&kp(OP), good_open(100 + seed), 100, &[&kp(11), &kp(12)]);
    }
    publish_old(&net, &c.updates[held..]).await;
    m.start().await;

    // The first import walks the relay, as for any replica behind, and stops at the fault.
    let _ = m.node.reimport_joined_ledger(&lid).await;
    assert!(
        until(20, || m.node.handler.stopped_before(&lid)
            == Some(before + 1))
        .await
    );
    let need = c.updates.len() as u64;
    let started = std::time::Instant::now();
    for _ in 0..25 {
        m.node.reimport_joined_ledger(&lid).await.unwrap();
        let _ = m.node.cosign_catch_up_from_relay(&lid, need).await;
        let (ok, why) = asked_to_cosign(&m, &c).await;
        assert!(
            !ok && why.as_deref().is_some_and(|w| w.contains("breaks a rule")),
            "{why:?}"
        );
    }
    assert_eq!(m.ledger(&lid).state.sequence, before);
    assert_eq!(m.ledger(&lid).history.len(), held);
    let rechecks = m
        .node
        .stopped_rechecks
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(rechecks <= 1, "{rechecks} looks at the relay for 25 rounds");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "25 rounds took {:?}: something walked the relay",
        started.elapsed()
    );
}

/// Custody. The operator's quorum cosigned an update that breaks a rule and the replica stopped
/// before it, at N-1. A member then won a dispute whose fork leaves from N-1, and recorded its
/// DisputeAcquire. The replica follows the custodian's chain, from the state it stopped in; it
/// still does after a restart, and it takes what the custodian records next.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_replica_follows_the_custodian_that_forks_before_the_rule_break() {
    use super::acquisition_tests::{add, c_vault, claimed, confiscated, with_vault, COL, RES};
    use super::verified_inbound_tests::publisher;
    use bitcoin::OutPoint;
    let net = TestNet::new(2000).await;
    let w = net.node(2).await;
    let mut m = net.node(10).await;
    let op = kp(1);
    let own = |t: &TestNode| Chain::open(&t.kp, "bcrt1qown", 0, 0);
    let quorum = vec![
        (w.kp, hex::encode(own(&w).id)),
        (m.kp, hex::encode(own(&m).id)),
        (
            kp(11),
            hex::encode(Chain::open(&kp(11), "bcrt1qown", 0, 0).id),
        ),
    ];
    let mut base = with_vault(&net, &op, "bcrt1qopen", &quorum, 1000, RES, COL);
    let signers: Vec<&Keypair> = quorum.iter().map(|(k, _)| k).collect();
    base.push(&op, good_open(50), 300, &signers);
    let lid = hex::encode(base.id);
    let lvs = base.updates.len() as u64 - 1;

    // The operator's chain goes on: the rule break, cosigned by two of the three, and more.
    let colluders = [&w.kp, &kp(11)];
    let mut theirs = base.clone();
    theirs.push(&op, bare_open(&descriptor(51)), 301, &colluders);
    let fault = theirs.updates.last().unwrap().clone();
    theirs.push(&op, good_open(52), 302, &colluders);

    let mut joined = own(&m);
    let join = LedgerOperation::QuorumJoin {
        operator_id: base.opener,
        ledger_id: lid.clone(),
        membership_expires: 90_000,
    };
    joined.push(&m.kp, join, 20, &[]);
    m.hold(&joined);
    m.hold(&base);
    m.start().await;
    let stopped_in = state_of(&m, &lid);
    let p = publisher(&net).await;
    for u in &theirs.updates[base.updates.len()..] {
        p.broadcast_ledger_update(u).await.unwrap();
    }
    assert!(until(20, || m.node.handler.stopped_before(&lid) == Some(lvs + 1)).await);
    assert_eq!(state_of(&m, &lid), stopped_in);

    // The dispute, won by `w`: its fork leaves from the sequence before the fault.
    let lottery = confiscated(&net, OutPoint::new(c_vault(&base), 0), 40_000);
    let claim = claimed(&net, lottery, &w.kp, w.script(), 39_000);
    let mut won = base.clone();
    for (o, h) in [
        (
            LedgerOperation::DisputeEnter {
                last_valid_sequence: lvs,
                reason: "quorum_expired".into(),
                anchor_block_hash: None,
                anchor_block_height: None,
                fraud_proof_hash: None,
                fraud_proof: None,
            },
            1800,
        ),
        (
            LedgerOperation::DisputeArmed {
                armed_block: 1802,
                commitment_hash: [1; 20],
                target_reserves: "t".into(),
                replacement_collateral: None,
                rearm_round: None,
            },
            1802,
        ),
        (
            LedgerOperation::DisputeAcquire {
                new_custodian: w.pk(),
                claim_txid: *claim.txid.as_ref(),
                new_reserves_address: "bcrt1qclaim".into(),
                confiscation_txid: Some(*lottery.txid.as_ref()),
            },
            1990,
        ),
    ] {
        won.push(&w.kp, o, h, &[]);
    }
    for u in &won.updates[base.updates.len()..] {
        p.broadcast_ledger_update(u).await.unwrap();
    }
    let follows = |m: &TestNode, c: &Chain| {
        let l = m.ledger(&lid);
        l.history.last() == c.updates.last() && l.state.parent_pubkey == w.pk()
    };
    let mut followed = false;
    for _ in 0..40 {
        let _ = m.node.reimport_joined_ledger(&lid).await;
        if follows(&m, &won) {
            followed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(
        followed,
        "the replica did not follow the custodian: {:?}",
        {
            let l = m.ledger(&lid);
            (
                l.state.sequence,
                l.history.len(),
                l.state.parent_pubkey == w.pk(),
            )
        }
    );
    let l = m.ledger(&lid);
    assert!(!l
        .state
        .deposits
        .contains_key(&compute_deposit_id(&descriptor(51))));
    assert!(!l
        .state
        .deposits
        .contains_key(&compute_deposit_id(&descriptor(52))));
    assert!(l
        .history
        .iter()
        .all(|u| u.chain_hash() != fault.chain_hash()));
    let after_custody = state_of(&m, &lid);
    drop(m);

    // A restart: the same chain, the same state.
    let mut m = net.node(10).await;
    m.start().await;
    assert!(follows(&m, &won));
    assert_eq!(state_of(&m, &lid), after_custody);
    // and the custodian's next update is taken
    won.push(
        &w.kp,
        add(&won, &w.kp, &kp(98), &"ab".repeat(32), None),
        1995,
        &[],
    );
    p.broadcast_ledger_update(won.updates.last().unwrap())
        .await
        .unwrap();
    let mut taken = false;
    for _ in 0..40 {
        if follows(&m, &won) {
            taken = true;
            break;
        }
        let _ = m.node.reimport_joined_ledger(&lid).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(
        taken,
        "the custodian's next update was not taken after the restart"
    );
}

/// A replica that holds nothing imports the ledger from the relay's whole history. The chain it
/// takes ends before the rule break, though the operator's chain runs on past it and is the
/// longest there. (Found by looking for every way an update reaches a history: the import from
/// genesis chose its chain without judging conformance.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_import_from_genesis_ends_before_a_rule_break() {
    use super::verified_inbound_tests::publish_old;
    let net = TestNet::new(100).await;
    let n = 3;
    let (m, c) = member(&net, n, n + 5).await;
    let lid = id(&c);
    let mut theirs = c.clone();
    theirs.push(
        &kp(OP),
        bare_open(&descriptor(40)),
        100,
        &[&kp(11), &kp(12)],
    );
    for seed in 0..5u8 {
        theirs.push(&kp(OP), good_open(100 + seed), 100, &[&kp(11), &kp(12)]);
    }
    publish_old(&net, &theirs.updates).await;
    m.node.start().await.unwrap();
    let held = || {
        let ledgers = m.node.handler.ledgers.lock().unwrap();
        ledgers.get(&lid).map(|l| l.read().unwrap().history.clone())
    };
    for _ in 0..10 {
        let _ = m.node.reimport_joined_ledger(&lid).await;
        if held().is_some_and(|h| h.len() >= c.updates.len())
            && m.node.handler.stopped_before(&lid).is_some()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert_eq!(held().unwrap(), c.updates);
    assert_eq!(
        m.node.handler.stopped_before(&lid),
        Some(c.updates.len() as u64)
    );
    assert!(!m
        .ledger(&lid)
        .state
        .deposits
        .contains_key(&compute_deposit_id(&descriptor(40))));
}

/// A log written before replicas refused such updates holds the rule break and what followed.
/// It is left as it is: the node comes up at its old tip, the flag says where the chain went
/// wrong, and the member cosigns nothing on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_log_that_holds_a_rule_break_is_left_and_flagged() {
    let net = TestNet::new(100).await;
    let (m, mut c) = member(&net, 3, 0).await;
    let lid = id(&c);
    let before = m.ledger(&lid).state.sequence;
    c.push(
        &kp(OP),
        bare_open(&descriptor(40)),
        100,
        &[&kp(11), &kp(12)],
    );
    c.push(&kp(OP), good_open(41), 100, &[&kp(11), &kp(12)]);
    // as the node of 2026-12 left it: applied, persisted, flagged
    m.hold(&c);
    m.node.handler.note_non_conforming(&lid, before + 1);
    drop(m);

    let m = net.node(10).await;
    m.node.start().await.unwrap();
    assert_eq!(m.ledger(&lid).state.sequence, before + 2);
    assert_eq!(
        m.node.handler.flagged_non_conforming(&lid),
        Some(before + 1)
    );
    assert_eq!(m.node.handler.stopped_before(&lid), None);
    c.push(&kp(OP), good_open(42), 100, &[]);
    let (ok, why) = asked_to_cosign(&m, &c).await;
    assert!(
        !ok && why.as_deref().is_some_and(|w| w.contains("breaks a rule")),
        "{why:?}"
    );
}

/// What a replica holds, as cl-deposits and this implementation both summarise it.
fn summary(state: &deposits_core::types::LedgerState) -> serde_json::Value {
    let mut deposits: Vec<_> = state
        .deposits
        .values()
        .map(|d| serde_json::json!([hex::encode(d.deposit_id), d.balance, d.locked_balance]))
        .collect();
    deposits.sort_by_key(|d| d[0].as_str().unwrap().to_string());
    let mut pending: Vec<_> = state
        .pending_transfers
        .values()
        .map(|t| {
            serde_json::json!([
                hex::encode(t.transfer_id),
                hex::encode(t.source_deposit_id),
                hex::encode(t.destination_deposit_id),
                t.amount,
                t.timeout_height
            ])
        })
        .collect();
    pending.sort_by_key(|t| t[0].as_str().unwrap().to_string());
    let mut members: Vec<String> = state
        .quorum_members
        .iter()
        .map(|m| hex::encode(m.pubkey.serialize()))
        .collect();
    members.sort();
    serde_json::json!({
        "sequence": state.sequence,
        "chain_tip": hex::encode(state.chain_tip_hash),
        "operator": hex::encode(state.operator_key.serialize()),
        "deposits": deposits,
        "pending_transfers": pending,
        "quorum_members": members,
    })
}

/// tests/vectors/replica_state.json, generated by cl-deposits (inspect/rule-break-test.lisp) and
/// checked there too: a replica holds the same state in both implementations before a rule
/// break, after it was handed the fault and what the operator built on it (nothing changed),
/// and on the chain of the custodian whose fork leaves from before the fault.
/// The first two are a running node's replica. The third is the chain the relay's updates prove,
/// read by the function a reader uses and by the one a replica's import uses; a node following a
/// custodian from a mock chain is `a_stopped_replica_follows_the_custodian_...` above.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replica_state_vector() {
    use deposits_core::tlv::TlvDecode;
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/replica_state.json")).unwrap();
    let lid = v["ledger_id"].as_str().unwrap().to_string();
    let updates = |k: &str| -> Vec<SignedLedgerUpdate> {
        v[k].as_array()
            .unwrap()
            .iter()
            .map(|h| {
                SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap()
            })
            .collect()
    };
    let fault_seq = v["fault_sequence"].as_u64().unwrap();

    let net = TestNet::new(100).await;
    let m = net.node(10).await;
    let mut held = deposits_core::chain::verified_ledger(&updates("before"), &lid).unwrap();
    held.role = deposits_core::ledger::LedgerRole::Partner;
    assert_eq!(summary(&held.state), v["state_before"]);
    {
        let mut ledgers = m.node.handler.ledgers.lock().unwrap();
        ledgers.insert(
            lid.clone(),
            std::sync::Arc::new(std::sync::RwLock::new(held)),
        );
    }
    m.node.handler.persist_ledger_to_disk(&lid).unwrap();
    m.node.ensure_actor_for(&lid);
    for u in updates("built_on_fault") {
        hand(&m, &lid, &u);
    }
    assert!(
        until(10, || m.node.handler.stopped_before(&lid)
            == Some(fault_seq))
        .await
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(m.ledger(&lid).state.sequence, fault_seq - 1);
    assert_eq!(summary(&m.ledger(&lid).state), v["state_after_refusal"]);
    assert_eq!(v["state_before"], v["state_after_refusal"]);

    let relay = updates("relay");
    let read = deposits_core::chain::verified_ledger(&relay, &lid).unwrap();
    assert_eq!(summary(&read.state), v["state_custody"]);
    let (operator, reserves, genesis) = deposits_core::chain::ledger_open_of(&relay, &lid).unwrap();
    let imported = deposits_core::chain::conforming_chain_from_genesis(
        &relay,
        Default::default(),
        operator,
        &reserves,
        genesis,
    );
    assert_eq!(
        imported, read.history,
        "an import takes the chain a reader reads"
    );
}
