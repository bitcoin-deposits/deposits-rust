//! Nothing unverified changes state, stored history or a dispute decision: one test per way an
//! update comes in, each with the three impostors anyone (or a careless operator) can put beside
//! the genuine update at its sequence, first.

use super::acquisition_tests::{add, with_vault};
use super::ledger_actor::LedgerEvent;
use super::test_net::{Chain, TestNet, TestNode};
use super::*;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use deposits_core::acceptance::may_follow;
use deposits_core::messages::LedgerOperation;
use deposits_core::types::LedgerState;
use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};
use std::time::{Duration, Instant};

pub(super) fn kp(seed: u8) -> Keypair {
    Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[seed; 32]).unwrap(),
    )
}

pub(super) const OP: u8 = 1;

fn sign(u: &mut SignedLedgerUpdate, by: &Keypair) {
    u.operator_id = by.public_key();
    u.operator_signature = Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(u.operator_digest()), by)
        .serialize();
    u.content_hash = u.compute_hash();
}

/// What may stand beside `u`, the operator's, at its sequence: one it never signed, `u` with a
/// cosignature's `member_ledger_hash` altered (its signature does not cover that), and one it
/// signed without its quorum.
fn impostors(u: &SignedLedgerUpdate) -> [SignedLedgerUpdate; 3] {
    let mut forged = u.clone();
    forged.operator_signature = [7; 64];
    let mut altered = u.clone();
    altered.cosignatures[0].member_ledger_hash = [9; 32];
    altered.content_hash = altered.compute_hash();
    assert!(altered.verify_operator_signature().is_ok());
    let mut bare = u.clone();
    bare.cosignatures.clear();
    sign(&mut bare, &kp(OP));
    [forged, altered, bare]
}

/// `m` is a member of the quorum of the returned ledger, which has `n` updates after its
/// `QuorumBegin`, and holds all but the last `lacks`.
pub(super) async fn member(net: &TestNet, n: usize, lacks: usize) -> (TestNode, Chain) {
    let m = net.node(10).await;
    let c = ledger(net, &[m.kp, kp(11), kp(12)], n);
    let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
    let joined = LedgerOperation::QuorumJoin {
        operator_id: c.opener,
        ledger_id: id(&c),
        membership_expires: 90_000,
    };
    own.push(&m.kp, joined, 20, &[]);
    m.hold(&own);
    let mut held = c.clone();
    held.updates.truncate(c.updates.len() - lacks);
    if !held.updates.is_empty() {
        m.hold(&held);
    }
    (m, c)
}

pub(super) fn ledger(net: &TestNet, members: &[Keypair], n: usize) -> Chain {
    // in the order the wire keeps cosigners, so that what comes back off it compares equal
    let mut members = members.to_vec();
    members.sort_by_key(|k| k.public_key().serialize());
    let quorum: Vec<_> = members
        .iter()
        .map(|k| (*k, hex::encode(Chain::open(k, "bcrt1qown", 0, 0).id)))
        .collect();
    let mut c = with_vault(
        net,
        &kp(OP),
        "bcrt1qopen",
        &quorum,
        1000,
        20_000_000,
        30_000_000,
    );
    let signers: Vec<&Keypair> = members.iter().collect();
    for i in 0..n {
        let op = add(&c, &kp(OP), &kp(50 + i as u8), &"ab".repeat(32), None);
        c.push(&kp(OP), op, 30, &signers);
    }
    c
}

pub(super) fn id(c: &Chain) -> String {
    hex::encode(c.id)
}

pub(super) fn last(c: &Chain) -> SignedLedgerUpdate {
    c.updates.last().unwrap().clone()
}

pub(super) async fn until(secs: u64, f: impl Fn() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    f()
}

/// `m` holds exactly `c`, in memory and in its log, and disputes nothing.
async fn holds(m: &TestNode, c: &Chain) {
    let tip = last(c);
    assert!(
        until(10, || m.ledger(&id(c)).history.last() == Some(&tip)).await,
        "tip {:?}",
        m.ledger(&id(c)).history.last().map(|u| u.sequence_number)
    );
    assert!(
        until(5, || m.node.handler.read_persisted_history(&id(c)).unwrap()
            == c.updates)
        .await
    );
    assert_undisputed(m, c);
}

fn assert_undisputed(m: &TestNode, c: &Chain) {
    let ledgers = m.node.handler.ledgers.lock().unwrap();
    assert!(!ledgers
        .keys()
        .any(|k| k.starts_with(&format!("{}_", id(c)))));
}

pub(super) fn arrived(u: &SignedLedgerUpdate) -> crate::nostr::InboundLedgerUpdate {
    crate::nostr::InboundLedgerUpdate {
        ledger_id: u.ledger_id_hex(),
        update: u.clone(),
        timestamp: 0,
        event_id: String::new(),
    }
}

pub(super) fn request(
    action: &str,
    c: &Chain,
    params: serde_json::Value,
) -> crate::nostr::LedgerRequest {
    crate::nostr::LedgerRequest {
        action: action.into(),
        ledger_id: id(c),
        params,
        event_id: "e1".into(),
        sender: kp(77).x_only_public_key().0.to_string(),
        timestamp: nostr_sdk::Timestamp::now().as_u64(),
        gift_wrap_sender: None,
        subkey_account: None,
        subkey_attestation: None,
        addressee: None,
    }
}

pub(super) async fn publisher(net: &TestNet) -> crate::nostr::NostrTransport {
    crate::nostr::NostrTransport::new(kp(77).secret_key(), vec![net.relay.clone()])
        .await
        .unwrap()
}

/// Published an hour ago, newest first as given: a relay has them, a live subscription does not
/// deliver them.
pub(super) async fn publish_old(net: &TestNet, us: &[SignedLedgerUpdate]) {
    let p = publisher(net).await;
    let hour_ago = nostr_sdk::Timestamp::now().as_u64() - 3600;
    for (i, u) in us.iter().enumerate() {
        p.broadcast_ledger_update_at(u, Some(hour_ago - i as u64))
            .await
            .unwrap();
    }
    // Sent is not stored, and the connection closes with `p`.
    for u in us.iter().filter(|u| u.verify_authentic().is_ok()) {
        let stored = async || {
            let at = p
                .fetch_ledger_updates_at_seq(&u.ledger_id_hex(), u.sequence_number)
                .await;
            at.is_ok_and(|at| at.iter().any(|v| v.chain_hash() == u.chain_hash()))
        };
        let end = Instant::now() + Duration::from_secs(60);
        while !stored().await {
            assert!(
                Instant::now() < end,
                "the relay never stored seq {}",
                u.sequence_number
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

fn with_impostors(c: &Chain, lacks: usize) -> Vec<SignedLedgerUpdate> {
    let from = c.updates.len() - lacks;
    let mut us = Vec::new();
    for u in &c.updates[from..] {
        us.extend(impostors(u));
        us.push(u.clone());
    }
    us
}

/// The probe that found it: a stranger's update at the next sequence, off the live subscription.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live() {
    let net = TestNet::new(100).await;
    let (mut m, c) = member(&net, 3, 1).await;
    m.start().await;
    let p = publisher(&net).await;
    // (not the one the operator signed without its quorum: the pair would be an equivocation)
    let [forged, altered, _] = impostors(&last(&c));
    for u in [forged, altered, last(&c)] {
        p.broadcast_ledger_update(&u).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    holds(&m, &c).await;
    let store = m.node.handler.event_store.lock().unwrap();
    for u in &impostors(&last(&c))[..1] {
        assert!(store.get(&u.content_hash).is_none_or(|e| e.update != *u));
    }
}

/// An honest operator's update, and a copy anyone can make of it with a cosignature's
/// `member_ledger_hash` altered: both bear its signature, over one and the same digest, and that
/// is no conflict however the copy got this far.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_altered_copy_is_no_conflict() {
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 2, 0).await;
    let [_, altered, bare] = impostors(&last(&c));
    assert!(altered.verify_operator_signature().is_ok());
    assert_ne!(altered.content_hash, last(&c).content_hash);
    assert!(m.node.conflict_with(&id(&c), &altered).is_none());
    assert!(m.node.conflict_with(&id(&c), &bare).is_some());
}

/// An update at a skipped sequence is proof against an operator that signed it, and against no
/// one when a stranger did.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_skip_disputes_nothing() {
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 2, 0).await;
    let mut u = last(&c);
    u.previous_hash = u.chain_hash();
    u.sequence_number += 5;
    u.cosignatures.clear();
    u.content_hash = u.compute_hash();
    m.node.handle_ledger_update(arrived(&u)).await;
    assert_undisputed(&m, &c);
    // another ledger's, delivered as this one's
    let mut other = arrived(&Chain::open(&kp(OP), "bcrt1qother", 0, 0).updates[0]);
    other.ledger_id = id(&c);
    m.node.handle_ledger_update(other).await;
    holds(&m, &c).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drained_before_a_cosign() {
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 3, 1).await;
    for u in with_impostors(&c, 1) {
        m.node.deliver_update(&id(&c), u);
    }
    holds(&m, &c).await;
}

/// The single writer refuses them whoever hands them over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_actor() {
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 3, 1).await;
    for u in with_impostors(&c, 1) {
        let actors = m.node.ledger_actors.lock().unwrap();
        assert!(actors[&id(&c)].try_send(LedgerEvent::Inbound(Box::new(u))));
    }
    holds(&m, &c).await;
}

/// What the event store holds past our tip applies, linked by `chain_hash`, with no genesis in
/// the store and the operator's own short of its cosignatures beside each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_event_store() {
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 4, 3).await;
    for u in with_impostors(&c, 3) {
        if u.verify_authentic().is_ok() {
            m.node.handler.insert_event(&u);
        }
    }
    assert!(m.node.catch_up_ledger_from_event_store(&id(&c)) >= 3);
    holds(&m, &c).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fetched_to_answer_a_cosign() {
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 3, 2).await;
    publish_old(&net, &with_impostors(&c, 2)).await;
    m.node.start().await.unwrap();
    let need = c.updates.len() as u64;
    for _ in 0..20 {
        let _ = m.node.cosign_catch_up_from_relay(&id(&c), need).await;
        if m.ledger(&id(&c)).next_sequence() == need {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2100)).await;
    }
    holds(&m, &c).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn piggybacked_on_a_cosign_request() {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 3, 2).await;
    let previous: Vec<String> = with_impostors(&c, 2)
        .iter()
        .map(|u| BASE64.encode(u.tlv_encode()))
        .collect();
    let params = serde_json::json!({
        "sequence_number": c.updates.len(), "previous_updates": previous,
    });
    let request = request("cosign_update", &c, params);
    let _ = m.node.process_cosign_request(&request).await;
    holds(&m, &c).await;
}

/// A replica behind, and one that holds nothing: from the relay, whatever else is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reimported_from_the_relay() {
    for lacks in [2, 0] {
        let net = TestNet::new(100).await;
        let n = 3;
        let (m, c) = member(&net, n, if lacks == 0 { n + 5 } else { lacks }).await;
        let mut us = with_impostors(&c, n);
        // a longer chain the operator signed, off the one its quorum cosigned
        let mut run = c.clone();
        run.updates.truncate(c.updates.len() - 1);
        for i in 0..4 {
            let op = add(&run, &kp(OP), &kp(60 + i), &"cd".repeat(32), None);
            run.push(&kp(OP), op, 31, &[]);
        }
        us.extend(run.updates[c.updates.len() - 1..].to_vec());
        // a stranger's own genesis under this ledger's tag, and its own dispute
        let mut open = Chain::open(&kp(66), "bcrt1qopen", 0, 0);
        open.updates[0].ledger_id = c.id;
        sign(&mut open.updates[0], &kp(66));
        us.extend(open.updates);
        let mut dispute = c.clone();
        let enter = LedgerOperation::DisputeEnter {
            last_valid_sequence: c.updates.len() as u64 - 1,
            reason: "x".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: None,
            fraud_proof: None,
        };
        dispute.push(&kp(66), enter, 40, &[]);
        us.push(last(&dispute));
        us.extend(c.updates[..c.updates.len() - n].iter().cloned());
        publish_old(&net, &us).await;
        m.node.start().await.unwrap();
        for _ in 0..10 {
            let _ = m.node.reimport_joined_ledger(&id(&c)).await;
            let held = m.node.get_ledger(&id(&c));
            if held.is_some_and(|l| l.history.last() == Some(&last(&c))) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        holds(&m, &c).await;

        // a ledger we have only just joined
        m.node.handler.ledgers.lock().unwrap().remove(&id(&c));
        m.node.handler.forget_persisted(&id(&c));
        m.node.imported_joined_ledgers.lock().unwrap().clear();
        m.node.auto_import_joined_ledgers(&[id(&c)]).await;
        holds(&m, &c).await;
    }
}

/// A joined ledger the operator retired (`retired_ledgers.txt`) is not fetched again; taken off the
/// list, it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retired_joined_ledger_is_not_imported_again() {
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 3, 8).await;
    publish_old(&net, &c.updates).await;
    m.node.start().await.unwrap();
    let forget = || {
        m.node.handler.ledgers.lock().unwrap().remove(&id(&c));
        m.node.handler.forget_persisted(&id(&c));
        m.node.imported_joined_ledgers.lock().unwrap().clear();
    };
    let list = m.node.data_dir.join("retired_ledgers.txt");
    forget();
    std::fs::write(
        &list,
        format!("# moved aside\n{}  # a test ledger\n", id(&c)),
    )
    .unwrap();
    m.node.auto_import_joined_ledgers(&[id(&c)]).await;
    assert!(
        m.node.get_ledger(&id(&c)).is_none(),
        "a retired ledger came back"
    );
    m.node.reimport_joined_ledger(&id(&c)).await.unwrap();
    assert!(
        m.node.get_ledger(&id(&c)).is_none(),
        "a retired ledger came back on a reimport"
    );
    std::fs::remove_file(&list).unwrap();
    forget();
    m.node.auto_import_joined_ledgers(&[id(&c)]).await;
    holds(&m, &c).await;
}

/// Our own ledger, caught up after we lost its tail: only we sign it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn our_own_from_the_relay() {
    let net = TestNet::new(100).await;
    let op = net.node(OP).await;
    let c = ledger(&net, &[kp(10), kp(11), kp(12)], 3);
    let mut held = c.clone();
    held.updates.truncate(c.updates.len() - 2);
    op.hold(&held);
    publish_old(&net, &with_impostors(&c, 2)).await;
    op.node.start().await.unwrap();
    for _ in 0..10 {
        let _ = op.node.catch_up_owned_ledger(&id(&c)).await;
        if op.ledger(&id(&c)).history.last() == Some(&last(&c)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    holds(&op, &c).await;
}

fn export(c: &Chain) -> deposits_core::validation::LedgerExport {
    deposits_core::validation::LedgerExport::new(
        c.id,
        0,
        c.opener,
        c.reserves.clone(),
        c.updates.clone(),
        100,
    )
}

/// `import_ledger`: the CLI's files and the history a consent request carries, for a ledger we
/// hold and one we do not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn imported() {
    for lacks in [1, 8] {
        let net = TestNet::new(100).await;
        let (m, c) = member(&net, 3, lacks).await;
        let held = m.node.get_ledger(&id(&c)).map(|l| l.history.len());
        for bad in impostors(&last(&c)) {
            let mut with = c.clone();
            *with.updates.last_mut().unwrap() = bad;
            assert!(m.node.handler.import_ledger(export(&with)).is_err());
            assert_eq!(m.node.get_ledger(&id(&c)).map(|l| l.history.len()), held);
        }
        m.node.handler.import_ledger(export(&c)).unwrap();
        holds(&m, &c).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn applied_to_a_ledger() {
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 3, 2).await;
    let apply =
        |us: Vec<SignedLedgerUpdate>| m.node.handler.apply_updates_to_ledger(&id(&c), us).unwrap();
    let [first, second] = [&c.updates[c.updates.len() - 2], &last(&c)];
    for bad in impostors(first) {
        assert_eq!(apply(vec![bad, second.clone()]), 0);
    }
    assert_eq!(apply(with_impostors(&c, 2)), 2);
    holds(&m, &c).await;
}

/// The rows of a log, appended as an earlier binary did.
fn append(m: &TestNode, id: &str, us: &[SignedLedgerUpdate]) {
    use std::io::Write;
    let path = m
        .node
        .handler
        .data_dir
        .join("ledgers")
        .join(format!("{id}.jsonl"));
    let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    for u in us {
        // the rows are read by their first bytes, so the type leads
        let rest = serde_json::to_string(u).unwrap();
        write!(f, "\n{{\"type\":\"Update\",{}", &rest[1..]).unwrap();
    }
}

/// A member that took a forged update before this was checked: after a restart its log's end is
/// the genuine one again, the operator's next updates apply, and the restart after that agrees.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_update_already_in_the_log_gives_way() {
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 3, 2).await;
    let [first, second] = [c.updates[c.updates.len() - 2].clone(), last(&c)];
    // two of them, the second on the first
    let forged = impostors(&first)[0].clone();
    let mut more = second.clone();
    more.previous_hash = forged.chain_hash();
    more.content_hash = more.compute_hash();
    append(&m, &id(&c), &[forged, more]);
    drop(m);

    let m = net.node(10).await;
    let held = m.ledger(&id(&c));
    // (its end: another test may have capped the history every node keeps in memory)
    assert_eq!(held.history.last(), c.updates.get(c.updates.len() - 3));
    assert_eq!(held.state.chain_tip_hash, first.previous_hash);
    for u in [first, second] {
        m.node.handle_ledger_update(arrived(&u)).await;
    }
    holds(&m, &c).await;
    let prefix = m.node.handler.read_persisted_history_prefix(&id(&c), 100);
    assert_eq!(prefix.unwrap(), c.updates);
    let state = m.ledger(&id(&c)).state;
    drop(m);
    let m = net.node(10).await;
    holds(&m, &c).await;
    assert_eq!(m.ledger(&id(&c)).state, state);
}

/// One its quorum did not cosign stays in the log, and everything that stands on it is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_under_cosigned_update_already_in_the_log_is_kept_and_not_vouched_for() {
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 3, 1).await;
    let bare = impostors(&last(&c))[2].clone();
    append(&m, &id(&c), &[bare.clone()]);
    drop(m);

    let m = net.node(10).await;
    let l = m.ledger(&id(&c));
    let at = bare.sequence_number;
    assert_eq!(l.history.last(), Some(&bare));
    assert_eq!(l.protocol.under_cosigned, Some(at));
    // no cosignature
    let ledgers = std::collections::HashMap::new();
    let why = cosign_policy::refusal_for(&ledgers, &id(&c), &l, &m.node.node_id_hex).unwrap();
    assert!(why.contains("we vouch for nothing"), "{why}");
    // no dispute from it on, though one from before it stands on what we do vouch for
    let dispute = m.node.auto_arm_for_dispute(&id(&c), at).await;
    assert!(
        format!("{dispute:?}").contains("we vouch for nothing"),
        "{dispute:?}"
    );
    assert_undisputed(&m, &c);
    assert!(m.node.handler.unvouched(&id(&c), at - 1).is_none());
    // no proof
    let proof = deposits_core::fraud::FraudBroadcast {
        proof: deposits_core::fraud::FraudProof {
            proof_type: deposits_core::fraud::FraudProofType::NonConformingUpdate,
            accused: hex::encode(bare.operator_id.serialize()),
            ledger_id: id(&c),
            evidence: deposits_core::fraud::FraudEvidence::NonConformingUpdate {
                fault_sequence: at + 1,
                fault_update_hex: hex::encode(bare.tlv_encode()),
            },
        },
        embedding: None,
        causal_chain: Vec::new(),
    };
    let refused = m.node.publish_fraud_proof(&proof).await.unwrap_err();
    assert!(refused.contains("we vouch for nothing"), "{refused}");
    // not served to who asks for the chain, though what precedes it is
    for (from, served) in [(at, 0), (at - 1, 1)] {
        let ask = request("resync", &c, serde_json::json!({ "from_seq": from }));
        let (ok, said, _) = m.node.process_resync_request(&ask).await;
        let said: serde_json::Value = serde_json::from_str(&said.unwrap()).unwrap();
        assert!(ok && said["total_available"] == served, "{said}");
    }
    // and the relay's chain does not cut it
    publish_old(&net, &c.updates).await;
    m.node.start().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = m.node.reimport_joined_ledger(&id(&c)).await;
    assert_eq!(m.ledger(&id(&c)).history.last(), Some(&bare));
}

/// The histories a fraud proof or a dispute is judged on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fetched_as_evidence() {
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 3, 1).await;
    publish_old(&net, &with_impostors(&c, 1)).await;
    m.node.start().await.unwrap();
    let seq = last(&c).sequence_number;
    let genuine = |us: &[SignedLedgerUpdate]| {
        !us.is_empty() && us.iter().all(|u| u.verify_authentic().is_ok())
    };
    let mut all = Vec::new();
    let mut at = Vec::new();
    for _ in 0..10 {
        all = m.node.fetch_all_ledger_updates_paginated(&id(&c)).await;
        at = m
            .node
            .nostr
            .fetch_ledger_updates_at_seq(&id(&c), seq)
            .await
            .unwrap_or_default();
        if !all.is_empty() && !at.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(genuine(&all) && all.contains(&last(&c)));
    assert!(genuine(&at) && at.contains(&last(&c)));
}

/// Two conflicting updates as they come off the subscription back to back: both are compared with
/// what we hold while the actor has applied neither. Then it takes them, in order.
async fn back_to_back(m: &TestNode, c: &Chain, pair: &[SignedLedgerUpdate]) {
    let id = id(c);
    let (inbox, mut held) = tokio::sync::mpsc::channel(8);
    let real = {
        let mut actors = m.node.ledger_actors.lock().unwrap();
        std::mem::replace(&mut actors.get_mut(&id).unwrap().inbox, inbox)
    };
    for u in pair {
        assert_undisputed(m, c);
        m.node.handle_ledger_update(arrived(u)).await;
    }
    m.node
        .ledger_actors
        .lock()
        .unwrap()
        .get_mut(&id)
        .unwrap()
        .inbox = real.clone();
    while let Ok(event) = held.try_recv() {
        assert!(real.try_send(event).is_ok());
    }
}

pub(super) fn disputed(m: &TestNode, c: &Chain) -> bool {
    let ledgers = m.node.handler.ledgers.lock().unwrap();
    let fork = format!("{}_", id(c));
    ledgers.keys().any(|k| k.starts_with(&fork))
}

/// The genuine last update of `c` and others at its sequence: what the operator signed and its
/// quorum cosigned, what it signed alone, and a stranger's under its key.
fn rivals(
    m: &TestNode,
    c: &Chain,
) -> (
    SignedLedgerUpdate,
    SignedLedgerUpdate,
    SignedLedgerUpdate,
    SignedLedgerUpdate,
) {
    let mut other = c.clone();
    other.updates.pop();
    let op = add(&other, &kp(OP), &kp(90), &"ef".repeat(32), None);
    other.push(&kp(OP), op, 30, &[&m.kp, &kp(11), &kp(12)]);
    let [forged, _, bare] = impostors(&last(&other));
    (last(c), last(&other), bare, forged)
}

/// Two updates the operator signed for one sequence, published back to back: a dispute whichever
/// of them the replica applied, and whether or not the other could be.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_conflict_is_disputed_whichever_came_first() {
    let cases = [
        ("a, b", [0, 1], Some(0)),
        ("b, a", [1, 0], Some(1)),
        ("a, bare", [0, 2], Some(0)),
        ("bare, a", [2, 0], Some(0)),
        ("bare, another bare", [2, 3], None),
    ];
    for (case, order, applied) in cases {
        for live in [true, false] {
            let net = TestNet::new(100).await;
            let (mut m, c) = member(&net, 3, 1).await;
            m.start().await;
            let (a, b, bare, _) = rivals(&m, &c);
            let all = [&a, &b, &bare, &impostors(&a)[2]].map(Clone::clone);
            let pair = order.map(|i| all[i].clone());
            if live {
                back_to_back(&m, &c, &pair).await;
            } else {
                for u in pair {
                    m.node.deliver_update(&id(&c), u);
                }
            }
            assert!(until(20, || disputed(&m, &c)).await, "{case}, live: {live}");
            let before = &c.updates[c.updates.len() - 2];
            let tip = applied.map_or(before, |i: usize| &all[i]);
            let at_tip = || m.ledger(&id(&c)).history.last() == Some(tip);
            assert!(until(5, at_tip).await, "{case}, live: {live}");
        }
    }
}

/// Only a pair the operator signed both of.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_rival_is_no_conflict() {
    let net = TestNet::new(100).await;
    let (mut m, c) = member(&net, 3, 1).await;
    m.start().await;
    let (a, _, _, forged) = rivals(&m, &c);
    {
        // past `handle_ledger_update`, which would not deliver it
        let actors = m.node.ledger_actors.lock().unwrap();
        for u in [&forged, &a, &forged] {
            assert!(actors[&id(&c)].try_send(LedgerEvent::Inbound(Box::new(u.clone()))));
        }
    }
    holds(&m, &c).await;
    assert!(m.node.conflict_with(&id(&c), &forged).is_none());
    m.node.report_conflict(&id(&c), &forged);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_undisputed(&m, &c);
}

/// Both found on the relay by a member that was away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_conflict_found_on_the_relay_is_disputed() {
    let net = TestNet::new(100).await;
    let (mut m, c) = member(&net, 3, 1).await;
    let (a, b, bare, forged) = rivals(&m, &c);
    publish_old(&net, &[forged, bare, a, b]).await;
    m.start().await;
    for _ in 0..10 {
        let _ = m.node.reimport_joined_ledger(&id(&c)).await;
        if m.ledger(&id(&c)).history.len() == c.updates.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(until(20, || disputed(&m, &c)).await);
}

/// A dispute fork is signed by its author: the member's own key, never the operator's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forks_updates_are_its_authors() {
    let net = TestNet::new(100).await;
    let (_, c) = member(&net, 1, 0).await;
    let state = state_of(&c.updates);
    let enter = |by: &Keypair| {
        let mut f = c.clone();
        let op = LedgerOperation::DisputeEnter {
            last_valid_sequence: c.updates.len() as u64 - 1,
            reason: "quorum_expired".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: None,
            fraud_proof: None,
        };
        f.push(by, op, 40, &[]);
        last(&f)
    };
    let after = Some(kp(OP).public_key());
    assert_eq!(may_follow(&state, after, &enter(&kp(11))), Ok(()));
    for by in [&kp(66), &kp(OP)] {
        assert!(may_follow(&state, after, &enter(by)).is_err());
    }
    let mut disputed = state.clone();
    disputed.apply_update_in_place(&enter(&kp(11))).unwrap();
    for (by, ok) in [(11, true), (12, false), (OP, false)] {
        let mut f = c.clone();
        f.updates.push(enter(&kp(11)));
        let op = add(&f, &kp(by), &kp(70), &"ab".repeat(32), None);
        f.push(&kp(by), op, 41, &[]);
        let got = may_follow(&disputed, Some(kp(11).public_key()), &last(&f));
        assert_eq!(got.is_ok(), ok, "{got:?}");
    }
}

/// `sign_last_update` signs what is ours, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn we_never_sign_the_operators_update() {
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 2, 0).await;
    let lvs = c.updates.len() as u64 - 1;
    let fork = m.node.create_dispute_fork(&id(&c), lvs, false).unwrap();
    assert!(m.node.sign_last_update(&fork).is_err());
    assert_eq!(m.ledger(&fork).history.last(), Some(&last(&c)));
}

/// The operator is asked again for what the relay lacks, on a clock of its own: the fetch just
/// before it does not count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resync_is_due_whenever_the_relay_was_last_read() {
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 2, 0).await;
    let mut times = m.node.last_relay_fetch_times.lock().unwrap();
    times.insert(id(&c), Instant::now());
    drop(times);
    assert!(m.node.resync_due(&id(&c)));
    assert!(!m.node.resync_due(&id(&c)), "once per cooldown");
    let mut asked = m.node.last_resync_requests.lock().unwrap();
    *asked.get_mut(&id(&c)).unwrap() -= Node::RESYNC_COOLDOWN;
    drop(asked);
    assert!(m.node.resync_due(&id(&c)));
}

pub(super) fn state_of(us: &[SignedLedgerUpdate]) -> LedgerState {
    let Ok(LedgerOperation::LedgerOpen {
        operator_id,
        reserves_id,
        genesis_block,
        ..
    }) = LedgerOperation::tlv_decode(&us[0].message)
    else {
        panic!("no LedgerOpen")
    };
    let mut s = LedgerState::new(operator_id, reserves_id, genesis_block);
    for u in us {
        s.apply_update_in_place(u).unwrap();
    }
    s
}

/// Whether a replica holding `history` takes `update` next, as far as signatures go.
fn takes(history: &[SignedLedgerUpdate], update: &SignedLedgerUpdate) -> bool {
    let after = history.last().map(|u| u.operator_id);
    update.verify_authentic().is_ok() && may_follow(&state_of(history), after, update).is_ok()
}

const VECTOR: &str = include_str!("../../tests/vectors/update_acceptance.json");

/// `update_acceptance.json`, shared with cl-deposits and the spec.
#[test]
fn update_acceptance_vector() {
    let v: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
    let update = |h: &serde_json::Value| {
        SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap()
    };
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 12);
    for c in cases {
        let chain = v["chains"][c["after"].as_str().unwrap()]
            .as_array()
            .unwrap();
        let history: Vec<_> = chain.iter().map(update).collect();
        assert_eq!(
            takes(&history, &update(&c["update"])),
            c["accepted"].as_bool().unwrap(),
            "{}",
            c["name"]
        );
    }
}

/// Write the vector: `cargo test -p deposits-node --lib write_update_acceptance -- --ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "writes tests/vectors/update_acceptance.json"]
async fn write_update_acceptance_vector() {
    let net = TestNet::new(2000).await;
    let ms = [kp(10), kp(11), kp(12)];
    let w = ms[0];
    let mut active = ledger(&net, &ms, 1);
    let genuine = last(&active);
    active.updates.pop();

    let mut won = active.clone();
    let lvs = won.updates.len() as u64 - 1;
    for (op, h) in [
        (
            LedgerOperation::DisputeEnter {
                last_valid_sequence: lvs,
                reason: "quorum_expired".into(),
                anchor_block_hash: None,
                anchor_block_height: None,
                fraud_proof_hash: None,
                fraud_proof: None,
            },
            1100,
        ),
        (
            LedgerOperation::DisputeArmed {
                armed_block: 1102,
                commitment_hash: [1; 20],
                target_reserves: "t".into(),
                replacement_collateral: None,
                rearm_round: None,
            },
            1102,
        ),
        (
            LedgerOperation::DisputeAcquire {
                new_custodian: w.public_key(),
                claim_txid: [3; 32],
                new_reserves_address: "bcrt1qclaim".into(),
                confiscation_txid: Some([4; 32]),
            },
            1200,
        ),
    ] {
        won.push(&w, op, h, &[]);
    }
    for k in &[kp(20), kp(21), kp(22)] {
        let lid = hex::encode(Chain::open(k, "bcrt1qown", 0, 0).id);
        let op = add(&won, &w, k, &lid, None);
        won.push(&w, op, 1201, &[]);
    }
    // The custodian's QuorumBegin at `height`, cosigned by `by`.
    let begin = |height: u32, by: &[&Keypair]| {
        use deposits_core::messages::QuorumMemberRef;
        let refs = [kp(20), kp(21), kp(22)]
            .iter()
            .map(|k| {
                let lid = hex::encode(Chain::open(k, "bcrt1qown", 0, 0).id);
                QuorumMemberRef::new(k.public_key(), lid)
            })
            .collect();
        let members = [kp(20), kp(21), kp(22)];
        let spec = super::acquisition_rules::VaultSpec {
            members: members.iter().map(|k| k.public_key().to_string()).collect(),
            quorum_expiry: height + 1000,
            ledger_hash: hex::encode(won.tip()),
            protocol_version: deposits_core::ruleset::CURRENT.into(),
        };
        let out = spec
            .output(&w.public_key(), bitcoin::Network::Regtest)
            .unwrap();
        let vault = net.chain.fund(out.script_pubkey(), 50_000);
        let op = super::acquisition_tests::begin(
            out.address.to_string(),
            vault,
            &spec,
            refs,
            20_000_000,
            30_000_000,
        );
        let mut c = won.clone();
        c.push(&w, op, height, by);
        last(&c)
    };
    let enter = |by: &Keypair| {
        let mut f = active.clone();
        let op = LedgerOperation::DisputeEnter {
            last_valid_sequence: lvs,
            reason: "quorum_expired".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: None,
            fraud_proof: None,
        };
        f.push(by, op, 1100, &[]);
        last(&f)
    };
    let cosigned = |height: u32, by: &[&Keypair]| {
        let mut f = active.clone();
        let op = add(&f, &kp(OP), &kp(50), &"ab".repeat(32), None);
        f.push(&kp(OP), op, height, by);
        last(&f)
    };
    let [forged, altered, bare] = impostors(&genuine);
    let (a, b, c3) = (kp(20), kp(21), kp(22));
    let cases = [
        ("the operator's, cosigned by its quorum", "active", genuine.clone()),
        ("not signed by the operator", "active", forged),
        ("a cosignature's member_ledger_hash altered, which the operator's signature does not cover", "active", altered),
        ("the operator's, with no cosignature", "active", bare),
        ("the operator's, one cosignature short of the majority", "active", cosigned(30, &[&ms[0]])),
        ("cosigned by one outside the quorum", "active", cosigned(30, &[&ms[0], &ms[1], &kp(66)])),
        ("720 blocks past the expiry the minority is enough", "active", cosigned(1720, &[&ms[2]])),
        ("8064 past it the operator is alone", "active", cosigned(9064, &[])),
        ("a member's DisputeEnter needs no cosignature", "active", enter(&ms[1])),
        ("a stranger's DisputeEnter", "active", enter(&kp(66))),
        ("the acquirer's first QuorumBegin with no cosignature (76 such on regtest to height 90132, 2026-12)", "acquired", begin(1300, &[])),
        ("the same, one short of the majority of the members it seats", "acquired", begin(1300, &[&a])),
        ("the same, cosigned by their majority", "acquired", begin(1300, &[&a, &b])),
        ("the same, cosigned by the members of the quorum the dispute ended", "acquired", begin(1300, &[&ms[0], &ms[1]])),
        ("the same 4032 past the inherited expiry: one is enough", "acquired", begin(5032, &[&c3])),
        ("and none there", "acquired", begin(5032, &[])),
        ("the same 8064 past it: the custodian is alone", "acquired", begin(9064, &[])),
    ];
    let hexes = |us: &[SignedLedgerUpdate]| -> Vec<String> {
        us.iter().map(|u| hex::encode(u.tlv_encode())).collect()
    };
    let cases: Vec<_> = cases
        .iter()
        .map(|(name, after, u)| {
            let chain = if *after == "active" { &active } else { &won };
            serde_json::json!({
                "name": name, "after": after, "update": hex::encode(u.tlv_encode()),
                "accepted": takes(&chain.updates, u),
            })
        })
        .collect();
    let v = serde_json::json!({
        "_doc": "DEP-02 §Co-signing, DEP-05 §Lifecycle: whether a replica takes an update next, judged by its signatures alone. Shared cl-deposits / deposits-rust vector. `chains`: the updates (TLV hex) a replica holds; `cases`: an `update` that follows the last of `after`, and whether it is `accepted`. `active`: a ledger whose quorum of three expires at height 1000. `acquired`: the same after a member disputed and acquired it and staged three others, its QuorumBegin not yet recorded. A refused update changes nothing and accuses no one.",
        "chains": { "active": hexes(&active.updates), "acquired": hexes(&won.updates) },
        "cases": cases,
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/update_acceptance.json"
    );
    std::fs::write(path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}

/// A catch-up goes on from the pages an earlier one left when its time ran out, and ends where one
/// in a single run does. The pages alone are never a replica, not even where they hold the
/// `LedgerOpen` (an operator's heal sends its oldest updates out again, newest on the relay): what is
/// installed is the chain the whole walk read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_catch_up_goes_on_from_one_cut_short() {
    for healed in [false, true] {
        let net = TestNet::new(100).await;
        let (m, c) = member(&net, 12, 12).await;
        let mut newest_first = c.updates.clone();
        if healed {
            m.node.handler.ledgers.lock().unwrap().remove(&id(&c));
            m.node.handler.forget_persisted(&id(&c));
        } else {
            newest_first.reverse();
        }
        publish_old(&net, &newest_first).await;
        let filter = nostr_sdk::Filter::new()
            .kind(nostr_sdk::Kind::Custom(crate::nostr::KIND_LEDGER_UPDATE))
            .limit(4);
        let p = publisher(&net).await;
        let wait = Some(Duration::from_secs(10));
        let read = p.client().fetch_events(vec![filter], wait).await.unwrap();
        assert_eq!(read.len(), 4);
        {
            let mut walk = m.node.relay_walks.begin(&id(&c));
            let ids = read.iter().map(|e| e.id).collect();
            walk.add(ids, newest_first[..4].to_vec()).await;
            walk.next(read.iter().map(|e| e.created_at.as_u64()).min().unwrap());
        }
        let held = || m.node.get_ledger(&id(&c)).map(|l| l.history);
        let before = held();
        let lid = id(&c);
        let cut = m.node.reimport_joined_ledger(&lid);
        assert!(tokio::time::timeout(Duration::ZERO, cut).await.is_err());
        assert!(held() == before, "pages of a walk cut short were installed");
        assert!(m.node.relay_walks.unfinished(&id(&c)));

        m.node.reimport_joined_ledger(&id(&c)).await.unwrap();
        assert!(!m.node.relay_walks.unfinished(&id(&c)));
        holds(&m, &c).await;
    }
}

/// A member that is up to date, or short only of recent updates, reads the relay back to the time
/// of its tip's block and no further; but while its chain does not show the vault unspent, to the
/// end, where a winner's branch may lie.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_walk_ends_below_our_tip_only_while_the_vault_is_unspent() {
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 6, 0).await;
    publish_old(&net, &c.updates).await;
    let now = nostr_sdk::Timestamp::now().as_u64();
    let hours_ago = |h: u64| now - h * 3600;
    let p = publisher(&net).await;
    let mut junk = last(&c);
    for i in 0..300 {
        junk.operator_signature = [(i % 251) as u8; 64];
        let at = hours_ago(10) - i;
        p.broadcast_ledger_update_at(&junk, Some(at)).await.unwrap();
    }
    let ledger = m.node.get_ledger(&id(&c)).unwrap();
    let height = ledger.history.last().unwrap().block_height;
    let vault = crate::node::vault_watch::current_vault(&ledger.history).unwrap().0;
    let pages = async || {
        let read = &m.node.relay_walks.pages_read;
        read.store(0, std::sync::atomic::Ordering::Relaxed);
        m.node.reimport_joined_ledger(&id(&c)).await.unwrap();
        holds(&m, &c).await;
        read.load(std::sync::atomic::Ordering::Relaxed)
    };
    let passed = async |down_to, behind| {
        let id = id(&c);
        m.node.walk_passed_our_tip(&id, height, down_to, behind).await
    };

    assert!(pages().await > 1, "no time known for the block");
    assert_eq!(passed(hours_ago(10), false).await, None);

    net.chain.block_times.lock().unwrap().insert(height, now);
    assert_eq!(pages().await, 1);
    assert_eq!(passed(hours_ago(10), false).await, Some(true));
    assert_eq!(passed(hours_ago(2), false).await, Some(false));
    // updates past the one we lack: it is there, if its operator's clock is slow
    assert_eq!(passed(hours_ago(10), true).await, Some(false));
    assert_eq!(passed(hours_ago(25), true).await, Some(true));

    // a chain source that does not answer, and one that knows no such output
    net.chain.unread.lock().unwrap().insert(vault.txid);
    assert_eq!(passed(hours_ago(10), false).await, None);
    net.chain.unread.lock().unwrap().clear();
    net.chain.hidden.lock().unwrap().insert(vault.txid);
    assert!(pages().await > 1);
    net.chain.hidden.lock().unwrap().clear();
    assert_eq!(pages().await, 1);

    // spent, and by nothing our chain records
    net.chain.confirm(bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: vault,
            ..Default::default()
        }],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1000),
            script_pubkey: Default::default(),
        }],
    });
    assert_eq!(passed(hours_ago(10), false).await, None);
    assert!(pages().await > 1);
}

/// `nostr dispute status`: who disputes a ledger is for its members to say, and who took it over for
/// its own chain. A stranger's acquire turned "do not deposit" into "it is safe to create deposits".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_neither_opens_nor_settles_a_dispute() {
    use crate::node_cli::nostr_commands::dispute_report;
    let net = TestNet::new(100).await;
    let members = [kp(10), kp(11), kp(12)];
    let c = ledger(&net, &members, 1);
    let lvs = c.updates.len() as u64 - 1;
    let enter = LedgerOperation::DisputeEnter {
        last_valid_sequence: lvs,
        reason: "equivocation".into(),
        anchor_block_hash: None,
        anchor_block_height: None,
        fraud_proof_hash: None,
        fraud_proof: None,
    };
    let branch = |by: &Keypair, ops: Vec<LedgerOperation>| {
        let mut f = c.clone();
        for op in ops {
            f.push(by, op, 60, &[]);
        }
        f.updates[c.updates.len()..].to_vec()
    };
    let stranger = kp(66);
    let takes_over = LedgerOperation::DisputeAcquire {
        new_custodian: stranger.public_key(),
        claim_txid: [7; 32],
        new_reserves_address: "x".into(),
        confiscation_txid: None,
    };
    let theirs = branch(&stranger, vec![enter.clone(), takes_over]);
    let says = |updates: &[SignedLedgerUpdate]| {
        dispute_report(deposits_core::standing::standing(updates, &id(&c))).join("\n")
    };
    let with = |more: &[SignedLedgerUpdate]| says(&[c.updates.clone(), more.to_vec()].concat());
    assert!(with(&theirs).contains("NONE SEEN"), "no dispute of a member's");
    let disputed = with(&[theirs, branch(&kp(11), vec![enter])].concat());
    let who = kp(11).public_key().to_string();
    assert!(disputed.contains("STATUS: DISPUTED") && disputed.contains(&who), "{disputed}");
    assert!(!disputed.contains("changed hands"), "{disputed}");
    assert!(says(&c.updates[1..]).contains("UNKNOWN"), "without its beginning nothing is said");
}

const FORK_COSIGN: &str = include_str!("../../tests/vectors/fork_cosign.json");

/// What a fork's update must carry: `fork_cosign.json`, shared with cl-deposits and the spec. A
/// member's fork has no active quorum and nothing staged (DEP-06 §Phase 4), so after its entry, armed
/// or yielded, nothing it does needs a cosignature, whatever the height, and a cosignature by the
/// quorum the dispute ended is one by an outsider. deposits-rust kept that quorum active until the
/// acquire, so a fork state asked the old majority before the expiry and refused value-moving
/// operations past it (7,082 recorded (update, height) pairs, 2026-12-22); cl-deposits never did.
#[test]
fn fork_cosign_vector() {
    use deposits_core::cosign_threshold::cosign_requirement;
    let v: serde_json::Value = serde_json::from_str(FORK_COSIGN).unwrap();
    let update = |h: &serde_json::Value| {
        SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap()
    };
    let chain: Vec<SignedLedgerUpdate> = v["chain"].as_array().unwrap().iter().map(update).collect();
    let cases = v["cases"].as_array().unwrap();
    for c in cases {
        let state = state_of(&chain[..c["after"].as_u64().unwrap() as usize]);
        let op = LedgerOperation::tlv_decode(&hex::decode(c["op"].as_str().unwrap()).unwrap()).unwrap();
        let r = cosign_requirement(&state, &op, c["height"].as_u64().unwrap() as u32);
        assert_eq!(
            (r.required_sigs as u64, r.allowed),
            (c["required"].as_u64().unwrap(), c["allowed"].as_bool().unwrap()),
            "{}",
            c["name"]
        );
    }
    assert_eq!(cases.len(), 14);
}

/// Write the vector: `cargo test -p deposits-node --lib write_fork_cosign -- --ignored`. The
/// requirements are stated here, by hand.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "writes tests/vectors/fork_cosign.json"]
async fn write_fork_cosign_vector() {
    let net = TestNet::new(2000).await;
    let ms = [kp(10), kp(11), kp(12)];
    let mut f = ledger(&net, &ms, 1);
    f.updates.pop();
    let active = f.updates.len() as u64;
    let lvs = active - 1;
    let d = &ms[1];
    f.push(
        d,
        LedgerOperation::DisputeEnter {
            last_valid_sequence: lvs,
            reason: "quorum_expired".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: None,
            fraud_proof: None,
        },
        1100,
        &[],
    );
    let entered = f.updates.len() as u64;
    let seat = add(&f, d, &kp(30), &hex::encode(Chain::open(&kp(30), "bcrt1qown", 0, 0).id), None);
    f.push(d, seat.clone(), 1101, &[]);
    f.push(
        d,
        LedgerOperation::DisputeArmed {
            armed_block: 1102,
            commitment_hash: [1; 20],
            target_reserves: "t".into(),
            replacement_collateral: None,
            rearm_round: None,
        },
        1102,
        &[],
    );
    let armed = f.updates.len() as u64;
    f.push(
        d,
        LedgerOperation::DisputeYield {
            lost_to: Some([2; 32]),
            reestablished: None,
            excluded_by: None,
            superseded_by: None,
        },
        1110,
        &[],
    );
    let yielded = f.updates.len() as u64;
    let probe_seat = add(&f, d, &kp(31), &hex::encode(Chain::open(&kp(31), "bcrt1qown", 0, 0).id), None);
    // what a requirement reads of it is its kind (value-moving), not its deposit
    let fee = LedgerOperation::FeeCollect { deposit_id: [7; 16], amount: 1, block_height: 1100, commitment: None };
    // (name, after, op, height, required, allowed): a quorum of three expiring at 1000
    let cases: Vec<(&str, u64, &LedgerOperation, u32, u64, bool)> = vec![
        ("the chain, a QuorumAddMember before the expiry: its majority", active, &probe_seat, 500, 2, true),
        ("the chain, a FeeCollect before the expiry: its majority", active, &fee, 500, 2, true),
        ("the chain, a FeeCollect 720 past the expiry: not cosignable", active, &fee, 1720, 0, false),
        ("entered, a QuorumAddMember before the expiry: none", entered, &probe_seat, 500, 0, true),
        ("entered, a FeeCollect before the expiry: none", entered, &fee, 500, 0, true),
        ("entered, a FeeCollect 720 past the expiry: none", entered, &fee, 1720, 0, true),
        ("entered, a QuorumAddMember 8064 past the expiry: none", entered, &probe_seat, 9064, 0, true),
        ("entered and seating, a QuorumAddMember: none", entered + 1, &probe_seat, 1101, 0, true),
        ("armed, a QuorumAddMember before the expiry: none", armed, &probe_seat, 500, 0, true),
        ("armed, a FeeCollect 720 past the expiry: none", armed, &fee, 1720, 0, true),
        ("yielded, a QuorumAddMember before the expiry: none", yielded, &probe_seat, 500, 0, true),
        ("yielded, a FeeCollect before the expiry: none", yielded, &fee, 500, 0, true),
        ("yielded, a FeeCollect 720 past the expiry: none", yielded, &fee, 1720, 0, true),
        ("yielded, a QuorumAddMember 8064 past the expiry: none", yielded, &probe_seat, 9064, 0, true),
    ];
    let cases: Vec<_> = cases
        .iter()
        .map(|(name, after, op, height, required, allowed)| {
            serde_json::json!({
                "name": name, "after": after, "op": hex::encode(op.tlv_encode()), "height": height,
                "required": required, "allowed": allowed,
            })
        })
        .collect();
    let v = serde_json::json!({
        "_doc": "DEP-06 §Phase 4, DEP-05 §Lifecycle: how many cosignatures an operation needs on a member's fork. Shared cl-deposits / deposits-rust vector. `chain`: the updates (TLV hex) of a ledger whose quorum of three expires at height 1000, then a member's DisputeEnter, a QuorumAddMember seating one of its own, its DisputeArmed and its DisputeYield. `cases`: the state after the first `after` updates, an operation `op` (TLV hex) at `height`, and its requirement: `required` cosignatures, `allowed` whether any threshold cosigns it. A fork has no active quorum, so after the entry nothing needs one. Requirements stated by hand.",
        "chain": f.updates.iter().map(|u| hex::encode(u.tlv_encode())).collect::<Vec<_>>(),
        "cases": cases,
    });
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/fork_cosign.json");
    std::fs::write(path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}
