//! An operator whose data dir is lost and restored, empty or from an older backup, and then
//! serves requests: whether it signs a second update at a sequence it has used (DEP-06 proof 3,
//! Equivocation: its collateral), by what its relay holds and whether its signer survived.

use super::acquisition_tests::kp;
use super::request_auth::tests::Quorum;
use super::test_net::{ask, Chain, TestNode};
use deposits_core::tlv::TlvEncode;
use deposits_core::SignedLedgerUpdate;

/// What a restore came to.
struct Outcome {
    /// The restored operator's tip before the request, if it holds its ledger at all.
    held: Option<u64>,
    /// The tip the members hold.
    members_at: u64,
    answer: Option<(bool, String)>,
    /// Each pair of updates the operator signed at one sequence, wherever they are (the relay,
    /// its own ledger, a member's), with the verdict on the pair as an Equivocation proof.
    twice: Vec<(u64, Result<(), String>)>,
}

/// `members`: 3, a begun ledger whose quorum cosigns credits; 4, the same and what is asked is a
/// `quorum_remove`; 0, a ledger not yet begun, whose updates the operator signs alone.
/// `backup`: the restored dir holds the ledger less its last `n` updates; `None`, nothing.
/// `relay_behind`: the relay has lost the ledger's last update, which the members hold.
/// `caught_up`: the startup catch-up (`catch_up_owned_ledgers_at_startup`, which `Node::run`
/// starts in the background) has finished before the request arrives.
async fn restore(
    members: u8,
    op_signer: bool,
    backup: Option<usize>,
    relay_behind: bool,
    caught_up: bool,
) -> Outcome {
    // with members, credits the quorum cosigns; alone, on a ledger not yet begun, what the
    // operator signs by itself
    let (net, op, ms, id, deposit) = if members > 0 {
        let Quorum { net, op, ms, id, deposit } = Quorum::built(op_signer, false, members).await;
        (net, op, ms, id, deposit)
    } else {
        let net = super::test_net::TestNet::new(100).await;
        let mut op = match op_signer {
            true => net.node_with_signer(1).await,
            false => net.node(1).await,
        };
        let c = Chain::open(&op.kp, "bcrt1qopen", 1_000_000_000, 1_000_000_000);
        op.hold(&c);
        op.start().await;
        (net, op, Vec::new(), hex::encode(c.id), String::new())
    };
    let opk = op.kp;
    for u in &op.ledger(&id).history {
        op.node.nostr.broadcast_ledger_update_at(u, None).await.unwrap();
    }
    let act = |n: u8| match members {
        0 | 4 => ("quorum_remove", serde_json::json!({"member_pubkey": kp(60 + n).public_key().to_string()})),
        _ => (
            "deposit_credit",
            serde_json::json!({"deposit_id": deposit, "amount_msats": 1000, "invoice_id": format!("credit {n}")}),
        ),
    };
    for n in [1, 2] {
        let (action, params) = act(n);
        let r = ask(&net, &opk.secret_key(), &id, action, params, 20).await.unwrap();
        assert!(r.success, "{:?}", r.error);
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let full = op.ledger(&id).history;
    let tip = full.last().unwrap().clone();
    let old_dir = op.node.data_dir.clone();
    let (opener, reserves) = (op.ledger(&id).state.operator_key, op.ledger(&id).state.reserves_key.clone());
    drop(op);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    if relay_behind {
        use base64::Engine as _;
        use deposits_core::tlv::TlvDecode;
        let seq = tip.sequence_number;
        super::test_net::lose(&net.relay, move |e| {
            base64::engine::general_purpose::STANDARD
                .decode(&e.content)
                .ok()
                .and_then(|b| SignedLedgerUpdate::tlv_decode(&b).ok())
                .is_some_and(|u| u.sequence_number == seq)
        });
    }
    // the restored machine
    let net2 = net.on(net.relay.clone());
    let mut op2: TestNode = if op_signer {
        let dir = net2.config(1).data_dir;
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(old_dir.join("anti_equivocation.json"), dir.join("anti_equivocation.json")).unwrap();
        net2.node_with_signer(1).await
    } else {
        net2.node(1).await
    };
    assert_eq!(op2.pk(), opk.public_key());
    if let Some(n) = backup {
        op2.hold(&Chain {
            id: hex::decode(&id).unwrap().try_into().unwrap(),
            opener,
            reserves,
            updates: full[..full.len() - n].to_vec(),
        });
    }
    op2.start().await;
    if caught_up {
        op2.node.catch_up_owned_ledgers_at_startup().await;
    }
    let held = op2.node.get_ledger(&id).map(|l| l.state.sequence);
    let (action, params) = act(3);
    let r = ask(&net, &opk.secret_key(), &id, action, params, 12).await;
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    // every update the operator signed, wherever it is
    let judge = net.node(77).await;
    let mut signed: Vec<SignedLedgerUpdate> = full.clone();
    signed.extend(judge.node.fetch_all_ledger_updates_paginated(&id).await);
    if let Some(l) = op2.node.get_ledger(&id) {
        signed.extend(l.history.iter().cloned());
    }
    for m in &ms {
        signed.extend(m.ledger(&id).history);
    }
    signed.retain(|u| u.operator_id == opk.public_key() && u.verify_operator_signature().is_ok());
    let mut twice = Vec::new();
    for a in &full {
        for b in signed.iter().filter(|b| {
            b.sequence_number == a.sequence_number && b.content_hash != a.content_hash
        }) {
            let proof = deposits_core::fraud::FraudProof {
                proof_type: deposits_core::fraud::FraudProofType::Equivocation,
                accused: hex::encode(a.operator_id.serialize()),
                ledger_id: id.clone(),
                evidence: deposits_core::fraud::FraudEvidence::Equivocation {
                    sequence: a.sequence_number,
                    update_a_hex: hex::encode(a.tlv_encode()),
                    update_b_hex: hex::encode(b.tlv_encode()),
                },
            };
            let verdict = deposits_core::fraud::verify_equivocation(&proof, &full);
            if !twice.iter().any(|(s, _)| *s == a.sequence_number) {
                twice.push((a.sequence_number, verdict));
            }
        }
    }
    let members_at = ms.iter().map(|m| m.ledger(&id).state.sequence).max().unwrap_or(tip.sequence_number);
    let out = Outcome {
        held,
        members_at,
        answer: r.map(|r| (r.success, r.error.unwrap_or_default())),
        twice,
    };
    eprintln!(
        "RESTORE members {members} signer {op_signer} backup {backup:?} relay_behind {relay_behind} caught_up {caught_up}: \
         original tip {}, restored held {:?}, members at {}, answer {:?}, signed twice {:?}",
        tip.sequence_number, out.held, out.members_at, out.answer, out.twice
    );
    out
}

/// (a) An empty dir: the node holds no ledger of its own, reads none back from the relay, whole
/// or not, answers nothing for it and signs nothing. Safe, and out of service until its ledger
/// is put back by hand.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restored_empty_an_operator_holds_no_ledger_and_signs_nothing() {
    for behind in [false, true] {
        let o = restore(3, false, None, behind, true).await;
        assert_eq!((o.held, o.answer.is_some()), (None, false));
        assert!(o.twice.is_empty(), "{:?}", o.twice);
    }
}

/// (c) An older backup, the relay whole: it takes its own updates back from the relay, with the
/// startup catch-up finished or the request arriving first, and signs the next sequence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restored_from_an_older_backup_an_operator_takes_its_tail_from_the_relay() {
    for (members, caught_up) in [(3, true), (3, false), (4, false), (0, true), (0, false)] {
        let o = restore(members, false, Some(1), false, caught_up).await;
        assert_eq!(o.answer.as_ref().map(|a| a.0), Some(true), "{:?}", o.answer);
        assert!(o.twice.is_empty(), "{:?}", o.twice);
    }
}

/// (b) An older backup and a relay that has lost the last update, which the members hold: the
/// operator drafts the sequence again, the members cosign nothing at a sequence they hold, and
/// the operator signs only what its quorum has cosigned (`LedgerActor`: operator-sign after the
/// cosignatures). Nothing signed twice; nothing recorded until its tail is put back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn behind_its_members_an_operator_gets_no_cosignature_and_signs_nothing() {
    for members in [3, 4] {
        let o = restore(members, false, Some(1), true, true).await;
        assert_eq!(o.held.map(|h| h + 1), Some(o.members_at), "one behind its members");
        assert!(o.answer.as_ref().is_none_or(|a| !a.0), "{:?}", o.answer);
        assert!(o.twice.is_empty(), "{:?}", o.twice);
    }
}

/// What convicts: an update the operator signed alone (a ledger not yet begun: no member holds
/// it), gone from the backup and from the relay. Nothing the node can read says the sequence is
/// used; it signs it again, and the two are an Equivocation any judge accepts. Only a signer
/// that outlived the data dir knows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_signed_alone_and_lost_everywhere_is_signed_twice() {
    let o = restore(0, false, Some(1), true, true).await;
    assert_eq!(o.answer.as_ref().map(|a| a.0), Some(true));
    assert_eq!(o.twice, vec![(o.held.unwrap() + 1, Ok(()))], "an Equivocation that verifies");
}

/// (d) The same, the key held by a deposits-signer that survived: its high-water mark
/// (`SeqPolicy`) refuses the second signature.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signer_that_survived_refuses_the_second_signature() {
    let o = restore(0, true, Some(1), true, true).await;
    let (ok, why) = o.answer.clone().expect("an answer");
    assert!(!ok && why.contains("seq regression"), "{why}");
    assert!(o.twice.is_empty(), "{:?}", o.twice);
    // and with the relay whole it goes on
    let o = restore(0, true, Some(1), false, false).await;
    assert_eq!(o.answer.as_ref().map(|a| a.0), Some(true), "{:?}", o.answer);
    assert!(o.twice.is_empty());
}

fn is_update(e: &nostr_sdk::Event) -> bool {
    use base64::Engine as _;
    use deposits_core::tlv::TlvDecode;
    base64::engine::general_purpose::STANDARD
        .decode(&e.content)
        .ok()
        .is_some_and(|b| SignedLedgerUpdate::tlv_decode(&b).is_ok())
}

/// An older backup, and a request that arrives before the node has read its own ledger back
/// (the relay's answer held back: it gives no update and never ends, `stall`). The operator
/// signs nothing on that ledger until the first read of it in this process has finished and it
/// could follow what the relays hold; meanwhile it refuses with the reason. It used to draft at
/// its backup's tip: alone, it signed the used sequence, a valid Equivocation.
/// Returns what the asker saw: before any read, after a read the relay did not answer, and after
/// a whole one.
async fn asked_before_the_read(members: u8) -> [(bool, String); 3] {
    let (net, op, ms, id, deposit) = if members > 0 {
        let Quorum { net, op, ms, id, deposit } = Quorum::built(false, false, members).await;
        (net, op, ms, id, deposit)
    } else {
        let net = super::test_net::TestNet::new(100).await;
        let mut op = net.node(1).await;
        let c = Chain::open(&op.kp, "bcrt1qopen", 1_000_000_000, 1_000_000_000);
        op.hold(&c);
        op.start().await;
        (net, op, Vec::new(), hex::encode(c.id), String::new())
    };
    let opk = op.kp;
    for u in &op.ledger(&id).history {
        op.node.nostr.broadcast_ledger_update_at(u, None).await.unwrap();
    }
    let act = |n: u8| match members {
        0 => ("quorum_remove", serde_json::json!({"member_pubkey": kp(60 + n).public_key().to_string()})),
        _ => (
            "deposit_credit",
            serde_json::json!({"deposit_id": deposit, "amount_msats": 1000, "invoice_id": format!("credit {n}")}),
        ),
    };
    for n in [1, 2] {
        let (action, params) = act(n);
        let r = ask(&net, &opk.secret_key(), &id, action, params, 20).await.unwrap();
        assert!(r.success, "{:?}", r.error);
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let full = op.ledger(&id).history;
    let (opener, reserves) = (op.ledger(&id).state.operator_key, op.ledger(&id).state.reserves_key.clone());
    drop(op);
    // the backup, one update short, as a start finds it on disk
    let net2 = net.on(net.relay.clone());
    let backup = net2.node(1).await;
    backup.hold(&Chain {
        id: hex::decode(&id).unwrap().try_into().unwrap(),
        opener,
        reserves,
        updates: full[..full.len() - 1].to_vec(),
    });
    drop(backup);
    super::test_net::stall(&net.relay, Some(is_update), false);
    let mut op2 = net2.node(1).await;
    assert_eq!(op2.ledger(&id).state.sequence + 1, full.last().unwrap().sequence_number);
    op2.start_unread().await;
    let said = |r: Option<crate::nostr::LedgerResponse>| {
        r.map_or((false, "no answer".to_string()), |r| (r.success, r.error.unwrap_or_default()))
    };
    let (action, params) = act(3);
    let first = said(ask(&net, &opk.secret_key(), &id, action, params, 12).await);
    let _ = op2.node.catch_up_owned_ledger(&id).await;
    let (action, params) = act(4);
    let second = said(ask(&net, &opk.secret_key(), &id, action, params, 12).await);
    // what it signed so far, against what it had signed before
    let twice = |signed: Vec<SignedLedgerUpdate>| -> Vec<(u64, Result<(), String>)> {
        let mut out = Vec::new();
        for a in &full {
            for b in signed.iter().filter(|b| {
                b.operator_id == a.operator_id
                    && b.verify_operator_signature().is_ok()
                    && b.sequence_number == a.sequence_number
                    && b.content_hash != a.content_hash
            }) {
                let proof = deposits_core::fraud::FraudProof {
                    proof_type: deposits_core::fraud::FraudProofType::Equivocation,
                    accused: hex::encode(a.operator_id.serialize()),
                    ledger_id: id.clone(),
                    evidence: deposits_core::fraud::FraudEvidence::Equivocation {
                        sequence: a.sequence_number,
                        update_a_hex: hex::encode(a.tlv_encode()),
                        update_b_hex: hex::encode(b.tlv_encode()),
                    },
                };
                out.push((a.sequence_number, deposits_core::fraud::verify_equivocation(&proof, &full)));
            }
        }
        out
    };
    let held_back = twice(op2.ledger(&id).history);
    eprintln!(
        "BEFORE THE READ members {members}: asked before any read {first:?}; after a read the relay did not answer {second:?}; signed twice {held_back:?}"
    );
    assert!(held_back.is_empty(), "it signed a used sequence: {held_back:?}");
    // the relay answers again
    super::test_net::stall(&net.relay, None, false);
    let mut third = (false, String::new());
    for _ in 0..5 {
        let _ = op2.node.catch_up_owned_ledger(&id).await;
        let (action, params) = act(5);
        third = said(ask(&net, &opk.secret_key(), &id, action, params, 15).await);
        if third.0 {
            break;
        }
    }
    eprintln!("BEFORE THE READ members {members}: after a whole read {third:?}");
    let now = op2.ledger(&id);
    assert!(twice(now.history.clone()).is_empty());
    assert_eq!(now.state.sequence, full.last().unwrap().sequence_number + 1, "the next sequence");
    drop(ms);
    [first, second, third]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_signs_nothing_on_its_ledger_before_it_has_read_it_back() {
    for members in [0, 3] {
        let [first, second, third] = asked_before_the_read(members).await;
        assert!(!first.0 && first.1.contains("has not read it back from its relays"), "{first:?}");
        assert!(!second.0 && second.1.contains("its relays returned nothing of it"), "{second:?}");
        assert!(third.0, "{third:?}");
    }
}
