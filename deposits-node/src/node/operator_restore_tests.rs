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

/// `members`: 3, a begun ledger whose quorum cosigns credits; 5, the same and what is asked is a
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
        0 | 5 => ("quorum_remove", serde_json::json!({"member_pubkey": kp(60 + n).public_key().to_string()})),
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
        // as a start marks what it loads from the disk, and `hold` does not: without it a request
        // that came before the read below was drafted at the old tip (6 of 90 loaded runs, 2026-12-24)
        op2.node.handler.own_ledger_opened(&id);
        op2.node.handler.opened_here.lock().unwrap().remove(&id);
    }
    op2.start().await;
    if caught_up {
        // (one read: the start's own goes on for as long as a ledger may not be signed on)
        let _ = op2.node.catch_up_owned_ledger(&id).await;
    }
    let held = op2.node.get_ledger(&id).map(|l| l.state.sequence);
    let (action, params) = act(3);
    let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let r = loop {
        let r = ask(&net, &opk.secret_key(), &id, action, params.clone(), 12).await;
        // asked before the read has finished: refused for now, and asked again
        let not_yet = |r: &crate::nostr::LedgerResponse| r.error.as_ref().is_some_and(|e| e.contains(crate::handler::OWN_NOT_READ_YET));
        if !r.as_ref().is_some_and(not_yet) || std::time::Instant::now() > until {
            break r;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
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
    for (members, caught_up) in [(3, true), (3, false), (5, false), (0, true), (0, false)] {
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
    for members in [3, 5] {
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
    assert!(!ok && why.contains("one behind its signed mark (seq 2)"), "{why}");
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
        assert!(!second.0 && second.1.contains("its relays could not be read"), "{second:?}");
        assert!(third.0, "{third:?}");
    }
}

/// The ledger not yet begun, three updates of the operator's alone on it and on the relay
/// (sequences 1 to 3 after the open): the net, the operator (running), its id and history.
async fn alone(op_signer: bool) -> (super::test_net::TestNet, TestNode, String, Vec<SignedLedgerUpdate>) {
    let net = super::test_net::TestNet::new(100).await;
    let mut op = match op_signer {
        true => net.node_with_signer(1).await,
        false => net.node(1).await,
    };
    let c = Chain::open(&op.kp, "bcrt1qopen", 1_000_000_000, 1_000_000_000);
    op.hold(&c);
    op.start().await;
    let id = hex::encode(c.id);
    for u in &op.ledger(&id).history {
        op.node.nostr.broadcast_ledger_update_at(u, None).await.unwrap();
    }
    for n in [1, 2, 3] {
        let r = remove(&net, &op, &id, n, 20).await;
        assert!(r.0, "{}", r.1);
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let full = op.ledger(&id).history;
    (net, op, id, full)
}

/// Ask the operator for a `quorum_remove`, which it signs alone: (done, the error).
async fn remove(net: &super::test_net::TestNet, op: &TestNode, id: &str, n: u8, secs: u64) -> (bool, String) {
    let params = serde_json::json!({"member_pubkey": kp(60 + n).public_key().to_string()});
    ask(net, &op.kp.secret_key(), id, "quorum_remove", params, secs)
        .await
        .map_or((false, "no answer".to_string()), |r| (r.success, r.error.unwrap_or_default()))
}

/// The pairs among `signed` and `full` that the operator signed at one sequence, each with the
/// verdict on it as an Equivocation proof.
fn signed_twice(id: &str, full: &[SignedLedgerUpdate], signed: &[SignedLedgerUpdate]) -> Vec<(u64, Result<(), String>)> {
    let mut out = Vec::new();
    for a in full {
        for b in signed.iter().filter(|b| {
            b.operator_id == a.operator_id
                && b.verify_operator_signature().is_ok()
                && b.sequence_number == a.sequence_number
                && b.content_hash != a.content_hash
        }) {
            let proof = deposits_core::fraud::FraudProof {
                proof_type: deposits_core::fraud::FraudProofType::Equivocation,
                accused: hex::encode(a.operator_id.serialize()),
                ledger_id: id.to_string(),
                evidence: deposits_core::fraud::FraudEvidence::Equivocation {
                    sequence: a.sequence_number,
                    update_a_hex: hex::encode(a.tlv_encode()),
                    update_b_hex: hex::encode(b.tlv_encode()),
                },
            };
            out.push((a.sequence_number, deposits_core::fraud::verify_equivocation(&proof, full)));
        }
    }
    out
}

/// What the second machine has of the first's record of what it signed.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Kept {
    /// Nothing: a key held in the daemon, its signed marks gone with the data dir.
    Nothing,
    /// A deposits-signer that outlived the data dir, with its `anti_equivocation.json`.
    Signer,
    /// A key held in the daemon, its signed marks file kept.
    Marks,
    /// That file as an older backup of the data dir holds it: its marks at the backup's tip.
    OlderMarks,
    /// That file cut off in the middle.
    Torn,
    /// That file there and empty.
    Empty,
}

/// (Set the relay as the second machine is to find it first: a node subscribes as it is made.)
/// A second machine for the operator's key on `net`'s relay, started from a data dir that holds
/// its ledger less the last `short` updates, and `kept` of the first's signed record.
async fn from_backup(
    net: &super::test_net::TestNet,
    old: TestNode,
    id: &str,
    full: &[SignedLedgerUpdate],
    short: usize,
    kept: Kept,
) -> (super::test_net::TestNet, TestNode) {
    let net2 = net.on(net.relay.clone());
    let l = old.ledger(id);
    let dir = net2.config(1).data_dir;
    std::fs::create_dir_all(&dir).unwrap();
    let marks = std::fs::read(old.node.data_dir.join("anti_equivocation.json"));
    // the first machine is gone before the second exists: one that still ran would answer it
    let gone = std::sync::Arc::downgrade(&old.node);
    drop(old);
    for n in 0.. {
        if gone.upgrade().is_none() {
            break;
        }
        assert!(n < 300, "the first machine is still there");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    {
        let backup = net2.node(1).await;
        backup.hold(&Chain {
            id: hex::decode(id).unwrap().try_into().unwrap(),
            opener: l.state.operator_key,
            reserves: l.state.reserves_key.clone(),
            updates: full[..full.len() - short].to_vec(),
        });
    }
    // (the node that wrote the backup began a record of its own: the first machine's replaces it)
    let file = dir.join("anti_equivocation.json");
    let _ = std::fs::remove_file(&file);
    match kept {
        Kept::Nothing => {}
        Kept::Signer | Kept::Marks => std::fs::write(&file, marks.expect("the first machine's record")).unwrap(),
        Kept::OlderMarks => {
            let at = &full[full.len() - short - 1];
            let marks = serde_json::json!({
                "operator": { id: at.sequence_number },
                "cosigner": {},
                "operator_digest": { id: hex::encode(at.operator_digest()) },
            });
            std::fs::write(&file, marks.to_string()).unwrap()
        }
        Kept::Torn => {
            let m = marks.expect("the first machine's record");
            std::fs::write(&file, &m[..m.len() / 2]).unwrap()
        }
        Kept::Empty => std::fs::write(&file, b"").unwrap(),
    }
    let op2 = match kept {
        Kept::Signer => net2.node_with_signer(1).await,
        _ => net2.node(1).await,
    };
    (net2, op2)
}

/// The relays hold nothing of the ledger any more (wiped, or new ones). What says the data dir is
/// whole is the signer's mark, the highest sequence it signed as this ledger's operator, kept
/// where the data dir is not: equal to our tip, nothing newer exists, and the operator signs
/// and sends its ledger to the relays again. A dir behind the mark, or no mark at all (the key in
/// the daemon's own process): not signing, each with its own words.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_relays_that_hold_nothing_the_signers_mark_says_whether_the_dir_is_whole() {
    // the mark is our tip
    let (net, op, id, full) = alone(true).await;
    super::test_net::lose(&net.relay, |_| true);
    let (net2, mut op2) = from_backup(&net, op, &id, &full, 0, Kept::Signer).await;
    op2.start().await;
    let mut said = (false, String::new());
    for _ in 0..6 {
        said = remove(&net, &op2, &id, 4, 10).await;
        if said.0 {
            break;
        }
    }
    eprintln!("RELAYS HOLD NOTHING, mark at the tip: {said:?}");
    assert!(said.0, "{said:?}");
    let judge = net.node(77).await;
    let back = judge.node.fetch_all_ledger_updates_paginated(&id).await;
    assert_eq!(back.len(), full.len() + 1, "the ledger is on the relays again");
    drop(net2);

    // the dir is behind the mark
    let (net, op, id, full) = alone(true).await;
    super::test_net::lose(&net.relay, |_| true);
    let (_net2, mut op2) = from_backup(&net, op, &id, &full, 1, Kept::Signer).await;
    op2.start_unread().await;
    let _ = op2.node.catch_up_owned_ledger(&id).await;
    let said = remove(&net, &op2, &id, 4, 10).await;
    eprintln!("RELAYS HOLD NOTHING, dir behind the mark: {said:?}");
    assert!(!said.0 && said.1.contains("is one behind its signed mark (seq 3)") && said.1.contains("restore"), "{said:?}");
    assert!(signed_twice(&id, &full, &op2.ledger(&id).history).is_empty());

    // no mark
    let (net, op, id, full) = alone(false).await;
    super::test_net::lose(&net.relay, |_| true);
    let (_net2, mut op2) = from_backup(&net, op, &id, &full, 0, Kept::Nothing).await;
    op2.start_unread().await;
    let _ = op2.node.catch_up_owned_ledger(&id).await;
    let said = remove(&net, &op2, &id, 4, 10).await;
    eprintln!("RELAYS HOLD NOTHING, no mark: {said:?}");
    assert!(
        !said.0 && said.1.contains("was begun from this data dir, not by a signature"),
        "{said:?}"
    );
}

fn is_the_third(e: &nostr_sdk::Event) -> bool {
    use base64::Engine as _;
    use deposits_core::tlv::TlvDecode;
    base64::engine::general_purpose::STANDARD
        .decode(&e.content)
        .ok()
        .and_then(|b| SignedLedgerUpdate::tlv_decode(&b).ok())
        .is_some_and(|u| u.sequence_number == 3)
}

/// The backup is at sequence 2 of 3. A relay that never ends its answer is no read: nothing is
/// signed, with a mark or without. One that ends it and leaves out sequence 3 reads as a whole
/// ledger: with a mark (3) the dir is behind it, whatever the relays say. Without one nothing the
/// node can read says 3 is used, it signs 3 again, and the pair is a valid Equivocation: what
/// remains for a key that has no mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_that_lacks_our_last_update_is_caught_by_the_mark_or_by_not_ending() {
    for kept in [Kept::Signer, Kept::Marks, Kept::Nothing] {
        for ends in [false, true] {
            let (net, op, id, full) = alone(kept == Kept::Signer).await;
            if ends {
                super::test_net::lose(&net.relay, is_the_third);
            } else {
                super::test_net::stall(&net.relay, Some(is_the_third), false);
            }
            let (_net2, mut op2) = from_backup(&net, op, &id, &full, 2, kept).await;
            op2.start_unread().await;
            let _ = op2.node.catch_up_owned_ledger(&id).await;
            assert_eq!(op2.ledger(&id).state.sequence, 2, "it holds the prefix");
            let said = remove(&net, &op2, &id, 4, 12).await;
            let twice = signed_twice(&id, &full, &op2.ledger(&id).history);
            eprintln!("A READ WITHOUT SEQ 3, kept {kept:?}, ends {ends}: {said:?}; signed twice {twice:?}");
            super::test_net::stall(&net.relay, None, false);
            match (kept, ends) {
                (Kept::Nothing, true) => {
                    assert!(said.0, "{said:?}");
                    assert_eq!(twice, vec![(3, Ok(()))], "without a mark: a valid Equivocation");
                }
                (Kept::Nothing, false) => {
                    assert!(!said.0 && said.1.contains("its relays could not be read"), "{said:?}");
                    assert!(twice.is_empty(), "{twice:?}");
                }
                // one behind the mark, and this data dir (a backup) does not hold the draft signed there
                _ => {
                    assert!(!said.0, "{said:?}");
                    if ends {
                        assert!(said.1.contains("is one behind its signed mark (seq 3)"), "{said:?}");
                    }
                    assert!(twice.is_empty(), "{twice:?}");
                }
            }
        }
    }
}

/// A deposits-signer built before the mark could be asked for drops the connection at the
/// request. The node says so in as many words, and goes on signing through it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_signer_is_named_and_still_signs() {
    let (net, op, id, full) = alone(true).await;
    super::test_net::lose(&net.relay, |_| true);
    let (_net2, mut op2) = from_backup(&net, op, &id, &full, 0, Kept::Signer).await;
    let daemon = crate::node::Node::load_or_init_transport_secret(&op2.node.data_dir).unwrap();
    deposits_signer::server::act_older_for(daemon.public_key(&bitcoin::secp256k1::Secp256k1::new()));
    op2.start_unread().await;
    let _ = op2.node.catch_up_owned_ledger(&id).await;
    let said = remove(&net, &op2, &id, 4, 10).await;
    eprintln!("AN OLDER SIGNER: {said:?}");
    assert!(
        !said.0 && said.1.contains("this deposits-signer is older than this node: upgrade it"),
        "{said:?}"
    );
    // the relays have the ledger again: it reads it back and signs, through the same signer
    for u in &full {
        op2.node.nostr.broadcast_ledger_update_at(u, None).await.unwrap();
    }
    let mut said = (false, String::new());
    for _ in 0..5 {
        let _ = op2.node.catch_up_owned_ledger(&id).await;
        said = remove(&net, &op2, &id, 4, 10).await;
        if said.0 {
            break;
        }
    }
    eprintln!("AN OLDER SIGNER, the relays whole again: {said:?}");
    assert!(said.0, "{said:?}");
}

/// The same high-water mark for a key held in the daemon (`signed_marks`): the marks file of the
/// first machine kept, the data dir an older backup, the ledger not yet begun, the relay without
/// the last update. The data dir is behind the mark: nothing is signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kept_marks_refuse_what_an_older_backup_would_sign_again() {
    let (net, op, id, full) = alone(false).await;
    super::test_net::lose(&net.relay, is_the_third);
    let (_net2, mut op2) = from_backup(&net, op, &id, &full, 1, Kept::Marks).await;
    op2.start_unread().await;
    let _ = op2.node.catch_up_owned_ledger(&id).await;
    let said = remove(&net, &op2, &id, 4, 10).await;
    eprintln!("KEPT MARKS, an older backup: {said:?}");
    // one behind a mark that keeps its digest, and no draft of what was signed there in this
    // data dir (a backup): nothing is drafted at 3
    assert!(!said.0 && said.1.contains("is one behind its signed mark (seq 3)") && said.1.contains("signing_drafts"), "{said:?}");
    assert!(signed_twice(&id, &full, &op2.ledger(&id).history).is_empty());
    // the signature itself, asked for directly
    let ctx = deposits_signer_api::SignContext::operator_update(hex::decode(&id).unwrap().try_into().unwrap(), 3);
    let e = op2.node.handler.signer.bip340_sign(&ctx, &[7; 32]).unwrap_err();
    assert!(e.to_string().contains("requested seq=3, last signed=3"), "{e}");
}

/// A marks file that is there and cannot be read, cut off or empty, is not "no mark": nothing is
/// signed as operator, and the refusal says why. Relay whole, data dir whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn marks_that_cannot_be_read_sign_nothing() {
    for kept in [Kept::Torn, Kept::Empty] {
        let (net, op, id, full) = alone(false).await;
        let (_net2, mut op2) = from_backup(&net, op, &id, &full, 0, kept).await;
        op2.start_unread().await;
        let _ = op2.node.catch_up_owned_ledger(&id).await;
        let said = remove(&net, &op2, &id, 4, 10).await;
        eprintln!("MARKS {kept:?}: {said:?}");
        assert!(!said.0 && said.1.contains("cannot be read"), "{said:?}");
        assert_eq!(op2.ledger(&id).history, full, "nothing kept");
    }
}

/// No marks file and a data dir that holds a ledger we operate: the record begins at the data
/// dir's tip, loudly, and the node signs on. (What that costs when the data dir was a backup:
/// `an_update_signed_alone_and_lost_everywhere_is_signed_twice`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_no_marks_file_the_record_begins_at_the_data_dir() {
    let (net, op, id, full) = alone(false).await;
    let (_net2, mut op2) = from_backup(&net, op, &id, &full, 0, Kept::Nothing).await;
    let file = op2.node.data_dir.join("anti_equivocation.json");
    let written: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(written["operator"][&id], 3, "{written}");
    assert_eq!(written["begun"][&id], 3, "{written}");
    op2.start().await;
    let mut said = (false, String::new());
    for _ in 0..40 {
        said = remove(&net, &op2, &id, 4, 10).await;
        if said.0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert!(said.0, "{said:?}");
    let lid: [u8; 32] = hex::decode(&id).unwrap().try_into().unwrap();
    assert_eq!(op2.node.handler.signer.operator_mark(&lid).unwrap(), Some(4), "a signature stands behind it now");
}

/// A marks file that cannot be written (its directory read-only): the signature that needed the
/// write is not given, so the update is neither kept nor published, and the process signs
/// nothing more as operator, also once the directory can be written again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mark_that_cannot_be_written_poisons_the_process() {
    use std::os::unix::fs::PermissionsExt;
    let net = super::test_net::TestNet::new(100).await;
    let mut config = net.config(1);
    let aside = config.data_dir.parent().unwrap().join("marks");
    std::fs::create_dir_all(&aside).unwrap();
    config.signed_marks = Some(aside.join("anti_equivocation.json"));
    let mut op = net.node_of(config).await;
    let c = Chain::open(&op.kp, "bcrt1qopen", 1_000_000_000, 1_000_000_000);
    op.hold(&c);
    op.start().await;
    let id = hex::encode(c.id);
    let said = remove(&net, &op, &id, 1, 20).await;
    assert!(said.0, "{said:?}");
    assert!(aside.join("anti_equivocation.json").exists(), "the marks are where the config says");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let before = op.ledger(&id).history;
    let judge = net.node(77).await;
    let on_relay = judge.node.fetch_all_ledger_updates_paginated(&id).await.len();

    std::fs::set_permissions(&aside, std::fs::Permissions::from_mode(0o555)).unwrap();
    let said = remove(&net, &op, &id, 2, 10).await;
    std::fs::set_permissions(&aside, std::fs::Permissions::from_mode(0o755)).unwrap();
    eprintln!("MARKS NOT WRITABLE: {said:?}");
    assert!(!said.0 && said.1.contains("the signed marks could not be written"), "{said:?}");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(op.ledger(&id).history, before, "not kept");
    assert_eq!(judge.node.fetch_all_ledger_updates_paginated(&id).await.len(), on_relay, "not published");
    let again = remove(&net, &op, &id, 3, 10).await;
    eprintln!("MARKS WRITABLE AGAIN, the same process: {again:?}");
    assert!(!again.0 && again.1.contains("until the node is restarted"), "{again:?}");
    assert_eq!(op.ledger(&id).history, before);
}

/// A crash between signing and publishing: the signer has recorded sequence 3, and the update is
/// neither on disk nor on a relay. Restarted, the node drafts sequence 3 again from the same
/// request. The mark holds the digest it signed: the identical update is signed again (a retry,
/// the same update), any other is refused. With a sequence alone the operator was stuck:
/// "requested seq=3, last signed=3".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_update_signed_at_the_mark_may_be_signed_again_and_no_other() {
    use deposits_signer_api::SignContext;
    for kept in [Kept::Signer, Kept::Marks] {
        let (net, op, id, full) = alone(kept == Kept::Signer).await;
        let lid: [u8; 32] = hex::decode(&id).unwrap().try_into().unwrap();
        super::test_net::lose(&net.relay, is_the_third);
        let (_net2, mut op2) = from_backup(&net, op, &id, &full, 1, kept).await;
        op2.start_unread().await;
        let _ = op2.node.catch_up_owned_ledger(&id).await;
        assert_eq!(op2.ledger(&id).state.sequence, 2);
        // the signer, asked directly: another digest at the mark, then the one it signed
        let signer = op2.node.handler.signer.clone();
        let other = signer.bip340_sign(&SignContext::operator_update(lid, 3), &[7; 32]);
        let same = signer.bip340_sign(&SignContext::operator_update(lid, 3), &full[3].operator_digest());
        eprintln!(
            "AT THE MARK, kept {kept:?}: another digest {:?}; the same digest {:?}",
            other.as_ref().map(|_| "signed").map_err(|e| e.to_string()),
            same.as_ref().map(|_| "signed").map_err(|e| e.to_string())
        );
        assert!(other.is_err(), "another update at the mark");
        assert!(same.is_ok(), "the identical update: {:?}", same.err().map(|e| e.to_string()));
        // the node: this data dir is a backup, and the draft signed at 3 is not in it. It drafts
        // nothing at 3, not even the request it was serving (the completion of a kept draft is
        // `the_update_signed_and_never_kept_is_completed_after_a_restart_a_block_later`)
        let no = remove(&net, &op2, &id, 4, 10).await;
        let yes = remove(&net, &op2, &id, 3, 10).await;
        eprintln!("AT THE MARK, kept {kept:?}, no draft in the data dir: the node asked for another update {no:?}; for the same {yes:?}");
        assert!(!no.0 && !yes.0, "{no:?} {yes:?}");
        assert!(yes.1.contains("restore") && yes.1.contains("signing_drafts"), "{yes:?}");
        assert!(signed_twice(&id, &full, &op2.ledger(&id).history).is_empty());
    }
}

/// What marks kept inside the data dir cannot do: a backup of the data dir that brings the marks
/// file back as old as itself. The mark is the backup's tip, by a signature; the ledger not yet
/// begun and the relay without the last update say nothing else; sequence 3 is signed again, a
/// valid Equivocation. The marks belong on other storage (`--signed-marks`, or beside the key
/// with `--seed-file`); a start with them inside the data dir says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn marks_as_old_as_the_backup_vouch_for_the_used_sequence() {
    let (net, op, id, full) = alone(false).await;
    super::test_net::lose(&net.relay, is_the_third);
    let (_net2, mut op2) = from_backup(&net, op, &id, &full, 1, Kept::OlderMarks).await;
    op2.start_unread().await;
    let _ = op2.node.catch_up_owned_ledger(&id).await;
    let said = remove(&net, &op2, &id, 4, 10).await;
    let twice = signed_twice(&id, &full, &op2.ledger(&id).history);
    eprintln!("MARKS AS OLD AS THE BACKUP: {said:?}; signed twice {twice:?}");
    assert!(said.0, "{said:?}");
    assert_eq!(twice, vec![(3, Ok(()))]);
    let line = crate::signed_marks::inside_the_data_dir(&op2.node.data_dir.join("anti_equivocation.json"));
    assert!(line.contains("must never bring this file back older") && line.contains("--signed-marks"));
}

/// A wiped relay is given the ledger from its start, read from the log: memory holds only the
/// newest updates of a long ledger (here: the last one), and a relay sent those alone would hold
/// a ledger no judge can read. The key is in the daemon and its signed marks are at the tip.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wiped_relay_is_given_the_whole_ledger_from_the_log_not_from_memory() {
    let (net, op, id, full) = alone(false).await;
    super::test_net::lose(&net.relay, |_| true);
    let (_net2, mut op2) = from_backup(&net, op, &id, &full, 0, Kept::Marks).await;
    op2.keep_only_the_newest(&id);
    assert_eq!(op2.ledger(&id).history.len(), 1);
    op2.start().await;
    let mut said = (false, String::new());
    for _ in 0..6 {
        said = remove(&net, &op2, &id, 4, 10).await;
        if said.0 {
            break;
        }
    }
    eprintln!("A WIPED RELAY, marks in the daemon at the tip, memory holds 1 of 4: {said:?}");
    assert!(said.0, "{said:?}");
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    let judge = net.node(77).await;
    let mut back: Vec<u64> = judge
        .node
        .fetch_all_ledger_updates_paginated(&id)
        .await
        .iter()
        .map(|u| u.sequence_number)
        .collect();
    back.sort();
    eprintln!("A WIPED RELAY: the relay holds sequences {back:?}");
    assert_eq!(back, vec![0, 1, 2, 3, 4], "the ledger from its start");
}

/// A mark with no ledger: the data dir is gone, the signed marks are not. The node holds no
/// ledger and answers nothing on it; and if its operator opens a ledger again at the same block
/// (the same id: operator, the synthetic reserves id, the height), the mark stands at every
/// signature there: nothing is signed at or below it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mark_with_no_ledger_signs_nothing_on_it() {
    for kept in [true, false] {
        let net = super::test_net::TestNet::new(100).await;
        let mut op = net.node(1).await;
        let id = op.node.open_ledger(None).unwrap().ledger_id_hex();
        op.start().await;
        for u in &op.ledger(&id).history {
            op.node.nostr.broadcast_ledger_update_at(u, None).await.unwrap();
        }
        for n in [1, 2, 3] {
            let r = remove(&net, &op, &id, n, 20).await;
            assert!(r.0, "{}", r.1);
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let full = op.ledger(&id).history;
        assert_eq!(full.len(), 4);
        let marks = std::fs::read(op.node.data_dir.join("anti_equivocation.json")).unwrap();
        let gone = std::sync::Arc::downgrade(&op.node);
        drop(op);
        for n in 0.. {
            if gone.upgrade().is_none() {
                break;
            }
            assert!(n < 300, "the first machine is still there");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        // the second machine: nothing but (with `kept`) the marks
        let net2 = net.on(net.relay.clone());
        let dir = net2.config(1).data_dir;
        std::fs::create_dir_all(&dir).unwrap();
        if kept {
            std::fs::write(dir.join("anti_equivocation.json"), &marks).unwrap();
        }
        let mut op2 = net2.node(1).await;
        op2.start().await;
        op2.node.catch_up_owned_ledgers_at_startup().await;
        assert!(op2.node.get_ledger(&id).is_none());
        let first = remove(&net, &op2, &id, 4, 8).await;
        // its operator opens a ledger again, at the same block
        let again = op2.node.open_ledger_read(None).await.map(|l| l.ledger_id_hex()).map_err(|e| e.to_string());
        let opened = op2.node.get_ledger(&id).map(|l| {
            l.history.iter().map(|u| (u.sequence_number, u.verify_operator_signature().is_ok())).collect::<Vec<_>>()
        });
        let second = remove(&net, &op2, &id, 4, 8).await;
        let held = op2.node.get_ledger(&id).map(|l| l.history).unwrap_or_default();
        let twice = signed_twice(&id, &full, &held);
        eprintln!(
            "A MARK WITH NO LEDGER, marks kept {kept}: asked with no ledger {first:?}; opened again {:?} (the same id: {}), its updates (seq, signed) {opened:?}; asked then {second:?}; signed twice {twice:?}",
            again.as_ref().map(|i| &i[..16]).map_err(|e| e.as_str()),
            again.as_ref().is_ok_and(|i| *i == id),
        );
        assert!(!first.0, "{first:?}");
        if kept {
            assert!(
                again.as_ref().is_err_and(|e| e.contains("requested seq=0, last signed=3")),
                "{again:?}"
            );
            assert!(op2.node.get_ledger(&id).is_none(), "the refused ledger is not held");
            assert!(!second.0, "{second:?}");
            assert!(twice.is_empty(), "{twice:?}");
            assert!(
                held.iter().all(|u| u.verify_operator_signature().is_err()
                    || full.iter().any(|f| f.content_hash == u.content_hash)),
                "nothing new is signed at or below the mark"
            );
        } else {
            // no mark: the relays hold the ledger; it is taken back whole before anything is
            // signed, and the next update is at sequence 4
            assert!(twice.is_empty(), "{twice:?}");
            assert!(second.0, "{second:?}");
            assert_eq!(held.iter().map(|u| u.sequence_number).collect::<Vec<_>>(), vec![0, 1, 2, 3, 4]);
        }
    }
}

/// A crash after the mark is written and before the update is kept, and a restart a block later:
/// the mark is at 3 with the digest signed there, the data dir at 2, no relay holds 3, and a
/// draft made now is of another block, another digest. What was signed is kept as a draft in
/// the data dir, written and fsynced before the signature is asked for: the restarted node
/// completes that very update (signs the same bytes again, keeps, publishes) before anything
/// else on the ledger. With the draft gone, or not the one the mark names, nothing is signed at
/// 3 and the refusal says what to restore.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_update_signed_and_never_kept_is_completed_after_a_restart_a_block_later() {
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Draft {
        Kept,
        Gone,
        Another,
    }
    for (kept, draft) in [
        (Kept::Signer, Draft::Kept),
        (Kept::Marks, Draft::Kept),
        (Kept::Marks, Draft::Gone),
        (Kept::Marks, Draft::Another),
    ] {
        let (net, op, id, full) = alone(kept == Kept::Signer).await;
        let name = format!("{id}.json");
        let left = std::fs::read(op.node.handler.data_dir.join("signing_drafts").join(&name)).ok();
        super::test_net::lose(&net.relay, is_the_third);
        let (net2, mut op2) = from_backup(&net, op, &id, &full, 1, kept).await;
        let drafts = op2.node.handler.data_dir.join("signing_drafts");
        std::fs::create_dir_all(&drafts).unwrap();
        match (draft, &left) {
            (Draft::Kept, Some(d)) => std::fs::write(drafts.join(&name), d).unwrap(),
            (Draft::Another, Some(d)) => {
                // a draft of sequence 3 that is not the one signed
                let text = String::from_utf8(d.clone()).unwrap();
                let mut u: SignedLedgerUpdate = serde_json::from_str(&text).unwrap();
                u.block_height += 1;
                std::fs::write(drafts.join(&name), serde_json::to_string(&u).unwrap()).unwrap()
            }
            _ => {}
        }
        net2.mine(1, &[&op2]);
        op2.start_unread().await;
        let _ = op2.node.catch_up_owned_ledger(&id).await;
        let at = op2.ledger(&id).state.sequence;
        // the request it was serving when it died, a block later; then another
        let same = remove(&net, &op2, &id, 3, 10).await;
        let next = remove(&net, &op2, &id, 4, 10).await;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let now = op2.ledger(&id).history;
        let judge = net.node(77).await;
        let mut relay: Vec<u64> =
            (judge.node.fetch_all_ledger_updates_paginated(&id).await.iter().map(|u| u.sequence_number)).collect();
        relay.sort();
        let twice = signed_twice(&id, &full, &now);
        eprintln!(
            "A CRASH BEFORE KEEPING, a block later, kept {kept:?}, the draft {draft:?} (written by the first machine: {}): after the read the ledger is at {at}; the same request {same:?}; another {next:?}; the relay holds {relay:?}; signed twice {twice:?}",
            left.is_some()
        );
        assert!(twice.is_empty(), "{twice:?}");
        match draft {
            Draft::Kept => {
                assert_eq!(at, 3, "completed before anything else");
                assert_eq!(now[3].content_hash, full[3].content_hash, "the very update");
                assert!(relay.contains(&3), "and published: {relay:?}");
                assert!(next.0, "{next:?}");
            }
            _ => {
                assert_eq!(at, 2);
                assert!(!same.0 && !next.0, "{same:?} {next:?}");
                assert!(same.1.contains("restore") && same.1.contains("signing_drafts"), "{same:?}");
                assert_eq!(op2.ledger(&id).state.sequence, 2);
            }
        }
    }
}

/// The signer recorded sequence 3 and its answer never came (it died in between): the draft kept is
/// all that completes it. Asked for something else before a restart, the node made a draft of that at
/// 3 too, over it, and could then sign nothing on the ledger for good (review 2026-12-24).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_draft_the_signers_mark_names_is_not_written_over() {
    use super::write_ahead::{read_draft, write_draft, write_draft_once};
    let (_net, op, id, full) = alone(false).await;
    let (dir, signer) = (&op.node.handler.data_dir, &*op.node.handler.signer);
    let signed = read_draft(dir, &id).unwrap();
    assert_eq!((signed.sequence_number, signed.content_hash), (3, full[3].content_hash));
    let another = |n: u32, seq: u64| {
        let mut u = signed.clone();
        (u.block_height, u.sequence_number) = (u.block_height + n, seq);
        u
    };
    let kept = || read_draft(dir, &id).unwrap().operator_digest();
    let no = write_draft_once(dir, &id, &another(1, 3), signer).unwrap_err();
    assert!(no.contains("seq 3 was signed already") && no.contains("restarted"), "{no}");
    assert_eq!(kept(), signed.operator_digest(), "what was signed is still there");
    write_draft_once(dir, &id, &signed, signer).expect("the very update again");
    write_draft_once(dir, &id, &another(1, 4), signer).expect("the next sequence");
    // one the signer never signed is replaced
    write_draft(dir, &id, &another(2, 3)).unwrap();
    write_draft_once(dir, &id, &another(1, 3), signer).unwrap();
    assert_eq!(kept(), another(1, 3).operator_digest());
}

/// What the signing draft costs: 500 updates an operator signs alone (no quorum), end to end
/// through its requests, with the draft and without, two runs each. Run alone, with TMPDIR on
/// the disk to be measured:
/// `TMPDIR=/mnt/lisp/... cargo test -p deposits-node --lib measure_the_signing_draft -- --ignored --nocapture`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement"]
async fn measure_the_signing_draft() {
    for off in [true, false, true, false] {
        super::write_ahead::DRAFTS_OFF.store(off, std::sync::atomic::Ordering::Relaxed);
        let net = super::test_net::TestNet::new(100).await;
        let mut op = net.node(1).await;
        let c = Chain::open(&op.kp, "bcrt1qopen", 1_000_000_000, 1_000_000_000);
        op.hold(&c);
        op.start().await;
        let id = hex::encode(c.id);
        for u in &op.ledger(&id).history {
            op.node.nostr.broadcast_ledger_update_at(u, None).await.unwrap();
        }
        let r = remove(&net, &op, &id, 0, 30).await;
        assert!(r.0, "{}", r.1);
        let t = std::time::Instant::now();
        for n in 0..500u32 {
            let r = remove(&net, &op, &id, 1 + (n % 190) as u8, 30).await;
            assert!(r.0, "{}", r.1);
        }
        let ms = t.elapsed().as_secs_f64() * 1000.0 / 500.0;
        assert_eq!(op.ledger(&id).state.sequence, 501);
        eprintln!(
            "MEASURED 500 operator updates, the draft {}: {ms:.1} ms an update, in {}",
            if off { "off" } else { "kept" },
            op.node.handler.data_dir.display()
        );
    }
    super::write_ahead::DRAFTS_OFF.store(false, std::sync::atomic::Ordering::Relaxed);
}

/// The draft's write alone: 500 of them (file, fsync, rename, directory fsync), on TMPDIR's disk.
#[test]
#[ignore = "a measurement"]
fn measure_the_draft_write_alone() {
    let dir = tempfile::tempdir().unwrap();
    let kp = kp(1);
    let c = Chain::open(&kp, "bcrt1qopen", 1, 1);
    let u = c.updates[0].clone();
    let id = hex::encode(c.id);
    for run in 0..2 {
        let t = std::time::Instant::now();
        for _ in 0..500 {
            super::write_ahead::write_draft(dir.path(), &id, &u).unwrap();
        }
        eprintln!(
            "MEASURED the draft's write alone, run {run}: {:.2} ms each, in {}",
            t.elapsed().as_secs_f64() * 1000.0 / 500.0,
            dir.path().display()
        );
    }
}
