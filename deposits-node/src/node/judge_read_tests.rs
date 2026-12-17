//! A judge that holds no replica, and whatever can cut its reading short: it excuses an honest
//! confiscation or says nothing yet, and never that it was none.

use super::confiscation_rebuild::{outcomes_judged, Asker};
use super::named_dispute_tests::{lapse_proof, Spread};
use super::test_net::{cap, give, refuse, Chain, TestNode};
use deposits_core::messages::LedgerOperation;
use super::*;
use bitcoin::Transaction;
use nostr_sdk::{EventBuilder, Filter, Keys, Kind, Tag, Timestamp};

/// All three enter and arm at the tip of a ledger `credits` updates longer than it need be, and one
/// confiscates. The relay gives 500 events at a time, as real ones do.
async fn confiscated(credits: u64) -> (Spread, Transaction, u32) {
    let s = Spread::deep(credits).await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    s.mine(760);
    let (tx, h) = s.confiscate(0).await;
    cap(&s.net.relay, 500);
    (s, tx, h)
}

async fn verdict(s: &Spread, judge: &TestNode, tx: &Transaction, h: u32) -> Option<bool> {
    let n = &judge.node;
    let mut said = n.confiscation_verdict(&s.id, tx, Some(h), Asker::Watch).await;
    if said.is_none() {
        outcomes_judged().await;
        said = n.confiscation_verdict(&s.id, tx, Some(h), Asker::Watch).await;
    }
    said
}

/// A spend of the same vault that is no confiscation of it.
fn theft(tx: &Transaction) -> Transaction {
    let mut other = tx.clone();
    other.output[0].value = bitcoin::Amount::from_sat(1_000);
    other
}

fn of_sequences(f: &Filter) -> bool {
    f.generic_tags.contains_key(&deposits_nostr::TAG_SEQUENCE)
}

/// The ledger's last updates published again `n` times by anyone (a node that heals does), newer than all
/// there is: four pages that held only copies ended the read, and the ledger's beginning was never reached.
fn published_again(s: &Spread, n: u64) {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::TlvEncode;
    let (keys, now) = (Keys::generate(), Timestamp::now().as_u64());
    let last = &s.chain.updates[s.chain.updates.len() - 3..];
    let copies = (0..n).map(|i| {
        let u = &last[i as usize % 3];
        EventBuilder::new(Kind::Custom(9100), STANDARD.encode(u.tlv_encode()))
            .tag(Tag::parse(["d", &s.id[..16]]).unwrap())
            .tag(Tag::parse(["n", &u.sequence_number.to_string()]).unwrap())
            .tag(Tag::parse(["t", &u.message[2].to_string()]).unwrap())
            .custom_created_at(Timestamp::from(now + 60 + i))
            .sign_with_keys(&keys)
            .unwrap()
    });
    give(&s.net.relay, copies.collect());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pages_of_copies_hide_nothing_from_a_judge() {
    let (s, tx, h) = confiscated(0).await;
    published_again(&s, 3_000);
    let judge = s.net.node(77).await;
    assert_eq!(verdict(&s, &judge, &theft(&tx), h).await, Some(false));
    assert_eq!(verdict(&s, &judge, &tx, h).await, Some(true));
}

/// A member seats a quorum of its own on its fork before it arms, as each does that means to acquire. Those
/// updates are of no operation a dispute is read by, and its arm chains back through them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_judge_reads_what_lies_between_an_entry_and_its_arm() {
    let s = Spread::new().await;
    for i in 0..2 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    super::named_dispute_tests::arms_after(&s, 2, s.tip, s.net.chain.tip(), 3).await;
    s.mine(760); // one signature is enough: the third's node knows nothing of its arm
    let (tx, h) = s.confiscate(0).await;
    cap(&s.net.relay, 500);
    let judge = s.net.node(77).await;
    assert_eq!(verdict(&s, &judge, &theft(&tx), h).await, Some(false));
    assert_eq!(verdict(&s, &judge, &tx, h).await, Some(true));
}

/// The whole consequence, on a live node: it holds no replica of a long ledger that was honestly
/// confiscated, and is a member of a ledger one of the signers operates. A proof that the confiscation was
/// challenged and the challenge lapsed is published against that signer. The member disputed its ledger.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_disputes_no_honest_signers_ledger() {
    use super::acquisition_tests::with_vault;
    use super::repeat_proof_tests::signed;
    for stolen in [false, true] {
        let (s, mut tx, h) = confiscated(300).await;
        if stolen {
            let other = super::named_dispute_tests::resigned(&s, &tx);
            s.net.chain.swap(&tx, &other);
            tx = other;
        }
        let mut m = s.net.node(78).await;
        s.net.chain.fund(m.script(), 1_000_000_000);
        let (signer, others) = (&s.ms[0], &s.ms[1..]);
        let seat = |k: &TestNode, name: &str| (k.kp, hex::encode(Chain::open(&k.kp, name, 0, 0).id));
        let mut quorum = vec![seat(&m, "bcrt1qown")];
        quorum.extend(others.iter().map(|o| seat(o, "bcrt1qown")));
        let accused = with_vault(&s.net, &signer.kp, "bcrt1qsigner", &quorum, 9000, 20_000_000_000, 30_000_000_000);
        m.hold(&accused);
        let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
        let joined = LedgerOperation::QuorumJoin {
            operator_id: accused.opener,
            ledger_id: hex::encode(accused.id),
            membership_expires: 9000,
        };
        own.push(&m.kp, joined, 20, &[]);
        m.hold(&own);
        m.start().await;
        let p = super::verified_inbound_tests::publisher(&s.net).await;
        for u in &accused.updates {
            p.broadcast_ledger_update(u).await.unwrap();
        }
        published_again(&s, 3_000);
        let proof = lapse_proof(&s, &tx, h, signer, &hex::encode(accused.id));
        p.broadcast_fraud_proof(&proof).await.unwrap();
        // as its main loop does: what comes, what it missed, and what waits for a verdict, again
        for _ in 0..4 {
            while let Some(fp) = m.node.nostr.try_recv_fraud_proof() {
                m.node.handle_fraud_proof(fp).await;
            }
            m.node.read_missed_proofs().await;
            outcomes_judged().await;
            s.net.mine(1, &[&m]);
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let entered = signed(&s.net, &m, &accused).await.0;
        assert_eq!(entered, usize::from(stolen), "stolen {stolen}");
    }
}

/// Strangers publish under the ledger's tag with whatever numbers they like: thousands at one sequence, at
/// every sequence and past the end, signed by an operator of their own making, and entries of their own that
/// name a sequence far past the end. Neither the honest spend nor the theft is judged otherwise, nor later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_numbers_neither_stop_the_reading_nor_end_it() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::TlvEncode;
    let (s, tx, h) = confiscated(300).await;
    let (keys, now) = (Keys::generate(), Timestamp::now().as_u64());
    let mut own = s.chain.clone();
    own.updates.truncate(s.chain.updates.len() - 1);
    let mut events = Vec::new();
    let mut put = |u: &deposits_core::SignedLedgerUpdate, t: u64| {
        events.push(
            EventBuilder::new(Kind::Custom(9100), STANDARD.encode(u.tlv_encode()))
                .tag(Tag::parse(["d", &s.id[..16]]).unwrap())
                .tag(Tag::parse(["n", &u.sequence_number.to_string()]).unwrap())
                .tag(Tag::parse(["t", &u.message[2].to_string()]).unwrap())
                .custom_created_at(Timestamp::from(now + t))
                .sign_with_keys(&keys)
                .unwrap(),
        )
    };
    let false_operator = super::acquisition_tests::kp(201);
    let like = s.chain.updates[s.low as usize].message.clone();
    let op = <LedgerOperation as deposits_core::TlvDecode>::tlv_decode(&like).unwrap();
    for at in 0..s.tip + 400 {
        let mut c = own.clone();
        c.updates.truncate(1);
        c.updates[0].sequence_number = at;
        c.push(&false_operator, op.clone(), 300, &[]);
        put(c.updates.last().unwrap(), 60 + at);
    }
    for n in 0..2_600u64 {
        let mut c = own.clone();
        c.updates.truncate(1);
        c.updates[0].sequence_number = 100;
        c.push(&false_operator, op.clone(), 300 + n as u32, &[]);
        put(c.updates.last().unwrap(), 600 + n / 600);
    }
    for (n, lvs) in [5, s.tip - 3, s.tip + 100, 1_000_000_000].into_iter().enumerate() {
        let mut c = own.clone();
        c.updates.truncate(1);
        c.updates[0].sequence_number = lvs;
        let enter = LedgerOperation::DisputeEnter {
            last_valid_sequence: lvs,
            reason: "quorum_expired".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: None,
            fraud_proof: None,
        };
        c.push(&super::acquisition_tests::kp(202 + n as u8), enter, 300, &[]);
        put(c.updates.last().unwrap(), 700);
    }
    give(&s.net.relay, events);
    let judge = s.net.node(77).await;
    let mut calls = 0;
    let (read, whole) = loop {
        let (read, whole) = judge.node.relay_for_judge(&s.id).await;
        calls += 1;
        if whole || calls == 10 {
            break (read, whole);
        }
    };
    let ours = read.iter().filter(|u| u.operator_id == s.chain.opener).count();
    assert!(whole, "{}: {} read, {ours} of {} of its operator", s.id, read.len(), s.tip + 1);
    assert_eq!(verdict(&s, &judge, &theft(&tx), h).await, Some(false));
    assert_eq!(verdict(&s, &judge, &tx, h).await, Some(true));
}

/// The relay gives nothing to the requests `which` is true of, closing them or, `silent`, not answering:
/// no verdict, and the right one once it answers again.
async fn refused(which: fn(&Filter) -> bool, silent: bool) {
    let (s, tx, h) = confiscated(0).await;
    for (seed, spend) in [(77, &tx), (78, &theft(&tx))] {
        let judge = s.net.node(seed).await; // what one has read it keeps
        refuse(&s.net.relay, Some(Box::new(which)), silent);
        let n = &judge.node;
        let said = n.confiscation_verdict(&s.id, spend, Some(h), Asker::Watch).await;
        assert_eq!(said, None);
        refuse(&s.net.relay, None, false);
        assert_eq!(verdict(&s, &judge, spend, h).await, Some(*spend == tx));
        if silent {
            return; // the wait is long
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_never_answers_gives_no_verdict() {
    refused(|_| true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_closes_our_requests_gives_no_verdict() {
    refused(|_| true, false).await;
}

/// The dispute is read, the ledger below it is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chain_that_never_comes_gives_no_verdict() {
    refused(of_sequences, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chain_refused_gives_no_verdict() {
    refused(of_sequences, false).await;
}

/// No relay is connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_relay_gives_no_verdict() {
    let (s, tx, h) = confiscated(0).await;
    let judge = s.net.node(77).await;
    let _ = judge.node.nostr.fetch_client().disconnect().await;
    assert_eq!(verdict(&s, &judge, &tx, h).await, None);
}

/// A ledger longer than one call reads: no verdict meanwhile, and each call gets further.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_ledger_is_read_over_several_calls() {
    let (s, tx, h) = confiscated(700).await;
    let judge = s.net.node(77).await;
    let (mut had, mut calls) = (0, 0);
    loop {
        let none = std::time::Duration::ZERO;
        let (read, whole) = judge.node.relay_for_judge_within(&s.id, none).await;
        calls += 1;
        assert!(whole || read.len() > had, "{calls}: {} after {had}", read.len());
        had = read.len();
        if whole {
            break;
        }
        assert!(calls < 10);
    }
    assert!(calls >= 4, "{calls}");
    assert_eq!(verdict(&s, &judge, &tx, h).await, Some(true));
}

/// How long reading a ledger as long as signet's longest takes: LONG updates, each published by its
/// operator, in a release build. RUST_LOG=deposits_node::node::judge_read=debug says where it goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn how_long_a_long_ledger_takes() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::TlvEncode;
    let long = std::env::var("LONG").map_or(10_000, |l| l.parse().unwrap());
    let s = Spread::new().await;
    let mut c = s.chain.clone();
    let op = super::acquisition_tests::kp(1);
    let like = c.updates[s.tip as usize].message.clone();
    let like = <LedgerOperation as deposits_core::TlvDecode>::tlv_decode(&like).unwrap();
    let members: Vec<_> = s.ms.iter().map(|m| &m.kp).collect();
    while (c.updates.len() as u64) < long {
        c.push(&op, like.clone(), 300, &members);
    }
    let lvs = c.updates.len() as u64 - 1;
    let enter = LedgerOperation::DisputeEnter {
        last_valid_sequence: lvs,
        reason: "quorum_expired".into(),
        anchor_block_hash: None,
        anchor_block_height: None,
        fraud_proof_hash: None,
        fraud_proof: None,
    };
    c.push(members[0], enter, 1010, &[]);
    let now = Timestamp::now().as_u64();
    let events = c.updates.iter().map(|u| {
        let by = members.iter().copied().chain([&op]).find(|k| k.public_key() == u.operator_id);
        EventBuilder::new(Kind::Custom(9100), STANDARD.encode(u.tlv_encode()))
            .tag(Tag::parse(["d", &s.id[..16]]).unwrap())
            .tag(Tag::parse(["n", &u.sequence_number.to_string()]).unwrap())
            .tag(Tag::parse(["t", &u.message[2].to_string()]).unwrap())
            .custom_created_at(Timestamp::from(now - 2 * long + u.sequence_number))
            .sign_with_keys(&Keys::new(by.unwrap().secret_key().into()))
            .unwrap()
    });
    give(&s.net.relay, events.collect());
    cap(&s.net.relay, 500);
    let judge = s.net.node(77).await;
    let (began, mut calls) = (std::time::Instant::now(), 0);
    loop {
        let (read, whole) = judge.node.relay_for_judge(&s.id).await;
        calls += 1;
        println!("LONG {long}: call {calls}, {} updates, whole {whole}, {:?}", read.len(), began.elapsed());
        if whole {
            break;
        }
    }
    let rss = std::fs::read_to_string("/proc/self/status").unwrap();
    println!("LONG {long}: {}", rss.lines().find(|l| l.starts_with("VmHWM")).unwrap());
}

/// A relay that has lost one update of the ledger has finished, and what it lacks is missing all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_the_relay_lost_gives_no_verdict_without_a_replica() {
    let (s, tx, h) = confiscated(0).await;
    let gone = Tag::parse(["n", &s.low.to_string()]).unwrap();
    let mut lost = Vec::new();
    let kept = std::sync::Mutex::new(&mut lost);
    super::test_net::lose(&s.net.relay, |e| {
        let it = e.kind == Kind::Custom(9100) && e.tags.iter().any(|t| *t == gone);
        if it {
            kept.lock().unwrap().push(e.clone());
        }
        it
    });
    assert!(!lost.is_empty());
    let (judge, member) = (s.net.node(77).await, s.net.node(78).await);
    member.hold(&s.chain);
    for spend in [&tx, &theft(&tx)] {
        assert_eq!(verdict(&s, &judge, spend, h).await, None);
    }
    assert_eq!(verdict(&s, &member, &theft(&tx), h).await, Some(false));
    give(&s.net.relay, lost);
    assert_eq!(verdict(&s, &judge, &theft(&tx), h).await, Some(false));
    assert_eq!(verdict(&s, &judge, &tx, h).await, Some(true));
}

/// What a judge lacks of a ledger, from which of its updates it has: DEP-06 "A judge reads the ledger below
/// the dispute to the end", by the rule itself. The file is shared with cl-deposits; JUDGE_LACKS=file writes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn judge_lacks_vector() {
    use super::judge_read::{fork_gaps, lacking};
    use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};
    let found = |have: &[SignedLedgerUpdate]| {
        let l = lacking(have);
        let mut bases = l.bases.clone();
        bases.sort_unstable();
        bases.dedup();
        let runs = l.seqs.iter().fold(Vec::<[u64; 2]>::new(), |mut r, s| {
            match r.last_mut() {
                Some(x) if x[1] + 1 == *s => x[1] = *s,
                _ => r.push([*s, *s]),
            }
            r
        });
        let mut gaps: Vec<[u64; 2]> = (fork_gaps(have).iter()).map(|(s, _)| [s[0], s[s.len() - 1]]).collect();
        gaps.sort_unstable();
        serde_json::json!({"lacks": runs, "needed": l.needed, "last": l.last, "bases": bases, "gaps": gaps})
    };
    if let Ok(file) = std::env::var("JUDGE_LACKS") {
        let s = Spread::new().await;
        s.mine(1);
        for i in 0..3 {
            super::named_dispute_tests::arms_after(&s, i, s.tip, s.net.chain.tip(), i as u8).await;
        }
        let mut all = s.net.node(77).await.node.judge_updates(&s.id).await.0;
        all.sort_by_key(|u| (u.sequence_number, u.operator_id));
        let enter = |by: &bitcoin::secp256k1::Keypair, on: &SignedLedgerUpdate, lvs: u64| {
            let mut c = s.chain.clone();
            c.updates = vec![on.clone()];
            c.updates[0].sequence_number = lvs;
            let op = LedgerOperation::DisputeEnter {
                last_valid_sequence: lvs,
                reason: "quorum_expired".into(),
                anchor_block_hash: None,
                anchor_block_height: None,
                fraud_proof_hash: None,
                fraud_proof: None,
            };
            c.push(by, op, 1010, &[]);
            c.updates.pop().unwrap()
        };
        let base = (all.iter().position(|u| u.sequence_number == s.tip + 2 && u.operator_id == s.ms[2].pk())).unwrap();
        let of_fork = enter(&s.ms[1].kp, &all[base], s.tip + 2);
        let far = enter(&super::acquisition_tests::kp(201), &all[base], 1_000_000_000);
        let (n, tip) = (all.len(), s.tip);
        all.extend([of_fork, far]);
        let typed = |u: &SignedLedgerUpdate| [1, 12, 54, 55, 56, 57, 106].iter().any(|d| deposits_core::vault_spend::op_is(&u.message, *d));
        let at = |seq: u64| (all.iter()).position(|u| u.sequence_number == seq && u.operator_id == s.chain.opener).unwrap();
        let has: Vec<(&str, Vec<usize>)> = vec![
            ("all of it", (0..n).collect()),
            ("nothing", vec![]),
            ("not its LedgerOpen", (0..n).filter(|i| *i != at(0)).collect()),
            ("the dispute's own operations alone", (0..n).filter(|i| typed(&all[*i])).collect()),
            ("not update 3 of its chain", (0..n).filter(|i| *i != at(3)).collect()),
            ("not the update the dispute starts from", (0..n).filter(|i| *i != at(tip)).collect()),
            ("and a member's entry on another's fork", (0..=n).collect()),
            ("the same, without what that stands on", (0..=n).filter(|i| *i != base).collect()),
            ("and a stranger's entry on a sequence that is not there", (0..n).chain([n + 1]).collect()),
        ];
        let cases: Vec<_> = has
            .into_iter()
            .map(|(name, has)| {
                let have: Vec<_> = has.iter().map(|i| all[*i].clone()).collect();
                serde_json::json!({"name": name, "has": has, "finds": found(&have)})
            })
            .collect();
        let v = serde_json::json!({
            "about": "DEP-06 'A judge reads the ledger below the dispute to the end': what a judge finds that it \
                      lacks when it has the `updates` at `has` (indices). `lacks`: runs of sequences of the ledger's \
                      chain, first and last, of what is past `last` no more than 200 and 4 for each it has; `needed`: \
                      the highest a member entered on, or custody moved at; `last`: the last of the chain it has; \
                      `bases`: the sequences of updates members entered on that it does not have; `gaps`: in one fork, \
                      between two of its updates. Without a replica it has no verdict while something up to `needed` is lacking.",
            "ledger": s.id,
            "updates": all.iter().map(|u| hex::encode(u.tlv_encode())).collect::<Vec<_>>(),
            "cases": cases,
        });
        std::fs::write(file, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
        return;
    }
    let v: serde_json::Value = serde_json::from_str(include_str!("../../tests/vectors/judge_lacks.json")).unwrap();
    let updates: Vec<SignedLedgerUpdate> = (v["updates"].as_array().unwrap().iter())
        .map(|h| SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap())
        .collect();
    for c in v["cases"].as_array().unwrap() {
        let has = c["has"].as_array().unwrap().iter();
        let have: Vec<_> = has.map(|i| updates[i.as_u64().unwrap() as usize].clone()).collect();
        assert_eq!(found(&have), c["finds"], "{}", c["name"]);
    }
}
