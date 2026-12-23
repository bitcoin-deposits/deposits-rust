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

fn is_proof(f: &Filter) -> bool {
    let kind = Kind::Custom(deposits_nostr::KIND_FRAUD_PROOF);
    f.kinds.as_ref().is_some_and(|k| k.contains(&kind))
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

/// Of the ledger the relay gives the first `some` requests by sequence, and what the dispute is read by;
/// nothing else.
fn refuse_all_but_the_dispute(s: &Spread, some: usize) {
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let id = s.id.clone();
    let most = move |f: &Filter| {
        let of = |t: &nostr_sdk::SingleLetterTag, v: &str| {
            f.generic_tags
                .get(t)
                .is_some_and(|vs| v.is_empty() || vs.contains(v))
        };
        f.kinds
            .as_ref()
            .is_some_and(|k| k.contains(&Kind::Custom(9100)))
            && of(&deposits_nostr::TAG_LEDGER_ID, &id[..16])
            && !of(&deposits_nostr::TAG_OP_TYPE, "")
            && (!of_sequences(f)
                || asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= some)
    };
    refuse(&s.net.relay, Some(Box::new(most)), false);
}

/// `m` holds `accused`, has joined its quorum, and has a coin to pledge.
fn seat(s: &Spread, m: &TestNode, accused: &Chain) {
    s.net.chain.fund(m.script(), 1_000_000_000);
    m.hold(accused);
    let mut mine = Chain::open(&m.kp, "bcrt1qown", 0, 0);
    let joined = LedgerOperation::QuorumJoin {
        operator_id: accused.opener,
        ledger_id: hex::encode(accused.id),
        membership_expires: 9000,
    };
    mine.push(&m.kp, joined, 20, &[]);
    m.hold(&mine);
}

/// A node that holds no replica of `s`, whose vault `tx` spent at `h`, and is a member of a ledger that one
/// of its signers operates; the proof is out that the spend was challenged and the challenge lapsed.
async fn member_of_a_signer(
    s: &Spread,
    tx: &Transaction,
    h: u32,
) -> (TestNode, Chain, deposits_core::fraud::FraudBroadcast) {
    use super::acquisition_tests::with_vault;
    let mut m = s.net.node(78).await;
    let signer = &s.ms[0];
    let own = |k: &TestNode| Chain::open(&k.kp, "bcrt1qown", 0, 0);
    let quorum: Vec<_> = ([&m].into_iter().chain(&s.ms[1..]))
        .map(|k| (k.kp, hex::encode(own(k).id)))
        .collect();
    let (res, col) = (20_000_000_000, 30_000_000_000);
    let accused = with_vault(&s.net, &signer.kp, "bcrt1qsigner", &quorum, 9000, res, col);
    seat(s, &m, &accused);
    m.start().await;
    let p = super::verified_inbound_tests::publisher(&s.net).await;
    for u in &accused.updates {
        p.broadcast_ledger_update(u).await.unwrap();
    }
    let proof = lapse_proof(s, tx, h, signer, &hex::encode(accused.id));
    p.broadcast_fraud_proof(&proof).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await; // until the relay has it
    (m, accused, proof)
}

/// As its main loop does: what comes, what it missed, and what waits for a verdict, again and again.
/// How many entries of `m`'s are then on `accused`.
async fn lives(s: &Spread, m: &TestNode, accused: &Chain, passes: usize) -> usize {
    for _ in 0..passes {
        while let Some(fp) = m.node.nostr.try_recv_fraud_proof() {
            m.node.handle_fraud_proof(fp).await;
        }
        m.node.read_missed_proofs().await;
        // one with no verdict yet waits parked, and the main loop judges it again
        m.node.rejudge_parked_fraud_proofs().await;
        // one that took longer than the loop gives it is judged beside it, as the main loop drives
        let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while m.node.beside_the_loop() > 0 && std::time::Instant::now() < until {
            m.node.drive_aside();
            match m.node.next_fraud_proof() {
                Some(fp) => m.node.judge_in_time(fp).await,
                None => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
            }
        }
        outcomes_judged().await;
        s.net.mine(1, &[m]);
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    super::repeat_proof_tests::signed(&s.net, m, accused)
        .await
        .0
}

/// Confiscated honestly, or `stolen`.
async fn spent(credits: u64, stolen: bool) -> (Spread, Transaction, u32) {
    let (s, mut tx, h) = confiscated(credits).await;
    if stolen {
        let other = super::named_dispute_tests::resigned(&s, &tx);
        s.net.chain.swap(&tx, &other);
        tx = other;
    }
    (s, tx, h)
}

/// The whole consequence, on a live node: it holds no replica of a long ledger that was honestly
/// confiscated, and is a member of a ledger one of the signers operates. The member disputed its ledger.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_disputes_no_honest_signers_ledger() {
    for stolen in [false, true] {
        let (s, tx, h) = spent(300, stolen).await;
        published_again(&s, 3_000);
        let (m, accused, _) = member_of_a_signer(&s, &tx, h).await;
        let entered = lives(&s, &m, &accused, 4).await;
        assert_eq!(entered, usize::from(stolen), "stolen {stolen}");
    }
}

/// Down when it had read half of the ledger: it enters nothing on that half, the proof is not lost, and
/// after the restart it reads the ledger again and judges it, an honest spend and a theft.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_while_it_reads_loses_neither_the_proof_nor_the_verdict() {
    for stolen in [false, true] {
        let (s, tx, h) = spent(300, stolen).await;
        refuse_all_but_the_dispute(&s, 1);
        let (m, accused, good) = member_of_a_signer(&s, &tx, h).await;
        assert_eq!(lives(&s, &m, &accused, 1).await, 0, "on half a reading");
        let mark = m.node.data_dir.join("read_through");
        assert!(
            !mark.exists(),
            "what waits for a verdict is not read through"
        );
        drop(m);
        refuse(&s.net.relay, None, false);
        // the proof was published long before the node comes back
        super::test_net::older(&s.net.relay, deposits_nostr::KIND_FRAUD_PROOF, 3_000);
        // and, read first, a copy somebody spoiled: it is refused, and has the same hash
        let mut copy = good.clone();
        if let deposits_core::fraud::FraudEvidence::UnauthorizedVaultSpend { prevouts, .. } =
            &mut copy.proof.evidence
        {
            prevouts[0] = "1:00".into();
        }
        assert_eq!(copy.proof.proof_hash(), good.proof.proof_hash());
        let p = super::verified_inbound_tests::publisher(&s.net).await;
        p.broadcast_fraud_proof(&copy).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await; // until the relay has it
        super::test_net::older(&s.net.relay, deposits_nostr::KIND_FRAUD_PROOF, 1_000);
        let mut m = s.net.node(78).await;
        m.start().await;
        let entered = lives(&s, &m, &accused, 4).await;
        assert_eq!(entered, usize::from(stolen), "stolen {stolen}");
    }
}

/// A member that has not finished reading when another, which holds the ledger, has entered and armed on
/// the same proof: it stays out, neither entering nor arming on what it has not judged. Once it has read
/// it does both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_could_not_judge_yet_stays_out_of_the_others_dispute() {
    use super::repeat_proof_tests::signed;
    let (s, tx, h) = spent(300, true).await;
    let (m, accused, proof) = member_of_a_signer(&s, &tx, h).await;
    let other = &s.ms[1]; // it holds the spent ledger
    seat(&s, other, &accused);
    let told = deposits_nostr::FraudProofEvent {
        broadcast: proof,
        event_id: String::new(),
        sender: String::new(),
    };
    // while the relay answers it: a judge that has not read every proof on the ledger has no verdict
    // (loop-free, 152fbe3), and this one is to have one
    other.node.handle_fraud_proof(told).await;
    assert_eq!(signed(&s.net, other, &accused).await, (1, 1));
    refuse_all_but_the_dispute(&s, 0);
    for _ in 0..3 {
        assert_eq!(lives(&s, &m, &accused, 1).await, 0);
        // what its periodic pass does for every dispute it sees
        m.node.auto_rearm_disputes().await;
    }
    assert_eq!(signed(&s.net, &m, &accused).await, (0, 0));
    refuse(&s.net.relay, None, false);
    // a minute on: what was found beside the loop no longer stands, and what is parked is judged again
    m.node.forget_aside_verdicts();
    m.node.parked_fraud_proofs.lock().unwrap().progress_rejudge = std::time::Duration::ZERO;
    lives(&s, &m, &accused, 4).await;
    assert_eq!(signed(&s.net, &m, &accused).await, (1, 1));
}

/// Memory keeps a ledger's newest updates only, and a relay may have lost the old ones: whoever builds a
/// confiscation or signs one reads what is older from its own log. Nobody confiscated a ledger of 50,000.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ledger_longer_than_memory_is_confiscated() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    s.mine(1);
    super::test_net::lose(&s.net.relay, |e| {
        e.tags.iter().any(|t| t.as_slice() == ["t", "20"]) // DepositOpen
    });
    for m in &s.ms {
        m.keep_only_the_newest(&s.id);
        let whole = m.node.fetch_dispute_whole(&s.id).await.unwrap();
        let ups = m.node.with_held(&s.id, whole);
        let built = m.node.dispute_to_confiscate(&ups).await;
        assert_eq!(built.map(|b| b.2.len()), Ok(3));
    }
    let (tx, h) = s.confiscate(0).await;
    assert!(s.excused(&s.ms[1], &tx, h).await);
    // and the next round
    for m in &s.ms {
        let view = m.node.rearm_view(&s.id).await;
        assert!(view.is_ok(), "{:?}", view.err());
    }
}

/// A member publishes what its entry rests on and the relays lack. A read that did not finish does not say
/// what they lack: it published the whole ledger again, every minute.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_cut_short_has_nobody_publish_the_ledger_again() {
    let s = Spread::deep(300).await;
    s.dispute(0, s.tip).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let tip = s.tip.to_string();
    let tip_here = |e: &nostr_sdk::Event| e.tags.iter().any(|t| t.as_slice() == ["n", &tip]);
    super::test_net::lose(&s.net.relay, tip_here);
    let held = || super::test_net::stored(&s.net.relay);
    let before = held().len();
    refuse(&s.net.relay, Some(Box::new(|f| !of_sequences(f))), false);
    s.ms[0].node.auto_rearm_disputes().await;
    tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
    assert!(held().iter().any(tip_here), "the one they lack is published");
    let more = held().len() - before;
    assert!(more < 5, "{more} updates published again");
}

/// A missed proof gets 30 seconds. One that took longer was counted as handled, and lost till a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missed_proof_that_took_too_long_is_judged_again() {
    let (s, tx, h) = spent(300, true).await;
    refuse(&s.net.relay, Some(Box::new(|f| !is_proof(f))), true); // it never answers
    let (m, accused, _) = member_of_a_signer(&s, &tx, h).await;
    while m.node.nostr.try_recv_fraud_proof().is_some() {} // missed, not received
    assert!(!m.node.read_missed_proofs().await, "not read through");
    refuse(&s.net.relay, None, false);
    while m.node.nostr.try_recv_fraud_proof().is_some() {}
    assert_eq!(lives(&s, &m, &accused, 4).await, 1);
}

/// Whoever waits for a judge's reading may give up (the main loop gives a proof 5 seconds): what was read
/// is kept, and the next goes on from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reading_nobody_waits_for_is_not_lost() {
    let (s, tx, h) = confiscated(700).await;
    let judge = s.net.node(77).await;
    // long enough for a window, not for all
    let mut ms = 200;
    let mut tries = 0;
    while !matches!(
        tokio::time::timeout(
            std::time::Duration::from_millis(ms),
            judge.node.relay_for_judge(&s.id)
        )
        .await,
        Ok((_, true))
    ) {
        tries += 1;
        assert!(tries < 60, "it starts over each time");
        ms += 20;
    }
    assert!(tries > 0);
    let one = judge.node.judge_chains.lock().unwrap()[&s.id].read_so_far();
    assert!(one > 700, "{one}");
    assert_eq!(verdict(&s, &judge, &tx, h).await, Some(true));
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

/// How long the verdict takes once a ledger of LONG updates is read: what rebuilds the confiscation
/// replays them all. In a release build; DUMP=dir writes what `recorded_spends` reads, of either
/// implementation.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn how_long_the_verdict_on_a_long_ledger_takes() {
    use std::fmt::Write as _;
    let long: u64 = std::env::var("LONG").map_or(5_000, |l| l.parse().unwrap());
    let began = std::time::Instant::now();
    let (s, tx, h) = confiscated(long).await;
    println!("LONG {long}: confiscated after {:?}", began.elapsed());
    if let Ok(dir) = std::env::var("DUMP") {
        use nostr_sdk::JsonUtil;
        let held = super::test_net::stored(&s.net.relay);
        let of: String = (held.iter())
            .filter(|e| e.tags.iter().any(|t| t.as_slice() == ["d", &s.id[..16]]))
            .map(|e| e.as_json() + "\n")
            .collect();
        std::fs::write(format!("{dir}/{}.jsonl", &s.id[..16]), of).unwrap();
        std::fs::write(format!("{dir}/needs.txt"), format!("{}\n", &s.id[..16])).unwrap();
        let mut chain = String::new();
        for at in 0..=s.net.chain.tip() {
            writeln!(
                chain,
                "block {at} {}",
                hex::encode(super::test_net::FakeChain::hash_at(at))
            )
            .unwrap();
        }
        for (t, at) in s.net.chain.confirmed() {
            writeln!(
                chain,
                "{at} {} {}",
                t.compute_txid(),
                bitcoin::consensus::encode::serialize_hex(&t)
            )
            .unwrap();
        }
        std::fs::write(format!("{dir}/txs.txt"), chain).unwrap();
    }
    let judge = s.net.node(77).await;
    let began = std::time::Instant::now();
    while !judge.node.relay_for_judge(&s.id).await.1 {}
    println!("LONG {long}: read after {:?}", began.elapsed());
    for (what, spend) in [("a theft", theft(&tx)), ("the confiscation", tx)] {
        let began = std::time::Instant::now();
        let said = verdict(&s, &judge, &spend, h).await;
        println!("LONG {long}: {what}: {said:?} after {:?}", began.elapsed());
    }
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

/// A fork read by operation lacks the parent of an update, not a number: regtest 023f5078's disputant signed
/// two branches (entered at 5, yielded at 23; entered again at 9, armed at 28 on the second), and a judge that
/// asked only for the sequences missing between two of its updates never read the QuorumAddMember at 23 its
/// arm chains through: 59 recorded confiscations went unexcused. The file is cl-deposits'
/// (inspect/gen-fork-branches.lisp), from the recorded ledger and a third branch made from it; its gaps and
/// the arms that reach no entry are stated by hand (a read that is whole has none).
#[test]
fn fork_branches_vector() {
    use super::judge_read::{arms_unreached, fork_gaps};
    use deposits_core::{SignedLedgerUpdate, TlvDecode};
    let v: serde_json::Value = serde_json::from_str(include_str!("../../tests/vectors/fork_branches.json")).unwrap();
    let updates: Vec<SignedLedgerUpdate> = (v["updates"].as_array().unwrap().iter())
        .map(|h| SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap())
        .collect();
    assert_eq!((updates.len(), v["cases"].as_array().unwrap().len()), (77, 6));
    for c in v["cases"].as_array().unwrap() {
        let has = c["has"].as_array().unwrap().iter();
        let have: Vec<_> = has.map(|i| updates[i.as_u64().unwrap() as usize].clone()).collect();
        let mut gaps: Vec<[u64; 2]> = (fork_gaps(&have).iter()).map(|(s, _)| [s[0], s[s.len() - 1]]).collect();
        gaps.sort_unstable();
        assert_eq!(serde_json::json!(gaps), c["gaps"], "{}", c["name"]);
        let unreached: Vec<u64> = arms_unreached(&have).iter().map(|u| u.sequence_number).collect();
        assert_eq!(serde_json::json!(unreached), c["unreached"], "{}: the arms that reach no entry", c["name"]);
    }
}

/// A read lacks the chain's parent too: regtest 0f8ead80's disputant entered at 5 (armed 16, yielded 17),
/// entered again at 9 and acquired at 21. A read without the second branch's QuorumAddMembers at 16 and 17
/// broke the acquire's chain back to its entry, custody took the first branch's arm and yield there for the
/// chain's, and nobody asked for the two. The file is cl-deposits' (inspect/gen-acquire-branches.lisp); its
/// gaps are stated by hand.
#[test]
fn acquire_branches_vector() {
    use super::judge_read::{arms_unreached, fork_gaps};
    use deposits_core::{SignedLedgerUpdate, TlvDecode};
    let v: serde_json::Value = serde_json::from_str(include_str!("../../tests/vectors/acquire_branches.json")).unwrap();
    let updates: Vec<SignedLedgerUpdate> = (v["updates"].as_array().unwrap().iter())
        .map(|h| SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap())
        .collect();
    assert_eq!((updates.len(), v["cases"].as_array().unwrap().len()), (52, 3));
    for c in v["cases"].as_array().unwrap() {
        let has = c["has"].as_array().unwrap().iter();
        let have: Vec<_> = has.map(|i| updates[i.as_u64().unwrap() as usize].clone()).collect();
        let mut gaps: Vec<[u64; 2]> = (fork_gaps(&have).iter()).map(|(s, _)| [s[0], s[s.len() - 1]]).collect();
        gaps.sort_unstable();
        assert_eq!(serde_json::json!(gaps), c["gaps"], "{}", c["name"]);
        let unreached: Vec<u64> = arms_unreached(&have).iter().map(|u| u.sequence_number).collect();
        assert_eq!(serde_json::json!(unreached), c["unreached"], "{}: the arms that reach no entry", c["name"]);
    }
}

/// A member verifies what it holds once: a mark beside its log (verified through N, a digest of
/// the whole encodings) vouches for it after a start. Signet's D: ten minutes of verifying its
/// replica at the first verdict after each start. A replica changed on disk is verified again,
/// and what was changed refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_judges_its_replica_without_verifying_it_again() {
    use deposits_core::custody::{count_verifications, forget, is_remembered, key_of, times_verified};
    count_verifications();
    let (s, tx, h) = confiscated(300).await;
    // the relay's view does not reach the LedgerOpen: the judge reads its own log
    super::test_net::lose(&s.net.relay, |e| {
        e.tags.iter().any(|t| t.as_slice() == ["t", "20"])
    });
    let m = &s.ms[1];
    m.keep_only_the_newest(&s.id);
    let handler = &m.node.handler;
    let replica = handler.complete_history(&s.id, m.ledger(&s.id).history.clone());
    assert_eq!(replica[0].sequence_number, 0);
    let keys: Vec<[u8; 32]> = replica.iter().map(key_of).collect();
    let mid = keys[replica.len() / 2];
    let _ = std::fs::remove_file(handler.mark_file(&s.id));
    // a start, with no mark yet: verified once
    forget(&keys);
    let before = times_verified(&mid);
    assert_eq!(verdict(&s, m, &tx, h).await, Some(true));
    assert_eq!(times_verified(&mid), before + 1);
    assert!(handler.mark_file(&s.id).exists());
    // another start: the mark vouches for it. (A verdict once given is remembered in memory, which a
    // start forgets: what it reads and checks again is this.)
    let judged_again = || async {
        let (updates, _) = m.node.judge_updates(&s.id).await;
        deposits_core::custody::cosigned(&updates, None).len()
    };
    forget(&keys);
    assert!(judged_again().await > 0);
    assert_eq!(times_verified(&mid), before + 1, "verified again after a start");
    // the log changed in one cosignature, which its content hash does not cover (each copy of it
    // the log holds, or the reader takes a sound one)
    let log = handler.data_dir.join("ledgers").join(format!("{}.jsonl", s.id));
    let text = std::fs::read_to_string(&log).unwrap();
    let at = (replica.iter().find(|u| u.sequence_number > 10 && !u.cosignatures.is_empty()))
        .expect("an update with cosignatures")
        .sequence_number;
    let mut altered = None;
    let lines: Vec<String> = text
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            if v["type"] == "Update" {
                let mut row = v.clone();
                row.as_object_mut().unwrap().remove("type");
                let mut u: deposits_core::SignedLedgerUpdate = serde_json::from_value(row).unwrap();
                if u.sequence_number == at && !u.cosignatures.is_empty() {
                    u.cosignatures[0].member_ledger_hash[0] ^= 1;
                    altered = Some(u.clone());
                    // the log's own form: its type first
                    let w = serde_json::to_string(&u).unwrap();
                    return format!("{{\"type\":\"Update\",{}", &w[1..]);
                }
            }
            l.to_string()
        })
        .collect();
    let altered = altered.expect("an update with cosignatures");
    std::fs::write(&log, lines.join("\n") + "\n").unwrap();
    let back = handler.complete_history(&s.id, m.ledger(&s.id).history.clone());
    assert!(back.iter().any(|u| key_of(u) == key_of(&altered)), "the changed one is read back");
    forget(&keys);
    judged_again().await;
    assert_eq!(times_verified(&mid), before + 2, "a changed file is verified again");
    assert!(times_verified(&key_of(&altered)) >= 1);
    assert!(!is_remembered(&key_of(&altered)), "and what was changed is refused");
}

/// One signer's update at a sequence says nothing of another's there: two disputants' updates at one
/// sequence, one published under its signer's own key, the other under someone else's. A window asked
/// for both signers took the sequence as read once the first came, and never read the other (regtest
/// 1445c7f2, where neither publishes under its own key: vector_judge_read_publishers).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_window_reads_each_signer_whoever_published() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::TlvEncode;
    let (s, _tx, _h) = confiscated(0).await;
    let now = Timestamp::now().as_u64();
    let like = s.chain.updates[s.low as usize].message.clone();
    let op = <LedgerOperation as deposits_core::TlvDecode>::tlv_decode(&like).unwrap();
    let (x, y) = (super::acquisition_tests::kp(210), super::acquisition_tests::kp(211));
    let at = s.tip + 1;
    let signed = |by: &bitcoin::secp256k1::Keypair| {
        let mut c = s.chain.clone();
        c.updates.truncate(1);
        c.updates[0].sequence_number = at - 1;
        c.push(by, op.clone(), 300, &[]);
        c.updates.last().unwrap().clone()
    };
    let (ux, uy) = (signed(&x), signed(&y));
    let event = |u: &deposits_core::SignedLedgerUpdate, keys: &Keys| {
        EventBuilder::new(Kind::Custom(9100), STANDARD.encode(u.tlv_encode()))
            .tag(Tag::parse(["d", &s.id[..16]]).unwrap())
            .tag(Tag::parse(["n", &u.sequence_number.to_string()]).unwrap())
            .tag(Tag::parse(["t", &u.message[2].to_string()]).unwrap())
            .custom_created_at(Timestamp::from(now + 60))
            .sign_with_keys(keys)
            .unwrap()
    };
    let own = Keys::new(nostr_sdk::SecretKey::from_slice(&x.secret_bytes()).unwrap());
    give(&s.net.relay, vec![event(&ux, &own), event(&uy, &Keys::generate())]);
    let judge = s.net.node(77).await;
    let who: std::collections::HashSet<_> = [x.public_key(), y.public_key()].into_iter().collect();
    let need: HashMap<_, _> = [(at, who.clone())].into_iter().collect();
    let (got, all) = judge.node.read_window_of(&s.id, &[at], &who, false, Some(&need), || false).await;
    let by = |k: &bitcoin::secp256k1::Keypair| got.iter().any(|u| u.operator_id == k.public_key() && u.sequence_number == at);
    assert!(all);
    assert!(by(&x), "the one published under its signer's key");
    assert!(by(&y), "and the one published under another's");
}

/// Vector judge_read_publishers.json (regtest 1445c7f2): one signer's update at a sequence says nothing
/// of another's there. A disputant's QuorumAddMembers at 14..22, published only under another key, beside
/// the other disputant's, whose copies filled the pages of the read by number, were never read; its arm
/// at 23 reached no entry, and five recorded spends had no verdict. Read again while not whole, at most
/// so many calls, it has them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vector_judge_read_publishers() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/judge_read_publishers.json")).unwrap();
    let events: Vec<nostr_sdk::Event> = (v["events"].as_array().unwrap().iter())
        .map(|e| {
            use nostr_sdk::JsonUtil;
            nostr_sdk::Event::from_json(e.to_string()).unwrap()
        })
        .collect();
    let expect = &v["expect"];
    let author = bitcoin::secp256k1::PublicKey::from_slice(
        &hex::decode(expect["author"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let id = (events.iter())
        .filter(|e| e.kind.as_u16() == 9100)
        .find_map(|e| {
            use base64::{engine::general_purpose::STANDARD, Engine};
            let b = STANDARD.decode(&e.content).ok()?;
            let u = <deposits_core::SignedLedgerUpdate as deposits_core::TlvDecode>::tlv_decode(&b).ok()?;
            Some(hex::encode(u.ledger_id))
        })
        .unwrap();
    assert!(id.starts_with(v["ledger_prefix"].as_str().unwrap()));
    let net = super::test_net::TestNet::new(100).await;
    give(&net.relay, events);
    cap(&net.relay, v["relay_cap"].as_u64().unwrap() as usize);
    let judge = net.node(77).await;
    let mut read = None;
    for _ in 0..expect["calls_at_most"].as_u64().unwrap() {
        let (us, whole) = judge.node.relay_for_judge(&id).await;
        if whole {
            read = Some(us);
            break;
        }
    }
    let us = read.expect("read whole");
    let mut seqs: Vec<u64> = (us.iter())
        .filter(|u| u.operator_id == author)
        .map(|u| u.sequence_number)
        .collect();
    seqs.sort();
    seqs.dedup();
    let want: Vec<u64> = (expect["author_sequences"].as_array().unwrap().iter())
        .map(|s| s.as_u64().unwrap())
        .collect();
    assert_eq!(seqs, want, "the author's updates, all of them");
}

/// What a stranger's copies of one signer's updates do to a judge's read of judge_read_publishers.json:
/// `n` copies of 02c1e295's updates at 13..23, under a key of its own, all newer than the rest (or all
/// in one second), on a relay giving a filter its newest `page`. Whether the read comes whole, in how
/// many calls and requests. A measurement (2026-12-23), not a gate: 5,000 to 20,000 copies, pages of
/// 100 or 500: whole in one call, 101 to 145 requests; 100,000 at 500, or 5,000 at 10: no verdict in
/// five calls (each reads from the newest again, and its 30 s run out).
async fn flooded_read(n: usize, one_second: bool, page: usize, live: bool, most: usize) -> (bool, usize, usize, Vec<u64>) {
    flooded_read_within(n, one_second, page, live, most, None).await
}

async fn flooded_read_within(
    n: usize,
    one_second: bool,
    page: usize,
    live: bool,
    most: usize,
    budget: Option<std::time::Duration>,
) -> (bool, usize, usize, Vec<u64>) {
    flooded_read_rotating(n, one_second, page, live, most, budget, 0).await
}

/// [`flooded_read_within`], the judge reading `rotate` other ledgers between its readings of this one
/// (each kept as it is read: what a judge serving many ledgers keeps of them).
#[allow(clippy::too_many_arguments)]
async fn flooded_read_rotating(
    n: usize,
    one_second: bool,
    page: usize,
    live: bool,
    most: usize,
    budget: Option<std::time::Duration>,
    rotate: usize,
) -> (bool, usize, usize, Vec<u64>) {
    use nostr_sdk::JsonUtil;
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/judge_read_publishers.json")).unwrap();
    let events: Vec<nostr_sdk::Event> = (v["events"].as_array().unwrap().iter())
        .map(|e| nostr_sdk::Event::from_json(e.to_string()).unwrap())
        .collect();
    let author = bitcoin::secp256k1::PublicKey::from_slice(
        &hex::decode(v["expect"]["author"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let decode = |e: &nostr_sdk::Event| {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let b = STANDARD.decode(&e.content).ok()?;
        <deposits_core::SignedLedgerUpdate as deposits_core::TlvDecode>::tlv_decode(&b).ok()
    };
    let id = events.iter().filter(|e| e.kind.as_u16() == 9100).find_map(|e| decode(e)).map(|u| hex::encode(u.ledger_id)).unwrap();
    let other: Vec<&nostr_sdk::Event> = (events.iter())
        .filter(|e| e.kind.as_u16() == 9100)
        .filter(|e| decode(e).is_some_and(|u| u.operator_id.serialize()[1..4] == [0xc1, 0xe2, 0x95]))
        .collect();
    assert!(!other.is_empty());
    let stranger = Keys::generate();
    let top = events.iter().map(|e| e.created_at.as_u64()).max().unwrap();
    let mut all = events.clone();
    for i in 0..n {
        let e = other[i % other.len()];
        let at = if one_second { top + 60 } else { top + 60 + i as u64 };
        all.push(
            EventBuilder::new(e.kind, e.content.clone())
                .tags(e.tags.iter().cloned())
                .tag(Tag::parse(["r", &i.to_string()]).unwrap())
                .custom_created_at(Timestamp::from(at))
                .sign_with_keys(&stranger)
                .unwrap(),
        );
    }
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let a = asked.clone();
    let (relay, stored) = super::test_net::spawn_relay_that(all, move |_, _| {
        a.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        true
    })
    .await;
    // a publisher adding 50 copies a second, each newer than all, while the judge reads
    let feeding = live.then(|| {
        let (stored, other) = (stored.clone(), other.iter().map(|e| (*e).clone()).collect::<Vec<_>>());
        let stranger = stranger.clone();
        tokio::spawn(async move {
            for i in 0.. {
                let e = &other[i % other.len()];
                let c = EventBuilder::new(e.kind, e.content.clone())
                    .tags(e.tags.iter().cloned())
                    .tag(Tag::parse(["r", &format!("live{i}")]).unwrap())
                    .custom_created_at(Timestamp::from(top + 1_000_000 + i as u64))
                    .sign_with_keys(&stranger)
                    .unwrap();
                stored.lock().unwrap().push(c);
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
    });
    cap(&relay, page);
    let net = super::test_net::TestNet::new(100).await.on(relay);
    let judge = net.node(77).await;
    let mut calls = 0;
    let (us, whole) = loop {
        let (us, whole) = match budget {
            Some(b) => judge.node.relay_for_judge_within(&id, b).await,
            None => judge.node.relay_for_judge(&id).await,
        };
        calls += 1;
        if whole || calls == most {
            break (us, whole);
        }
        for r in 0..rotate {
            let other = format!("{:064x}", r + 1);
            let some = vec![us[0].clone()];
            judge.node.keep_judge_chain(&other, &some, Default::default(), true);
        }
    };
    if let Some(f) = feeding {
        f.abort();
    }
    let mut seqs: Vec<u64> = us.iter().filter(|u| u.operator_id == author).map(|u| u.sequence_number).collect();
    seqs.sort();
    seqs.dedup();
    (whole, calls, asked.load(std::sync::atomic::Ordering::Relaxed), seqs)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn flood_of_one_signers_copies() {
    let cases: Vec<(usize, bool, usize, bool)> = match std::env::var("FLOODS") {
        Ok(v) => serde_json::from_str(&v).unwrap(),
        Err(_) => vec![(5_000, false, 100, false), (5_000, true, 500, false), (100_000, false, 500, false), (100_000, false, 500, true), (5_000, false, 10, false)],
    };
    for (n, one, page, live) in cases {
        let t = std::time::Instant::now();
        let r = flooded_read(n, one, page, live, 80).await;
        eprintln!("FLOOD n {n} one_second {one} page {page} live {live}: whole {} calls {} requests {} author {:?} in {:?}", r.0, r.1, r.2, r.3, t.elapsed());
    }
}

/// A stranger's copies of 02c1e295's update at 18, more than a page, in the very second 02a417's
/// update there was published and before it in a relay's order, hide it from a read by number (judge_read_publishers.json). That is no
/// read of all the relays have at 18: no verdict, the gap is not marked read, and once the copies are
/// gone the next question reads it whole. A gap marked read there kept every question within the
/// next ten minutes from asking again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copies_that_hide_an_update_mark_no_gap_read() {
    use nostr_sdk::JsonUtil;
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/judge_read_publishers.json")).unwrap();
    let events: Vec<nostr_sdk::Event> = (v["events"].as_array().unwrap().iter())
        .map(|e| nostr_sdk::Event::from_json(e.to_string()).unwrap())
        .collect();
    let decode = |e: &nostr_sdk::Event| {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let b = STANDARD.decode(&e.content).ok()?;
        <deposits_core::SignedLedgerUpdate as deposits_core::TlvDecode>::tlv_decode(&b).ok()
    };
    let of = |who: [u8; 3], seq: u64| {
        (events.iter())
            .filter(|e| e.kind.as_u16() == 9100)
            .find(|e| decode(e).is_some_and(|u| u.operator_id.serialize()[1..4] == who && u.sequence_number == seq))
            .unwrap()
            .clone()
    };
    let id = hex::encode(decode(&of([0xa4, 0x17, 0x59], 18)).unwrap().ledger_id);
    let (hidden, like) = (of([0xa4, 0x17, 0x59], 18), of([0xc1, 0xe2, 0x95], 18));
    let stranger = Keys::generate();
    // every event that holds it, and in each one's second a relay gives the lowest ids first: copies
    // that come before it there
    let holding: Vec<nostr_sdk::Event> = (events.iter())
        .filter(|e| e.kind.as_u16() == 9100 && e.content == hidden.content)
        .cloned()
        .collect();
    let mut copies = Vec::new();
    let mut i = 0u64;
    for h in &holding {
        let mut here = 0;
        while here < 600 {
            let c = EventBuilder::new(like.kind, like.content.clone())
                .tags(like.tags.iter().cloned())
                .tag(Tag::parse(["r", &i.to_string()]).unwrap())
                .custom_created_at(h.created_at)
                .sign_with_keys(&stranger)
                .unwrap();
            i += 1;
            if c.id < h.id {
                copies.push(c);
                here += 1;
            }
        }
    }
    let net = super::test_net::TestNet::new(100).await;
    give(&net.relay, events.into_iter().chain(copies).collect());
    cap(&net.relay, 500);
    let judge = net.node(77).await;
    let author = decode(&hidden).unwrap().operator_id;
    let (us, whole) = judge.node.relay_for_judge(&id).await;
    assert!(!whole, "its update at 18 hidden: no verdict");
    assert!(!us.iter().any(|u| u.operator_id == author && u.sequence_number == 18), "and hidden it is");
    let by = stranger.public_key();
    super::test_net::lose(&net.relay, |e| e.pubkey == by);
    let (us, whole) = judge.node.relay_for_judge(&id).await;
    assert!(whole, "the copies gone, the next question reads it whole");
    assert!(us.iter().any(|u| u.operator_id == author && u.sequence_number == 18));
}

/// A stranger's copies of one signer's updates in front of a judge's read, more than one reading pages
/// through (20,000, each reading given 2 s): each reading goes on from where the last got to, and the
/// verdict comes. Read from the newest each time, every reading paged the same first copies again and
/// none came whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_longer_than_a_reading_is_read_through() {
    let (whole, calls, requests, seqs) =
        flooded_read_within(20_000, false, 500, false, 40, Some(std::time::Duration::from_secs(2))).await;
    eprintln!("THROUGH whole {whole} calls {calls} requests {requests}");
    assert!(whole, "read through in {calls} readings, {requests} requests");
    assert_eq!(seqs, (13..=24).collect::<Vec<u64>>());
}

/// A relay that gives 10 events a page, fewer than any relay is taken to give, is said to be one: past
/// a stranger's copies it is not read whole in time, and the judge's no verdict says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_paging_at_ten_is_said_to_be_one() {
    let (whole, ..) = flooded_read_within(5_000, false, 10, false, 1, Some(std::time::Duration::from_secs(2))).await;
    assert!(!whole);
    let small = super::missed::small_pages().lock().unwrap().clone();
    assert!(small.values().any(|n| *n == 10), "{small:?}");
}

/// Six flooded ledgers judged in rotation: between two readings of this one the judge reads five
/// others, each kept as it is read. Where only four ledgers' chains were kept, this one's (and its
/// places) fell out every time, each reading began from the newest again, and none came whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn six_flooded_ledgers_in_rotation_keep_their_places() {
    let (whole, calls, requests, seqs) =
        flooded_read_rotating(20_000, false, 500, false, 40, Some(std::time::Duration::from_secs(2)), 5).await;
    eprintln!("ROTATE whole {whole} calls {calls} requests {requests}");
    assert!(whole, "read through in {calls} readings, {requests} requests");
    assert_eq!(seqs, (13..=24).collect::<Vec<u64>>());
}

/// A long ledger read over several calls, five small complete ledgers judged between its readings.
/// At 400,000 updates kept, oldest first, signet's longest ledger (794,553) was let go by the next
/// ledger judged, and its next reading started again. Scaled: the judge keeps `most` updates of all
/// ledgers together; the readings have no time to spare. `None`: no verdict in 30 readings.
async fn long_in_rotation(s: &Spread, most: impl Fn(usize) -> usize) -> Option<usize> {
    let whole = s.net.node(76).await;
    let (all, ok) = whole.node.relay_for_judge(&s.id).await;
    assert!(ok);
    let judge = s.net.node(78).await;
    judge.node.judge_chains.most.store(most(all.len()), std::sync::atomic::Ordering::Relaxed);
    let (mut had, mut calls) = (0, 0);
    loop {
        let (read, whole) = judge.node.relay_for_judge_within(&s.id, std::time::Duration::ZERO).await;
        calls += 1;
        if whole {
            return Some(calls);
        }
        if read.len() <= had || calls == 30 {
            return None;
        }
        had = read.len();
        for r in 0..5 {
            let small = all[..all.len() / 4].to_vec();
            judge.node.keep_judge_chain(&format!("{:064x}", r + 1), &small, Default::default(), true);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_unfinished_chain_outlives_small_ledgers_judged_between() {
    let (s, _tx, _h) = confiscated(700).await;
    let calls = long_in_rotation(&s, |n| n * 3 / 2).await;
    eprintln!("LONG plain {calls:?}");
    assert!(calls.is_some_and(|c| c >= 3), "{calls:?}");
    // and behind 3,000 copies of its last updates
    published_again(&s, 3000);
    let calls = long_in_rotation(&s, |n| n * 3 / 2).await;
    eprintln!("LONG flooded {calls:?}");
    assert!(calls.is_some(), "{calls:?}");
    // past what is kept: no verdict while others are judged between, and said so
    let calls = long_in_rotation(&s, |n| n / 2).await;
    assert_eq!(calls, None);
    assert!(super::judge_read::let_go().lock().unwrap().contains_key(&s.id));
}

/// Bytes a judge holds per kept update: the recorded relay's updates (KEPT_RELAY, a directory of
/// .jsonl events), decoded and held, by the process's resident memory.
#[test]
#[ignore]
fn bytes_per_kept_update() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let rss = || {
        let s = std::fs::read_to_string("/proc/self/statm").unwrap();
        s.split_whitespace().nth(1).unwrap().parse::<usize>().unwrap() * 4096
    };
    let dir = std::env::var("KEPT_RELAY").unwrap();
    let mut contents = std::collections::HashSet::new();
    for f in std::fs::read_dir(&dir).unwrap() {
        for l in std::fs::read_to_string(f.unwrap().path()).unwrap().lines() {
            let Ok(e) = serde_json::from_str::<serde_json::Value>(l) else { continue };
            if e["kind"] == 9100 {
                contents.insert(e["content"].as_str().unwrap_or("").to_string());
            }
        }
    }
    let bytes: Vec<Vec<u8>> = contents.into_iter().filter_map(|c| STANDARD.decode(c).ok()).collect();
    let before = rss();
    let kept: Vec<deposits_core::SignedLedgerUpdate> =
        bytes.iter().filter_map(|b| { use deposits_core::TlvDecode; deposits_core::SignedLedgerUpdate::tlv_decode(b).ok() }).collect();
    let after = rss();
    eprintln!("KEPT-BYTES rust: {} updates, {} bytes each", kept.len(), (after - before) / kept.len());
}

/// What one reading read is all there in the next, which goes on from the places it got to: an
/// arm by somebody that entered no dispute, off the chain, was not kept with the chain, and the
/// next reading, reading only what was newer, judged without it (recorded regtest, 2026-12-23: 111
/// confiscations no longer excused).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reading_has_all_the_last_one_read() {
    let (s, _tx, _h) = confiscated(0).await;
    let at = s.chain.updates.last().unwrap().sequence_number;
    let stray = super::fork_point_read_tests::off_nothing(&s.chain, 50, at, &[super::fork_point_read_tests::arm()]);
    let keys = Keys::generate();
    let now = Timestamp::now().as_u64();
    give(&s.net.relay, stray.iter().map(|u| super::fork_point_read_tests::published(u, &keys, now - 86_400)).collect());
    let judge = s.net.node(77).await;
    let hashes = |r: &[deposits_core::SignedLedgerUpdate]| r.iter().map(|u| u.chain_hash()).collect::<std::collections::HashSet<_>>();
    let (first, whole) = judge.node.relay_for_judge(&s.id).await;
    assert!(whole);
    assert!(hashes(&first).contains(&stray[0].chain_hash()), "the stray arm is read");
    let (second, _) = judge.node.relay_for_judge(&s.id).await;
    let lost = hashes(&first).difference(&hashes(&second)).count();
    assert_eq!(lost, 0, "{lost} of {} the last reading read are not in this one", first.len());
}

/// The rule places must keep: a reading that went on from where others stopped reads what a fresh
/// one does, and judges as it does, wherever those stopped. Here they stop after every few pages
/// (no time to spare, relays giving 20, 50 or 100 events a page), on a ledger with a stray arm off the
/// chain and a stranger's entry, both older than the rest, and copies of its last updates newer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resumed_reading_reads_and_judges_as_a_fresh_one() {
    use super::fork_point_read_tests::{arm, enter, off_nothing, published};
    let (s, tx, h) = confiscated(0).await;
    let at = s.chain.updates.last().unwrap().sequence_number;
    let keys = Keys::generate();
    let old = Timestamp::now().as_u64() - 86_400;
    let strays = [off_nothing(&s.chain, 50, at, &[arm()]), off_nothing(&s.chain, 51, 9_999, &[enter(9_999)])].concat();
    give(&s.net.relay, strays.iter().map(|u| published(u, &keys, old)).collect());
    published_again(&s, 300);
    let hashes = |r: &[deposits_core::SignedLedgerUpdate]| {
        r.iter().map(|u| u.chain_hash()).collect::<std::collections::BTreeSet<_>>()
    };
    let fresh = s.net.node(76).await;
    let (read, whole) = fresh.node.relay_for_judge(&s.id).await;
    assert!(whole);
    let (want, said) = (hashes(&read), verdict(&s, &fresh, &tx, h).await);
    assert!(said.is_some());
    for (n, page) in [20usize, 50, 100].into_iter().enumerate() {
        cap(&s.net.relay, page);
        let judge = s.net.node(80 + n as u8).await;
        let mut calls = 0;
        let read = loop {
            let (read, whole) = judge.node.relay_for_judge_within(&s.id, std::time::Duration::ZERO).await;
            calls += 1;
            if whole {
                break read;
            }
            assert!(calls < 200, "page {page}: no verdict in {calls} readings");
        };
        assert_eq!(hashes(&read), want, "page {page}: read as a fresh reading does, after {calls} readings");
        cap(&s.net.relay, 500);
        assert_eq!(verdict(&s, &judge, &tx, h).await, said, "page {page}: and judged as it does");
    }
}
