//! What a wallet takes off a relay. A relay returns whatever anyone published under a ledger's
//! tag, and a response is matched to its request by an id that is public: the wallet acts only
//! on the ledger's verified chain (`deposits_core::chain::verified_ledger`) and on answers from
//! the operator that chain names.

use super::test_net::{Chain, TestNet};
use super::verified_inbound_tests::{id, kp, ledger, publish_old, publisher, OP};
use bitcoin::secp256k1::Keypair;
use deposits_core::messages::{BalanceCommitment, LedgerOperation};
use deposits_core::types::{
    compute_deposit_id, DescriptorWitness, FeeStructure, TransferFeeSchedule,
};
use deposits_core::SignedLedgerUpdate;
use deposits_wallet::wallet_cli::swap::{watch_for_lock, watch_for_reveal};
use deposits_wallet::wallet_cli::view::LedgerView;
use deposits_wallet::wallet_cli::WalletRequests;

const AMOUNT: u64 = 250_000;
const PREIMAGE: [u8; 32] = [0x22; 32];
const PAYER: u8 = 40;
const US: u8 = 41;

/// The hash our preimage opens, in hex.
fn hash() -> String {
    use bitcoin::hashes::{sha256, Hash};
    hex::encode(sha256::Hash::hash(&PREIMAGE).to_byte_array())
}

fn members() -> [Keypair; 3] {
    [kp(10), kp(11), kp(12)]
}

fn descriptor(seed: u8) -> String {
    format!("pk({})", hex::encode(kp(seed).public_key().serialize()))
}

fn deposit(seed: u8) -> [u8; 16] {
    compute_deposit_id(&descriptor(seed))
}

fn after(balance: u64, locked: u64) -> Option<BalanceCommitment> {
    Some(BalanceCommitment {
        balance_after: balance,
        locked_after: locked,
    })
}

fn open(seed: u8) -> LedgerOperation {
    LedgerOperation::DepositOpen {
        deposit_id: deposit(seed),
        descriptor: descriptor(seed),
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
        commitment: after(0, 0),
    }
}

/// The payer's signed lock of `AMOUNT` to us behind our hash; `nonce` tells one from another.
fn lock(nonce: u8) -> LedgerOperation {
    let op = LedgerOperation::TransferLock {
        transfer_nonce: [nonce; 32],
        source_deposit_id: deposit(PAYER),
        destination_deposit_id: deposit(US),
        amount: AMOUNT,
        fee: 0,
        completion_script: format!("sha256({})", hash()),
        timeout_height: 900,
        transfer_id: [nonce; 32],
        nonce: nonce as u64,
        expiry: 100,
        witness: DescriptorWitness::new(),
        commitment: None,
    };
    // The depositor signs the operation; the operator states the balances after it.
    let mut op = deposits_core::signing::sign_op(op, &kp(PAYER).secret_key()).unwrap();
    if let LedgerOperation::TransferLock { commitment, .. } = &mut op {
        *commitment = after(1_000_000, AMOUNT);
    }
    op
}

/// A ledger of a three-member quorum where a payer holds a balance and we hold a deposit.
fn funded(net: &TestNet) -> Chain {
    let mut c = ledger(net, &members(), 1);
    let m = members();
    let all: Vec<&Keypair> = m.iter().collect();
    c.push(&kp(OP), open(PAYER), 31, &all);
    c.push(&kp(OP), open(US), 31, &all);
    let credit = LedgerOperation::InvoiceCredit {
        payment_hash: [3; 32],
        deposit_id: deposit(PAYER),
        amount: 1_000_000,
        invoice_id: "inv-1".into(),
        sequence_number: 1,
        wallet_authorization: None,
        commitment: after(1_000_000, 0),
    };
    c.push(&kp(OP), credit, 31, &all);
    c
}

/// What anyone can put beside the chain to make a wallet think it was paid: a lock a stranger
/// signed, and one the operator signed alone, without its quorum. (An update whose signature
/// does not verify is the third; a relay refuses to carry nothing, so it is published too.)
fn forged_locks(c: &Chain) -> Vec<SignedLedgerUpdate> {
    let mut strangers = c.clone();
    strangers.push(&kp(66), lock(7), 32, &[]);
    let mut alone = c.clone();
    alone.push(&kp(OP), lock(8), 32, &[]);
    let mut unsigned = c.clone();
    unsigned.push(&kp(OP), lock(9), 32, &[&kp(10), &kp(11)]);
    let mut unsigned = unsigned.updates.pop().unwrap();
    unsigned.operator_signature = [7; 64];
    unsigned.content_hash = unsigned.compute_hash();
    vec![
        strangers.updates.pop().unwrap(),
        alone.updates.pop().unwrap(),
        unsigned,
    ]
}

async fn wallet(net: &TestNet) -> crate::nostr::NostrTransport {
    crate::nostr::NostrTransport::new(kp(88).secret_key(), vec![net.relay.clone()])
        .await
        .unwrap()
}

/// The worst of it: a swap, a courier payment and a bridge receive all wait for "a lock that
/// pays us" and then publish the preimage, which is what lets the other side take its own leg.
/// A lock anyone signed released it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_lock_releases_no_preimage() {
    let net = TestNet::new(100).await;
    let mut c = funded(&net);
    let us = deposit(US);
    let hash = hash();
    let hash = hash.as_str();
    publish_old(&net, &c.updates).await;
    let p = publisher(&net).await;
    for u in forged_locks(&c) {
        p.broadcast_ledger_update(&u).await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let w = wallet(&net).await;
    let seen = watch_for_lock(&w, &id(&c), hash, us, AMOUNT, 0, 4).await;
    assert!(
        seen.is_err(),
        "the wallet would reveal its preimage against forged lock {:?}",
        seen.map(hex::encode)
    );

    // The lock the quorum cosigned is the one that counts.
    let m = members();
    c.push(&kp(OP), lock(1), 32, &[&m[0], &m[1]]);
    p.broadcast_ledger_update(c.updates.last().unwrap())
        .await
        .unwrap();
    assert_eq!(
        watch_for_lock(&w, &id(&c), hash, us, AMOUNT, 0, 20)
            .await
            .unwrap(),
        [1; 32]
    );

    // And only while it is pending: once it is completed there is nothing to reveal against,
    // and what it revealed is the chain's to say, not a stranger's TransferComplete.
    let complete = |preimage: u8| LedgerOperation::TransferComplete {
        transfer_id: [1; 32],
        script_witness: DescriptorWitness {
            stack: vec![vec![preimage; 32]],
        },
        commitment: after(1_000_000 - AMOUNT, 0),
        dest_commitment: after(AMOUNT, 0),
    };
    let mut strangers = c.clone();
    strangers.push(&kp(66), complete(0x66), 33, &[]);
    p.broadcast_ledger_update(strangers.updates.last().unwrap())
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(watch_for_reveal(&w, &id(&c), [1; 32], 3).await.is_err());
    c.push(&kp(OP), complete(0x22), 33, &[&m[0], &m[1]]);
    p.broadcast_ledger_update(c.updates.last().unwrap())
        .await
        .unwrap();
    assert_eq!(
        watch_for_reveal(&w, &id(&c), [1; 32], 20).await.unwrap(),
        [0x22; 32]
    );
    assert!(watch_for_lock(&w, &id(&c), hash, us, AMOUNT, 0, 3)
        .await
        .is_err());
}

/// What `w` hears when `answer` is sent once it listens: `wait_for_response` does not see an answer
/// that lands before it takes its notification receiver.
async fn heard<E: std::fmt::Debug>(
    w: &crate::nostr::NostrTransport,
    asked: &str,
    timeout_ms: u64,
    answer: impl std::future::Future<Output = Result<String, E>>,
) -> Result<crate::nostr::LedgerResponse, deposits_nostr::Error> {
    let (heard, sent) = tokio::join!(w.wait_for_response(asked, timeout_ms), async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        answer.await
    });
    sent.unwrap();
    heard
}

/// A response is matched to its request by the request's id, which everyone on the relay sees:
/// a stranger's answer (a balance, a funding address, "your exit is confirmed") was the
/// operator's to the wallet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_operator_answers_for_its_ledger() {
    let net = TestNet::new(100).await;
    let c = funded(&net);
    publish_old(&net, &c.updates).await;
    let w = wallet(&net).await;
    let stranger = publisher(&net).await;
    let operator = crate::nostr::NostrTransport::new(kp(OP).secret_key(), vec![net.relay.clone()])
        .await
        .unwrap();
    let said = |sats: u64| Some(serde_json::json!({ "balance_msats": sats }));

    let asked = w
        .request(&id(&c), "balance_query", serde_json::json!({}))
        .await
        .unwrap();
    let lid = id(&c);
    let forged =
        stranger.send_ledger_response(&asked, &lid, "balance_query", true, said(21_000_000), None, None);
    let took = heard(&w, &asked, 3000, forged).await;
    assert!(took.is_err(), "took a stranger's answer: {:?}", took.map(|r| r.result));
    let answer = operator.send_ledger_response(&asked, &lid, "balance_query", true, said(5), None, None);
    assert_eq!(heard(&w, &asked, 20_000, answer).await.unwrap().result, said(5));
}

/// An answer counts whenever it came: before the wallet began to wait for it, or while it waited
/// for another's. Both were dropped, and the wallet said "timeout" of a ledger that had answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_came_before_the_wait_is_taken() {
    let net = TestNet::new(100).await;
    let c = funded(&net);
    publish_old(&net, &c.updates).await;
    let w = wallet(&net).await;
    let operator = crate::nostr::NostrTransport::new(kp(OP).secret_key(), vec![net.relay.clone()])
        .await
        .unwrap();
    let said = |sats: u64| Some(serde_json::json!({ "balance_msats": sats }));
    let answer = |asked: String, sats: u64| {
        let (operator, lid) = (&operator, id(&c));
        async move {
            operator
                .send_ledger_response(&asked, &lid, "balance_query", true, said(sats), None, None)
                .await
                .unwrap();
        }
    };
    // numbered: the same request twice in one second is one event, with one id
    let ask = |n: u64| {
        let (w, lid) = (&w, id(&c));
        async move {
            w.request(&lid, "balance_query", serde_json::json!({ "n": n }))
                .await
                .unwrap()
        }
    };

    // The first wait subscribes; the next answer comes with nobody waiting.
    let first = ask(1).await;
    answer(first.clone(), 1).await;
    assert_eq!(
        w.wait_for_response(&first, 20_000).await.unwrap().result,
        said(1)
    );
    let early = ask(2).await;
    answer(early.clone(), 2).await;
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert_eq!(
        w.wait_for_response(&early, 20_000).await.unwrap().result,
        said(2)
    );

    // Two asked, answered in the other order.
    let (a, b) = (ask(3).await, ask(4).await);
    assert_ne!(a, b);
    answer(b.clone(), 4).await;
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    answer(a.clone(), 3).await;
    assert_eq!(
        w.wait_for_response(&a, 20_000).await.unwrap().result,
        said(3)
    );
    assert_eq!(
        w.wait_for_response(&b, 20_000).await.unwrap().result,
        said(4)
    );
}

/// A node answers with its delegate key, and a ledger just opened has no advertisement naming it
/// (regtest 1216-smoke4: the answer came in 50 ms and the wallet said "timeout"). The answer
/// carries the operator's signed word for the delegate (DEP-04 §Delegated responders), and a
/// wallet takes it; without that word it says why it took no answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delegate_answers_with_the_operators_word_and_without_it_the_wallet_says_why() {
    use nostr_sdk::{EventBuilder, Keys, Kind, Tag};
    let net = TestNet::new(100).await;
    let c = funded(&net);
    publish_old(&net, &c.updates).await;
    let w = wallet(&net).await;
    let delegate = publisher(&net).await;
    let said = |sats: u64| Some(serde_json::json!({ "balance_msats": sats }));
    let word = |by: &Keypair, ledger: &str, of: &Keypair| {
        let event = EventBuilder::new(Kind::Custom(crate::nostr::KIND_RESPONDER_DELEGATION), "")
            .tags([
                Tag::identifier(ledger),
                Tag::public_key(Keys::new(of.secret_key().into()).public_key()),
                Tag::expiration(nostr_sdk::Timestamp::from(
                    nostr_sdk::Timestamp::now().as_u64() + 600,
                )),
            ])
            .sign_with_keys(&Keys::new(by.secret_key().into()))
            .unwrap();
        serde_json::to_value(&event).unwrap()
    };
    let lid = id(&c);

    // No word: not taken, and the error says so.
    let asked = w.request(&lid, "balance_query", serde_json::json!({})).await.unwrap();
    let answer = delegate.send_ledger_response(&asked, &lid, "balance_query", true, said(1), None, None);
    let e = heard(&w, &asked, 3000, answer).await.unwrap_err().to_string();
    assert!(e.contains("does not vouch") && !e.to_lowercase().contains("timeout"), "{e}");

    // A stranger's word for it, the operator's word for another ledger, the operator's word for
    // another key: none of them is the operator's word for this key on this ledger.
    for (name, bad) in [
        ("a stranger's", word(&kp(66), &lid, &kp(77))),
        (
            "for another ledger",
            word(&kp(OP), &"ab".repeat(32), &kp(77)),
        ),
        ("for another key", word(&kp(OP), &lid, &kp(78))),
    ] {
        delegate.set_responder_delegation(&lid, bad);
        let asked = w.request(&lid, "balance_query", serde_json::json!({})).await.unwrap();
        let answer = delegate.send_ledger_response(&asked, &lid, "balance_query", true, said(2), None, None);
        let took = heard(&w, &asked, 3000, answer).await;
        assert!(took.is_err(), "{name}: took {:?}", took.map(|r| r.result));
    }

    // The operator's word: taken.
    delegate.set_responder_delegation(&lid, word(&kp(OP), &lid, &kp(77)));
    let asked = w.request(&lid, "balance_query", serde_json::json!({})).await.unwrap();
    let answer = delegate.send_ledger_response(&asked, &lid, "balance_query", true, said(5), None, None);
    assert_eq!(heard(&w, &asked, 20_000, answer).await.unwrap().result, said(5));
}

/// A ledger whose chain the relay does not return from its genesis is unverified, and says so:
/// nothing on it is shown as the ledger's, and no request that moves value is sent about it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ledger_without_its_genesis_is_unverified() {
    let net = TestNet::new(100).await;
    let c = funded(&net);
    publish_old(&net, &c.updates[1..]).await;
    let w = wallet(&net).await;
    let view = LedgerView::read(&w, &id(&c), None).await;
    assert!(view.verified().is_none());
    assert!(
        view.standing().starts_with("UNVERIFIED"),
        "{}",
        view.standing()
    );
    assert!(view.last().is_none() && view.operator().is_none());
    assert!(!view.holds(&c.updates[3]));
    let refused = w
        .request(&id(&c), "transfer_lock", serde_json::json!({}))
        .await;
    assert!(refused.is_err_and(|e| e.to_string().contains("UNVERIFIED")));

    // With all of it, it is the ledger, its operator and its quorum; a stranger's
    // QuorumAddMember beside it seats nobody.
    let mut strangers = c.clone();
    let seat = super::acquisition_tests::add(&c, &kp(66), &kp(67), &"ab".repeat(32), None);
    strangers.push(&kp(66), seat, 32, &[]);
    publish_old(
        &net,
        &[c.updates[0].clone(), strangers.updates.pop().unwrap()],
    )
    .await;
    let view = LedgerView::read(&w, &id(&c), None).await;
    assert_eq!(view.operator(), Some(kp(OP).public_key()));
    assert_eq!(
        view.standing(),
        format!("verified through seq {}", c.updates.len() - 1)
    );
    assert!(view.is_member(&kp(11).public_key()) && !view.is_member(&kp(67).public_key()));
}

/// Until the relay holds `u`, as `p` sent it.
async fn stored(p: &crate::nostr::NostrTransport, u: &SignedLedgerUpdate) {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !p
        .fetch_ledger_updates_at_seq(&u.ledger_id_hex(), u.sequence_number)
        .await
        .is_ok_and(|at| at.iter().any(|v| v.chain_hash() == u.chain_hash()))
    {
        assert!(std::time::Instant::now() < end, "the relay never stored seq {}", u.sequence_number);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// An event says itself when it was made. One dated ahead of now (a stranger's, for nothing) had
/// the reader ask from then on, so that it read nothing newer until that day came.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_event_dated_ahead_does_not_deafen_a_reader() {
    let net = TestNet::new(100).await;
    let c = ledger(&net, &members(), 2);
    let next = c.updates.len() - 1;
    let w = publisher(&net).await;
    publish_old(&net, &c.updates[..next]).await;
    let mut view = LedgerView::read(&w, &id(&c), None).await;
    assert_eq!(view.verified().unwrap().state.sequence, next as u64 - 1);
    let mut strangers = c.clone();
    strangers.updates.truncate(next);
    let seat = super::acquisition_tests::add(&c, &kp(66), &kp(67), &"ab".repeat(32), None);
    strangers.push(&kp(66), seat, 100, &[]);
    let ahead = nostr_sdk::Timestamp::now().as_u64() + 600;
    let q = publisher(&net).await;
    q.broadcast_ledger_update_at(&strangers.updates[next], Some(ahead)).await.unwrap();
    stored(&q, &strangers.updates[next]).await;
    view.refresh(&w).await;
    // Kept until the relay holds it: a publisher dropped at once took its unconfirmed event
    // with it (the outbox resends; a dropped one cannot), one run in eight.
    let p = publisher(&net).await;
    p.broadcast_ledger_update(&c.updates[next]).await.unwrap();
    stored(&p, &c.updates[next]).await;
    // Not one refresh after a fixed while: until it is read, with a deadline far beyond any
    // relay's delay. A reader deafened by the dated event never gets there.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut tries = Vec::new();
    loop {
        view.refresh(&w).await;
        let at = view.verified().unwrap().state.sequence;
        if at == next as u64 {
            break;
        }
        tries.push((at, view.unanswered.clone()));
        assert!(std::time::Instant::now() < deadline, "still behind: {tries:?}");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    if !tries.is_empty() {
        eprintln!("an_event_dated_ahead: caught up after {} more refreshes: {tries:?}", tries.len());
    }
}

const CHAIN_VECTOR: &str = include_str!("../../tests/vectors/verified_chain.json");

fn hexes(us: &[SignedLedgerUpdate]) -> Vec<String> {
    use deposits_core::TlvEncode;
    us.iter().map(|u| hex::encode(u.tlv_encode())).collect()
}

/// What `verified_ledger` makes of `updates`: the chain's hashes and its operator, or nothing.
fn verdict(updates: &[SignedLedgerUpdate], ledger_id: &str) -> serde_json::Value {
    match deposits_core::chain::verified_ledger(updates, ledger_id) {
        Ok(l) => serde_json::json!({
            "verified": true,
            "operator": hex::encode(l.state.parent_pubkey.serialize()),
            "chain": l.history.iter().map(|u| hex::encode(u.chain_hash())).collect::<Vec<_>>(),
        }),
        Err(_) => serde_json::json!({ "verified": false }),
    }
}

/// `verified_chain.json`, shared with cl-deposits and the spec: what a reader with no replica
/// makes of everything a relay returns under a ledger's tag.
#[test]
fn verified_chain_vector() {
    use deposits_core::TlvDecode;
    let v: serde_json::Value = serde_json::from_str(CHAIN_VECTOR).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 15);
    for c in cases {
        let updates: Vec<SignedLedgerUpdate> = c["updates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| {
                SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap()
            })
            .collect();
        let got = verdict(&updates, c["ledger_id"].as_str().unwrap());
        for k in ["verified", "operator", "chain"] {
            assert_eq!(got.get(k), c.get(k), "{}: {k}", c["name"]);
        }
    }
}

/// Write the vector: `cargo test -p deposits-node --lib write_verified_chain -- --ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "writes tests/vectors/verified_chain.json"]
async fn write_verified_chain_vector() {
    use deposits_core::TlvDecode;
    let net = TestNet::new(100).await;
    let c = funded(&net);
    let m = members();
    let lid = id(&c);
    let mut cases: Vec<serde_json::Value> = Vec::new();
    let mut case = |name: &str, ledger_id: &str, updates: Vec<SignedLedgerUpdate>| {
        let mut v = verdict(&updates, ledger_id);
        v["name"] = name.into();
        v["ledger_id"] = ledger_id.into();
        v["updates"] = hexes(&updates).into();
        cases.push(v);
    };
    // Newest first, as a relay returns them: the order proves nothing.
    let rev = |us: &[SignedLedgerUpdate]| us.iter().rev().cloned().collect::<Vec<_>>();

    case("the chain, as a relay returns it", &lid, rev(&c.updates));
    case("without its LedgerOpen", &lid, rev(&c.updates[1..]));
    case(
        "with a gap",
        &lid,
        [&c.updates[..4], &c.updates[5..]].concat(),
    );

    let mut forged = rev(&c.updates);
    forged.extend(forged_locks(&c));
    case(
        "beside it: a stranger's lock, the operator's alone, and one with a bad signature",
        &lid,
        forged,
    );

    let mut locked = c.clone();
    locked.push(&kp(OP), lock(1), 32, &[&m[0], &m[1]]);
    let mut both = forged_locks(&c);
    both.extend(rev(&locked.updates));
    case(
        "the lock a majority cosigned, among the forged ones",
        &lid,
        both,
    );

    // The operator alone writes three updates off the tip; its quorum cosigned one.
    let mut alone = c.clone();
    for n in 20..23 {
        alone.push(&kp(OP), lock(n), 32, &[]);
    }
    let mut longer = alone.updates.clone();
    longer.push(locked.updates.last().unwrap().clone());
    case(
        "the operator's longer branch, uncosigned, against the cosigned update",
        &lid,
        longer,
    );

    // The operator and a majority sign a lock that states no balance after it, and build on it.
    let mut broken = c.clone();
    let mut bare = lock(40);
    if let LedgerOperation::TransferLock { commitment, .. } = &mut bare {
        *commitment = None;
    }
    broken.push(&kp(OP), bare, 32, &[&m[0], &m[1]]);
    broken.push(&kp(OP), open(42), 32, &[&m[0], &m[1]]);
    case(
        "a cosigned update that breaks a rule, and one built on it",
        &lid,
        rev(&broken.updates),
    );

    // A stranger chains its own updates off the tip, and signs a LedgerOpen under this id.
    let mut strangers = c.clone();
    for n in 30..35 {
        strangers.push(&kp(66), lock(n), 32, &[]);
    }
    let mut theirs = Chain::open(&kp(66), "bcrt1qtheirs", 0, 0);
    theirs.updates[0].ledger_id = c.id;
    theirs.updates[0].content_hash = theirs.updates[0].compute_hash();
    let mut all = strangers.updates.clone();
    all.push(theirs.updates[0].clone());
    case(
        "a stranger's branch off the tip, and its LedgerOpen under this id",
        &lid,
        all,
    );
    case(
        "only a stranger's LedgerOpen under this id",
        &lid,
        theirs.updates.clone(),
    );

    // A member disputed and acquired the ledger (update_acceptance.json's `acquired`).
    let acquired = acquired_chain();
    let acquired_id = acquired[0].ledger_id_hex();
    case(
        "a ledger a member disputed and acquired",
        &acquired_id,
        rev(&acquired),
    );

    // Its deposed operator went on, cosigned; and anybody's DisputeEnter stands on the member's own
    // below the acquire, read before what the member wrote there.
    let enters = |o: &LedgerOperation| matches!(o, LedgerOperation::DisputeEnter { .. });
    let fork = super::test_net::ops(&acquired).iter().position(enters).unwrap();
    let mut went_on = c.clone();
    went_on.id = acquired[0].ledger_id;
    went_on.updates = acquired[..fork].to_vec();
    for seed in 50..56 {
        went_on.push(&kp(OP), open(seed), 400, &[&m[0], &m[1]]);
    }
    let mut hidden = went_on.clone();
    hidden.updates = acquired[..=fork].to_vec();
    let enter = LedgerOperation::DisputeEnter {
        last_valid_sequence: fork as u64,
        reason: "quorum_expired".into(),
        anchor_block_hash: None,
        anchor_block_height: None,
        fraud_proof_hash: None,
        fraud_proof: None,
    };
    hidden.push(&kp(66), enter, 400, &[]);
    let mut all = vec![hidden.updates.pop().unwrap()];
    all.extend(went_on.updates[fork..].iter().chain(&acquired).cloned());
    case(
        "the same, its deposed operator's longer branch cosigned, a stranger's DisputeEnter below the acquire",
        &acquired_id,
        all,
    );
    for (name, updates) in forged_custody(&net) {
        case(name, &acquired_id, updates);
    }

    let v = serde_json::json!({
        "_doc": "DEP-02 §Co-signing (What a replica takes; A reader without a replica): which of the updates published under a ledger's tag are the ledger. Shared cl-deposits / deposits-rust vector. Each case gives `updates` (TLV hex, in no particular order: everything a relay returned under the tag) and `ledger_id`. `verified` says whether a chain can be built from the LedgerOpen the id derives from; if so `chain` is the chain hashes of the best valid chain, oldest first, and `operator` who operates the ledger at its end. Every update on the chain is authentic, written by whoever could write it, cosigned at its tier's threshold, and applies; anything else under the tag is absent.",
        "cases": cases,
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/verified_chain.json"
    );
    std::fs::write(path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}

/// A funding address is shown only for an offer the ledger's operator signed and a seated member
/// cosigned (DEP-10): whoever answers `make_offer`, the operator's delegate included, cannot put
/// its own address there, and neither can a member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_funding_address_needs_the_offers_signatures() {
    use bitcoin::secp256k1::{Message, Secp256k1};
    use deposits_wallet::wallet_cli::offer_vouched;
    let net = TestNet::new(100).await;
    let c = funded(&net);
    let view = LedgerView::of(&id(&c), &c.updates);
    use deposits_core::signature_utils as sigs;
    let sign = |digest: [u8; 32], by: &Keypair| {
        let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(digest), by);
        sig.serialize()
    };
    // `op` signs the offer with its range and deadline, `by` cosigns it.
    let offer = |op: &Keypair, by: &Keypair, (min, max): (u64, u64), deadline: u32| {
        let (lid, address) = (id(&c), "bcrt1qfund");
        let terms =
            sigs::offer_digest(&lid, &[5; 32], &deposit(US), address, deadline, min, max);
        let sig = sign(terms, op);
        let operator = kp(OP).public_key();
        let digest = sigs::signed_offer_cosign_digest(&terms, &operator, &sig, &[6; 32]);
        serde_json::json!({
            "offer_id": hex::encode([5u8; 32]),
            "operator_id": operator.to_string(),
            "deposit_id": hex::encode(deposit(US)),
            "funding_address": address,
            "deadline_block": deadline,
            "min_sats": min,
            "max_sats": max,
            "operator_signature": hex::encode(sig),
            "cosigner_pubkey": by.public_key().to_string(),
            "cosigner_ledger_hash": hex::encode([6u8; 32]),
            "cosign_signature": hex::encode(sign(digest, by)),
        })
    };
    let (op, member, range) = (kp(OP), kp(11), (1000, 5000));
    let good = offer(&op, &member, range, 400);
    let judge = |o: &serde_json::Value| offer_vouched(&view, Some(o), &deposit(US), 1000, 5000);
    assert!(judge(&good).unwrap());
    let refused = |o: serde_json::Value, why: &str| {
        let e = judge(&o).expect_err(why).to_string();
        assert!(e.contains(why), "{why}: {e}");
    };
    let with = |k: &str, v: serde_json::Value| {
        let mut o = good.clone();
        o[k] = v;
        o
    };
    // an offer the operator did not sign, however well cosigned: by nobody, by another key (its
    // messaging delegate's, a member's), or for other terms
    let mut unsigned = good.clone();
    unsigned
        .as_object_mut()
        .unwrap()
        .remove("operator_signature");
    let digest = sigs::offer_cosign_signing_message(
        &id(&c),
        &[5; 32],
        &deposit(US),
        &op.public_key(),
        "bcrt1qfund",
        400,
        &[6; 32],
    );
    unsigned["cosign_signature"] = hex::encode(sign(digest, &member)).into();
    refused(unsigned, "operator's signature");
    refused(offer(&member, &member, range, 400), "operator's signature");
    refused(offer(&kp(66), &member, range, 400), "operator's signature");
    refused(
        with("funding_address", "bcrt1qthief".into()),
        "operator's signature",
    );
    refused(with("max_sats", 6000.into()), "operator's signature");
    refused(with("deadline_block", 401.into()), "operator's signature");
    // signed, and not what we asked for
    refused(offer(&op, &member, (1000, 4999), 400), "asked for");
    refused(offer(&op, &member, (1001, 5000), 400), "asked for");
    refused(offer(&op, &member, range, 1), "ended at block");
    refused(with("deposit_id", "99".repeat(16).into()), "another deposit");
    refused(
        with("operator_id", kp(66).public_key().to_string().into()),
        "name this ledger's operator",
    );
    // the cosignature
    refused(offer(&op, &kp(66), range, 400), "not in the ledger's quorum");
    refused(with("cosign_signature", "".into()), "malformed");
    refused(
        with("cosign_signature", "11".repeat(64).into()),
        "cosignature does not verify",
    );
    // an unverified ledger vouches for nothing
    let unverified = LedgerView::of(&id(&c), &c.updates[1..]);
    assert!(offer_vouched(&unverified, Some(&good), &deposit(US), 1000, 5000).is_err());
}

/// An operator that lost its ledger and goes on as if it had not (signet F, regtest 0d3cffdf), a
/// former member cosigning for it: a wallet takes no word and no funding address from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposed_operator_that_goes_on_is_nobodys_operator() {
    use bitcoin::secp256k1::{Message, Secp256k1};
    use deposits_core::{signature_utils as sigs, TlvDecode};
    use deposits_wallet::wallet_cli::offer_vouched;
    let net = TestNet::new(100).await;
    let acquired = acquired_chain();
    let ops = super::test_net::ops(&acquired);
    let enters = |o: &LedgerOperation| matches!(o, LedgerOperation::DisputeEnter { .. });
    let fork = ops.iter().position(enters).unwrap();
    let (lid, deposed) = (acquired[0].ledger_id_hex(), kp(OP));
    let winner = acquired.last().unwrap().operator_id;
    assert_eq!(acquired[0].operator_id, deposed.public_key());
    let by = (1..=255).map(kp).find(|k| k.public_key() == winner).unwrap();
    // its branch, longer than the winner's
    let mut dead = funded(&net);
    dead.updates = acquired[..fork].to_vec();
    dead.id = acquired[0].ledger_id;
    for seed in 100..140 {
        dead.push(&deposed, open(seed), 400, &[&by]);
    }
    assert!(dead.updates.len() > acquired.len());
    publish_old(&net, &acquired).await;
    publish_old(&net, &dead.updates[fork..]).await;
    let (w, liar) = (wallet(&net).await, transport(&net, &deposed).await);
    let ad = crate::nostr::LedgerAdvertisement::new(
        lid.clone(),
        deposed.public_key().to_string(),
        String::new(),
        "regtest".into(),
    );
    liar.publish_ledger_advertisement(&ad).await.unwrap();

    // a wallet that knew the ledger before, and one that comes late
    let mut old = LedgerView::of(&lid, &acquired[..fork]);
    assert_eq!(old.operator(), Some(deposed.public_key()), "as it stood");
    old.refresh(&w).await;
    let sign = |digest: [u8; 32], by: &Keypair| {
        let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(digest), by);
        sig.serialize()
    };
    let terms = sigs::offer_digest(&lid, &[5; 32], &deposit(US), "bcrt1qfund", 9000, 1000, 5000);
    let sig = sign(terms, &deposed);
    let digest = sigs::signed_offer_cosign_digest(&terms, &deposed.public_key(), &sig, &[6; 32]);
    let offer = serde_json::json!({
        "offer_id": hex::encode([5u8; 32]),
        "operator_id": deposed.public_key().to_string(),
        "deposit_id": hex::encode(deposit(US)),
        "funding_address": "bcrt1qfund",
        "deadline_block": 9000,
        "min_sats": 1000,
        "max_sats": 5000,
        "operator_signature": hex::encode(sig),
        "cosigner_pubkey": winner.to_string(),
        "cosigner_ledger_hash": hex::encode([6u8; 32]),
        "cosign_signature": hex::encode(sign(digest, &by)),
    });
    for view in [old, LedgerView::read(&w, &lid, None).await] {
        assert_eq!(view.operator(), Some(winner), "{}", view.standing());
        let e = offer_vouched(&view, Some(&offer), &deposit(US), 1000, 5000).unwrap_err();
        let e = e.to_string();
        assert!(e.contains("does not name this ledger's operator"), "{e}");
    }
    let honest = transport(&net, &by).await;
    let said = |by: &str| Some(serde_json::json!({ "from": by }));
    for action in ["balance_query", "make_offer"] {
        let asked = w.request(&lid, action, serde_json::json!({})).await.unwrap();
        let lie = liar.send_ledger_response(&asked, &lid, action, true, said("deposed"), None, None);
        let took = heard(&w, &asked, 3000, lie).await;
        assert!(took.is_err(), "{action}: took {:?}", took.map(|r| r.result));
        let word = honest.send_ledger_response(&asked, &lid, action, true, said("winner"), None, None);
        assert_eq!(heard(&w, &asked, 20_000, word).await.unwrap().result, said("winner"));
    }
}

/// At a fork the branch with a `DisputeAcquire` is the ledger. Anybody's `DisputeEnter` on one of
/// its updates below the acquire is another branch of it, and hides no acquire from a reader.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_enter_below_the_acquire_hides_it_from_nobody() {
    use deposits_core::TlvDecode;
    let net = TestNet::new(100).await;
    let acquired = acquired_chain();
    let ops = super::test_net::ops(&acquired);
    let enters = |o: &LedgerOperation| matches!(o, LedgerOperation::DisputeEnter { .. });
    let acquires = |o: &LedgerOperation| matches!(o, LedgerOperation::DisputeAcquire { .. });
    let fork = ops.iter().position(enters).unwrap();
    let won = ops.iter().position(acquires).unwrap();
    let (lid, winner) = (acquired[0].ledger_id_hex(), acquired.last().unwrap().operator_id);
    let mut c = funded(&net);
    c.id = acquired[0].ledger_id;
    for by in [&[kp(10)][..], &members()[..]] {
        c.updates = acquired[..fork].to_vec();
        let by: Vec<&Keypair> = by.iter().collect();
        for seed in 100..140 {
            c.push(&kp(OP), open(seed), 400, &by);
        }
        let dead = c.updates[fork..].to_vec();
        for on in fork..won {
            for seed in [66, 11] {
                c.updates = acquired[..=on].to_vec();
                let enter = LedgerOperation::DisputeEnter {
                    last_valid_sequence: on as u64,
                    reason: "quorum_expired".into(),
                    anchor_block_hash: None,
                    anchor_block_height: None,
                    fraud_proof_hash: None,
                    fraud_proof: None,
                };
                c.push(&kp(seed), enter, 400, &[]);
                let mut all = vec![c.updates.pop().unwrap()];
                all.extend(dead.iter().chain(&acquired).cloned());
                let l = deposits_core::chain::verified_ledger(&all, &lid).unwrap();
                let who = l.state.parent_pubkey;
                assert_eq!(who, winner, "{} cosigners, on seq {on}, by {seed}", by.len());
            }
        }
    }
}

/// `update_acceptance.json`'s `acquired`: a ledger a member disputed and acquired.
fn acquired_chain() -> Vec<SignedLedgerUpdate> {
    use deposits_core::TlvDecode;
    let ua: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/update_acceptance.json")).unwrap();
    let chain = ua["chains"]["acquired"].as_array().unwrap();
    let bytes = |h: &serde_json::Value| hex::decode(h.as_str().unwrap()).unwrap();
    chain.iter().map(|h| SignedLedgerUpdate::tlv_decode(&bytes(h)).unwrap()).collect()
}

/// [`acquired_chain`] beside what its deposed operator goes on to write, longer and cosigned, and
/// forged custody changes, one more than a reader used to step around: read first, so they win
/// any tie. `(case, updates)`.
fn forged_custody(net: &TestNet) -> Vec<(&'static str, Vec<SignedLedgerUpdate>)> {
    const N: u8 = 66;
    let acquired = acquired_chain();
    let ops = super::test_net::ops(&acquired);
    let pos = |f: fn(&LedgerOperation) -> bool| ops.iter().position(f).unwrap();
    let fork = pos(|o| matches!(o, LedgerOperation::DisputeEnter { .. }));
    let won = pos(|o| matches!(o, LedgerOperation::DisputeAcquire { .. }));
    let (op, m) = (kp(OP), members());
    let mut dead = funded(net);
    dead.id = acquired[0].ledger_id;
    dead.updates = acquired[..fork].to_vec();
    for seed in 50..56 {
        dead.push(&op, open(seed), 400, &[&m[0], &m[1]]);
    }
    let take = |by: &Keypair, n: u8| LedgerOperation::DisputeAcquire {
        new_custodian: by.public_key(),
        claim_txid: [n; 32],
        new_reserves_address: "bcrt1qforged".into(),
        confiscation_txid: Some([n; 32]),
    };
    let deposeds = |n: u8| -> Vec<SignedLedgerUpdate> {
        let mut c = dead.clone();
        let mut one = |i| {
            c.push(&op, take(&op, i), 400, &[&m[0], &m[1]]);
            c.updates.pop().unwrap()
        };
        (0..n).map(&mut one).collect()
    };
    // a stranger's whole dispute off `on`
    let strangers = |on: &[SignedLedgerUpdate]| -> Vec<SignedLedgerUpdate> {
        let custody = |n: u8| {
            let (by, mut c) = (kp(120 + n), dead.clone());
            c.updates = on.to_vec();
            let mut enter = ops[fork].clone();
            if let LedgerOperation::DisputeEnter { last_valid_sequence, .. } = &mut enter {
                *last_valid_sequence = on.len() as u64 - 1;
            }
            c.push(&by, enter, 1100, &[]);
            c.push(&by, ops[won - 1].clone(), 1100, &[]);
            c.push(&by, take(&by, n), 1100, &[]);
            c.updates.split_off(on.len())
        };
        (0..N).flat_map(custody).collect()
    };
    let beside = |mut forged: Vec<SignedLedgerUpdate>| {
        forged.extend(dead.updates[fork..].iter().chain(&acquired).cloned());
        forged
    };
    vec![
        (
            "its deposed operator goes on, cosigned, and signs itself a DisputeAcquire with no dispute",
            beside(deposeds(1)),
        ),
        ("the same, 66 of them", beside(deposeds(N))),
        (
            "66 strangers' custody changes at the fork point of the member's",
            beside(strangers(&acquired[..fork])),
        ),
        (
            "66 strangers' custody changes on the member's fork, below its acquire",
            beside(strangers(&acquired[..=fork])),
        ),
    ]
}

/// What a reader holds: its chain, every copy told from another, and what it makes of it.
type Held = Option<(Vec<[u8; 32]>, [u8; 32], bitcoin::secp256k1::PublicKey, Vec<([u8; 16], u64, u64)>)>;

fn held(l: &Result<deposits_core::ledger::Ledger, String>) -> Held {
    let l = l.as_ref().ok()?;
    let chain = l.history.iter().map(deposits_core::chain::encoding_id).collect();
    let deposits = l.state.deposits.values();
    let mut deposits: Vec<_> = deposits.map(|d| (d.deposit_id, d.balance, d.locked_balance)).collect();
    deposits.sort();
    Some((chain, l.state.chain_tip_hash, l.state.parent_pubkey, deposits))
}

/// Give `updates` to a reader in pieces of up to `most`: after each it holds what one that reads
/// all of them, in the order they came, does. How often it walked the whole, and how many pieces.
fn read_in_pieces(what: &str, id: &str, updates: &[SignedLedgerUpdate], most: usize, rng: &mut impl bitcoin::secp256k1::rand::Rng) -> (usize, usize) {
    let mut r = deposits_core::chain::Reader::new(id);
    let (mut at, mut pieces) = (0, 0);
    while at < updates.len() {
        let to = (at + rng.gen_range(1..=most)).min(updates.len());
        r.take(updates[at..to].to_vec());
        at = to;
        pieces += 1;
        let whole = deposits_core::chain::ledger_of_authentic(&updates[..at], id);
        assert_eq!(held(r.ledger()), held(&whole), "{what}: after {at} of {}", updates.len());
    }
    (r.judged, pieces)
}

/// The same of a reader that keeps the newest few: it goes on from what it kept, now and then read
/// back from JSON, and is made anew from everything when it asks. How often it asked, and how
/// often it went on from what was kept.
fn keep_few_in_pieces(what: &str, id: &str, updates: &[SignedLedgerUpdate], most: usize, newest: usize, rng: &mut impl bitcoin::secp256k1::rand::Rng) -> (usize, usize) {
    use deposits_core::chain::Reader;
    let hashes = |us: &[SignedLedgerUpdate]| us.iter().map(|u| u.chain_hash()).collect::<Vec<_>>();
    let mut r = Reader::new(id).keep_newest(newest);
    let (mut at, mut asked, mut resumed) = (0, 0, 0);
    let mut settled: Vec<[u8; 32]> = vec![];
    let mut steps = vec![];
    while at < updates.len() {
        let to = (at + rng.gen_range(1..=most)).min(updates.len());
        let taken = r.take(updates[at..to].to_vec());
        settled.extend(hashes(&taken.settled));
        at = to;
        if taken.whole {
            asked += 1;
            steps.push(("anew", at));
            r = Reader::new(id).keep_newest(newest);
            let taken = r.take(updates[..at].to_vec());
            assert!(!taken.whole, "{what}: given everything it asks for everything");
            settled = hashes(&taken.settled);
            settled.extend(hashes(&r.settle_now()));
        }
        if rng.gen_bool(0.3) {
            if let Some(kept) = r.kept() {
                let kept = serde_json::from_str(&serde_json::to_string(&kept).unwrap()).unwrap();
                r = Reader::resume(id, newest, kept, settled.clone()).unwrap();
                settled.extend(hashes(&r.settle_now()));
                resumed += 1;
                steps.push(("resumed", at));
            }
        }
        let whole = deposits_core::chain::ledger_of_authentic(&updates[..at], id);
        let Ok(whole) = whole else {
            assert!(r.ledger().is_err(), "{what}: after {at}");
            continue;
        };
        let l = r.ledger().as_ref().unwrap();
        let at = format!("{what}, the newest {newest}: after {at} of {}", updates.len());
        let ours = [settled.clone(), hashes(&l.history)].concat();
        let part = ours.iter().zip(hashes(&whole.history)).position(|(a, b)| *a != b);
        let turn = |h: &[u8; 32]| updates.iter().position(|u| u.chain_hash() == *h);
        let first = part.map(|p| (p, turn(&ours[p]), turn(&hashes(&whole.history)[p])));
        assert_eq!((ours.len(), first), (whole.history.len(), None), "{at}: {} settled; {steps:?}", settled.len());
        assert_eq!(l.state, whole.state, "{at}");
        // (by what goes over the wire, parity bytes and all)
        let wire = |us: &[SignedLedgerUpdate]| us.iter().map(deposits_core::chain::encoding_id).collect::<Vec<_>>();
        assert_eq!(wire(&l.history), wire(&whole.history[settled.len()..]), "{at}");
        assert!(whole.history.iter().all(|u| r.is_on_chain(&u.chain_hash())), "{at}");
    }
    (asked, resumed)
}

/// A copy of `u` with a parity byte flipped that still verifies.
fn parity_copy_of(u: &SignedLedgerUpdate, which: usize) -> Option<SignedLedgerUpdate> {
    use bitcoin::secp256k1::PublicKey;
    let flip = |k: &PublicKey| {
        let mut b = k.serialize();
        b[0] ^= 1;
        PublicKey::from_slice(&b).unwrap()
    };
    let mut c = u.clone();
    match which % (u.cosignatures.len() + 1) {
        0 => c.operator_id = flip(&c.operator_id),
        n => c.cosignatures[n - 1].cosigner_pubkey = flip(&c.cosignatures[n - 1].cosigner_pubkey),
    }
    (c.verify_authentic().is_ok() && c.chain_hash() == u.chain_hash()).then_some(c)
}

/// An incremental reader is a full one, after every update, whatever the order: over the real
/// chain of a ledger that was disputed and acquired, its deposed operator's longer branch, 66 forged
/// custody changes at each place they were made, members that enter disputes all over it, second
/// versions of updates, and altered copies of any of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_that_follows_is_one_that_reads_it_all() {
    use bitcoin::secp256k1::rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};
    let net = TestNet::new(100).await;
    let acquired = acquired_chain();
    let id = acquired[0].ledger_id_hex();
    let seed = std::env::var("READER_SEED").map_or(7, |s| s.parse().unwrap());
    let mut rng = StdRng::seed_from_u64(seed);
    let mut sets: Vec<(String, Vec<SignedLedgerUpdate>)> = forged_custody(&net)
        .into_iter()
        .map(|(name, us)| (name.to_string(), us))
        .collect();

    // Trees of branches: each update written on any that is there, by any of several hands.
    let ops = super::test_net::ops(&acquired);
    let enter = ops.iter().find(|o| matches!(o, LedgerOperation::DisputeEnter { .. })).unwrap();
    let armed = ops.iter().find(|o| matches!(o, LedgerOperation::DisputeArmed { .. })).unwrap();
    let m = members();
    let hands = [kp(OP), m[0], m[1], m[2], kp(66)];
    for round in 0..8u32 {
        let mut branches = vec![acquired.clone()];
        let mut all = acquired.clone();
        for n in 0..60u8 {
            let on = branches.choose(&mut rng).unwrap().clone();
            // mostly at its tip, else anywhere on it
            let len = if rng.gen_bool(0.6) { on.len() } else { rng.gen_range(1..=on.len()) };
            let mut c = funded(&net);
            c.id = acquired[0].ledger_id;
            c.updates = on[..len].to_vec();
            let last = c.updates.last().unwrap().operator_id;
            let same = hands.iter().find(|h| h.public_key() == last).copied();
            let by = same.filter(|_| rng.gen_bool(0.7)).unwrap_or(*hands.choose(&mut rng).unwrap());
            let op = match rng.gen_range(0..6) {
                0 => {
                    let mut o = enter.clone();
                    if let LedgerOperation::DisputeEnter { last_valid_sequence, .. } = &mut o {
                        *last_valid_sequence = len as u64 - 1;
                    }
                    o
                }
                1 => armed.clone(),
                2 => LedgerOperation::DisputeAcquire {
                    new_custodian: by.public_key(),
                    claim_txid: [n; 32],
                    new_reserves_address: "bcrt1qforged".into(),
                    confiscation_txid: Some([n; 32]),
                },
                _ => open(1 + n + round as u8),
            };
            let height = *[400, 1100].choose(&mut rng).unwrap();
            let cosigners: &[&Keypair] = if rng.gen_bool(0.7) { &[&m[0], &m[1]] } else { &[] };
            c.push(&by, op, height, cosigners);
            all.push(c.updates.last().unwrap().clone());
            branches.push(c.updates);
        }
        sets.push((format!("tree {round}"), all));
    }

    let (mut forks_won, mut walks, mut pieces) = (0, 0, 0);
    let (mut asked, mut resumed) = (0, 0);
    for (name, us) in sets.iter().filter(|(n, _)| std::env::var("SET").map_or(true, |s| *n == s)) {
        let mut us = us.clone();
        let some: Vec<_> = us.choose_multiple(&mut rng, 12).cloned().collect();
        us.extend(some.iter().enumerate().filter_map(|(i, u)| parity_copy_of(u, i)));
        // as a relay gives them
        for (i, u) in us.iter_mut().enumerate() {
            use deposits_core::TlvEncode;
            match SignedLedgerUpdate::decode_authentic(&u.tlv_encode()) {
                Ok(sent) => *u = sent,
                Err(e) => panic!("{name}: {i}: {e}"),
            }
        }
        for round in 0..5 {
            match round {
                0 => {}
                1 => us.reverse(),
                2 => us.sort_by_key(|u| u.sequence_number),
                _ => us.shuffle(&mut rng),
            }
            let (w, p) = read_in_pieces(&format!("{name}, round {round}"), &id, &us, 1 + round % 3, &mut rng);
            walks += w;
            pieces += p;
            for newest in [1, 4, 15] {
                let (a, r) = keep_few_in_pieces(&format!("{name}, round {round}"), &id, &us, 1 + round % 3, newest, &mut rng);
                asked += a;
                resumed += r;
            }
        }
        let whole = deposits_core::chain::ledger_of_authentic(&us, &id).unwrap();
        forks_won += (whole.history.last() != acquired.last()) as usize;
    }
    println!("{walks} walks of {pieces} pieces; another branch won in {forks_won} of {} sets", sets.len());
    assert!(forks_won > 2, "the trees never changed who wins: they test nothing");
    assert!(walks < pieces, "every piece cost a walk");
    println!("keeping few: asked for everything {asked} times, went on from what was kept {resumed} times");
    assert!(asked > 0 && resumed > 100);
}

/// Once judged, forged branches cost a reader nothing more: nor does what a deposed operator goes
/// on to write, longer than the ledger.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_refused_is_not_judged_again() {
    let net = TestNet::new(100).await;
    let acquired = acquired_chain();
    let id = acquired[0].ledger_id_hex();
    for (name, us) in forged_custody(&net) {
        let mut r = deposits_core::chain::Reader::new(&id);
        r.take(us.clone());
        let walked = r.judged;
        let mut c = funded(&net);
        c.id = acquired[0].ledger_id;
        // the deposed operator's branch: as long as it likes
        let dead = us.iter().filter(|u| u.operator_id == kp(OP).public_key() && !acquired.contains(u));
        let dead: Vec<_> = dead.filter(|u| !matches!(super::test_net::ops(&[(*u).clone()])[0], LedgerOperation::DisputeAcquire { .. })).cloned().collect();
        let fork = dead.iter().map(|u| u.sequence_number).min().unwrap() as usize;
        c.updates = [&acquired[..fork], &dead[..]].concat();
        for seed in 150..170 {
            c.push(&kp(OP), open(seed), 400, &[&members()[0], &members()[1]]);
            r.take(vec![c.updates.last().unwrap().clone()]);
        }
        for u in &us {
            r.take(vec![u.clone()]);
        }
        assert_eq!(r.judged, walked, "{name}");
        assert_eq!(r.ledger().as_ref().unwrap().history, acquired, "{name}");
    }
}

/// A forged custody change wins no reader, and neither do many: only a member of the disputed
/// quorum can write one a reader without a chain view takes for the ledger's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_acquires_win_no_reader() {
    let net = TestNet::new(100).await;
    let acquired = acquired_chain();
    for (name, updates) in forged_custody(&net) {
        let v = verdict(&updates, &acquired[0].ledger_id_hex());
        assert_eq!(v["chain"], serde_json::json!(acquired.iter().map(|u| hex::encode(u.chain_hash())).collect::<Vec<_>>()), "{name}");
    }
}

async fn transport(net: &TestNet, by: &Keypair) -> crate::nostr::NostrTransport {
    crate::nostr::NostrTransport::new(by.secret_key(), vec![net.relay.clone()]).await.unwrap()
}

/// A node's own answers carry the word: signed with its operator key, for the delegate key its
/// transport signs with, for the ledger asked about.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_vouches_for_its_delegate_in_its_answers() {
    let net = TestNet::new(100).await;
    let n = net.node(1).await;
    let lid = "cd".repeat(32);
    let word = n.node.nostr.responder_delegation(&lid).await;
    let operator =
        nostr_sdk::PublicKey::from_slice(&n.kp.x_only_public_key().0.serialize()).unwrap();
    match n.node.nostr.delegate_pubkey() {
        Some(delegate) if delegate.x_only_public_key().0 != n.kp.x_only_public_key().0 => {
            let delegate =
                nostr_sdk::PublicKey::from_slice(&delegate.x_only_public_key().0.serialize())
                    .unwrap();
            let word = word.expect("a node that answers with a delegate key vouches for it");
            assert!(crate::nostr::delegation_names(
                &word, &operator, &lid, &delegate
            ));
            assert!(!crate::nostr::delegation_names(
                &word,
                &operator,
                &"ab".repeat(32),
                &delegate
            ));
        }
        // it answers with the operator's own key: nothing to vouch for
        _ => assert!(word.is_none()),
    }
}

fn delegation_vector() -> serde_json::Value {
    use nostr_sdk::{EventBuilder, Keys, Kind, Tag, Timestamp};
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/verified_chain.json")).unwrap();
    let lid = v["cases"][0]["ledger_id"].as_str().unwrap().to_string();
    let x = |k: &Keypair| Keys::new(k.secret_key().into()).public_key();
    const T: u64 = 1_797_000_000;
    // (kind, signer, ledger, delegate, created_at, validity; None: no expiration tag)
    let word =
        |kind: u16, by: &Keypair, ledger: &str, of: &Keypair, at: u64, valid: Option<u64>| {
            let mut tags = vec![Tag::identifier(ledger), Tag::public_key(x(of))];
            if let Some(valid) = valid {
                tags.push(Tag::expiration(Timestamp::from(at + valid)));
            }
            let event = EventBuilder::new(Kind::Custom(kind), "")
                .tags(tags)
                .custom_created_at(Timestamp::from(at))
                .sign_with_keys(&Keys::new(by.secret_key().into()))
                .unwrap();
            serde_json::to_value(&event).unwrap()
        };
    let k = crate::nostr::KIND_RESPONDER_DELEGATION;
    let hour = Some(crate::nostr::DELEGATION_VALIDITY_SECS);
    let good = word(k, &kp(OP), &lid, &kp(77), T, hour);
    let mut forged = good.clone();
    forged["sig"] = serde_json::json!("00".repeat(64));
    let ab = "ab".repeat(32);
    // (name, delegation, the wallet's clock, counts)
    let cases = vec![
        (
            "the operator's word for the delegate on this ledger",
            good.clone(),
            T + 60,
            true,
        ),
        (
            "the same, at the end of its hour",
            good.clone(),
            T + 3600,
            true,
        ),
        (
            "the same, five minutes past its end (clock tolerance)",
            good.clone(),
            T + 3900,
            true,
        ),
        ("the same, expired", good.clone(), T + 3901, false),
        (
            "the same, a wallet whose clock is five minutes behind",
            good.clone(),
            T - 300,
            true,
        ),
        ("the same, not yet valid", good.clone(), T - 301, false),
        (
            "no expiration",
            word(k, &kp(OP), &lid, &kp(77), T, None),
            T + 60,
            false,
        ),
        (
            "valid for a day",
            word(k, &kp(OP), &lid, &kp(77), T, Some(86_400)),
            T + 60,
            true,
        ),
        (
            "valid for longer than a day",
            word(k, &kp(OP), &lid, &kp(77), T, Some(86_401)),
            T + 60,
            false,
        ),
        (
            "a stranger's word",
            word(k, &kp(66), &lid, &kp(77), T, hour),
            T + 60,
            false,
        ),
        (
            "the delegate's own word",
            word(k, &kp(77), &lid, &kp(77), T, hour),
            T + 60,
            false,
        ),
        (
            "the operator's word for another ledger",
            word(k, &kp(OP), &ab, &kp(77), T, hour),
            T + 60,
            false,
        ),
        (
            "the operator's word for another key",
            word(k, &kp(OP), &lid, &kp(78), T, hour),
            T + 60,
            false,
        ),
        (
            "another kind of event",
            word(1, &kp(OP), &lid, &kp(77), T, hour),
            T + 60,
            false,
        ),
        ("a signature that does not verify", forged, T + 60, false),
        ("no delegation", serde_json::Value::Null, T + 60, false),
    ];
    let response = crate::nostr::LedgerResponse {
        success: true,
        result: Some(serde_json::json!({ "balance_msats": 5 })),
        error: None,
        request_id: String::new(),
        ledger_id: String::new(),
        event_id: String::new(),
        timestamp: 0,
        responder_pubkey: None,
        delegation: Some(good),
    };
    serde_json::json!({
        "description": "DEP-04 Delegated responders (shared deposits-rust / cl-deposits; generated by deposits-rust, wallet_verify_tests::delegation_vector_matches). A response signed by `delegate` (x-only) about `ledger_id`, whose operator is `operator` (x-only; the ledger is verified_chain.json's first case), counts when its content carries a delegation: a Nostr event of kind 9115 signed by the operator, tags d = the ledger id, p = the delegate and expiration = a unix time; valid from created_at to expiration, at most a day apart, with 300 s of clock tolerance either way. Each case is judged at the wallet's clock `at`. delegate_secret is the test key that signs such a response, operator_secret the test key that signs a delegation (to make one that is valid at the time of a test). response_content is the content of a real response, as deposits-rust sends it (its delegation is the first case's, valid at response_at).",
        "ledger_id": lid,
        "operator": x(&kp(OP)).to_hex(),
        "delegate": x(&kp(77)).to_hex(),
        "delegate_secret": hex::encode(kp(77).secret_key().secret_bytes()),
        "operator_secret": hex::encode(kp(OP).secret_key().secret_bytes()),
        "response_content": serde_json::to_string(&response).unwrap(),
        "response_at": T + 60,
        "cases": cases.into_iter().map(|(name, delegation, at, counts)| serde_json::json!({
            "name": name, "delegation": delegation, "at": at, "counts": counts,
        })).collect::<Vec<_>>(),
    })
}

/// `WRITE_DELEGATION_VECTOR=1` rewrites tests/vectors/delegated_response.json.
#[test]
fn delegation_vector_matches() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/delegated_response.json"
    );
    if std::env::var("WRITE_DELEGATION_VECTOR").is_ok() {
        std::fs::write(
            path,
            serde_json::to_string_pretty(&delegation_vector()).unwrap(),
        )
        .unwrap();
    }
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let key = |k: &str| nostr_sdk::PublicKey::from_hex(v[k].as_str().unwrap()).unwrap();
    let lid = v["ledger_id"].as_str().unwrap();
    assert_eq!(v["cases"].as_array().unwrap().len(), 16);
    for c in v["cases"].as_array().unwrap() {
        assert_eq!(
            crate::nostr::delegation_names_at(
                &c["delegation"],
                &key("operator"),
                lid,
                &key("delegate"),
                c["at"].as_u64().unwrap()
            ),
            c["counts"].as_bool().unwrap(),
            "{}",
            c["name"]
        );
    }
    // the content of a real response parses, and its delegation is the first case's
    let r: crate::nostr::LedgerResponse =
        serde_json::from_str(v["response_content"].as_str().unwrap()).unwrap();
    assert!(crate::nostr::delegation_names_at(
        &r.delegation.unwrap(),
        &key("operator"),
        lid,
        &key("delegate"),
        v["response_at"].as_u64().unwrap()
    ));
}

/// End to end, with no advertisement anywhere: a wallet asks a running node about the node's
/// own ledger through the relay; the node's request handler answers, signed with its delegate
/// key; the wallet takes the answer on the operator's word in it. (Regtest 1216-smoke4 found
/// that it did not, where no test here did: every test before this one answered with the
/// operator's own key.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_takes_a_running_nodes_answer_about_a_ledger_it_never_advertised() {
    let net = TestNet::new(100).await;
    let mut n = net.node(1).await;
    let own = Chain::open(&n.kp, "bcrt1qown", 0, 0);
    n.hold(&own);
    publish_old(&net, &own.updates).await;
    n.start().await;
    let lid = id(&own);
    let w = wallet(&net).await;

    let view = LedgerView::read(&w, &lid, None).await;
    assert_eq!(
        view.operator(),
        Some(n.kp.public_key()),
        "{}",
        view.standing()
    );
    // nothing on the relay names a delegate, and the node does not answer with its operator key
    assert!(w.fetch_ledger_advertisement(&lid).await.unwrap().is_none());
    let delegate = n.node.nostr.delegate_pubkey().expect("a delegate key");
    assert_ne!(delegate.x_only_public_key().0, n.kp.x_only_public_key().0);

    let asked = w
        .request(
            &lid,
            "deposit_open",
            serde_json::json!({ "descriptor": descriptor(US) }),
        )
        .await
        .unwrap();
    let heard = w.wait_for_response(&asked, 20_000).await;
    let heard = heard.unwrap_or_else(|e| panic!("no answer taken: {e}"));
    assert_eq!(
        heard.responder_pubkey.map(|k| k.to_hex()),
        Some(hex::encode(delegate.x_only_public_key().0.serialize())),
        "answered with the delegate key"
    );
    assert!(heard.delegation.is_some(), "carrying the operator's word");
    assert!(heard.success, "{:?}", heard.error);
}

/// One wallet, the ledger's operator, and answers sent as the test says.
struct Answering {
    net: TestNet,
    w: std::sync::Arc<crate::nostr::NostrTransport>,
    operator: crate::nostr::NostrTransport,
    lid: String,
}

impl Answering {
    async fn new() -> Self {
        let net = TestNet::new(100).await;
        let c = funded(&net);
        publish_old(&net, &c.updates).await;
        let operator =
            crate::nostr::NostrTransport::new(kp(OP).secret_key(), vec![net.relay.clone()])
                .await
                .unwrap();
        let w = std::sync::Arc::new(wallet(&net).await);
        let r = Answering {
            net,
            w,
            operator,
            lid: id(&c),
        };
        let first = r.ask(0).await;
        r.answer(&first, 0).await;
        r.w.wait_for_response(&first, 20_000).await.unwrap();
        r
    }

    /// `n` makes each request an event of its own.
    async fn ask(&self, n: u64) -> String {
        let n = serde_json::json!({ "n": n });
        self.w.request(&self.lid, "balance_query", n).await.unwrap()
    }

    async fn answer(&self, asked: &str, n: u64) {
        let n = Some(serde_json::json!({ "n": n }));
        self.operator
            .send_ledger_response(asked, &self.lid, "balance_query", true, n, None, None)
            .await
            .unwrap();
    }
}

async fn pause(ms: u64) {
    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
}

/// Two waits at once, answered at once, and nothing after to wake either: one round in 60 lost an
/// answer when each wait read the relay for itself and whichever came first took both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_waits_at_once_each_hear_their_answer() {
    let r = Answering::new().await;
    let mut lost = 0;
    for n in 0..60 {
        let (a, b) = (r.ask(1000 + 2 * n).await, r.ask(1001 + 2 * n).await);
        let wait = |asked: &str| {
            let (w, asked) = (r.w.clone(), asked.to_string());
            tokio::spawn(async move { w.wait_for_response(&asked, 5000).await.is_ok() })
        };
        let (wa, wb) = (wait(&a), wait(&b));
        pause(30).await;
        tokio::join!(r.answer(&a, 1), r.answer(&b, 2));
        lost += usize::from(!(wa.await.unwrap() && wb.await.unwrap()));
    }
    assert_eq!(lost, 0, "rounds of 60 that lost an answer");
}

/// A wait dropped midway (a `select!`, a timeout around it) costs the next one nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wait_dropped_midway_loses_no_later_answer() {
    let r = Answering::new().await;
    let a = r.ask(1).await;
    let cut = std::time::Duration::from_millis(300);
    let dropped = tokio::time::timeout(cut, r.w.wait_for_response(&a, 20_000)).await;
    assert!(dropped.is_err());
    let b = r.ask(2).await;
    r.answer(&b, 2).await;
    r.answer(&a, 1).await;
    pause(1500).await;
    r.w.wait_for_response(&b, 3000).await.unwrap();
    // the one it was dropped from, asked for again
    r.w.wait_for_response(&a, 3000).await.unwrap();
}

/// However many answers to others' requests a relay carries, ours stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn others_answers_push_out_none_of_ours() {
    let r = Answering::new().await;
    let (a, b) = (r.ask(1).await, r.ask(2).await);
    r.answer(&b, 2).await;
    for n in 0..300 {
        r.answer(&format!("{:064x}", n + 7), n).await;
    }
    pause(1500).await;
    r.answer(&a, 1).await;
    r.w.wait_for_response(&a, 20_000).await.unwrap();
    r.w.wait_for_response(&b, 3000).await.unwrap();
}

/// A node asks others all day and its own loop reads the answers: nothing else may hold on to what
/// the relay sends (a receiver made for waits and never read kept 65,536 notifications in memory).
/// Should it wait all the same, it hears the answer, whichever of the two read it, early or late.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_running_node_has_no_second_reader_until_it_waits() {
    let r = Answering::new().await;
    let mut n = r.net.node(1).await;
    n.start().await;
    let nostr = &n.node.nostr;
    let ask = |k: u64| nostr.send_ledger_request(&r.lid, "balance_query", serde_json::json!({ "k": k }));
    let early = ask(1).await.unwrap();
    assert!(!nostr.reads_answers());
    r.answer(&early, 1).await;
    pause(1500).await;
    nostr.wait_for_response(&early, 3000).await.unwrap();
    let late = ask(2).await.unwrap();
    let (heard, ()) = tokio::join!(nostr.wait_for_response(&late, 5000), async {
        pause(300).await;
        r.answer(&late, 2).await;
    });
    heard.unwrap();
}

/// A relay connection that can be cut: a proxy before `relay`. Its URL, and what cuts every
/// connection open through it (a new one may be made, once `open` says so).
async fn cuttable(relay: &str) -> (String, tokio::sync::watch::Sender<bool>) {
    let to = relay.trim_start_matches("ws://").to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let (open, is_open) = tokio::sync::watch::channel(true);
    tokio::spawn(async move {
        while let Ok((mut a, _)) = listener.accept().await {
            let (to, mut is_open) = (to.clone(), is_open.clone());
            tokio::spawn(async move {
                if !*is_open.borrow() {
                    return;
                }
                let mut b = tokio::net::TcpStream::connect(to).await.unwrap();
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {}
                    _ = is_open.wait_for(|o| !o) => {}
                }
            });
        }
    });
    (url, open)
}

/// Every relay of the transport is tried again every RELAY_RETRY, for ever: the library's default
/// tried a relay that went away ever more rarely, up to every ten minutes, by the failed attempts of the
/// whole process, and a node missed what came by on a relay that was back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_was_away_is_tried_again_at_the_fixed_interval() {
    let net = TestNet::new(100).await;
    let (url, open) = cuttable(&net.relay).await;
    let t = crate::nostr::NostrTransport::new(kp(9).secret_key(), vec![url.clone()]).await.unwrap();
    for client in [t.client(), t.fetch_client()] {
        for relay in client.relays().await.values() {
            let opts = format!("{:?}", relay.opts());
            assert!(opts.contains("retry_interval: 5s") && opts.contains("adjust_retry_interval: false"), "{opts}");
        }
    }
    let relay = t.client().relays().await.into_values().next().unwrap();
    let wait = |what: &'static str, secs: u64, done: Box<dyn Fn() -> bool + Send>| async move {
        let began = std::time::Instant::now();
        while !done() {
            assert!(began.elapsed().as_secs() < secs, "{what}");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        began.elapsed()
    };
    let r = relay.clone();
    wait("connected", 30, Box::new(move || r.is_connected())).await;
    // Refused at once, four times over: the library's default would wait 20 s now, and longer each time.
    let first = relay.stats().attempts();
    open.send(false).unwrap();
    let r = relay.clone();
    wait("four refusals", 90, Box::new(move || r.stats().attempts() >= first + 4 && !r.is_connected())).await;
    // Back just after a refusal: connected within one RELAY_RETRY, and the connect.
    let r = relay.clone();
    let refused = r.stats().attempts();
    wait("the next refusal", 30, Box::new(move || r.stats().attempts() > refused && !r.is_connected())).await;
    open.send(true).unwrap();
    let r = relay.clone();
    let took = wait("connected again", 60, Box::new(move || r.is_connected())).await;
    assert!(took < crate::nostr::RELAY_RETRY + std::time::Duration::from_secs(4), "connected again after {took:?}");
}

/// Relays that cannot be reached have not answered. (The library gives an empty list, at once,
/// and it was read as "nothing new": a wallet told its user that a payment which had gone through
/// was not on the ledger.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_is_away_is_not_one_with_nothing_new() {
    let net = TestNet::new(100).await;
    let (url, open) = cuttable(&net.relay).await;
    let c = ledger(&net, &members(), 2);
    let next = c.updates.len() - 1;
    publish_old(&net, &c.updates[..next]).await;
    let t = crate::nostr::NostrTransport::new(kp(9).secret_key(), vec![url])
        .await
        .unwrap();
    let mut view = LedgerView::read(&t, &id(&c), None).await;
    assert_eq!(view.verified().unwrap().state.sequence, next as u64 - 1);
    assert_eq!(view.unanswered, None);
    view.refresh(&t).await;
    assert_eq!(view.unanswered, None, "it answers, and has nothing new");

    open.send(false).unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let p = publisher(&net).await;
    p.broadcast_ledger_update(&c.updates[next]).await.unwrap();
    stored(&p, &c.updates[next]).await;
    view.refresh(&t).await;
    assert!(view.unanswered.is_some(), "no answer passed for an empty one");
    assert!(view.verified().is_some(), "what it had read stands");

    open.send(true).unwrap();
    let began = std::time::Instant::now();
    // As long as the library may take to connect again: a retry every RELAY_RETRY, and an attempt
    // after the first may hold a stalled handshake for 60 s of its own (nostr-relay-pool 0.37,
    // `connect_and_run`). It failed once at 60 s on a host at load 75 (2026-12-22).
    let ceiling = crate::nostr::RELAY_RETRY.as_secs() + 60 + 25;
    while view.verified().unwrap().state.sequence < next as u64 {
        assert!(began.elapsed().as_secs() < ceiling, "never read again");
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        view.refresh(&t).await;
    }
    assert_eq!(view.unanswered, None);
}

/// A rotation is judged by the custody rows of a log longer than memory, of the ledger's own chain:
/// what the whole log gives, without reading it all at each request. (A member took 79 s over a log
/// of 3.3 GB, its operator waited 30.) So for a custodian with its quorum, and for one that has
/// yet to seat it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_ledgers_rotation_is_judged_by_its_custody_rows() {
    use deposits_core::custody::Custody;
    use deposits_core::rotation_order::rotating_quorum_begin_seq;
    let net = TestNet::new(1200).await;
    let acquired = acquired_chain();
    let ops = super::test_net::ops(&acquired);
    let pos = |f: fn(&LedgerOperation) -> bool| ops.iter().position(f).unwrap();
    let fork = pos(|o| matches!(o, LedgerOperation::DisputeEnter { .. }));
    let begin = pos(|o| matches!(o, LedgerOperation::QuorumBegin { .. }));
    let members = members();
    let winner = members.iter().find(|m| m.public_key() == acquired[fork].operator_id).unwrap();
    for seated in [false, true] {
        let mut c = funded(&net);
        c.id = acquired[0].ledger_id;
        // its deposed operator rotated on: rows the log of a replica that followed it also holds
        c.updates = acquired[..fork].to_vec();
        for seed in 50..66 {
            c.push(&kp(OP), open(seed), 400, &[]);
        }
        c.push(&kp(OP), ops[begin].clone(), 400, &[]);
        let dead = c.updates.split_off(fork);
        c.updates = acquired.clone();
        if seated {
            let l = deposits_core::chain::verified_ledger(&acquired, &hex::encode(c.id)).unwrap();
            let staged = |k: &Keypair| {
                l.state.next_quorum_members.iter().any(|m| m.pubkey == k.public_key())
            };
            let seats: Vec<Keypair> = (1..=250).map(kp).filter(staged).collect();
            assert!(!seats.is_empty());
            let seats: Vec<&Keypair> = seats.iter().collect();
            c.push(winner, ops[begin].clone(), 1150, &seats);
            // whom it seated, of those staged
            let l = deposits_core::chain::verified_ledger(&c.updates, &hex::encode(c.id)).unwrap();
            let seated = |k: &&Keypair| l.state.quorum_members.iter().any(|m| m.pubkey == k.public_key());
            let seats: Vec<&Keypair> = seats.into_iter().filter(seated).collect();
            c.push(winner, open(70), 1150, &seats);
        }
        let m = net.node(40 + u8::from(seated)).await;
        m.hold(&c);
        let id = hex::encode(c.id);
        let h = &m.node.handler;
        crate::handler::DepositsHandler::archive_append_updates_at(&m.node.data_dir, &id, &dead)
            .unwrap();
        m.keep_only_the_newest(&id);
        let held = m.ledger(&id).history.clone();
        let rows = h.custody_history(&id, held.clone());
        let seen = |us: &[SignedLedgerUpdate]| -> Vec<(u64, u8, String)> {
            let one = |u: &SignedLedgerUpdate| {
                (u.sequence_number, u.message[2], hex::encode(&u.chain_hash()[..4]))
            };
            us.iter().map(one).collect()
        };
        let kept = |u: &&SignedLedgerUpdate| matches!(u.message[2], 1 | 12 | 54..=57 | 106) || **u == held[0];
        let ours: Vec<_> = c.updates.iter().filter(kept).cloned().collect();
        assert_eq!(seen(&rows), seen(&ours), "seated {seated}");
        let of = |us: &[SignedLedgerUpdate]| {
            let gov = rotating_quorum_begin_seq(us);
            assert_eq!(gov.is_some(), seated);
            gov.map(|g| (Custody::of(us).unwrap().operator_before(g), super::vault_watch::current_vault(us)))
        };
        assert_eq!(of(&rows), of(&c.updates));
    }
}

/// `c` with deposits opened up to `n` updates, each cosigned.
fn longer(mut c: Chain, n: usize) -> Chain {
    let m = members();
    let all: Vec<&Keypair> = m.iter().collect();
    while c.updates.len() < n {
        c.push(&kp(OP), open(100 + c.updates.len() as u8), 31, &all);
    }
    c
}

fn tip(view: &LedgerView) -> Option<[u8; 32]> {
    view.last().map(|u| u.chain_hash())
}

fn kept_file(dir: &tempfile::TempDir, c: &Chain, what: &str) -> std::path::PathBuf {
    dir.path().join("chains").join(format!("{}.{what}", id(c)))
}

/// A reader that starts again goes on from what it kept, and what it says is what one says that
/// reads everything: its tip, its state, and the locks and credits of updates it has let go of.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_goes_on_from_what_was_kept() {
    let net = TestNet::new(100).await;
    let (dir, w) = (tempfile::tempdir().unwrap(), publisher(&net).await);
    let mut c = funded(&net);
    let m = members();
    let all: Vec<&Keypair> = m.iter().collect();
    c.push(&kp(OP), lock(1), 31, &all);
    let locked = c.updates.len();
    let c = longer(c, locked + 12);
    publish_old(&net, &c.updates[..locked + 8]).await;
    let LedgerOperation::TransferLock { completion_script, transfer_id, .. } = lock(1) else { panic!() };
    let read = async || LedgerView::read_keeping(&w, &id(&c), Some(dir.path()), 2).await;
    let same = |view: &LedgerView, n: usize| {
        let whole = deposits_core::chain::verified_ledger(&c.updates[..n], &id(&c)).unwrap();
        assert_eq!(view.verified().unwrap().state, whole.state, "{}", view.standing());
        assert!(view.verified().unwrap().history.len() < 5);
        assert_eq!(view.lock_behind(&deposit(PAYER), &completion_script), Some(transfer_id));
        assert_eq!(view.lock_behind(&deposit(US), &completion_script), None);
        assert!(view.credited(&[3; 32]) && !view.credited(&[4; 32]));
        assert_eq!(view.ended(&transfer_id), None);
        let all = view.updates_where(|_| true).unwrap();
        let all: Vec<_> = all.into_iter().map(|(u, _)| u).collect();
        assert_eq!(hexes(&all), hexes(&c.updates[..n]));
    };
    same(&read().await, locked + 8);
    let state = std::fs::read(kept_file(&dir, &c, "state")).unwrap();
    same(&read().await, locked + 8);
    publish_old(&net, &c.updates[locked + 8..]).await;
    same(&read().await, c.updates.len());

    // Files that do not fit together, or were judged by other rules, are judged anew.
    let file = |what| kept_file(&dir, &c, what);
    let older = String::from_utf8(state.clone()).unwrap();
    let judges = format!("\"{}\"", deposits_wallet::wallet_cli::kept::JUDGES);
    assert!(older.contains(&judges));
    let balance = older.replace("\"balance\":1000000", "\"balance\":9000000");
    assert_ne!(balance, older);
    let spoil: [(&str, &str, Vec<u8>); 5] = [
        ("by other rules", "state", balance.replace(&judges, "\"0.0/0\"").into_bytes()),
        ("no JSON", "state", state[..state.len() / 2].to_vec()),
        ("cut short", "settled", std::fs::read(file("settled")).unwrap()[..100].to_vec()),
        ("another's", "settled", vec![7; std::fs::read(file("settled")).unwrap().len()]),
        // (what follows the last line is read off the relay again)
        ("a line cut", "log", {
            let log = std::fs::read(file("log")).unwrap();
            log[..log.len() - 40].to_vec()
        }),
    ];
    for (what, name, bytes) in spoil {
        std::fs::write(file(name), bytes).unwrap();
        if name == "log" {
            std::fs::remove_file(file("at")).unwrap();
        }
        println!("{what}");
        same(&read().await, c.updates.len());
        same(&read().await, c.updates.len());
    }
    // an older state than the rest: the log has what came since
    std::fs::write(file("state"), state).unwrap();
    same(&read().await, c.updates.len());
}

/// What was kept past the settled state is judged again at each start: an update nobody cosigned, put
/// on the tip there, is not the ledger's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_tip_nobody_cosigned_is_not_gone_on_from() {
    use deposits_core::TlvEncode;
    let net = TestNet::new(100).await;
    let (dir, w) = (tempfile::tempdir().unwrap(), publisher(&net).await);
    let c = longer(funded(&net), 14);
    publish_old(&net, &c.updates).await;
    let read = async || LedgerView::read_keeping(&w, &id(&c), Some(dir.path()), 2).await;
    assert_eq!(tip(&read().await), c.updates.last().map(|u| u.chain_hash()));
    let mut alone = c.clone();
    alone.push(&kp(OP), open(90), 31, &[]);
    let file = kept_file(&dir, &c, "state");
    let mut state: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let after = state["reader"]["after"].as_array_mut().unwrap();
    after.push(serde_json::to_value(alone.updates.last().unwrap().tlv_encode()).unwrap());
    std::fs::write(&file, state.to_string()).unwrap();
    assert_eq!(tip(&read().await), c.updates.last().map(|u| u.chain_hash()));
}

/// The relay has another chain than the one kept (here the operator wrote its ledger anew from before
/// its first quorum, and the relay lost the rest): the kept state goes, and the whole is judged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_tip_the_relay_does_not_have_is_read_again() {
    let net = TestNet::new(100).await;
    let dir = tempfile::tempdir().unwrap();
    // updates no quorum has to cosign
    let mut base = ledger(&net, &members(), 1);
    base.updates.truncate(1);
    let (mut ours, mut theirs) = (base.clone(), base);
    let seat = |c: &Chain, n: u8| super::acquisition_tests::add(c, &kp(OP), &kp(n), &"ab".repeat(32), None);
    for n in 0..8 {
        let op = seat(&ours, 10 + n);
        ours.push(&kp(OP), op, 30, &[]);
    }
    for n in 0..9 {
        let op = seat(&theirs, 30 + n);
        theirs.push(&kp(OP), op, 30, &[]);
    }
    publish_old(&net, &ours.updates).await;
    let view = LedgerView::read_keeping(&publisher(&net).await, &id(&ours), Some(dir.path()), 2).await;
    assert_eq!(tip(&view), ours.updates.last().map(|u| u.chain_hash()));
    assert!(kept_file(&dir, &ours, "state").exists());
    let other = TestNet::new(100).await;
    publish_old(&other, &theirs.updates).await;
    // (dated long ago, so that only asking for the tip finds it out)
    let view = LedgerView::read_keeping(&publisher(&other).await, &id(&ours), Some(dir.path()), 2).await;
    assert_eq!(tip(&view), theirs.updates.last().map(|u| u.chain_hash()), "{}", view.standing());
}

/// The relay lacks an update in the middle of a ledger (signet's: two of ledger D, 2026-12-17). The
/// reader says where it stops and that the ledger goes on; a courier takes nothing it does not see
/// there for absent; and neither what comes after the gap nor a next start has it read everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gap_on_the_relay_is_said_and_asked_for_alone() {
    use deposits_wallet::forward::{LockOutcome, Views};
    let net = TestNet::new(100).await;
    let (dir, w) = (tempfile::tempdir().unwrap(), std::sync::Arc::new(publisher(&net).await));
    let mut c = longer(funded(&net), 14);
    let gap = c.updates.len();
    let m = members();
    let all: Vec<&Keypair> = m.iter().collect();
    c.push(&kp(OP), lock(1), 31, &all);
    let c = longer(c, gap + 8);
    let LedgerOperation::TransferLock { completion_script, transfer_id, .. } = lock(1) else { panic!() };
    let without: Vec<_> = c.updates.iter().filter(|u| u.sequence_number as usize != gap).cloned().collect();
    publish_old(&net, &without[..gap + 3]).await;

    let mut view = LedgerView::read_keeping(&w, &id(&c), Some(dir.path()), 2).await;
    let says = |view: &LedgerView, to: usize| {
        let want = format!("verified through seq {}, but it goes on to {to} at least: the relay lacks seq {gap}", gap - 1);
        assert_eq!(view.standing(), want);
        assert_eq!(view.goes_on(), Some(to as u64));
    };
    says(&view, gap + 3);
    let views = Views::read(&w, &[id(&c)], dir.path()).await;
    assert_eq!(views.outcome(&id(&c), &transfer_id).await, LockOutcome::Unread);
    assert!(views.own_lock(&id(&c), &deposit(PAYER), &completion_script).await.is_err());
    assert_eq!(views.available(&id(&c), &deposit(PAYER)).await, None);

    for u in &c.updates[gap + 4..] {
        w.broadcast_ledger_update(u).await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let walked = view.judged();
    view.refresh(&w).await;
    says(&view, c.updates.len() - 1);
    let mut again = LedgerView::read_keeping(&w, &id(&c), Some(dir.path()), 2).await;
    says(&again, c.updates.len() - 1);
    assert_eq!(view.judged(), walked);

    // its operator publishes the one again
    publish_old(&net, &c.updates[gap..=gap]).await;
    again.ask_again_now();
    again.refresh(&w).await;
    assert_eq!(again.standing(), format!("verified through seq {}", c.updates.len() - 1));
    let views = Views::read(&w, &[id(&c)], dir.path()).await;
    assert_eq!(views.outcome(&id(&c), &transfer_id).await, LockOutcome::Pending);
    // An update far past the tip on one that nobody has seen. A stranger's, or one by a member alone,
    // is no gap; its operator's is.
    let far = |by: &Keypair| {
        let mut l = c.clone();
        l.push(by, open(91), 31, &[]);
        l.updates.last_mut().unwrap().sequence_number += 50;
        l.push(by, open(92), 31, &[]);
        l.updates.pop().unwrap()
    };
    let end = c.updates.len() as u64 + 50;
    for (by, goes_on) in [(&kp(66), None), (&m[0], None), (&kp(OP), Some(end + 1))] {
        w.broadcast_ledger_update(&far(by)).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        again.ask_again_now();
        again.refresh(&w).await;
        let log = std::fs::read_to_string(kept_file(&dir, &c, "log")).unwrap();
        let line = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, deposits_core::TlvEncode::tlv_encode(&far(by)));
        assert!(log.contains(&line), "it was read");
        assert_eq!(again.goes_on(), goes_on);
    }
    // A lock that was pending before the gap may have ended in it: nothing is paid against it.
    let views = Views::read(&w, &[id(&c)], dir.path()).await;
    assert_eq!(views.available(&id(&c), &deposit(PAYER)).await, None);
    assert_eq!(views.pending_to(&id(&c), &deposit(US)).await.len(), 0);
    assert_eq!(views.outcome(&id(&c), &transfer_id).await, LockOutcome::Unread);
}

/// Two programs on one directory (a swap maker, and a wallet command) write to the same log. A state
/// one of them keeps does not say that it read the other's lines.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_programs_on_one_directory_lose_nothing() {
    let net = TestNet::new(100).await;
    let (dir, w) = (tempfile::tempdir().unwrap(), publisher(&net).await);
    let c = longer(funded(&net), 24);
    let n = c.updates.len();
    let read = async || LedgerView::read_keeping(&w, &id(&c), Some(dir.path()), 5).await;
    publish_old(&net, &c.updates[..n - 14]).await;
    let mut maker = read().await;
    // another program reads what the relay then has, and the relay loses some of that
    let other = TestNet::new(100).await;
    publish_old(&other, &c.updates[..n - 8]).await;
    let o = publisher(&other).await;
    LedgerView::read_keeping(&o, &id(&c), Some(dir.path()), 5).await;
    for u in &c.updates[n - 8..] {
        w.broadcast_ledger_update(u).await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    for _ in 0..3 {
        maker.ask_again_now();
        maker.refresh(&w).await;
    }
    assert_eq!(maker.goes_on(), Some(n as u64 - 1), "{}", maker.standing());
    assert_eq!(tip(&read().await), c.updates.last().map(|u| u.chain_hash()));
}

/// A first read brings more than is held in memory: it goes to the log as it comes, newest first, and
/// is judged from there in order. What a relay gives twice is in it once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_first_read_goes_through_the_log() {
    let net = TestNet::new(100).await;
    let (dir, w) = (tempfile::tempdir().unwrap(), publisher(&net).await);
    let c = longer(funded(&net), 40);
    let gap = 30;
    let without: Vec<_> = c.updates.iter().filter(|u| u.sequence_number != gap).cloned().collect();
    publish_old(&net, &without).await;
    let lines = || {
        let log = std::fs::read_to_string(kept_file(&dir, &c, "log")).unwrap();
        log.lines().map(str::to_string).collect::<Vec<_>>()
    };
    let mut view = LedgerView::read_keeping(&w, &id(&c), Some(dir.path()), 2).await;
    assert_eq!(view.goes_on(), Some(39));
    assert_eq!(view.last().unwrap().sequence_number, gap - 1);
    assert_eq!(lines().len(), without.len());
    // the same once more, and the one that was missing
    std::fs::remove_file(kept_file(&dir, &c, "at")).unwrap();
    publish_old(&net, &c.updates).await;
    view = LedgerView::read_keeping(&w, &id(&c), Some(dir.path()), 2).await;
    assert_eq!(view.standing(), "verified through seq 39");
    assert_eq!(lines().len(), c.updates.len());
    let whole = deposits_core::chain::verified_ledger(&c.updates, &id(&c)).unwrap();
    assert_eq!(view.verified().unwrap().state, whole.state);
}

/// What a first read of a long ledger off a relay takes, and whether the others wait for it. Two
/// processes, so that each one's memory is its own: `ROLE=relay RECORDED=<updates in base64, one a
/// line> TAKE=.. ADDR=127.0.0.1:port cargo test --release -p deposits-node --lib
/// recorded_first_read -- --ignored --nocapture`, then `ROLE=reader ADDR=.. LEDGERS=<long>,<short>
/// KEEP=<a directory>`. The relay gives the first 2,000 updates of the second file as the short one.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn recorded_first_read() {
    let var = |k: &str| std::env::var(k).unwrap();
    let addr = var("ADDR");
    if var("ROLE") == "relay" {
        let files = var("RECORDED");
        let take: usize = var("TAKE").parse().unwrap();
        let mut ledgers = std::collections::HashMap::new();
        for (path, take) in files.split(',').zip([take, 2000]) {
            let (id, events) = recorded_events(path, take);
            println!("{id}: {} updates", events.len());
            ledgers.insert(id[..deposits_nostr::ledger_tag(&id).len()].to_string(), events);
        }
        println!("serving");
        return serve_recorded(&addr, std::sync::Arc::new(ledgers)).await;
    }
    use deposits_wallet::forward::{LockOutcome, Views};
    let dir = std::path::PathBuf::from(var("KEEP"));
    let ids: Vec<String> = var("LEDGERS").split(',').map(str::to_string).collect();
    let t = crate::nostr::NostrTransport::new(kp(9).secret_key(), vec![format!("ws://{addr}")]);
    let t = std::sync::Arc::new(t.await.unwrap());
    let began = std::time::Instant::now();
    let memory = || {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let lines = status.lines().filter(|l| l.starts_with("VmHWM") || l.starts_with("VmRSS"));
        lines.map(|l| l.replace('\t', " ")).collect::<Vec<_>>().join(", ")
    };
    let views = Views::read(&t, &ids, &dir).await;
    println!("the courier serves after {:?}", began.elapsed());
    let mut open = ids.clone();
    while !open.is_empty() {
        let mut still = vec![];
        for id in open {
            if views.outcome(&id, &[7; 32]).await == LockOutcome::Unread && views.operator(&id).await.is_none() {
                still.push(id);
            } else {
                println!("{}: read after {:?}; {}", &id[..8], began.elapsed(), memory());
            }
        }
        open = still;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let now = std::time::Instant::now();
    views.refresh(&t, &ids[0]).await;
    println!("one more refresh: {:?}", now.elapsed());
}

/// The updates in `path` as a relay's events, oldest first, and their ledger.
fn recorded_events(path: &str, take: usize) -> (String, Vec<(u64, String, String)>) {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    use deposits_core::TlvDecode;
    use nostr_sdk::{EventBuilder, JsonUtil, Kind, Tag, TagKind};
    use std::io::BufRead;
    let lines = std::io::BufReader::new(std::fs::File::open(path).unwrap()).lines();
    let lines = lines.map(|l| l.unwrap().trim_matches(['[', ']', ',', '"', ' ']).to_string());
    let lines: Vec<String> = lines.filter(|l| !l.is_empty()).take(take).collect();
    let update = |l: &String| SignedLedgerUpdate::tlv_decode(&BASE64.decode(l).unwrap()).unwrap();
    let id = update(&lines[0]).ledger_id_hex();
    let keys = nostr_sdk::Keys::generate();
    let first = nostr_sdk::Timestamp::now().as_u64() - lines.len() as u64 - 1000;
    let event = |(i, l): (usize, &String)| {
        let seq = update(l).sequence_number.to_string();
        let at = first + i as u64;
        let tags = [
            Tag::custom(TagKind::SingleLetter(deposits_nostr::TAG_LEDGER_ID), [deposits_nostr::ledger_tag(&id)]),
            Tag::custom(TagKind::SingleLetter(deposits_nostr::TAG_SEQUENCE), [seq.clone()]),
        ];
        let e = EventBuilder::new(Kind::Custom(deposits_nostr::KIND_LEDGER_UPDATE), l.as_str())
            .tags(tags)
            .custom_created_at(nostr_sdk::Timestamp::from(at));
        (at, seq, e.sign_with_keys(&keys).unwrap().as_json())
    };
    let events = std::thread::scope(|s| {
        let size = lines.len().div_ceil(16);
        let parts = lines.chunks(size).enumerate().map(|(n, part)| {
            let event = &event;
            s.spawn(move || part.iter().enumerate().map(|(i, l)| event((n * size + i, l))).collect::<Vec<_>>())
        });
        let parts: Vec<_> = parts.collect();
        parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
    });
    (id, events)
}

/// A relay of those events: at most 500 an answer, by `#d`, and by `#n` or `since` and `until`. What
/// is published to it is found by `#n`.
async fn serve_recorded(
    addr: &str,
    ledgers: std::sync::Arc<std::collections::HashMap<String, Vec<(u64, String, String)>>>,
) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as Ws;
    // where each sequence is, and what was published since
    let mut places: std::collections::HashMap<(&str, &str), Vec<usize>> = Default::default();
    for (id, events) in ledgers.iter() {
        for (i, e) in events.iter().enumerate() {
            places.entry((id, &e.1)).or_default().push(i);
        }
    }
    let places: std::collections::HashMap<(String, String), Vec<usize>> = places
        .into_iter()
        .map(|((id, seq), at)| ((id.to_string(), seq.to_string()), at))
        .collect();
    let places = std::sync::Arc::new(places);
    let later = std::sync::Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    while let Ok((tcp, _)) = listener.accept().await {
        let (ledgers, places, later) = (ledgers.clone(), places.clone(), later.clone());
        tokio::spawn(async move {
            let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else { return };
            while let Some(Ok(m)) = ws.next().await {
                let Ws::Text(text) = m else { continue };
                let m: serde_json::Value = serde_json::from_str(text.as_str()).unwrap();
                if m[0] == "EVENT" {
                    println!("took {}", m[1]["tags"]);
                    let ok = format!("[\"OK\",{},true,\"\"]", m[1]["id"]);
                    later.lock().unwrap().push(m[1].clone());
                    if ws.send(Ws::Text(ok.into())).await.is_err() {
                        return;
                    }
                }
                if m[0] != "REQ" {
                    continue;
                }
                for f in &m.as_array().unwrap()[2..] {
                    let Some(events) = f["#d"][0].as_str().and_then(|d| ledgers.get(d)) else { continue };
                    let from = events.partition_point(|e| e.0 < f["since"].as_u64().unwrap_or(0));
                    let to = events.partition_point(|e| e.0 <= f["until"].as_u64().unwrap_or(u64::MAX));
                    let most = f["limit"].as_u64().unwrap_or(500).min(500) as usize;
                    let wanted: Vec<String> = if let Some(seqs) = f["#n"].as_array() {
                        let d = f["#d"][0].as_str().unwrap().to_string();
                        let seqs: Vec<String> = seqs.iter().map(|n| n.as_str().unwrap().into()).collect();
                        let at = seqs.iter().filter_map(|n| places.get(&(d.clone(), n.clone())));
                        let old = at.flatten().map(|i| events[*i].2.clone());
                        let later = later.lock().unwrap();
                        let of = |e: &&serde_json::Value| {
                            let tag = |k: &str| e["tags"].as_array().unwrap().iter().find(|t| t[0] == k).map(|t| t[1].clone());
                            tag("d") == Some(d.clone().into()) && tag("n").is_some_and(|n| seqs.iter().any(|s| n == s.as_str()))
                        };
                        old.chain(later.iter().filter(of).map(|e| e.to_string())).take(most).collect()
                    } else {
                        let newest = events[from..to.max(from)].iter().rev().take(most);
                        newest.map(|e| e.2.clone()).collect()
                    };
                    for e in wanted {
                        let m = format!("[\"EVENT\",{},{}]", m[1], e);
                        if ws.feed(Ws::Text(m.into())).await.is_err() {
                            return;
                        }
                    }
                }
                let eose = format!("[\"EOSE\",{}]", m[1]);
                if ws.send(Ws::Text(eose.into())).await.is_err() {
                    return;
                }
            }
        });
    }
}

/// Every copy of `u` with the parity bytes of some of its cosigners' keys flipped that verifies.
fn cosigner_copies(u: &SignedLedgerUpdate) -> Vec<SignedLedgerUpdate> {
    let flipped = (1..1u32 << u.cosignatures.len()).map(|which| {
        let mut c = u.clone();
        for (i, s) in c.cosignatures.iter_mut().enumerate() {
            if which & (1 << i) != 0 {
                let mut k = s.cosigner_pubkey.serialize();
                k[0] ^= 1;
                s.cosigner_pubkey = bitcoin::secp256k1::PublicKey::from_slice(&k).unwrap();
            }
        }
        c
    });
    flipped
        .filter(|c| c.verify_authentic().is_ok() && c.chain_hash() == u.chain_hash())
        .collect()
}

/// Anybody can copy a ledger's updates with cosigners' parity bytes flipped: the copies have their
/// updates' hashes and verify. They are no branches: a walk judges each update once however many
/// there are, and a reader that has the update neither walks again for a copy, nor gives up what it
/// kept, nor keeps the copy, nor takes one for the update when it comes first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copies_of_a_ledgers_updates_cost_a_reader_nothing() {
    use deposits_core::chain::Reader;
    let net = TestNet::new(100).await;
    // keys of one prefix keep their order when all are flipped
    let of_one = (10..200).map(kp).filter(|k| k.public_key().serialize()[0] == 2);
    let m: Vec<Keypair> = of_one.take(3).collect();
    let mut c = ledger(&net, &[m[0], m[1], m[2]], 1);
    for n in 0..140 {
        c.push(&kp(OP), open(100 + n), 31, &m.iter().collect::<Vec<_>>());
    }
    let copies: Vec<_> = c.updates.iter().flat_map(cosigner_copies).collect();
    assert!(copies.len() >= 140, "{}", copies.len());
    let whole = deposits_core::chain::verified_ledger(&c.updates, &id(&c)).unwrap();
    let same = |r: &Reader| {
        let l = r.ledger().as_ref().unwrap();
        assert_eq!(l.state, whole.state);
        let kept = &c.updates[r.settled()..];
        assert_eq!(hexes(&l.history), hexes(kept));
    };
    let timed = |all: Vec<SignedLedgerUpdate>| {
        let (mut r, began) = (Reader::new(&id(&c)), std::time::Instant::now());
        r.take(all);
        same(&r);
        (began.elapsed(), r.judged)
    };
    let alone = timed(c.updates.clone());
    let with = timed([copies.clone(), c.updates.clone()].concat());
    println!("{} updates: {alone:?}; with {} copies before them: {with:?}", c.updates.len(), copies.len());
    assert!(with.0 < alone.0 * 10 + std::time::Duration::from_secs(2));
    // one by one, each copy before its update
    let mut r = Reader::new(&id(&c)).keep_newest(10);
    for u in &c.updates {
        for u in cosigner_copies(u).into_iter().chain([u.clone()]) {
            assert!(!r.take(vec![u]).whole);
        }
    }
    same(&r);
    assert!(r.settled() > 100 && r.judged <= 1, "{}", r.judged);
    // and against what is kept, from below it to its tip
    let hashes = c.updates[..r.settled()].iter().map(|u| u.chain_hash()).collect();
    let mut r = Reader::resume(&id(&c), 10, r.kept().unwrap(), hashes).unwrap();
    let judged = r.judged;
    for copy in copies {
        let taken = r.take(vec![copy]);
        assert!(!taken.whole && !taken.reread);
        assert_eq!(taken.keep.len(), 0, "the log would grow with every copy");
    }
    assert_eq!((r.judged, r.goes_on()), (judged, None));
    same(&r);
}

/// A relay that holds a ledger's `LedgerOpen` only as its parity copy (anyone makes one and can have
/// a relay hold it in the update's place): a wallet still reads the ledger (it said "verified
/// through seq 0", on merge9 and on this branch before the view restored what it takes), and what a
/// judge reads of it still has its origin and its operator (on merge9 it had none). cl-deposits' "a reader given only parity copies, the
/// LedgerOpen's among them, reads the ledger".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_given_only_the_copy_of_the_ledger_open_reads_the_ledger() {
    let net = TestNet::new(100).await;
    let c = ledger(&net, &members(), 2);
    let mut copy = c.updates[0].clone();
    let mut k = copy.operator_id.serialize();
    k[0] ^= 1;
    copy.operator_id = bitcoin::secp256k1::PublicKey::from_slice(&k).unwrap();
    assert!(copy.verify_authentic().is_ok() && copy.chain_hash() == c.updates[0].chain_hash());
    let mut held = vec![copy];
    held.extend(c.updates[1..].iter().cloned());
    publish_old(&net, &held).await;
    let last = c.updates.last().unwrap().sequence_number;
    let w = publisher(&net).await;
    let view = LedgerView::read(&w, &id(&c), None).await;
    let wallet = view.verified().map(|l| l.state.sequence);
    let judge = net.node(77).await;
    let ups = judge.node.fetch_settled_updates(&id(&c)).await;
    let operator = deposits_core::custody::Custody::of(&ups).map(|c| c.operator());
    println!("ORIGIN wallet reads to {wallet:?} of {last}; a judge reads {} updates, operator {operator:?}", ups.len());
    println!("ORIGIN the wallet says: {}", view.standing());
    assert_eq!(wallet, Some(last), "the wallet reads the ledger");
    assert_eq!(operator, Some(kp(OP).public_key()), "the judge's read has its origin");
}

/// A disputant the ledger seats nowhere, with an odd key, that wins: its `DisputeAcquire` names it
/// as it signs (03), and a whole read gives a key nobody names its even form (02). Custody must
/// still move to it: who acquired is the acquire's signer by x (DEP-02 "Keys are compared by x";
/// cl-deposits 8692287, custody-of).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unseated_odd_keyed_winner_takes_custody_in_a_whole_read() {
    use deposits_core::acceptance::{one_per_update, same_party};
    use deposits_core::custody::Custody;
    let net = TestNet::new(100).await;
    let acquired = acquired_chain();
    let ops = super::test_net::ops(&acquired);
    let pos = |f: fn(&LedgerOperation) -> bool| ops.iter().position(f).unwrap();
    let fork = pos(|o| matches!(o, LedgerOperation::DisputeEnter { .. }));
    let won = pos(|o| matches!(o, LedgerOperation::DisputeAcquire { .. }));
    let begin = ops[..fork].iter().rfind(|o| matches!(o, LedgerOperation::QuorumBegin { .. })).unwrap().clone();
    let by = (120u8..).map(kp).find(|k| k.public_key().serialize()[0] == 3).unwrap();
    let mut c = funded(&net);
    c.id = acquired[0].ledger_id;
    c.updates = acquired[..fork].to_vec();
    let mut enter = ops[fork].clone();
    if let LedgerOperation::DisputeEnter { last_valid_sequence, .. } = &mut enter {
        *last_valid_sequence = fork as u64 - 1;
    }
    c.push(&by, enter, 1100, &[]);
    for op in &ops[fork + 1..won] {
        c.push(&by, op.clone(), 1100, &[]);
    }
    c.push(
        &by,
        LedgerOperation::DisputeAcquire {
            new_custodian: by.public_key(),
            claim_txid: [7; 32],
            new_reserves_address: "bcrt1qwinner".into(),
            confiscation_txid: Some([7; 32]),
        },
        1100,
        &[],
    );
    c.push(&by, begin, 1100, &[]);
    let raw = Custody::of(&c.updates).map(|c| c.operator());
    let whole = one_per_update(c.updates.clone());
    let restored = Custody::of(&whole).map(|c| c.operator());
    let evened = whole.iter().filter(|u| same_party(&u.operator_id, &by.public_key()) && u.operator_id != by.public_key()).count();
    println!("WINNER as written {raw:?}; whole read (its header evened in {evened} updates) {restored:?}");
    assert!(raw.is_some_and(|k| same_party(&k, &by.public_key())), "as written, custody moves");
    assert!(restored.is_some_and(|k| same_party(&k, &by.public_key())), "in a whole read, custody moves");
    // and the key that leaves custody (hashed into the respectful confiscation's change, the vault's
    // script, the operator shown) is the one the acquire names, which its signer signed: 03
    let script = |k: bitcoin::secp256k1::PublicKey| {
        bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::CompressedPublicKey(k).wpubkey_hash())
    };
    assert_eq!(raw.map(script), Some(script(by.public_key())), "as written, the winner's script");
    assert_eq!(restored.map(script), Some(script(by.public_key())), "in a whole read, the winner's script");
    let c2 = Custody::of(&whole).unwrap();
    let last = whole.last().unwrap().sequence_number;
    assert_eq!(c2.operator_at(last), by.public_key());
    assert_eq!(c2.operator_before(last + 1), by.public_key());
    // The acceptance funnel (a replica, a wallet's chain) is another matter and does not depend on
    // the form: it takes no dispute of one the ledger does not seat, so the ledger it builds stays
    // its opener's, from the updates as written and from the whole read alike.
    let lid = hex::encode(c.id);
    let funnel = |us: &[SignedLedgerUpdate]| {
        deposits_core::chain::ledger_of_authentic(us, &lid).ok().map(|l| (l.state.parent_pubkey, l.state.sequence))
    };
    println!("WINNER the funnel: as written {:?}, whole {:?}", funnel(&c.updates), funnel(&whole));
    assert_eq!(funnel(&c.updates), funnel(&whole));
    assert_eq!(funnel(&whole).map(|f| f.0), Some(kp(OP).public_key()));
}

/// The same of a first read too long to hold (more than four times what the view keeps, 4,000
/// updates as a wallet runs): it is spooled to the log and judged from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_first_read_given_only_the_copy_of_the_ledger_open_reads_the_ledger() {
    let net = TestNet::new(100).await;
    let (dir, w) = (tempfile::tempdir().unwrap(), publisher(&net).await);
    let c = longer(funded(&net), 40);
    let mut held = c.updates.clone();
    let mut k = held[0].operator_id.serialize();
    k[0] ^= 1;
    held[0].operator_id = bitcoin::secp256k1::PublicKey::from_slice(&k).unwrap();
    assert!(held[0].verify_authentic().is_ok());
    publish_old(&net, &held).await;
    let view = LedgerView::read_keeping(&w, &id(&c), Some(dir.path()), 2).await;
    assert!(std::fs::read_to_string(kept_file(&dir, &c, "log")).unwrap().lines().count() >= 40, "spooled");
    assert_eq!(view.standing(), "verified through seq 39");
    // and what a relay's events are shown as (`LedgerView::of`, the wallet's ledger command)
    assert_eq!(LedgerView::of(&id(&c), &held).standing(), "verified through seq 39");
}

/// A valid ledger, and beside it one update nobody cosigned at sequence 0 for each key it names in the
/// other parity form: whose word it is (a member's, the operator's, a stranger's) and which keys.
async fn named_form_cases() -> Vec<(String, String, Vec<SignedLedgerUpdate>)> {
    let net = TestNet::new(100).await;
    let mut even = (10u8..).map(kp).filter(|k| k.public_key().serialize()[0] == 2);
    let ms: [Keypair; 3] = std::array::from_fn(|_| even.next().unwrap());
    let c = ledger(&net, &ms, 2);
    let seat = super::test_net::ops(&c.updates)
        .into_iter()
        .find(|o| matches!(o, LedgerOperation::QuorumAddMember { .. }))
        .unwrap();
    let mut out = vec![("the ledger alone".to_string(), id(&c), c.updates.clone())];
    for (who, by) in [("a member", ms[2]), ("the operator", kp(OP)), ("a stranger", kp(99))] {
        for mask in 1u8..8 {
            let mut us = c.updates.clone();
            for (_, m) in ms.iter().enumerate().filter(|(i, _)| mask >> i & 1 == 1) {
                let mut other = m.public_key().serialize();
                other[0] ^= 1;
                let mut op = seat.clone();
                if let LedgerOperation::QuorumAddMember { quorum_member, .. } = &mut op {
                    *quorum_member = bitcoin::secp256k1::PublicKey::from_slice(&other).unwrap();
                }
                let mut one = c.clone();
                one.updates.clear();
                one.push(&by, op, 1, &[]);
                us.push(one.updates.pop().unwrap());
            }
            out.push((format!("{who} names members {mask:03b} in their other form"), id(&c), us));
        }
    }
    out
}

/// DEP-02 "Keys are compared by x": the form a header is restored to is what some known signer named
/// first, on an update nobody need have cosigned, so it decides nothing. Found by review 2026-12-23:
/// one member's word cut every reader of the ledger off at its first cosigned update. Shared with cl
/// (`named_form.json`, node-test.lisp).
#[test]
fn named_form_vector() {
    use deposits_core::TlvDecode;
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/named_form.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 22);
    let mut wrong = Vec::new();
    for c in cases {
        let updates: Vec<SignedLedgerUpdate> = c["updates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| {
                SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap()
            })
            .collect();
        let got = verdict(&updates, c["ledger_id"].as_str().unwrap());
        // every reader holds the whole ledger, whatever was named
        assert_eq!(c["chain"], cases[0]["chain"], "{}", c["name"]);
        if ["verified", "operator", "chain"].iter().any(|k| got.get(*k) != c.get(*k)) {
            wrong.push(c["name"].as_str().unwrap());
        }
    }
    assert!(wrong.is_empty(), "read otherwise: {wrong:?}");
}

/// Write the vector: `cargo test -p deposits-node --lib write_named_form -- --ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "writes tests/vectors/named_form.json"]
async fn write_named_form() {
    let cases: Vec<_> = named_form_cases()
        .await
        .into_iter()
        .map(|(name, ledger_id, us)| {
            let mut c = verdict(&us, &ledger_id);
            c["name"] = name.into();
            c["ledger_id"] = ledger_id.into();
            c["updates"] = hexes(&us).into();
            c
        })
        .collect();
    let v = serde_json::json!({
        "description": "DEP-02 Keys are compared by x (shared deposits-rust / cl-deposits; generated by deposits-rust, wallet_verify_tests::write_named_form). A valid ledger, and beside it updates nobody cosigned, each a QuorumAddMember at sequence 0 naming a member's key with the other parity byte, signed by a member, the operator or a stranger. A reader that restores header keys to the form named first gives those members' cosignatures the other form; compared by x they are the seated members' all the same, and every case reads as the ledger alone: verified, operator, chain (the chain hashes).",
        "cases": cases,
    });
    std::fs::write(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/named_form.json"),
        serde_json::to_string(&v).unwrap() + "\n",
    )
    .unwrap();
}

/// An update some members cosigned and, `twin`, the first of them again under its key's other form,
/// signed anew by the operator.
fn cosigned_twice(c: &Chain, by: &[&Keypair], twin: bool) -> SignedLedgerUpdate {
    let mut c = c.clone();
    c.push(&kp(OP), open(PAYER), 31, by);
    let mut u = c.updates.pop().unwrap();
    if twin {
        let mut again = u.cosignatures[0].clone();
        let mut other = again.cosigner_pubkey.serialize();
        other[0] ^= 1;
        again.cosigner_pubkey = bitcoin::secp256k1::PublicKey::from_slice(&other).unwrap();
        u.cosignatures.push(again);
        u.cosignatures.sort_by_key(|c| c.cosigner_pubkey.serialize());
        u.operator_signature = bitcoin::secp256k1::Secp256k1::new()
            .sign_schnorr_no_aux_rand(
                &bitcoin::secp256k1::Message::from_digest(u.operator_digest()),
                &kp(OP),
            )
            .serialize();
        u.content_hash = u.compute_hash();
    }
    u
}

/// DEP-02 "Each cosigner MUST appear once, by x". Found by review 2026-12-23: Rust held an update with
/// one cosigner in both forms, cl did not. Shared with cl (`cosigner_twice.json`, node-test.lisp).
#[test]
fn cosigner_twice_vector() {
    use deposits_core::TlvDecode;
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/cosigner_twice.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    let mut wrong = Vec::new();
    for c in cases {
        let us: Vec<SignedLedgerUpdate> = (c["updates"].as_array().unwrap().iter())
            .map(|h| {
                SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap()
            })
            .collect();
        let held = deposits_core::chain::verified_ledger(&us, c["ledger_id"].as_str().unwrap())
            .map_or(0, |l| l.history.len());
        let got = (us.last().unwrap().verify_authentic().is_ok(), held as u64);
        if got != (c["authentic"].as_bool().unwrap(), c["held"].as_u64().unwrap()) {
            wrong.push((c["name"].as_str().unwrap(), got));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// Write the vector: `cargo test -p deposits-node --lib write_cosigner_twice -- --ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "writes tests/vectors/cosigner_twice.json"]
async fn write_cosigner_twice() {
    let net = TestNet::new(100).await;
    let ms = members();
    let c = ledger(&net, &ms, 1);
    let mut cases = Vec::new();
    for n in 1..=3usize {
        for twin in [false, true] {
            let by: Vec<&Keypair> = ms.iter().take(n).collect();
            let mut us = c.updates.clone();
            us.push(cosigned_twice(&c, &by, twin));
            // two of three is the threshold; an update that is none is not there at all
            let held = c.updates.len() + (n >= 2 && !twin) as usize;
            cases.push(serde_json::json!({
                "name": format!("{n} of 3 cosign{}", if twin { ", the first again under its other form" } else { "" }),
                "ledger_id": id(&c), "updates": hexes(&us), "authentic": !twin, "held": held,
            }));
        }
    }
    let v = serde_json::json!({
        "description": "DEP-02 Each cosigner appears once, by x (shared deposits-rust / cl-deposits; generated by deposits-rust, wallet_verify_tests::write_cosigner_twice). A valid ledger and one more update on it, cosigned by some of its three members (two are needed), with or without a second entry of the first cosigner under its key's other parity form. authentic: whether that last update is; held: how many of the updates a reader of the whole set holds.",
        "cases": cases,
    });
    std::fs::write(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/cosigner_twice.json"),
        serde_json::to_string(&v).unwrap() + "\n",
    )
    .unwrap();
}

/// Two branches of one length from one tip, one update given first as its parity copy: a reader kept
/// up goes on as one given it all at once. (The chain holds the update as its seats write it, so by its
/// bytes the copy was not found again and counted as the first to come; review 2026-12-23.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_given_first_does_not_change_which_branch_wins_a_tie() {
    use deposits_core::chain::Reader;
    let net = TestNet::new(100).await;
    let base = ledger(&net, &members(), 1);
    let ms = members();
    let all: Vec<&Keypair> = ms.iter().collect();
    let branch = |a: u8, b: u8| {
        let mut c = base.clone();
        c.push(&kp(OP), open(a), 31, &all);
        c.push(&kp(OP), open(b), 31, &all);
        c.updates.split_off(base.updates.len())
    };
    let (a, b) = (branch(PAYER, US), branch(US, PAYER));
    for copy in [false, true] {
        let mut a1 = a[0].clone();
        if copy {
            let mut k = a1.operator_id.serialize();
            k[0] ^= 1;
            a1.operator_id = bitcoin::secp256k1::PublicKey::from_slice(&k).unwrap();
        }
        let mut given = base.updates.clone();
        given.extend([b[0].clone(), a1, a[1].clone()]);
        let tip = |r: &Reader| r.last().unwrap().chain_hash();
        let mut kept_up = Reader::new(&id(&base));
        kept_up.take(given.clone());
        assert_eq!(tip(&kept_up), a[1].chain_hash());
        kept_up.take(vec![b[1].clone()]);
        given.push(b[1].clone());
        let mut fresh = Reader::new(&id(&base));
        fresh.take(given);
        assert_eq!(tip(&fresh), b[1].chain_hash(), "copy {copy}");
        assert_eq!(tip(&kept_up), tip(&fresh), "copy {copy}: kept up");
    }
}
