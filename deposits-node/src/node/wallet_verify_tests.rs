//! What a wallet takes off a relay. A relay returns whatever anyone published under a ledger's
//! tag, and a response is matched to its request by an id that is public: the wallet acts only
//! on the ledger's verified chain (`deposits_core::chain::verified_ledger`) and on answers from
//! the operator that chain names.

use super::test_net::{alone, Chain, TestNet, ALONE};
use super::verified_inbound_tests::{id, kp, ledger, ledger_at, publish_old, publisher, OP};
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
    hex::encode(hash_bytes())
}

fn hash_bytes() -> [u8; 32] {
    use bitcoin::hashes::{sha256, Hash};
    sha256::Hash::hash(&PREIMAGE).to_byte_array()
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
pub(super) fn lock(nonce: u8) -> LedgerOperation {
    lock_until(nonce, 900)
}

fn lock_until(nonce: u8, timeout_height: u32) -> LedgerOperation {
    let op = LedgerOperation::TransferLock {
        transfer_nonce: [nonce; 32],
        source_deposit_id: deposit(PAYER),
        destination_deposit_id: deposit(US),
        amount: AMOUNT,
        fee: 0,
        completion_script: format!("sha256({})", hash()),
        timeout_height,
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
pub(super) fn funded(net: &TestNet) -> Chain {
    funded_at(net, "bcrt1qopen")
}

/// The same as another ledger. (The wallet's kept chains are one directory for this whole binary.)
fn funded_at(net: &TestNet, reserves: &str) -> Chain {
    let mut c = ledger_at(net, reserves, &members(), 1);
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
    // A wallet command run in this process kept chains in its directory, and the wallet's functions go on
    // reading them: the chain of another test's ledger of the same id, longer than this one (a tip of 32 or
    // 33 where this test's chain ends at 31). Such a test runs in a process of its own ([`alone`]).
    let kept = deposits_wallet::wallet_cli::DATA_DIR.get();
    assert!(kept.is_none() || std::env::var(ALONE).is_ok(), "a wallet command ran in this process: {kept:?}");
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

/// DEP-10 §Offers: a wallet takes no offer once its quorum's term is over, at the height it goes by
/// (`offer_term.json`): a cosignature by a member of an ended quorum commits nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_offer_is_taken_once_its_quorums_term_is_over() {
    use bitcoin::secp256k1::{Message, Secp256k1};
    use deposits_core::signature_utils as sigs;
    use deposits_wallet::wallet_cli::offer_vouched;
    let net = TestNet::new(100).await;
    let c = funded(&net);
    let view = LedgerView::of(&id(&c), &c.updates);
    let expiry = view.verified().unwrap().state.quorum_expiry.expect("a quorum with a term");
    let sign = |digest: [u8; 32], by: &Keypair| {
        Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(digest), by).serialize()
    };
    let (lid, address, deadline) = (id(&c), "bcrt1qfund", expiry + 500);
    let terms = sigs::offer_digest(&lid, &[5; 32], &deposit(US), address, deadline, 1000, 5000);
    let sig = sign(terms, &kp(OP));
    let operator = kp(OP).public_key();
    let digest = sigs::signed_offer_cosign_digest(&terms, &operator, &sig, &[6; 32]);
    let offer = serde_json::json!({
        "offer_id": hex::encode([5u8; 32]), "operator_id": operator.to_string(),
        "deposit_id": hex::encode(deposit(US)), "funding_address": address, "deadline_block": deadline,
        "min_sats": 1000, "max_sats": 5000, "operator_signature": hex::encode(sig),
        "cosigner_pubkey": kp(11).public_key().to_string(), "cosigner_ledger_hash": hex::encode([6u8; 32]),
        "cosign_signature": hex::encode(sign(digest, &kp(11))),
    });
    let judge = |tip: u32| offer_vouched(&view, Some(&offer), &deposit(US), 1000, 5000, tip);
    assert!(judge(expiry - 1).unwrap(), "within its term it is taken");
    let e = judge(expiry).unwrap_err().to_string();
    assert!(e.contains("term"), "at its expiry block it is not: {e}");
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
    let judge = |o: &serde_json::Value| offer_vouched(&view, Some(o), &deposit(US), 1000, 5000, 0);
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
    assert!(offer_vouched(&unverified, Some(&good), &deposit(US), 1000, 5000, 0).is_err());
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
        let e = offer_vouched(&view, Some(&offer), &deposit(US), 1000, 5000, 0).unwrap_err();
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
pub(super) fn acquired_chain() -> Vec<SignedLedgerUpdate> {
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
pub(super) fn forged_custody(net: &TestNet) -> Vec<(&'static str, Vec<SignedLedgerUpdate>)> {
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

/// The height a wallet signs at is the chain's and its operator's, never a stranger's. It was the
/// newest price event's, which anyone can publish: the expiry came from it, or was "for ever".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_stranger_sets_the_height_a_wallet_signs_at() {
    use deposits_wallet::wallet_cli::{clock, clock::Clock, quorum_still_sits};
    let net = TestNet::new(100).await;
    let c = funded(&net);
    publish_old(&net, &c.updates).await;
    let w = wallet(&net).await;
    let stranger = publisher(&net).await;
    stranger.publish_price(50_000.0, 4_000_000).await.unwrap();
    let ad = |height: u32| -> crate::nostr::LedgerAdvertisement {
        serde_json::from_value(serde_json::json!({
            "ledger_id": id(&c), "operator_pubkey": kp(OP).public_key().to_string(),
            "reserves_address": "", "annual_fee_bps": 0, "deposit_fee_bps": 0, "withdrawal_fee_bps": 0,
            "invoice_fee_bps": 0, "fee_period_blocks": 0, "min_deposit_msats": 0, "max_deposit_msats": 0,
            "reserves_amount_msats": 0, "network": "regtest",
            "current_block": height,
        }))
        .unwrap()
    };
    (stranger.publish_ledger_advertisement(&ad(4_000_000)).await).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    // The operator says nothing: the newest update's height.
    let at = clock(&w, &id(&c), &deposit(US)).await.unwrap();
    let end = LedgerView::of(&id(&c), &c.updates).verified().unwrap().state.quorum_expiry;
    let expiry = |tip: u32| (tip + 144).min(end.unwrap_or(u32::MAX));
    assert_eq!(at, Clock { tip: 31, op_expiry: expiry(31) });

    // The operator's own advertisement is past it.
    let operator = crate::nostr::NostrTransport::new(kp(OP).secret_key(), vec![net.relay.clone()])
        .await
        .unwrap();
    (operator.publish_ledger_advertisement(&ad(60)).await).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let at = clock(&w, &id(&c), &deposit(US)).await.unwrap();
    assert_eq!(at, Clock { tip: 60, op_expiry: expiry(60) });

    // From the block its quorum's term ends at, nothing to pay is asked for either.
    let end = end.unwrap();
    for (height, sits) in [(end - 1, true), (end, false)] {
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        (operator.publish_ledger_advertisement(&ad(height)).await).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let asked = quorum_still_sits(&w, &id(&c), &deposit(US), deposits_wallet::wallet_cli::view::Paying::Invoice).await;
        assert_eq!(asked.is_ok(), sits, "{height}: {asked:?}");
        assert!(sits || asked.unwrap_err().contains("seats a quorum again"));
    }
}

/// Why the height matters: what was signed under a false one is refused today and taken later, by
/// whoever kept the request; and at once where the quorum recorded no window.
#[test]
fn an_expiry_far_off_is_a_payment_held_over_the_wallet() {
    use deposits_core::types::expiry_window_refusal;
    let mut op = lock(1);
    if let LedgerOperation::TransferLock { expiry, .. } = &mut op {
        *expiry = 5000;
    }
    assert!(expiry_window_refusal(&op, Some(1008), 100).is_some());
    assert!(expiry_window_refusal(&op, Some(1008), 3992).is_none());
    assert!(expiry_window_refusal(&op, None, 100).is_none());
}

/// The secret is kept from a lock the verified chain does not show, and from one whose time nobody but
/// its operator vouches for ([`deposits_wallet::wallet_cli::clock::may_reveal`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lock_without_time_left_releases_no_preimage() {
    use deposits_wallet::wallet_cli::{may_reveal, may_reveal_by_hand};
    let m = members();
    for (timeout, in_time) in [(43, false), (44, true)] {
        let net = TestNet::new(100).await;
        let mut c = funded(&net);
        c.push(&kp(OP), lock_until(1, timeout), 32, &[&m[0], &m[1]]);
        publish_old(&net, &c.updates).await;
        let w = wallet(&net).await;
        let view = LedgerView::read(&w, &id(&c), None).await;
        let now = Some(std::time::SystemTime::now());
        match may_reveal(&w, &view, &[1; 32], now).await {
            Ok(()) => assert!(in_time),
            Err(why) => assert!(!in_time && why.contains("12 blocks are wanted"), "{why}"),
        }
        let why = may_reveal(&w, &view, &[1; 32], None).await.unwrap_err();
        assert!(why.contains("--esplora"), "{why}");
        let why = may_reveal(&w, &view, &[3; 32], now).await.unwrap_err();
        assert!(why.contains("no such lock"), "{why}");
        assert!(may_reveal_by_hand(&w, &id(&c), &[1; 32], false).await.is_err());
        may_reveal_by_hand(&w, &id(&c), &[1; 32], true).await.unwrap();
    }
}

/// A payment nobody answered for ends as one of paid or not paid, off the verified chain alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_became_of_a_payment() {
    use deposits_wallet::wallet_cli::sent::{Outcome, Sent};
    let net = TestNet::new(100).await;
    let base = funded(&net);
    let m = members();
    let sent = |secret| Sent {
        ledger: id(&base),
        deposit: hex::encode(deposit(PAYER)),
        nonce: 1,
        at: 0,
        expiry: 100,
        what: String::new(),
        held_until: Some(900),
        secret,
        pays: None,
        request: None,
        plan: None,
    };
    let says = |c: &Chain| {
        let view = LedgerView::of(&id(c), &c.updates);
        (sent(false).outcome(&view), sent(true).outcome(&view))
    };
    let mut c = base.clone();
    let push = |c: &mut Chain, op, height| c.push(&kp(OP), op, height, &[&m[0], &m[1]]);
    use Outcome::*;
    // Not there: it may still be taken, until it has expired. One we told nobody how to complete is
    // not paid either way.
    assert!(matches!(says(&c), (Open(_), NotPaid(_))), "{:?}", says(&c));
    // Another payment of the same deposit is not it.
    push(&mut c, lock(2), 32);
    assert!(matches!(says(&c), (Open(_), NotPaid(_))), "{:?}", says(&c));
    let mut gone = base.clone();
    push(&mut gone, open(42), 106);
    assert!(matches!(says(&gone), (Open(_), NotPaid(_))), "{:?}", says(&gone));
    push(&mut gone, open(43), 107);
    assert!(matches!(says(&gone), (NotPaid(_), NotPaid(_))), "{:?}", says(&gone));

    let mut c = base.clone();
    push(&mut c, lock(1), 32);
    assert!(matches!(says(&c), (Open(_), NotPaid(_))), "{:?}", says(&c));
    let complete = LedgerOperation::TransferComplete {
        transfer_id: [1; 32],
        script_witness: DescriptorWitness {
            stack: vec![PREIMAGE.to_vec()],
        },
        commitment: after(1_000_000 - AMOUNT, 0),
        dest_commitment: after(AMOUNT, 0),
    };
    // A stranger's word that it was completed is nobody's.
    let mut strangers = c.clone();
    strangers.push(&kp(66), complete.clone(), 33, &[]);
    assert!(matches!(says(&strangers), (Open(_), NotPaid(_))));
    push(&mut c, complete, 33);
    assert_eq!(says(&c), (Paid, Paid));
    // An invoice ends by the number its operator gave the end, not the lock's.
    for paid in [true, false] {
        let mut c = base.clone();
        let invoice = LedgerOperation::InvoiceLock {
            deposit_id: deposit(PAYER),
            amount: AMOUNT,
            payment_id: hash_bytes(),
            sequence_number: 0,
            nonce: 1,
            expiry: 100,
            fee: Some(0),
            witness: DescriptorWitness::new(),
            timeout_height: None,
            commitment: None,
        };
        let mut op = deposits_core::signing::sign_op(invoice, &kp(PAYER).secret_key()).unwrap();
        let signed = match &mut op {
            LedgerOperation::InvoiceLock { commitment, witness, .. } => {
                *commitment = after(1_000_000, AMOUNT);
                witness.clone()
            }
            _ => unreachable!(),
        };
        push(&mut c, op, 32);
        assert!(matches!(says(&c), (Open(_), _)), "{:?}", says(&c));
        let sequence_number = c.updates.len() as u64;
        let end = match paid {
            true => LedgerOperation::InvoiceFulfill {
                deposit_id: deposit(PAYER),
                amount: AMOUNT,
                payment_id: hash_bytes(),
                preimage: PREIMAGE,
                sequence_number,
                witness: signed,
                commitment: after(1_000_000 - AMOUNT, 0),
            },
            false => LedgerOperation::InvoiceFail {
                deposit_id: deposit(PAYER),
                payment_id: hash_bytes(),
                sequence_number,
                commitment: after(1_000_000, 0),
            },
        };
        push(&mut c, end, 33);
        let (said, _) = says(&c);
        assert!(if paid { said == Paid } else { matches!(said, NotPaid(_)) }, "{said:?}");
    }
    // Nothing is said of a chain that could not be read.
    let unread = LedgerView::of(&id(&base), &base.updates[1..]);
    assert!(matches!(sent(true).outcome(&unread), Open(_)));
}

/// Off a custody reading, what the wallet finds of its payment is said at once; what the relays do not
/// show is not taken for a payment that never was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_the_relays_do_not_show_is_not_called_unpaid() {
    deposits_wallet::wallet_cli::custody_only(Box::pin(a_payment_the_relays_do_not_show_is_not_called_unpaid_())).await;
}
async fn a_payment_the_relays_do_not_show_is_not_called_unpaid_() {
    use deposits_wallet::wallet_cli::sent::{Outcome, Sent};
    let m = members();
    let sent = |c: &Chain, nonce| Sent {
        ledger: id(c),
        deposit: hex::encode(deposit(PAYER)),
        nonce,
        at: 0,
        expiry: 100,
        what: String::new(),
        held_until: None,
        secret: false,
        pays: None,
        request: None,
        plan: None,
    };
    let net = TestNet::new(120).await;
    let mut c = funded(&net);
    let push = |c: &mut Chain, op, height| c.push(&kp(OP), op, height, &[&m[0], &m[1]]);
    push(&mut c, lock(1), 32);
    let hidden = c.updates.pop().unwrap();
    let mut whole = c.clone();
    whole.updates.push(hidden.clone());
    push(&mut whole, open(42), 120);
    publish_old(&net, &c.updates).await;
    publish_old(&net, &whole.updates[whole.updates.len() - 1..]).await;
    let w = wallet(&net).await;
    let look = |nonce| {
        let (w, sent) = (&w, sent(&c, nonce));
        async move {
            let view = sent.view(w).await;
            assert!(view.of_custody());
            assert_eq!(view.height(), 120, "{}", view.standing());
            sent.look(w, &view).await
        }
    };
    // Its ledger is past the expiry, and the lock is nowhere: but an update is missing before that.
    let said = look(1).await;
    assert!(matches!(said, Outcome::Open(_)), "{said:?}");
    publish_old(&net, &[hidden]).await;
    let said = look(1).await;
    assert!(matches!(&said, Outcome::Open(why) if why.contains("held")), "{said:?}");
    // One that is not there, where nothing is missing.
    let said = look(2).await;
    assert!(matches!(said, Outcome::NotPaid(_)), "{said:?}");
}


/// A custody reading holds a ledger's newest updates alone. A lock of our deposit with more than that
/// after it is read apart, and the wallet does not sign a second one behind its hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_custody_reading_sees_our_lock_under_newer_updates() {
    deposits_wallet::wallet_cli::custody_only(Box::pin(a_custody_reading_sees_our_lock_under_newer_updates_())).await;
}
async fn a_custody_reading_sees_our_lock_under_newer_updates_() {
    use deposits_wallet::wallet_cli::sent::view_of;
    let m = members();
    let net = TestNet::new(100).await;
    let mut c = funded(&net);
    c.push(&kp(OP), lock(1), 32, &[&m[0], &m[1]]);
    for n in 0..120u8 {
        c.push(&kp(OP), open(100 + n), 33, &[&m[0], &m[1]]);
    }
    // dated in order, as they were written: the newest are the last
    let p = publisher(&net).await;
    let start = nostr_sdk::Timestamp::now().as_u64() - 3600;
    for (i, u) in c.updates.iter().enumerate() {
        p.broadcast_ledger_update_at(u, Some(start + i as u64)).await.unwrap();
    }
    let tip = c.updates.last().unwrap().clone();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !(p.fetch_ledger_updates_at_seq(&id(&c), tip.sequence_number).await)
        .is_ok_and(|at| at.iter().any(|u| u.chain_hash() == tip.chain_hash()))
    {
        assert!(std::time::Instant::now() < end, "the relay never stored the tip");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let w = wallet(&net).await;
    let (lid, script) = (id(&c), format!("sha256({})", hash()));
    let bare = LedgerView::read_custody(&w, &lid).await;
    assert!(bare.reaches(&hex::encode(tip.chain_hash())), "{}", bare.standing());
    assert_eq!(bare.lock_behind(&deposit(PAYER), &script), None, "the newest it reads are past the lock");
    let view = view_of(&w, &lid, &[hex::encode(deposit(PAYER))], 0).await;
    assert!(view.of_custody());
    assert_eq!(view.lock_behind(&deposit(PAYER), &script), Some([1; 32]), "{}", view.standing());
    let held = deposits_wallet::wallet_cli::sent::held_for(&view, &[hex::encode(deposit(PAYER))], &hash());
    assert!(held.is_some_and(|why| why.contains("holds money of ours")));
}

/// A wallet's process is killed (SIGKILL) after it signed a payment: before the request went out, or
/// while it waits for the answer. Run again, it sends the request it had signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_killed_after_signing_signs_no_second_request() {
    use deposits_wallet::wallet_cli::{derive_secret_key_at_index, payments};
    use nostr_sdk::{Client, Filter, Keys, Kind, RelayPoolNotification as Heard};
    if let Ok(args) = std::env::var(ALONE) {
        let args: Vec<String> = serde_json::from_str(&args).unwrap();
        payments::transfer_lock(&args).await.unwrap();
        return;
    }
    let net = TestNet::new(100).await;
    let (seed, regtest) = ("09".repeat(32), bitcoin::Network::Regtest);
    let key = derive_secret_key_at_index(&[9; 32], regtest, 0).unwrap();
    let ours = format!("pk({})", key.public_key(&bitcoin::secp256k1::Secp256k1::new()));
    let from = deposits_core::types::compute_deposit_id(&ours);
    let mut c = funded_at(&net, "bcrt1qkilled");
    let mut op = open(1);
    let LedgerOperation::DepositOpen { deposit_id, descriptor, .. } = &mut op else { unreachable!() };
    (*deposit_id, *descriptor) = (from, ours.clone());
    let m = members();
    c.push(&kp(OP), op, 31, &[&m[0], &m[1]]);
    publish_old(&net, &c.updates).await;
    let lid = id(&c);

    // The operator answers questions, and takes no lock until `takes`. `asked`: the locks it was sent.
    let word = balance_word(&c, 0, 0);
    let takes = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let by = crate::nostr::NostrTransport::new(kp(OP).secret_key(), vec![net.relay.clone()]).await.unwrap();
    let client = Client::new(Keys::generate());
    client.add_relay(&net.relay).await.unwrap();
    client.connect().await;
    let mut heard = client.notifications();
    let requests = Filter::new().kind(Kind::Custom(crate::nostr::KIND_LEDGER_REQUEST));
    client.subscribe(vec![requests], None).await.unwrap();
    let (takes2, asked2, lid2) = (takes.clone(), asked.clone(), lid.clone());
    tokio::spawn(async move {
        let mut done = std::collections::HashSet::new();
        while let Ok(it) = heard.recv().await {
            let Heard::Event { event, .. } = it else { continue };
            if !done.insert(event.id) {
                continue;
            }
            let action = event.tags.iter().find_map(|t| match t.as_slice() {
                [k, v, ..] if k == "action" => Some(v.clone()),
                _ => None,
            });
            let action = action.unwrap_or_default();
            if action == "transfer_lock" {
                asked2.lock().unwrap().push(serde_json::from_str(&event.content).unwrap());
                if !takes2.load(std::sync::atomic::Ordering::Relaxed) {
                    continue;
                }
            }
            let said = Some(word.clone());
            let _ = by.send_ledger_response(&event.id.to_hex(), &lid2, &action, true, said, None, None).await;
        }
        drop(client);
    });

    let (mut before_sending, mut after_sending) = (0, 0);
    for round in 0..12u8 {
        let dir = tempfile::tempdir().unwrap();
        let record = serde_json::json!([{ "alias": "a", "ledger_id": lid, "descriptor": ours, "key_index": 0 }]);
        std::fs::write(dir.path().join("deposits.json"), record.to_string()).unwrap();
        let hash = hex::encode([round + 1; 32]);
        let to = hex::encode(deposit(US));
        let args = ["a", "5", "--to", &to, "--hash", &hash, "--timeout", "140", "--seed", &seed, "--network", "regtest",
            "--data-dir", dir.path().to_str().unwrap(), "--relay", &net.relay];
        let args = serde_json::to_string(&args).unwrap();
        let run = || alone("wallet_verify_tests::a_wallet_killed_after_signing_signs_no_second_request", &args);
        let file = dir.path().join("sent.jsonl");
        let kept = || std::fs::read_to_string(&file).unwrap_or_default().matches("}\n").count();
        let sent = || asked.lock().unwrap().iter().filter(|p| p.to_string().contains(&hash)).cloned().collect::<Vec<_>>();

        takes.store(false, std::sync::atomic::Ordering::Relaxed);
        let mut child = run().stderr(std::process::Stdio::null()).spawn().unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while kept() == 0 {
            assert!(std::time::Instant::now() < until && child.try_wait().unwrap().is_none(), "nothing was signed");
            std::thread::sleep(std::time::Duration::from_micros(50));
        }
        std::thread::sleep(std::time::Duration::from_micros(u64::from(round / 2).pow(4) * 400));
        child.kill().unwrap(); // SIGKILL
        assert!(!child.wait().unwrap().success());
        pause(1100).await; // in the same second it would be the same event, which a node hears once
        match sent().len() {
            0 => before_sending += 1,
            _ => after_sending += 1,
        }

        takes.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(run().status().unwrap().success(), "round {round}");
        pause(100).await;
        let all = sent();
        assert!(!all.is_empty() && all.iter().all(|p| p == &all[0]), "round {round}: another request: {all:#?}");
        assert_eq!(kept(), 1, "round {round}: signed once");
    }
    eprintln!("killed before sending {before_sending}, after {after_sending}");
    assert!(before_sending > 0 && after_sending > 0, "{before_sending} {after_sending}");
}

/// `send` makes up its secret, and a run that gets no answer, to its lock or to the secret it then gives,
/// leaves the user to run it again (the paused page tells owners to). It made a new secret, transfer and
/// nonce each time: two runs were two payments. Now the second run is the first payment, sent again, with
/// a list or without; and `--again N` is the Nth payment after it, the same each time it is run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_send_run_again_after_a_lost_answer_is_one_payment() {
    use deposits_wallet::wallet_cli::{derive_secret_key_at_index, payments};
    use nostr_sdk::{Client, EventBuilder, Filter, Keys, Kind, RelayPoolNotification as Heard, Tag};
    use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
    if let Ok(args) = std::env::var(ALONE) {
        let args: Vec<String> = serde_json::from_str(&args).unwrap();
        match args[0] == "transfer" {
            true => payments::transfer_lock(&args[1..]).await.unwrap(),
            false => payments::send(&args).await.unwrap(),
        }
        return;
    }
    let net = TestNet::new(100).await;
    let (seed, regtest) = ("0a".repeat(32), bitcoin::Network::Regtest);
    let key = derive_secret_key_at_index(&[10; 32], regtest, 0).unwrap();
    let ours = format!("pk({})", key.public_key(&bitcoin::secp256k1::Secp256k1::new()));
    let from = deposits_core::types::compute_deposit_id(&ours);
    let mut c = funded_at(&net, "bcrt1qagain");
    let mut op = open(1);
    let LedgerOperation::DepositOpen { deposit_id, descriptor, .. } = &mut op else { unreachable!() };
    (*deposit_id, *descriptor) = (from, ours.clone());
    let m = members();
    c.push(&kp(OP), op, 31, &[&m[0], &m[1]]);
    let credit = LedgerOperation::InvoiceCredit {
        payment_hash: [4; 32],
        deposit_id: from,
        amount: 1_000_000,
        invoice_id: "inv-send".into(),
        sequence_number: 2,
        wallet_authorization: None,
        commitment: after(1_000_000, 0),
    };
    c.push(&kp(OP), credit, 31, &[&m[0], &m[1]]);
    publish_old(&net, &c.updates).await;
    let lid = id(&c);

    // The operator answers questions; locks once `answers` > 0, the secret once it is > 1. It puts nothing
    // on the ledger: a lost answer, as the wallet sees it. What it was sent, by action.
    let word = std::sync::Arc::new(std::sync::Mutex::new(balance_word(&c, 0, 0)));
    let answers = std::sync::Arc::new(AtomicU8::new(0));
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(String, serde_json::Value)>::new()));
    let by = crate::nostr::NostrTransport::new(kp(OP).secret_key(), vec![net.relay.clone()]).await.unwrap();
    let client = Client::new(Keys::generate());
    client.add_relay(&net.relay).await.unwrap();
    client.connect().await;
    let mut heard = client.notifications();
    let requests = Filter::new().kind(Kind::Custom(crate::nostr::KIND_LEDGER_REQUEST));
    client.subscribe(vec![requests], None).await.unwrap();
    let (answers2, asked2, lid2, word2) = (answers.clone(), asked.clone(), lid.clone(), word.clone());
    tokio::spawn(async move {
        let mut done = std::collections::HashSet::new();
        while let Ok(it) = heard.recv().await {
            let Heard::Event { event, .. } = it else { continue };
            if !done.insert(event.id) {
                continue;
            }
            let action = event.tags.iter().find_map(|t| match t.as_slice() {
                [k, v, ..] if k == "action" => Some(v.clone()),
                _ => None,
            });
            let action = action.unwrap_or_default();
            let at = answers2.load(Relaxed);
            if action == "transfer_lock" || action == "transfer_complete" {
                asked2.lock().unwrap().push((action.clone(), serde_json::from_str(&event.content).unwrap()));
                if (action == "transfer_lock" && at < 1) || (action == "transfer_complete" && at < 2) {
                    continue;
                }
            }
            let said = Some(word2.lock().unwrap().clone());
            let _ = by.send_ledger_response(&event.id.to_hex(), &lid2, &action, true, said, None, None).await;
        }
        drop(client);
    });

    let dir = tempfile::tempdir().unwrap();
    let record = serde_json::json!([{ "alias": "a", "ledger_id": lid, "descriptor": ours, "key_index": 0 }]);
    std::fs::write(dir.path().join("deposits.json"), record.to_string()).unwrap();
    let to = hex::encode(deposit(US));
    let run_of = |sats: &str, more: &[&str]| {
        let args = [&["a", sats, "--to", &to, "--seed", &seed, "--network", "regtest", "--data-dir",
            dir.path().to_str().unwrap(), "--relay", &net.relay][..], more].concat();
        let args = serde_json::to_string(&args).unwrap();
        let name = "wallet_verify_tests::the_same_send_run_again_after_a_lost_answer_is_one_payment";
        alone(name, &args).stderr(std::process::Stdio::null()).status().unwrap().success()
    };
    let run = |more: &[&str]| run_of("5", more);
    let of = |action: &str| -> Vec<serde_json::Value> {
        (asked.lock().unwrap().iter()).filter(|(a, _)| a == action).map(|(_, p)| p.clone()).collect()
    };
    let one = |all: Vec<serde_json::Value>| all.iter().all(|p| p == &all[0]);

    // Nor does it lock for longer than the user allows: 288 blocks unless told (`--max-lock-blocks`).
    assert!(!run(&["--timeout-blocks", "289"]));
    let common = ["--seed", &seed, "--network", "regtest", "--data-dir", dir.path().to_str().unwrap(), "--relay", &net.relay];
    let some_hash = "cd".repeat(32);
    let transfer = [&["transfer", "a", "5", "--to", &to, "--hash", &some_hash, "--timeout", "400"][..], &common].concat();
    let name = "wallet_verify_tests::the_same_send_run_again_after_a_lost_answer_is_one_payment";
    let transfer = serde_json::to_string(&transfer).unwrap();
    assert!(!alone(name, &transfer).stderr(std::process::Stdio::null()).status().unwrap().success());
    pause(300).await;
    assert!(of("transfer_lock").is_empty(), "a lock past what is allowed was sent");

    assert!(!run(&[]), "nobody answered its lock");
    answers.store(1, Relaxed);
    assert!(!run(&[]), "nobody answered its secret");
    pause(1100).await; // the same request in the same second is one event
    // A wallet restored has no list: the secret and the nonce come from the payment all the same.
    std::fs::remove_file(dir.path().join("sent.jsonl")).unwrap();
    answers.store(2, Relaxed);
    assert!(run(&[]), "and then both");
    pause(300).await;
    let (locks, secrets) = (of("transfer_lock"), of("transfer_complete"));
    assert!(locks.len() >= 3 && secrets.len() >= 2, "{locks:#?} {secrets:#?}");
    let same = |p: &serde_json::Value| {
        let mut p = p.clone();
        p.as_object_mut().unwrap().retain(|k, _| !["transfer_nonce", "transfer_id", "signature", "timeout_height", "op_expiry"].contains(&k.as_str()));
        p
    };
    // Without the list, the request is signed anew for the same payment: one hash, one nonce.
    assert!(one(locks.iter().map(same).collect()), "another payment: {locks:#?}");
    assert!(one(locks[..2].to_vec()), "with the list it is the very request: {locks:#?}");
    let ids: std::collections::BTreeSet<_> = secrets.iter().map(|p| p["preimage"].to_string()).collect();
    assert_eq!(ids.len(), 1, "one secret: {secrets:#?}");

    // Another of the same is another payment, when the user says so, numbered by the user: the same number
    // again is that payment, and one more is another.
    let script = |p: &serde_json::Value| p["completion_script"].clone();
    for (n, more) in [(1, &["--again"][..]), (1, &["--again", "1"][..]), (2, &["--again", "2"][..])] {
        answers.store(if n == 1 && more.len() == 1 { 0 } else { 2 }, Relaxed);
        let done = run(more);
        assert_eq!(done, answers.load(Relaxed) == 2, "{more:?}");
        pause(1100).await;
        let locks = of("transfer_lock");
        let seen: std::collections::BTreeSet<String> = locks.iter().map(|p| script(p).to_string()).collect();
        assert_eq!(seen.len(), 1 + n, "{more:?}: {seen:#?}");
    }

    // The ledger took the lock, and the list went before the secret did: the wallet makes the secret again
    // and goes on with the payment, signing nothing more (review, 2026-12-22: it stopped, and the money
    // sat until the lock's timeout).
    answers.store(1, Relaxed);
    pause(1100).await;
    assert!(!run_of("6", &[]), "its secret is not answered");
    let lock = of("transfer_lock").into_iter().rfind(|p| p["amount"] == 6000).unwrap();
    let field = |k: &str| -> [u8; 32] { hex::decode(lock[k].as_str().unwrap()).unwrap().try_into().unwrap() };
    let (amount, fee) = (lock["amount"].as_u64().unwrap(), lock["fee"].as_u64().unwrap());
    let taken = LedgerOperation::TransferLock {
        transfer_nonce: field("transfer_nonce"),
        source_deposit_id: from,
        destination_deposit_id: deposit(US),
        amount,
        fee,
        completion_script: lock["completion_script"].as_str().unwrap().into(),
        timeout_height: lock["timeout_height"].as_u64().unwrap() as u32,
        transfer_id: field("transfer_id"),
        nonce: lock["op_nonce"].as_u64().unwrap(),
        expiry: lock["op_expiry"].as_u64().unwrap() as u32,
        witness: DescriptorWitness { stack: vec![hex::decode(lock["signature"].as_str().unwrap()).unwrap()] },
        commitment: after(1_000_000, amount + fee),
    };
    c.push(&kp(OP), taken, 32, &[&m[0], &m[1]]);
    publish_old(&net, &c.updates[c.updates.len() - 1..]).await;
    let timeout = lock["timeout_height"].as_u64().unwrap();
    let at = |height: u64| {
        let mut w = balance_word(&c, 1_000_000, amount + fee);
        if height > 0 {
            w["block_height"] = height.into();
        }
        w
    };
    std::fs::remove_file(dir.path().join("sent.jsonl")).unwrap();
    answers.store(2, Relaxed);
    // How near its timeout is goes by the chain, not by the ledger's newest update (review, 2026-12-22): with
    // no height said, or one within 6 blocks of it, the secret is not given.
    // The operator's advertisement, really signed, made `age` seconds ago, saying `block`. A relay that served an old
    // one told an old block, and the wallet went on with 2 blocks left (review, 2026-12-22): an advertisement counts
    // only within 20 minutes, never over the operator's answer, and with 12 blocks to spare, not 6 (ruled,
    // coordinator, 2026-12-22). A relay keeps an operator's newest advertisement only: they go oldest first.
    let ad = |age: u64, block: u64| {
        let content = serde_json::json!({
            "ledger_id": lid, "operator_pubkey": kp(OP).public_key().to_string(),
            "reserves_address": "", "annual_fee_bps": 0, "deposit_fee_bps": 0, "withdrawal_fee_bps": 0,
            "invoice_fee_bps": 0, "fee_period_blocks": 0, "min_deposit_msats": 0, "max_deposit_msats": 0,
            "reserves_amount_msats": 0, "network": "regtest", "current_block": block,
        });
        EventBuilder::new(Kind::Custom(crate::nostr::KIND_LEDGER_ADVERTISE), content.to_string())
            .tag(Tag::identifier(lid.clone()))
            .tag(Tag::parse(["n", "regtest"]).unwrap())
            .tag(Tag::parse(["o", &kp(OP).public_key().to_string()]).unwrap())
            .custom_created_at((nostr_sdk::Timestamp::now().as_u64() - age).into())
            .sign_with_keys(&Keys::new(kp(OP).secret_key().into()))
            .unwrap()
    };
    let relay = Client::new(Keys::generate());
    relay.add_relay(&net.relay).await.unwrap();
    relay.connect().await;
    let said_of = |sats: &str| {
        let args = ["a", sats, "--to", &to, "--seed", &seed, "--network", "regtest", "--data-dir",
            dir.path().to_str().unwrap(), "--relay", &net.relay];
        let args = serde_json::to_string(&args).unwrap();
        let name = "wallet_verify_tests::the_same_send_run_again_after_a_lost_answer_is_one_payment";
        let out = alone(name, &args).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped()).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).to_string())
    };
    // (the advertisement's age and block, if one is published; the operator's answer's block, 0 for none;
    // whether it goes on; what the refusal names)
    let cases: [(Option<(u64, u64)>, u64, bool, &str, &str); 8] = [
        (None, 0, false, "cannot be told", "no height"),
        (Some((7200, timeout - 100)), 0, false, "cannot be told", "an advertisement two hours old"),
        (Some((1230, timeout - 100)), 0, false, "cannot be told", "an advertisement 20 minutes and a half old"),
        (Some((1170, timeout - 13)), 0, true, "", "an advertisement 19 and a half minutes old, 13 blocks left by it"),
        (Some((1, timeout - 12)), 0, false, "advertisement", "a fresh advertisement, 12 blocks left by it"),
        (None, timeout - 2, false, "answer", "two blocks left by the operator's answer, a fresh advertisement older"),
        (None, timeout - 6, false, "answer", "six blocks left by the operator's answer"),
        (None, timeout - 7, true, "", "seven blocks left by the operator's answer"),
    ];
    let locks_before = of("transfer_lock").len();
    for (advertised, answer, goes_on, names, why) in cases {
        if let Some((age, block)) = advertised {
            relay.send_event(ad(age, block)).await.unwrap();
        }
        *word.lock().unwrap() = at(answer);
        pause(1100).await;
        let secrets_before = of("transfer_complete").len();
        let (went, said) = said_of("6");
        assert_eq!(went, goes_on, "{why}: {said}");
        assert!(said.contains(names), "{why}: {said}");
        pause(300).await;
        assert_eq!(of("transfer_complete").len(), secrets_before + usize::from(goes_on), "{why}: secrets given");
    }
    assert_eq!(of("transfer_lock").len(), locks_before, "nothing more is locked");
    let last = of("transfer_complete").pop().unwrap();
    assert_eq!(last["transfer_id"], lock["transfer_id"], "the ledger's lock is the one revealed for");
}

/// An exit is paid each time a ledger takes one, so one that got no answer is asked for again as it was
/// (the reviewer's list named its clock nonce, payments.rs, which `fresh_nonce` replaces before it signs).
/// Without the list, one the ledger has not taken yet is signed anew with the same nonce: the ledger takes one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_exit_run_again_after_a_lost_answer_is_one_exit() {
    use deposits_wallet::wallet_cli::{derive_secret_key_at_index, payments};
    use nostr_sdk::{Client, Filter, Keys, Kind, RelayPoolNotification as Heard};
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    if let Ok(args) = std::env::var(ALONE) {
        let args: Vec<String> = serde_json::from_str(&args).unwrap();
        payments::exit(&args).await.unwrap();
        return;
    }
    let net = TestNet::new(100).await;
    let (seed, regtest) = ("0b".repeat(32), bitcoin::Network::Regtest);
    let key = derive_secret_key_at_index(&[11; 32], regtest, 0).unwrap();
    let ours = format!("pk({})", key.public_key(&bitcoin::secp256k1::Secp256k1::new()));
    let from = deposits_core::types::compute_deposit_id(&ours);
    let mut c = funded_at(&net, "bcrt1qexit");
    let mut op = open(1);
    let LedgerOperation::DepositOpen { deposit_id, descriptor, .. } = &mut op else { unreachable!() };
    (*deposit_id, *descriptor) = (from, ours.clone());
    let m = members();
    c.push(&kp(OP), op, 31, &[&m[0], &m[1]]);
    publish_old(&net, &c.updates).await;
    let lid = id(&c);
    let word = balance_word(&c, 0, 0);
    let answers = std::sync::Arc::new(AtomicBool::new(false));
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let by = crate::nostr::NostrTransport::new(kp(OP).secret_key(), vec![net.relay.clone()]).await.unwrap();
    let client = Client::new(Keys::generate());
    client.add_relay(&net.relay).await.unwrap();
    client.connect().await;
    let mut heard = client.notifications();
    let requests = Filter::new().kind(Kind::Custom(crate::nostr::KIND_LEDGER_REQUEST));
    client.subscribe(vec![requests], None).await.unwrap();
    let (answers2, asked2, lid2) = (answers.clone(), asked.clone(), lid.clone());
    tokio::spawn(async move {
        let mut done = std::collections::HashSet::new();
        while let Ok(it) = heard.recv().await {
            let Heard::Event { event, .. } = it else { continue };
            if !done.insert(event.id) {
                continue;
            }
            let action = event.tags.iter().find_map(|t| match t.as_slice() {
                [k, v, ..] if k == "action" => Some(v.clone()),
                _ => None,
            });
            let action = action.unwrap_or_default();
            if action == "exit_request" {
                asked2.lock().unwrap().push(serde_json::from_str(&event.content).unwrap());
                if !answers2.load(Relaxed) {
                    continue;
                }
            }
            let said = Some(word.clone());
            let _ = by.send_ledger_response(&event.id.to_hex(), &lid2, &action, true, said, None, None).await;
        }
        drop(client);
    });
    let dir = tempfile::tempdir().unwrap();
    let record = serde_json::json!([{ "alias": "a", "ledger_id": lid, "descriptor": ours, "key_index": 0 }]);
    std::fs::write(dir.path().join("deposits.json"), record.to_string()).unwrap();
    let run = || {
        let args = ["a", "5", "--to", "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080", "--seed", &seed, "--network", "regtest",
            "--data-dir", dir.path().to_str().unwrap(), "--relay", &net.relay];
        let args = serde_json::to_string(&args).unwrap();
        let name = "wallet_verify_tests::the_same_exit_run_again_after_a_lost_answer_is_one_exit";
        alone(name, &args).stderr(std::process::Stdio::null()).status().unwrap().success()
    };
    let nonces = || -> Vec<u64> {
        (asked.lock().unwrap().iter()).map(|p| {
            let b = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, p["operation"].as_str().unwrap()).unwrap();
            match deposits_core::TlvDecode::tlv_decode(&b).unwrap() {
                LedgerOperation::ExitRequest { nonce, .. } => nonce,
                other => panic!("{other:?}"),
            }
        })
        .collect()
    };
    assert!(!run(), "nobody answered");
    answers.store(true, Relaxed);
    pause(1100).await;
    assert!(run());
    pause(300).await;
    let all = asked.lock().unwrap().clone();
    assert!(all.len() >= 2 && all.iter().all(|p| p == &all[0]), "with the list, the very request: {all:#?}");
    std::fs::remove_file(dir.path().join("sent.jsonl")).unwrap();
    pause(1100).await;
    assert!(run());
    pause(300).await;
    let n = nonces();
    assert!(n.len() >= 3 && n.iter().all(|x| *x == n[0]), "without it, one nonce: {n:?}");
}

/// A wallet back from its phrase: the deposits its keys opened go in where a ledger's verified chain
/// opened them, from where either wallet counted its keys; one that only a relay names is not taken, and
/// no key the relays show is handed out again. The phrase comes from a file, never the command line, and
/// what is written is its owner's alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_restored_from_its_phrase_takes_what_the_ledgers_opened() {
    use deposits_wallet::wallet_cli::{derive_secret_key_at_index, keys, keys::{first_of, MOST_SKIPPED, UNSEEN}, restore};
    use std::os::unix::fs::PermissionsExt;
    if let Ok(args) = std::env::var(ALONE) {
        let args: Vec<String> = serde_json::from_str(&args).unwrap();
        if args[0] == "next" {
            // the key the restored directory's next deposit gets
            let config = deposits_wallet::wallet_cli::parse_config(&args[1..]).unwrap();
            let t = deposits_nostr::NostrTransportBuilder::new(config.nostr_key().unwrap()).relay(&config.relays[0]).build().await.unwrap();
            let known = deposits_wallet::wallet_cli::load_deposit_key_index(&config.data_dir).unwrap();
            println!("NEXT {}", keys::for_a_new_deposit(&t, &config, known).await.unwrap());
            return;
        }
        restore::restore(&args).await.unwrap();
        return;
    }
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let (seed, regtest) = (restore::seed_of_phrase(PHRASE).unwrap(), bitcoin::Network::Regtest);
    let ours = |n: u32| {
        let key = derive_secret_key_at_index(&seed, regtest, n).unwrap();
        let d = format!("pk({})", key.public_key(&bitcoin::secp256k1::Secp256k1::new()));
        (deposits_core::types::compute_deposit_id(&d), d)
    };
    let opened = |n: u32| {
        let mut op = open(1);
        let LedgerOperation::DepositOpen { deposit_id, descriptor, .. } = &mut op else { unreachable!() };
        (*deposit_id, *descriptor) = ours(n);
        op
    };
    let net = TestNet::new(100).await;
    let m = members();
    let all: Vec<&Keypair> = m.iter().collect();
    // One ledger opened the web wallet's key 0, this wallet's first, and the key a fresh directory was given
    // with no relay answering, the farthest the allocator jumps (review, 2026-12-22: restore stopped short of
    // it); another has, past its chain, an update its quorum never signed that "opens" the next one.
    let far = first_of(regtest) + MOST_SKIPPED;
    let mut real = funded_at(&net, "bcrt1qrestore");
    real.push(&kp(OP), opened(0), 31, &all);
    real.push(&kp(OP), opened(first_of(regtest)), 31, &all);
    real.push(&kp(OP), opened(far), 31, &all);
    // and one whose owner rotated it to a key of another seed: not ours to sign for any more
    let rotated = first_of(regtest) + 3;
    real.push(&kp(OP), opened(rotated), 31, &all);
    let rotate = LedgerOperation::DepositKeyRotate {
        deposit_id: ours(rotated).0,
        new_descriptor: descriptor(9),
        nonce: 1,
        expiry: 200,
        witness: DescriptorWitness::new(),
    };
    let rotate = deposits_core::signing::sign_op(rotate, &derive_secret_key_at_index(&seed, regtest, rotated).unwrap()).unwrap();
    real.push(&kp(OP), rotate, 31, &all);
    // and one rotated to another key of this seed: still ours, under that key (review, 2026-12-22: it was told
    // "this seed alone does not sign for" it). That key opened nothing of its own for a relay to show, and is the
    // one a restored directory's next deposit would get.
    let (moved, to) = (first_of(regtest) + 5, far + 2 + UNSEEN);
    real.push(&kp(OP), opened(moved), 31, &all);
    let rotate = LedgerOperation::DepositKeyRotate {
        deposit_id: ours(moved).0,
        new_descriptor: ours(to).1,
        nonce: 1,
        expiry: 200,
        witness: DescriptorWitness::new(),
    };
    let rotate = deposits_core::signing::sign_op(rotate, &derive_secret_key_at_index(&seed, regtest, moved).unwrap()).unwrap();
    real.push(&kp(OP), rotate, 31, &all);
    publish_old(&net, &real.updates).await;
    let mut other = funded_at(&net, "bcrt1qrestore2");
    publish_old(&net, &other.updates).await;
    other.push(&kp(OP), opened(far + 1), 31, &[]);
    publish_old(&net, &other.updates[other.updates.len() - 1..]).await;

    let dir = tempfile::tempdir().unwrap();
    let phrase = dir.path().join("phrase.txt");
    std::fs::write(&phrase, format!("{PHRASE}\n")).unwrap();
    let new = dir.path().join("restored");
    let run = |more: &[&str]| {
        let args = [&[phrase.to_str().unwrap(), "--data-dir", new.to_str().unwrap(), "--network", "regtest", "--relay", &net.relay][..], more].concat();
        let args = serde_json::to_string(&args).unwrap();
        let name = "wallet_verify_tests::a_wallet_restored_from_its_phrase_takes_what_the_ledgers_opened";
        alone(name, &args).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).output().unwrap()
    };
    let out = run(&[]);
    assert!(out.status.success());
    let said = String::from_utf8_lossy(&out.stdout).to_string();
    let read = |f: &str| std::fs::read_to_string(new.join(f)).unwrap();
    let kept: Vec<serde_json::Value> = serde_json::from_str(&read("deposits.json")).unwrap();
    let mut got: Vec<(String, u64)> = kept.iter().map(|d| (d["ledger_id"].as_str().unwrap().to_string(), d["key_index"].as_u64().unwrap())).collect();
    got.sort_by_key(|(_, n)| *n);
    assert_eq!(got, [(id(&real), 0), (id(&real), u64::from(first_of(regtest))), (id(&real), u64::from(far)), (id(&real), u64::from(to))], "{said}");
    let it = kept.iter().find(|d| d["key_index"] == to).unwrap();
    assert_eq!((it["deposit_id"].as_str().unwrap(), it["descriptor"].as_str().unwrap()), (hex::encode(ours(moved).0).as_str(), ours(to).1.as_str()));
    assert!(kept.iter().all(|d| d["status"] == "open"), "what it holds is the ledger's to say");
    assert!(said.contains("Looked for: deposits of one key"), "{said}");
    let told = format!("opened with key {rotated}, and its descriptor is {} now, which no key of this seed looked for signs for alone", descriptor(9));
    assert!(said.contains(&told), "{said}");
    assert!(said.contains(&format!("Relays asked: {}", net.relay)) && said.contains("relay not asked is missed"), "{said}");
    assert!(said.contains("Not taken") && said.contains("verified chain does not"), "{said}");
    assert_eq!(read("seed.hex"), hex::encode(seed));
    // No key number is kept: the next deposit's key is past the last the relays show by UNSEEN, the keys a
    // relay not asked may know (review, 2026-12-22: it was the next one, and could be on another ledger).
    assert!(!new.join("deposit_key_index.txt").exists());
    let next = serde_json::to_string(&["next", "--data-dir", new.to_str().unwrap(), "--network", "regtest", "--relay", &net.relay]).unwrap();
    let name = "wallet_verify_tests::a_wallet_restored_from_its_phrase_takes_what_the_ledgers_opened";
    let out = alone(name, &next).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).output().unwrap();
    let out = String::from_utf8_lossy(&out.stdout).to_string();
    let n: u32 = out.lines().find_map(|l| l.strip_prefix("NEXT ")).unwrap().parse().unwrap();
    assert!(n > far + 1 + UNSEEN - 1, "{out}");
    assert_ne!(n, to, "the key the rotated deposit signs with: {out}");
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&new), 0o700);
    for f in ["seed.hex", "deposits.json"] {
        assert_eq!(mode(&new.join(f)), 0o600, "{f}");
    }
    // Not over a wallet, and not with the seed on the command line.
    assert!(!run(&[]).status.success());
    let elsewhere = dir.path().join("again");
    let args = serde_json::to_string(&[phrase.to_str().unwrap(), "--data-dir", elsewhere.to_str().unwrap(), "--seed", &"11".repeat(32),
        "--network", "regtest", "--relay", &net.relay]).unwrap();
    let name = "wallet_verify_tests::a_wallet_restored_from_its_phrase_takes_what_the_ledgers_opened";
    assert!(!alone(name, &args).stderr(std::process::Stdio::null()).status().unwrap().success());
    assert!(!elsewhere.join("seed.hex").exists());
}

/// The process is killed (SIGKILL) while it writes its list, over and over: each payment it went on to
/// send is there. And a last row that a crash of the machine cut short, at whatever byte, costs no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_killed_while_it_writes_its_list_loses_nothing_it_sent() {
    use deposits_wallet::wallet_cli::sent::{Sent, KEPT_IN};
    const NAME: &str = "wallet_verify_tests::a_wallet_killed_while_it_writes_its_list_loses_nothing_it_sent";
    let keep = |n: u64| {
        let mut op = lock(1);
        let LedgerOperation::TransferLock { nonce, .. } = &mut op else { unreachable!() };
        *nonce = n;
        let params = serde_json::json!({ "operation": "ab".repeat(400) });
        Sent::keep_request("x", &op, "x".into(), "y", "transfer_lock", params, None).unwrap();
    };
    let nonces = || Sent::all().iter().map(|s| s.nonce).collect::<Vec<_>>();
    if let Ok(word) = std::env::var(ALONE) {
        let (what, dir) = word.split_once(' ').unwrap();
        let dir = std::path::PathBuf::from(dir);
        KEPT_IN.set(dir.clone()).unwrap();
        match what {
            // What was kept is told to the parent, as a request would be sent.
            "write" => {
                use std::io::Write;
                let mut told = std::fs::File::create(dir.join("told")).unwrap();
                for n in nonces().len() as u64.. {
                    keep(n);
                    told.write_all(&n.to_be_bytes()).unwrap();
                }
            }
            "read" => {
                let told = std::fs::read(dir.join("told")).unwrap();
                let told = told.chunks_exact(8).map(|b| u64::from_be_bytes(b.try_into().unwrap()));
                let had = nonces();
                assert!(told.into_iter().all(|n| had.contains(&n)));
            }
            _ => {
                (0..3).for_each(keep);
                let file = dir.join("sent.jsonl");
                let whole = std::fs::read(&file).unwrap();
                let text = String::from_utf8(whole.clone()).unwrap();
                let last = text.trim_end().rfind('\n').unwrap();
                for cut in last..whole.len() {
                    std::fs::write(&file, &whole[..cut]).unwrap();
                    assert_eq!(nonces()[..2], [0, 1], "cut at {cut}");
                    keep(7);
                    let now = nonces();
                    assert!(now.starts_with(&[0, 1]) && now.ends_with(&[7]), "cut at {cut}: {now:?}");
                }
            }
        }
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let word = |what: &str| format!("{what} {}", dir.path().to_str().unwrap());
    for round in 0..15u64 {
        let _ = std::fs::remove_file(dir.path().join("told"));
        let mut child = alone(NAME, &word("write")).spawn().unwrap();
        while std::fs::metadata(dir.path().join("told")).map_or(0, |m| m.len()) < 8 {
            assert!(child.try_wait().unwrap().is_none());
            std::thread::sleep(std::time::Duration::from_micros(50));
        }
        std::thread::sleep(std::time::Duration::from_micros(round * 731));
        child.kill().unwrap(); // SIGKILL
        child.wait().unwrap();
        assert!(alone(NAME, &word("read")).status().unwrap().success(), "round {round}");
    }
    let dir = tempfile::tempdir().unwrap();
    assert!(alone(NAME, &format!("cut {}", dir.path().to_str().unwrap())).status().unwrap().success());
}

/// The seed of one directory is opened in a second: no key the first one used is handed out again. The
/// relay is asked, since the second directory cannot know.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_directory_of_a_seed_uses_no_key_again() {
    use deposits_wallet::wallet_cli::{derive_secret_key_at_index, keys, parse_config};
    // A process of its own: the first directory a wallet is given is its process's.
    if std::env::var(ALONE).is_err() {
        assert!(alone("wallet_verify_tests::another_directory_of_a_seed_uses_no_key_again", "").status().unwrap().success());
        return;
    }
    let net = TestNet::new(100).await;
    let mut c = funded(&net);
    let m = members();
    let dir = tempfile::tempdir().unwrap();
    let args: Vec<String> = ["--seed", &"07".repeat(32), "--network", "regtest", "--data-dir", dir.path().to_str().unwrap()]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let config = parse_config(&args).unwrap();
    let first = keys::first_of(config.network);
    let secp = bitcoin::secp256k1::Secp256k1::new();
    for n in [0, 1, 4] {
        let key = derive_secret_key_at_index(&config.seed, config.network, first + n).unwrap();
        let mut op = open(1);
        let LedgerOperation::DepositOpen { deposit_id, descriptor, .. } = &mut op else { panic!() };
        *descriptor = format!("pk({})", key.public_key(&secp));
        *deposit_id = deposits_core::types::compute_deposit_id(descriptor);
        c.push(&kp(OP), op, 31, &[&m[0], &m[1]]);
    }
    publish_old(&net, &c.updates).await;
    let w = wallet(&net).await;
    let next = async |known| keys::for_a_new_deposit(&w, &config, known).await.unwrap();
    // It went on where it was; another directory used 4 meanwhile.
    assert_eq!(next(Some(first + 2)).await, first + 5);
    // Nothing kept, as after restoring: past all that was seen, and some for what was not.
    assert_eq!(next(None).await, first + 5 + keys::UNSEEN);
    // The number of a directory from before networks had keys of their own.
    assert_eq!(next(Some(3)).await, first + 5);
    assert_eq!(next(Some(first + 70)).await, first + 70);
}

/// One invoice was paid twice: the bridge said nothing, the user tried again, and the wallet signed a
/// second lock behind the same hash, which the same preimage opens. Now the second try sends the first
/// request again, until the ledger has returned the money.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_payment_hash_is_signed_for_once() {
    use deposits_wallet::wallet_cli::{sent, WalletConfig};
    let net = TestNet::new(100).await;
    let dir = tempfile::tempdir().unwrap();
    let _ = sent::KEPT_IN.set(dir.path().to_path_buf());
    let w = wallet(&net).await;
    let config = WalletConfig {
        seed: [0; 32],
        network: bitcoin::Network::Regtest,
        data_dir: dir.path().to_path_buf(),
        relays: vec![net.relay.clone()],
        nostr_nsec: None,
        subkey_account: None,
        subkey_attestation: None,
    };
    let m = members();
    let mut c = funded_at(&net, "bcrt1qonce");
    publish_old(&net, &c.updates).await;
    let (lid, hash) = (id(&c), hash());
    let says = std::sync::Arc::new(std::sync::Mutex::new(Some(balance_word(&c, 1_000_000, 0))));
    answers_balance(&net, &lid, says.clone()).await;
    let earlier = || sent::earlier(&w, &config, &lid, &hash, "transfer_lock", None);
    let params = serde_json::json!({ "transfer_id": hex::encode([1u8; 32]), "amount": AMOUNT,
        "destination_deposit_id": hex::encode(deposit(US)) });

    let turn = sent::Turn::take().await.unwrap();
    assert!(earlier().await.unwrap().is_none());
    // Another command that pays waits until this one has kept what it signed.
    let other = tokio::spawn(async { sent::Turn::take().await.map(drop).is_ok() });
    pause(600).await;
    assert!(!other.is_finished(), "two commands at once both looked before either signed");
    sent::Sent::keep_request(&lid, &lock_until(1, 40), "x".into(), &hash, "transfer_lock", params.clone(), None).unwrap();
    drop(turn);
    assert!(other.await.unwrap());

    // Nobody answered: not on the ledger, and it may be yet.
    let before = earlier().await.unwrap().expect("signed before");
    // From the same deposit another can take its place, with its nonce and its expiry.
    let instead = before.replaces(&lid, &deposit(PAYER)).unwrap();
    assert_eq!((instead.nonce, instead.expiry, instead.transfer_id), (1, 100, Some([1; 32])));
    assert!(before.replaces(&lid, &deposit(US)).is_none() && before.replaces("other", &deposit(PAYER)).is_none());
    let pay = sent::earlier(&w, &config, &lid, &hash, "pay_invoice", Some(&deposit(PAYER))).await.unwrap();
    assert!(pay.unwrap().asked("pay_invoice", "fee_msats").is_none());
    let again = before.sent;
    assert_eq!((again.nonce, &again.request), (1, &Some(("transfer_lock".into(), params))));
    assert_eq!(again.locks(&deposit(US), AMOUNT), Ok([1; 32]));
    assert!(again.locks(&deposit(US), AMOUNT + 1).is_err() && again.locks(&deposit(PAYER), AMOUNT).is_err());
    // Nor by another way of paying the same invoice.
    let why = sent::earlier(&w, &config, &lid, &hash, "pay_invoice", None).await.err().unwrap().to_string();
    assert!(why.contains("not settled"), "{why}");

    // Held by the ledger: still the same one.
    let push = |c: &mut Chain, op, at| {
        c.push(&kp(OP), op, at, &[&m[0], &m[1]]);
        c.updates.last().unwrap().clone()
    };
    publish_old(&net, &[push(&mut c, lock_until(1, 40), 32)]).await;
    let held = earlier().await.unwrap().unwrap();
    assert!(held.sent.nonce == 1 && held.replaces(&lid, &deposit(PAYER)).is_none(), "nothing takes the place of one the ledger holds");
    // A wallet that was restored has no list. The ledger has.
    *says.lock().unwrap() = Some(balance_word(&c, 1_000_000, AMOUNT));
    let file = dir.path().join("sent.jsonl");
    let kept = std::fs::read(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    let record = serde_json::json!([{ "ledger_id": lid, "descriptor": descriptor(PAYER) }]);
    std::fs::write(dir.path().join("deposits.json"), record.to_string()).unwrap();
    let why = earlier().await.err().unwrap().to_string();
    assert!(why.contains("holds money of ours") && why.contains("block 40"), "{why}");
    // Returned: it may be signed anew, with a list or without.
    let back = LedgerOperation::TransferFail {
        transfer_id: [1; 32],
        block_hash: [0; 32],
        reason: 1,
        commitment: after(1_000_000, 0),
    };
    let mut returned = c.clone();
    let view = |c: &Chain| LedgerView::of(&lid, &c.updates);
    let ours = [hex::encode(deposit(PAYER))];
    push(&mut returned, back, 41);
    assert_eq!(sent::held_for(&view(&returned), &ours, &hash), None);
    assert!(matches!(again.settled(&view(&returned)), Some(sent::Outcome::NotPaid(_))));
    assert_eq!(again.settled(&view(&c)), None);
    // Paid: never again, with a list or without.
    let complete = LedgerOperation::TransferComplete {
        transfer_id: [1; 32],
        script_witness: DescriptorWitness { stack: vec![PREIMAGE.to_vec()] },
        commitment: after(1_000_000 - AMOUNT, 0),
        dest_commitment: after(AMOUNT, 0),
    };
    publish_old(&net, &[push(&mut c, complete, 33)]).await;
    *says.lock().unwrap() = Some(balance_word(&c, 1_000_000 - AMOUNT, 0));
    for list in [false, true] {
        if list {
            std::fs::write(&file, &kept).unwrap();
        }
        let why = earlier().await.err().unwrap().to_string();
        assert!(why.contains("paid already"), "{why}");
    }
}

/// The operator of `lid`, who answers each balance question with what `says` holds; `None`: not at all.
async fn answers_balance(net: &TestNet, lid: &str, says: std::sync::Arc<std::sync::Mutex<Option<serde_json::Value>>>) {
    use nostr_sdk::{Client, Filter, Keys, Kind, RelayPoolNotification as Heard};
    let by = crate::nostr::NostrTransport::new(kp(OP).secret_key(), vec![net.relay.clone()]).await.unwrap();
    let client = Client::new(Keys::generate());
    client.add_relay(&net.relay).await.unwrap();
    client.connect().await;
    let asked = Filter::new().kind(Kind::Custom(crate::nostr::KIND_LEDGER_REQUEST));
    let mut heard = client.notifications();
    client.subscribe(vec![asked], None).await.unwrap();
    let lid = lid.to_string();
    tokio::spawn(async move {
        let mut done = std::collections::HashSet::new();
        while let Ok(it) = heard.recv().await {
            let Heard::Event { event, .. } = it else { continue };
            let Some(word) = says.lock().unwrap().clone() else { continue };
            if done.insert(event.id) {
                let id = event.id.to_hex();
                let _ = by.send_ledger_response(&id, &lid, "balance_query", true, Some(word), None, None).await;
            }
        }
        drop(client);
    });
}

/// What an operator whose chain is `c` says of the payer's deposit.
fn balance_word(c: &Chain, balance: u64, locked: u64) -> serde_json::Value {
    let last = c.updates.last().unwrap();
    serde_json::json!({ "balance_msats": balance, "locked_msats": locked,
        "sequence": last.sequence_number, "chain_hash": hex::encode(last.chain_hash()) })
}

/// A wallet restored from its seed has no list of what it signed, and its relay can serve a chain that
/// ends before its lock (run against a node on 2026-12-17: two locks behind one hash). The operator says
/// how far its chain goes, and whatever anybody says, the second request has the nonce of the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_without_its_list_is_not_fooled_by_a_chain_cut_short() {
    deposits_wallet::wallet_cli::custody_only(Box::pin(a_wallet_without_its_list_is_not_fooled_by_a_chain_cut_short_())).await;
}
async fn a_wallet_without_its_list_is_not_fooled_by_a_chain_cut_short_() {
    use deposits_wallet::wallet_cli::sent::{current_view, fresh_nonce, nonce_for, Paying};
    let net = TestNet::new(100).await;
    let w = wallet(&net).await;
    let before = funded_at(&net, "bcrt1qcut");
    publish_old(&net, &before.updates).await;
    let lid = id(&before);
    let says = std::sync::Arc::new(std::sync::Mutex::new(Some(balance_word(&before, 1_000_000, 0))));
    answers_balance(&net, &lid, says.clone()).await;

    let key = kp(PAYER).secret_key();
    let from = [hex::encode(deposit(PAYER))];
    let the_hash = hash();
    let regtest = bitcoin::Network::Regtest;
    let payer = deposit(PAYER);
    let nonce = || fresh_nonce(&w, regtest, &lid, &payer, &key, Paying::Hash(&the_hash), false);
    let nth = |n| nonce_for(&key, regtest, &before.id, &format!("hash {the_hash}"), n);
    assert_eq!(nonce().await, Ok(nth(0)));
    assert_eq!(nonce().await, Ok(nth(0)), "signed again without a list: the same nonce");

    // The lock is on the ledger, and the relay does not show it.
    let m = members();
    let mut c = before.clone();
    let mut lock = lock_until(1, 40);
    let LedgerOperation::TransferLock { nonce: n, .. } = &mut lock else { unreachable!() };
    *n = nth(0);
    let mut lock = deposits_core::signing::sign_op(lock, &key).unwrap();
    let LedgerOperation::TransferLock { commitment, .. } = &mut lock else { unreachable!() };
    *commitment = after(1_000_000, AMOUNT);
    c.push(&kp(OP), lock, 32, &[&m[0], &m[1]]);
    let word = balance_word(&c, 1_000_000, AMOUNT);
    *says.lock().unwrap() = Some(word.clone());
    let why = nonce().await.unwrap_err();
    assert!(why.contains("its operator has another end"), "{why}");
    // An operator that names no update yet: by what the deposit holds.
    let mut old = word.clone();
    let fields = old.as_object_mut().unwrap();
    fields.remove("sequence");
    fields.remove("chain_hash");
    *says.lock().unwrap() = Some(old.clone());
    assert!(current_view(&w, &lid, &from).await.err().unwrap().contains("nothing sent"));
    // One that says nothing.
    *says.lock().unwrap() = None;
    assert!(nonce().await.unwrap_err().contains("does not say how far"));

    // The relay shows it all. While the lock stands `earlier` refuses; once it is returned the next
    // nonce is free.
    let back = LedgerOperation::TransferFail {
        transfer_id: [1; 32],
        block_hash: [0; 32],
        reason: 1,
        commitment: after(1_000_000, 0),
    };
    publish_old(&net, &[c.updates.last().unwrap().clone()]).await;
    *says.lock().unwrap() = Some(old);
    // A custody reading has no balances to set against it: refused. (The whole chain takes it: the
    // wallet's tests on wallet-key-per-ledger.)
    let why = current_view(&w, &lid, &from).await.err().unwrap();
    assert!(why.contains("names no update"), "{why}");
    c.push(&kp(OP), back, 41, &[&m[0], &m[1]]);
    *says.lock().unwrap() = Some(balance_word(&c, 1_000_000, 0));
    publish_old(&net, &[c.updates.last().unwrap().clone()]).await;
    assert_eq!(nonce().await, Ok(nth(1)));
}

/// Anyone can publish an advertisement under a ledger's tag. One that says the ledger can do what it
/// cannot had a wallet choose a lock its operator does not open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_operators_own_advertisement_counts() {
    use deposits_wallet::wallet_cli::{ledger_named, operator_ad};
    let net = TestNet::new(100).await;
    let c = funded(&net);
    let lid = id(&c);
    let ad = |by: &Keypair, fee: u32, lock: &str| -> crate::nostr::LedgerAdvertisement {
        serde_json::from_value(serde_json::json!({
            "ledger_id": lid, "operator_pubkey": by.public_key().to_string(), "network": "regtest",
            "reserves_address": "", "annual_fee_bps": fee, "deposit_fee_bps": 0, "withdrawal_fee_bps": 0,
            "invoice_fee_bps": 0, "fee_period_blocks": 0, "min_deposit_msats": 0, "max_deposit_msats": 0,
            "reserves_amount_msats": 0, "capabilities": { "obligations": [lock] },
        }))
        .unwrap()
    };
    let w = wallet(&net).await;
    let (stranger, operator) = (kp(66), kp(OP));
    transport(&net, &stranger).await.publish_ledger_advertisement(&ad(&stranger, 9, "pointlock")).await.unwrap();
    // Unverified: nobody is known to be its operator.
    assert!(operator_ad(&w, &lid).await.unwrap().is_none());
    publish_old(&net, &c.updates).await;
    let w = wallet(&net).await;
    assert!(operator_ad(&w, &lid).await.unwrap().is_none());
    transport(&net, &operator).await.publish_ledger_advertisement(&ad(&operator, 1, "hashlock")).await.unwrap();
    pause(1100).await;
    transport(&net, &stranger).await.publish_ledger_advertisement(&ad(&stranger, 8, "pointlock")).await.unwrap();
    let w = wallet(&net).await;
    let theirs = operator_ad(&w, &lid).await.unwrap().unwrap();
    assert_eq!((theirs.annual_fee_bps, theirs.capabilities.supports_obligation("pointlock")), (1, false));
    // Nor is a beginning of an id settled by whoever advertises one that begins the same.
    assert_eq!(ledger_named(&w, "regtest", &lid[..8]).await.unwrap(), lid);
    let mut twin = ad(&stranger, 0, "");
    twin.ledger_id = format!("{}{}", &lid[..8], "0".repeat(56));
    transport(&net, &stranger).await.publish_ledger_advertisement(&twin).await.unwrap();
    let why = ledger_named(&w, "regtest", &lid[..8]).await.unwrap_err().to_string();
    assert!(why.contains("More than one ledger's id starts with"), "{why}");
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
