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
    assert!(view.ops().is_empty() && view.operator().is_none());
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
    publisher(&net)
        .await
        .broadcast_ledger_update_at(&strangers.updates[next], Some(ahead))
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    view.refresh(&w).await;
    publisher(&net)
        .await
        .broadcast_ledger_update(&c.updates[next])
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    view.refresh(&w).await;
    assert_eq!(view.verified().unwrap().state.sequence, next as u64);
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
    assert_eq!(cases.len(), 10);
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
    let ua: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/update_acceptance.json")).unwrap();
    let acquired: Vec<SignedLedgerUpdate> = ua["chains"]["acquired"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap()
        })
        .collect();
    let acquired_id = acquired[0].ledger_id_hex();
    case(
        "a ledger a member disputed and acquired",
        &acquired_id,
        rev(&acquired),
    );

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

/// An invoice goes to a payer only when its BOLT11 asks for our amount under a payment hash that the
/// ledger's operator signed for our deposit, and a seated member cosigned that (DEP-10).
#[test]
fn an_invoice_needs_its_signatures() {
    use bitcoin::secp256k1::{Message, PublicKey, Secp256k1};
    use deposits_core::signature_utils as sigs;
    use deposits_wallet::wallet_cli::invoice_vouched;
    let ledger = "ab".repeat(32);
    let (op, member) = (kp(OP), kp(11));
    let bolt11 = |hash: [u8; 32], msat: Option<u64>| {
        use bitcoin::hashes::{sha256, Hash};
        let b = lightning_invoice::InvoiceBuilder::new(lightning_invoice::Currency::Regtest)
            .description("ours".into())
            .payment_hash(sha256::Hash::from_byte_array(hash))
            .payment_secret(lightning_invoice::PaymentSecret([1; 32]))
            .duration_since_epoch(std::time::Duration::from_secs(1_800_000_000))
            .min_final_cltv_expiry_delta(18);
        let sign = |m: &Message| Secp256k1::new().sign_ecdsa_recoverable(m, &kp(77).secret_key());
        match msat {
            Some(msat) => b.amount_milli_satoshis(msat).build_signed(sign),
            None => b.build_signed(sign),
        }
        .unwrap()
        .to_string()
    };
    let sign = |digest: [u8; 32], by: &Keypair| {
        let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(digest), by);
        sig.serialize()
    };
    // `op` signs for `hash`, `by` cosigns; the BOLT11 is the good one
    let invoice = |op: &Keypair, by: &Keypair, hash: [u8; 32]| {
        let terms = sigs::invoice_digest(&ledger, &hash, &deposit(US), 5000);
        let sig = sign(terms, op);
        let digest = sigs::invoice_cosign_digest(&terms, &kp(OP).public_key(), &sig, &[6; 32]);
        serde_json::json!({
            "invoice": bolt11([5; 32], Some(5000)),
            "payment_hash": hex::encode(hash),
            "operator_signature": hex::encode(sig),
            "cosigner_pubkey": by.public_key().to_string(),
            "cosigner_ledger_hash": hex::encode([6u8; 32]),
            "cosign_signature": hex::encode(sign(digest, by)),
        })
    };
    let members: Vec<PublicKey> = vec![member.public_key(), kp(12).public_key()];
    let asked = |i: &serde_json::Value, members: &[PublicKey], who: u8, msat: u64| {
        invoice_vouched(&ledger, &kp(OP).public_key(), members, i, &deposit(who), msat)
            .map_err(|e| e.to_string())
    };
    let good = invoice(&op, &member, [5; 32]);
    assert_eq!(asked(&good, &members, US, 5000), Ok(true));
    assert_eq!(asked(&good, &[], US, 5000), Ok(false), "no quorum, and it says so");
    let with = |k: &str, v: serde_json::Value| {
        let mut i = good.clone();
        i[k] = v;
        i
    };
    let refused = |i: serde_json::Value, why: &str| {
        let e = asked(&i, &members, US, 5000).expect_err(why);
        assert!(e.contains(why), "{why}: {e}");
    };
    refused(with("operator_signature", serde_json::Value::Null), "operator's signature");
    refused(invoice(&member, &member, [5; 32]), "operator's signature");
    refused(invoice(&op, &member, [7; 32]), "another hash");
    refused(with("invoice", bolt11([7; 32], Some(5000)).into()), "another hash");
    refused(with("invoice", bolt11([5; 32], Some(5001)).into()), "another amount");
    refused(with("invoice", bolt11([5; 32], None).into()), "another amount");
    refused(with("invoice", "lnbcrt1".into()), "not a BOLT11");
    refused(invoice(&op, &kp(66), [5; 32]), "not in the ledger's quorum");
    refused(with("cosigner_pubkey", "".into()), "no cosignature");
    refused(with("cosign_signature", "11".repeat(64).into()), "cosignature does not verify");
    let e = asked(&good, &members, US + 1, 5000).unwrap_err();
    assert!(e.contains("operator's signature"), "another deposit: {e}");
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
    publisher(&net)
        .await
        .broadcast_ledger_update(&c.updates[next])
        .await
        .unwrap();
    view.refresh(&t).await;
    assert!(view.unanswered.is_some(), "no answer passed for an empty one");
    assert!(view.verified().is_some(), "what it had read stands");

    open.send(true).unwrap();
    let began = std::time::Instant::now();
    while view.verified().unwrap().state.sequence < next as u64 {
        assert!(began.elapsed().as_secs() < 60, "never read again");
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        view.refresh(&t).await;
    }
    assert_eq!(view.unanswered, None);
}

/// A relay that does not finish: a proxy before `relay` that keeps back the end ("EOSE") of as many
/// answers about ledger updates and fraud proofs as it is told to.
async fn unfinishing(relay: &str) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use futures_util::{SinkExt, StreamExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let to = relay.to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let keep_back = std::sync::Arc::new(AtomicUsize::new(0));
    let left = keep_back.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (to, left) = (to.clone(), left.clone());
            tokio::spawn(async move {
                let a = tokio_tungstenite::accept_async(tcp).await.unwrap();
                let (b, _) = tokio_tungstenite::connect_async(to).await.unwrap();
                let ((mut a_out, mut a_in), (mut b_out, mut b_in)) = (a.split(), b.split());
                let mut histories = std::collections::HashSet::new();
                loop {
                    tokio::select! {
                        m = a_in.next() => {
                            let Some(Ok(m)) = m else { return };
                            if let Ok(serde_json::Value::Array(v)) = serde_json::from_str(m.to_text().unwrap_or("")) {
                                let kinds = v.get(2).map(|f| f["kinds"].to_string()).unwrap_or_default();
                                if v[0] == "REQ" && (kinds == "[9100]" || kinds == "[9101]") {
                                    histories.insert(v[1].to_string());
                                }
                            }
                            if b_out.send(m).await.is_err() { return }
                        }
                        m = b_in.next() => {
                            let Some(Ok(m)) = m else { return };
                            if let Ok(serde_json::Value::Array(v)) = serde_json::from_str(m.to_text().unwrap_or("")) {
                                let less = |n: usize| n.checked_sub(1);
                                if v[0] == "EOSE" && histories.contains(&v[1].to_string())
                                    && left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, less).is_ok() {
                                    continue;
                                }
                            }
                            if a_out.send(m).await.is_err() { return }
                        }
                    }
                }
            });
        }
    });
    (url, keep_back)
}

/// A ledger that verifies from what came, when the relays did not finish, may have gone on since. No
/// value is moved on it and no secret given away; a question is asked all the same, and so is what
/// would be lost by waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unfinished_read_moves_no_value_and_holds_back_no_claim() {
    use deposits_wallet::forward::{LockOutcome, Views};
    use std::sync::atomic::Ordering::SeqCst;
    let net = TestNet::new(100).await;
    let mut c = funded(&net);
    let m = members();
    c.push(&kp(OP), lock(1), 32, &[&m[0], &m[1]]);
    publish_old(&net, &c.updates).await;
    let (url, keep_back) = unfinishing(&net.relay).await;
    let w = crate::nostr::NostrTransport::new(kp(88).secret_key(), vec![url]).await.unwrap();
    w.set_read_timeout(std::time::Duration::from_millis(400));
    let lid = id(&c);
    let dir = tempfile::tempdir().unwrap();
    let whole = LedgerView::read(&w, &lid, None).await;
    assert_eq!(whole.unanswered, None);
    let views = Views::read(&w, &[lid.clone()], dir.path()).await;
    let refresh = || views.refresh(&w, &lid);
    let (payer, script) = (deposit(PAYER), format!("sha256({})", hash()));
    assert_eq!(views.own_lock(&lid, &payer, &script).await, Ok(Some([1; 32])));
    assert_eq!(views.outcome(&lid, &[9; 32]).await, LockOutcome::Absent);

    keep_back.store(usize::MAX, SeqCst);
    let mut old = LedgerView::read(&w, &lid, None).await;
    assert_eq!(old.verified().unwrap().state.sequence, c.updates.len() as u64 - 1);
    let refused = old.require("lock").unwrap_err().to_string();
    assert!(refused.contains("may have gone on since"), "{refused}");
    assert!(old.require_verified("show a history of it").is_ok());
    assert_eq!(old.pending_lock(|_| true), None, "nothing is revealed against it");
    assert!(watch_for_lock(&w, &lid, &hash(), deposit(US), AMOUNT, 0, 1).await.is_err());
    refresh().await;
    assert!(views.own_lock(&lid, &payer, &script).await.is_err(), "it would be made again");
    assert_eq!(views.outcome(&lid, &[9; 32]).await, LockOutcome::Unread);
    assert_eq!(views.outcome(&lid, &[1; 32]).await, LockOutcome::Pending);
    let mut pages = w.fraud_proof_pages(&lid);
    assert!(pages.next().await.is_err(), "not the end of the proofs there are");

    let ask = |action: &'static str| {
        let (w, lid) = (&w, &lid);
        async move { w.request(lid, action, serde_json::json!({})).await.map_err(|e| e.to_string()) }
    };
    for action in ["transfer_lock", "withdraw", "pay_invoice", "make_offer", "make_invoice", "deposit_open"] {
        let refused = ask(action).await.expect_err(action);
        assert!(refused.contains(&format!("refusing to send {action}")), "{refused}");
    }
    for action in ["balance_query", "offer_status", "quote_invoice", "transfer_complete", "complete_offer", "exit_cancel", "delivery_embed"] {
        ask(action).await.expect(action);
    }

    // cut once, the longer read is whole: nothing is refused
    keep_back.store(1, SeqCst);
    ask("transfer_lock").await.unwrap();
    assert_eq!(keep_back.load(SeqCst), 0);
    old.refresh(&w).await;
    assert!(old.require("lock").is_ok());
    assert_eq!(old.pending_lock(|_| true), Some([1; 32]));
    refresh().await;
    assert_eq!(views.outcome(&lid, &[9; 32]).await, LockOutcome::Absent);
    assert!(pages.next().await.unwrap().is_none());
}
