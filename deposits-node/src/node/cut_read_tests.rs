//! What a node concludes from a read a relay did not finish, in the half of decision (1) that
//! lands with receive-bound. A read by author, or carried, is whole or no answer; a read anyone can
//! heap (decision 69 open) stays best effort and never becomes a new wait; and the dispute's update
//! walks, tag-wide and paged by time, end as merge9's did, logged (read by author in
//! `author-scoped-reads`).

use super::acquisition_tests::kp;
use super::test_net::{spawn_relay_that, spawn_small_relay, Chain, TestNet, TestNode};
use deposits_core::messages::LedgerOperation;
use deposits_core::SignedLedgerUpdate;
use nostr_sdk::{Event, EventBuilder, Keys, Kind, Tag};

fn json(f: &nostr_sdk::Filter) -> serde_json::Value {
    serde_json::to_value(f).unwrap_or_default()
}

/// Whether a request asks for events of `kind`.
fn asks_for(filters: &[nostr_sdk::Filter], kind: u16) -> bool {
    filters.iter().any(|f| {
        json(f)
            .get("kinds")
            .and_then(|k| k.as_array().cloned())
            .is_some_and(|k| k.iter().any(|n| n.as_u64() == Some(kind as u64)))
    })
}

/// A node whose only relay holds `held` and never finishes an answer to a request `stalls` says
/// so of.
async fn node_beside(
    held: Vec<Event>,
    stalls: impl Fn(&[nostr_sdk::Filter]) -> bool + Send + Sync + 'static,
) -> TestNode {
    let (url, _) = spawn_relay_that(held, move |_, f| !stalls(f)).await;
    let mut net = TestNet::new(100).await;
    net.relay = url;
    net.node(10).await
}

const FRAUD_PROOF: u16 = 9101;
const UPDATE: u16 = 9100;
const REVEAL: u16 = 9106;

fn some_ledger() -> String {
    "cd".repeat(32)
}

/// Uncredited payment proofs are published by whoever paid, under a tag anyone can heap: best
/// effort until decision 69. A relay that never finishes is asked again, then the arm and the
/// residue go on with what came, as on merge9: no new wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_is_owed_stays_best_effort_and_waits_for_nobody() {
    let m = node_beside(Vec::new(), |f| asks_for(f, FRAUD_PROOF)).await;
    let from = std::time::Instant::now();
    let got = m.node.fetch_uncredited_payment_proofs(&some_ledger(), &[]).await;
    assert!(got.is_empty());
    assert!(from.elapsed() < std::time::Duration::from_secs(60), "it waited {:?}", from.elapsed());
}

/// The fault that shapes a confiscation, under a ruleset whose entries need no grounds. The
/// relay's 9101s are anyone's (best effort, decision 69); the dispute is read by its members'
/// keys (`fetch_dispute_whole`). A node whose dispute read did not finish has no fault: the
/// builder waits and the voter refuses, where merge9 fell through to the punitive shape. One whose
/// 9101 read did not finish goes on to the evidence the dispute carries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_fault_from_a_dispute_read_that_did_not_finish() {
    let unread = node_beside(Vec::new(), |f| asks_for(f, UPDATE)).await;
    let why = (unread.node.fault_evidence(&some_ledger()).await)
        .expect_err("a fault, or none, from a dispute read that did not finish");
    assert!(why.contains("cannot tell"), "{why}");
    let heaped = node_beside(Vec::new(), |f| asks_for(f, FRAUD_PROOF)).await;
    assert!(heaped.node.fault_evidence(&some_ledger()).await.is_ok());
}

fn armed_by(armer: u8, commitment: [u8; 20]) -> (Chain, SignedLedgerUpdate) {
    let mut c = Chain::open(&kp(1), "bcrt1qcutread", 0, 0);
    let arm = LedgerOperation::DisputeArmed {
        armed_block: 200,
        commitment_hash: commitment,
        target_reserves: "bcrt1qown".into(),
        replacement_collateral: None,
        rearm_round: None,
    };
    c.push(&kp(armer), arm, 200, &[]);
    let u = c.updates.last().unwrap().clone();
    (c, u)
}

/// A reveal published under the armer's own key, as cl publishes it.
fn reveal_by(armer: u8, ledger: &str, preimage: &[u8]) -> Event {
    let keys = Keys::new(
        nostr_sdk::SecretKey::from_slice(&kp(armer).secret_key().secret_bytes()).unwrap(),
    );
    let content = serde_json::json!({
        "member_pubkey": hex::encode(kp(armer).public_key().serialize()),
        "ledger_id": ledger,
        "preimage_hex": hex::encode(preimage),
        "signature": "00".repeat(64),
    });
    EventBuilder::new(Kind::Custom(REVEAL), content.to_string())
        .tag(Tag::parse(["l", ledger]).unwrap())
        .tag(Tag::parse(["d", &ledger[..16]]).unwrap())
        .sign_with_keys(&keys)
        .unwrap()
}

/// Who revealed. Each armer is asked for by its own key first, and when every armer's reveal is
/// in hand the tag-wide read does not matter. Only when one is missing does it: then a tag-wide
/// read that did not finish is no answer, not "not revealed" (a non-revealer, or anyone for it,
/// can hold that off with one second of junk: decision 69).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reveals_by_author_first_and_no_answer_from_an_unheard_source() {
    use bitcoin::hashes::{hash160, Hash};
    let preimage = [7u8; 32];
    let commitment = hash160::Hash::hash(&preimage).to_byte_array();
    let (c, arm) = armed_by(11, commitment);
    let l = hex::encode(c.id);
    // the tag-wide reads never finish; a read by author does
    let tag_wide = |f: &[nostr_sdk::Filter]| {
        (asks_for(f, REVEAL) || asks_for(f, 9001) || asks_for(f, 20101))
            && f.iter().all(|f| json(f).get("authors").is_none())
    };
    let m = node_beside(vec![reveal_by(11, &l, &preimage)], tag_wide).await;
    let got = m.node.revealed_lottery_preimages(&l, &[arm.clone()]).await;
    assert_eq!(got.unwrap(), vec![preimage.to_vec()], "the armer's own reveal, read by its key");
    // nobody's reveal in hand, and a tag-wide read unheard
    let m = node_beside(Vec::new(), tag_wide).await;
    let why = (m.node.revealed_lottery_preimages(&l, &[arm]).await)
        .expect_err("who revealed, from a source that did not finish");
    assert!(why.contains("unheard"), "{why}");
}

/// Rows 9-12 and 16 as they stand: the dispute's update walks are tag-wide and paged by time. A
/// stranger's 600 events in one second, on a relay that gives 500 at most: the walk steps past
/// that second and goes on, the caller proceeds on what it has, as merge9 did; it neither waits for
/// good nor, under a flood that cuts a page, takes the cut walk for whole without saying so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_one_second_flood_leaves_the_update_walks_as_merge9_left_them() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::TlvEncode;
    let (c, arm) = armed_by(11, [3; 20]);
    let l = hex::encode(c.id);
    let ours = |u: &SignedLedgerUpdate, at: u64| {
        EventBuilder::new(Kind::Custom(UPDATE), STANDARD.encode(u.tlv_encode()))
            .tag(Tag::parse(["d", &l[..16]]).unwrap())
            .tag(Tag::parse(["n", &u.sequence_number.to_string()]).unwrap())
            .custom_created_at(at.into())
            .sign_with_keys(&Keys::generate())
            .unwrap()
    };
    let stranger = Keys::generate();
    let mut held: Vec<Event> = (0..600)
        .map(|i| {
            EventBuilder::new(Kind::Custom(UPDATE), format!("junk {i}"))
                .tag(Tag::parse(["d", &l[..16]]).unwrap())
                .custom_created_at(5_000.into())
                .sign_with_keys(&stranger)
                .unwrap()
        })
        .collect();
    held.push(ours(&c.updates[0], 6_000));
    held.push(ours(&arm, 4_000));
    let url = spawn_small_relay(held, u64::MAX, 500).await;
    let mut net = TestNet::new(100).await;
    net.relay = url;
    let m = net.node(10).await;
    let from = std::time::Instant::now();
    let read = m.node.fetch_ledger_updates_window(&l, &[], None).await;
    assert!(from.elapsed() < std::time::Duration::from_secs(120), "it waited {:?}", from.elapsed());
    assert!(read.updates.contains(&c.updates[0]), "what is newer than the flooded second");
    assert!(read.updates.contains(&arm), "what is older: the walk stepped past the second");
    // and the lottery's reads go on with it, as before
    assert!(m.node.fetch_lottery_updates(&l).await.is_ok());
}

/// A whole read asks with a limit and is read past a relay's cap: a relay that gives 150 at once
/// is read on below its page, and what it holds past the limit asked is "more may exist", never
/// all. The pool's fetch took a relay's silent cap for all there was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_a_relay_capped_is_not_whole() {
    let l = some_ledger();
    let stranger = Keys::generate();
    let events = |n: u64| -> Vec<Event> {
        (0..n)
            .map(|i| {
                EventBuilder::new(Kind::Custom(FRAUD_PROOF), format!("{i}"))
                    .tag(Tag::parse(["d", &l[..16]]).unwrap())
                    .custom_created_at((5_000 + i).into())
                    .sign_with_keys(&stranger)
                    .unwrap()
            })
            .collect()
    };
    let filter = nostr_sdk::Filter::new()
        .kind(Kind::Custom(FRAUD_PROOF))
        .custom_tag(crate::nostr::TAG_LEDGER_ID, [&l[..16]])
        .limit(500);
    // (held, limit asked): whole when the limit is above what it holds
    for (held, whole) in [(300, true), (50, true), (600, false)] {
        let url = spawn_small_relay(events(held), u64::MAX, 150).await;
        let mut net = TestNet::new(100).await;
        net.relay = url;
        let m = net.node(10).await;
        let got = crate::nostr::fetch_whole(
            m.node.nostr.fetch_client(),
            filter.clone(),
            std::time::Duration::from_secs(10),
        )
        .await;
        match (got, whole) {
            (Ok(e), true) => assert_eq!(e.len(), held as usize),
            (Err(e), false) => assert!(e.to_string().contains("more may exist"), "{e}"),
            (got, _) => panic!("{held} held, capped at 150: {:?}", got.map(|e| e.len())),
        }
    }
    assert!(crate::nostr::fetch_whole(
        TestNet::new(100).await.node(11).await.node.nostr.fetch_client(),
        filter.clone().remove_limit(),
        std::time::Duration::from_secs(1),
    )
    .await
    .is_err(), "a whole read asks with a limit");
}

/// The subkey list (Kind 10301): a read that did not finish said "no list". The node then refused
/// every subkey (none in `inbox_keys`); the wallet's attest and revoke rewrote the list from
/// nothing, dropping the account's other active subkeys and its revocations.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_subkey_list_from_a_read_that_did_not_finish() {
    let m = node_beside(Vec::new(), |f| asks_for(f, 10301)).await;
    let account = hex::encode(kp(5).x_only_public_key().0.serialize());
    let got = m.node.nostr.fetch_subkey_list(&account).await;
    assert!(got.is_err(), "a list, or none, from a read that did not finish: {got:?}");
}

/// Six hundred of a stranger's 9106s under the ledger's tag, dated after the reveal.
fn reveal_flood(l: &str, at: u64) -> Vec<Event> {
    let jk = Keys::generate();
    (0..600u64)
        .map(|i| {
            let content = serde_json::json!({"member_pubkey": "02".to_string() + &"11".repeat(32),
                "ledger_id": l, "preimage_hex": format!("{i:064x}"), "signature": "00".repeat(64)});
            EventBuilder::new(Kind::Custom(REVEAL), content.to_string())
                .tag(Tag::parse(["l", l]).unwrap())
                .tag(Tag::parse(["d", &l[..16]]).unwrap())
                .custom_created_at(at.into())
                .sign_with_keys(&jk)
                .unwrap()
        })
        .collect()
}

/// A Rust daemon's own reveal is authored by its operator key (DEP-06 §Phase 3, as cl publishes
/// it), so another node finds it by the disputant's name below a stranger's crowded second. Under
/// the messaging key it was found by nobody's name, and the flood's capped page, called finished,
/// made the revealer a non-revealer (the reviewer's RUN on f2c5211: "B flooded: Ok((500, false))").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rust_reveal_is_read_by_its_disputants_name_below_a_flood() {
    use bitcoin::hashes::{hash160, Hash};
    let (url, stored) = spawn_relay_that(Vec::new(), |_, _| true).await;
    let mut net = TestNet::new(100).await;
    net.relay = url.clone();
    let (a, b) = (net.node(10).await, net.node(12).await);
    let preimage = [9u8; 32];
    let mut c = Chain::open(&kp(1), "bcrt1qcutread", 0, 0);
    let arm = LedgerOperation::DisputeArmed {
        armed_block: 200,
        commitment_hash: hash160::Hash::hash(&preimage).to_byte_array(),
        target_reserves: "bcrt1qown".into(),
        replacement_collateral: None,
        rearm_round: None,
    };
    c.push(&a.kp, arm, 200, &[]);
    let arm = c.updates.last().unwrap().clone();
    let l = hex::encode(c.id);
    a.node.publish_lottery_reveal(&l, &preimage).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let op_x = hex::encode(a.kp.x_only_public_key().0.serialize());
    let authors: Vec<String> = (stored.lock().unwrap().iter())
        .filter(|e| e.kind.as_u16() == REVEAL)
        .map(|e| e.pubkey.to_hex())
        .collect();
    assert_eq!(authors, vec![op_x], "the 9106 is the operator's");
    super::test_net::give(&url, reveal_flood(&l, nostr_sdk::Timestamp::now().as_u64() + 5));
    let got = b.node.revealed_lottery_preimages(&l, &[arm]).await;
    assert!(got.as_ref().is_ok_and(|v| v.contains(&preimage.to_vec())), "{got:?}");
}

/// A reveal an older daemon published under its delegate key is found by the delegate its own
/// operator-signed advertisement names. Without that advertisement nothing binds the delegate to
/// the disputant, and below a crowded second the answer is "unheard", never "did not reveal".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delegate_signed_reveal_is_read_by_the_delegate_its_ads_name() {
    use bitcoin::hashes::{hash160, Hash};
    let preimage = [7u8; 32];
    let (c, arm) = armed_by(11, hash160::Hash::hash(&preimage).to_byte_array());
    let l = hex::encode(c.id);
    let now = nostr_sdk::Timestamp::now().as_u64();
    let delegate = Keys::generate();
    let content = serde_json::json!({
        "member_pubkey": hex::encode(kp(11).public_key().serialize()),
        "ledger_id": l, "preimage_hex": hex::encode(preimage), "signature": "00".repeat(64),
    });
    let real = EventBuilder::new(Kind::Custom(REVEAL), content.to_string())
        .tag(Tag::parse(["l", &l]).unwrap())
        .tag(Tag::parse(["d", &l[..16]]).unwrap())
        .custom_created_at((now - 100).into())
        .sign_with_keys(&delegate)
        .unwrap();
    let operator =
        Keys::new(nostr_sdk::SecretKey::from_slice(&kp(11).secret_key().secret_bytes()).unwrap());
    let d33 = "02".to_string() + &delegate.public_key().to_hex();
    let ad = EventBuilder::new(
        Kind::Custom(crate::nostr::KIND_LEDGER_ADVERTISE),
        serde_json::json!({"ledger_id": "ef".repeat(32), "delegate_pubkey": d33}).to_string(),
    )
    .tag(Tag::parse(["d", &"ef".repeat(32)]).unwrap())
    .sign_with_keys(&operator)
    .unwrap();
    // (its advertisement held, its reveal held): Some(found) is an answer, None "unheard"
    for (with_ad, with_reveal, answer) in
        // no reveal at all: "unheard" while messaging-key reveals are honoured and everyone's
        // read is not whole (DEPOSITS_LEGACY_REVEALS; the decision itself is
        // vectors/reveals_read.json)
        [(true, true, Some(true)), (true, false, None), (false, true, None)]
    {
        let mut held = reveal_flood(&l, now - 10);
        if with_reveal {
            held.push(real.clone());
        }
        if with_ad {
            held.push(ad.clone());
        }
        let m = node_beside(held, |_| false).await;
        let got = m.node.revealed_lottery_preimages(&l, &[arm.clone()]).await;
        match answer {
            // the read by its names is whole: a stranger's burst under the tag decides nothing
            Some(found) => assert!(
                got.as_ref().is_ok_and(|v| v.contains(&preimage.to_vec()) == found),
                "ad {with_ad}, reveal {with_reveal}: {got:?}"
            ),
            // no delegate known: a messaging-key reveal is only in everyone's read, not whole
            None => {
                let why = got.expect_err("did not reveal, from a crowded read");
                assert!(why.contains("unheard"), "{why}");
            }
        }
    }
}

/// A relay that gives fewer than asked, whatever its cap: below one crowded second, and over
/// seconds of one event each. A page shorter than what was asked ends the read only if this relay
/// has given more than it before; else its oldest second is asked alone and what is older read on.
/// The "no relay gives fewer than 100" shortcut took cap 99 for whole ("finished=true
/// has-target=false", the reviewer's RUN on f2c5211).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_whole_does_not_assume_a_relay_cap() {
    let now = nostr_sdk::Timestamp::now().as_u64();
    let l = some_ledger();
    let keys = Keys::generate();
    let ev = |at: u64, i: u64| {
        EventBuilder::new(Kind::Custom(9100), format!("{i}"))
            .tag(Tag::parse(["d", &l[..16]]).unwrap())
            .custom_created_at(nostr_sdk::Timestamp::from(at))
            .sign_with_keys(&keys)
            .unwrap()
    };
    let f = nostr_sdk::Filter::new()
        .kind(Kind::Custom(9100))
        .custom_tag(nostr_sdk::SingleLetterTag::lowercase(nostr_sdk::Alphabet::D), [&l[..16]]);
    for cap in [1usize, 19, 20, 21, 99, 100, 500] {
        // one crowded second (300), and an older one: crowded unless the relay gives all 301
        let mut held: Vec<Event> = (0..300).map(|i| ev(now - 5, i)).collect();
        let target = ev(now - 50, 9999);
        held.push(target.clone());
        // and 40 seconds of one event each: whole, unless the relay gives one at a time
        let spread: Vec<Event> = (0..40).map(|i| ev(now - 1000 - i, 20_000 + i)).collect();
        // a relay giving fewer than RELAY_GIVES_AT_LEAST is seen to, and cannot be read whole
        let k = crate::nostr::RELAY_GIVES_AT_LEAST;
        for (name, held, whole) in [("crowded", held, cap > 300), ("spread", spread, cap >= k)] {
            let n = held.len();
            let url = super::test_net::spawn_small_relay(held, u64::MAX, cap).await;
            let t = crate::nostr::NostrTransport::new(
                bitcoin::secp256k1::SecretKey::new(&mut rand::thread_rng()),
                vec![url],
            )
            .await
            .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            let r = crate::nostr::read_whole(t.fetch_client(), &f, 5_000, 64 << 20).await.unwrap();
            assert_eq!(r.finished, whole, "cap {cap}, {name}: finished");
            if name == "crowded" {
                assert!(r.events.iter().any(|e| e.id == target.id), "cap {cap}: below the second");
            } else if whole {
                assert_eq!(r.events.len(), n, "cap {cap}: every second");
            }
        }
    }
}

/// Our own reveal is ours: under our key, signed by us, of our preimage. A stranger's 9106 naming
/// our member key made `have_revealed_lottery` true, and `auto_reveal_preimage` never published
/// ours (the reviewer's RUN on merge9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_reveal_in_our_name_does_not_stop_ours() {
    let url = super::test_net::spawn_relay_with(Vec::new()).await;
    let mut net = TestNet::new(100).await;
    net.relay = url.clone();
    let m = net.node(10).await;
    let l = some_ledger();
    let preimage = [5u8; 32];
    std::fs::write(
        m.node.data_dir.join(format!("lottery_preimage_{}.hex", &l[..16])),
        hex::encode(preimage),
    )
    .unwrap();
    for pre in [preimage.to_vec(), vec![0x55; 32]] {
        let content = serde_json::json!({
            "member_pubkey": hex::encode(m.node.node_id.serialize()),
            "ledger_id": l, "preimage_hex": hex::encode(&pre), "signature": "00".repeat(64),
        });
        let fake = EventBuilder::new(Kind::Custom(REVEAL), content.to_string())
            .tag(Tag::parse(["l", &l]).unwrap())
            .tag(Tag::parse(["d", &l[..16]]).unwrap())
            .sign_with_keys(&Keys::generate())
            .unwrap();
        super::test_net::give(&url, vec![fake]);
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!m.node.have_revealed_lottery(&l).await, "a stranger's 9106 in our name");
    m.node.publish_lottery_reveal(&l, &preimage).await;
    m.node.revealed_ledgers.lock().unwrap().clear();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(m.node.have_revealed_lottery(&l).await, "our own, read back");
}

/// A new subkey list is dated past the previous one even within one second: the relay keeps the
/// newer of two replaceable events, and of two in one second the lower id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_subkey_list_is_dated_past_the_previous_one() {
    let (url, stored) = spawn_relay_that(Vec::new(), |_, _| true).await;
    let mut net = TestNet::new(100).await;
    net.relay = url;
    let m = net.node(10).await;
    for i in 0..3 {
        let x = format!("{i:064x}");
        m.node.nostr.publish_subkey_list(&[x], &[]).await.unwrap();
    }
    let dates: Vec<u64> = (stored.lock().unwrap().iter())
        .filter(|e| e.kind.as_u16() == 10301)
        .map(|e| e.created_at.as_u64())
        .collect();
    assert_eq!(dates.len(), 3);
    assert!(dates.windows(2).all(|w| w[1] > w[0]), "{dates:?}");
}

/// vectors/reveal_author.json: the 9106 a node publishes for itself is authored by its operator
/// key, tagged `l` and `member`, its content signed over the reveal message (as cl-deposits'
/// `reveal-event`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reveal_author_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/reveal_author.json")).unwrap();
    let s = |k: &str| v[k].as_str().unwrap().to_string();
    let (l, pre) = (s("ledger_id"), hex::decode(s("preimage")).unwrap());
    assert_eq!(hex::encode(crate::nostr::custody_lottery_reveal_digest(&l, &pre)), s("reveal_message"));
    let (url, stored) = spawn_relay_that(Vec::new(), |_, _| true).await;
    let secret = bitcoin::secp256k1::SecretKey::from_slice(&hex::decode(s("member_secret")).unwrap()).unwrap();
    let t = crate::nostr::NostrTransport::new(secret, vec![url]).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let kp = bitcoin::secp256k1::Keypair::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &secret);
    assert_eq!(hex::encode(kp.public_key().serialize()), s("member_pubkey"));
    t.publish_custody_lottery_reveal(&l, &pre, &kp).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let e = (stored.lock().unwrap().iter()).find(|e| e.kind.as_u16() == 9106).cloned().unwrap();
    assert_eq!(e.pubkey.to_hex(), s("author"));
    for want in v["tags"].as_array().unwrap() {
        let want: Vec<String> = serde_json::from_value(want.clone()).unwrap();
        assert!(e.tags.iter().any(|t| t.as_slice() == want.as_slice()), "tag {want:?}");
    }
}

/// A co-disputant's thousand newer advertisements do not push another disputant's older one,
/// naming its delegate, out of the read: each disputant's are read by themselves. Read together in
/// one bounded request, A's delegate-signed reveal was not found by name, and under a stranger's
/// crowded second A was judged a non-revealer (the reviewer, RUN on 5f9e6a6: "legacy=0: Ok((false,
/// true))").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_co_disputant_cannot_crowd_out_the_ad_naming_a_delegate() {
    use bitcoin::hashes::{hash160, Hash};
    let pre_a = [7u8; 32];
    let pre_m = [8u8; 32];
    let (c, _) = armed_by(11, hash160::Hash::hash(&pre_a).to_byte_array());
    let l = hex::encode(c.id);
    let now = nostr_sdk::Timestamp::now().as_u64();
    let delegate = Keys::generate();
    let content = serde_json::json!({
        "member_pubkey": hex::encode(kp(11).public_key().serialize()),
        "ledger_id": l, "preimage_hex": hex::encode(pre_a), "signature": "00".repeat(64),
    });
    // in the stranger's crowded second, past what the relay gives of it (ids order a second)
    let flood = reveal_flood(&l, now - 10);
    let mut ids: Vec<_> = flood.iter().map(|e| e.id).collect();
    ids.sort();
    let real = (0u64..)
        .map(|nonce| {
            EventBuilder::new(Kind::Custom(REVEAL), content.to_string())
                .tag(Tag::parse(["l", &l]).unwrap())
                .tag(Tag::parse(["d", &l[..16]]).unwrap())
                .tag(Tag::parse(["n", &nonce.to_string()]).unwrap())
                .custom_created_at((now - 10).into())
                .sign_with_keys(&delegate)
                .unwrap()
        })
        .find(|e| e.id > ids[520])
        .unwrap();
    let op = |k: u8| Keys::new(nostr_sdk::SecretKey::from_slice(&kp(k).secret_key().secret_bytes()).unwrap());
    let (op_a, op_m) = (op(11), op(13));
    let ad_of = |k: &Keys, d: String, at: u64, delegate: Option<String>| {
        EventBuilder::new(
            Kind::Custom(crate::nostr::KIND_LEDGER_ADVERTISE),
            serde_json::json!({"ledger_id": d, "delegate_pubkey": delegate}).to_string(),
        )
        .tag(Tag::parse(["d", &d]).unwrap())
        .custom_created_at(at.into())
        .sign_with_keys(k)
        .unwrap()
    };
    let mut held = flood;
    held.push(real.clone());
    held.push(ad_of(&op_a, "ef".repeat(32), now - 5000, Some("02".to_string() + &delegate.public_key().to_hex())));
    held.push(reveal_by(13, &l, &pre_m));
    for i in 0..1000u64 {
        held.push(ad_of(&op_m, format!("{i:064x}"), now - 1000 + i, None));
    }
    let m = node_beside(held, |_| false).await;
    let r = m.node.nostr.read_custody_lottery_reveals(&l, &[op_a.public_key(), op_m.public_key()]).await;
    assert!(
        r.reveals.iter().any(|x| x.preimage_hex == hex::encode(pre_a) && x.author == delegate.public_key().to_hex()),
        "A's reveal, by the delegate its own ad names"
    );
    assert!(!r.unheard.contains(&op_a.public_key()), "A's read by name finished");
}

fn tagged(tag: &str, keys: &Keys, at: u64, i: u64) -> Event {
    EventBuilder::new(Kind::Custom(9100), format!("{i}"))
        .tag(Tag::parse(["d", tag]).unwrap())
        .custom_created_at(nostr_sdk::Timestamp::from(at))
        .sign_with_keys(keys)
        .unwrap()
}

fn of_tag(tag: &str) -> nostr_sdk::Filter {
    nostr_sdk::Filter::new()
        .kind(Kind::Custom(9100))
        .custom_tag(nostr_sdk::SingleLetterTag::lowercase(nostr_sdk::Alphabet::D), [tag.to_string()])
}

async fn reader(url: &str) -> crate::nostr::NostrTransport {
    let t = crate::nostr::NostrTransport::new(
        bitcoin::secp256k1::SecretKey::new(&mut rand::thread_rng()),
        vec![url.to_string()],
    )
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    t
}

/// A relay's cap is known only from what it gave this filter in this read: not from what it gave
/// once before (its cap dropped from 500 to 50 or 59: "events=50 finished=true has-target=false",
/// the reviewer's RUN on 5f9e6a6), nor from what it gives another filter.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_cap_that_changes_or_differs_per_filter_is_not_trusted() {
    let now = nostr_sdk::Timestamp::now().as_u64();
    let keys = Keys::generate();
    let mut held: Vec<Event> = (0..700).map(|i| tagged("aaaa", &keys, now - 10_000 + i, i)).collect();
    held.extend((0..60).map(|i| tagged("bbbb", &keys, now - 5, i)));
    let target = tagged("bbbb", &keys, now - 50, 9999);
    held.push(target.clone());
    held.extend((0..40).map(|i| tagged("cccc", &keys, now - 3000 - i, i)));
    let url = super::test_net::spawn_small_relay(held, u64::MAX, 500).await;
    let t = reader(&url).await;
    let r = crate::nostr::read_whole(t.fetch_client(), &of_tag("aaaa"), 5_000, 64 << 20).await.unwrap();
    assert!(r.finished && r.events.len() == 700);
    for c in [50usize, 59] {
        super::test_net::cap(&url, c);
        let r = crate::nostr::read_whole(t.fetch_client(), &of_tag("bbbb"), 5_000, 64 << 20).await.unwrap();
        assert!(!r.finished, "cap dropped to {c}: the crowded second is not whole");
        assert!(r.events.iter().any(|e| e.id == target.id), "cap {c}: what is below it");
    }
    // 50 for the crowded tag, 500 for the others
    super::test_net::cap_by(&url, |f| {
        Some(if serde_json::to_string(f).unwrap().contains("bbbb") { 50 } else { 500 })
    });
    let r = crate::nostr::read_whole(t.fetch_client(), &of_tag("aaaa"), 5_000, 64 << 20).await.unwrap();
    assert!(r.finished && r.events.len() == 700);
    let r = crate::nostr::read_whole(t.fetch_client(), &of_tag("bbbb"), 5_000, 64 << 20).await.unwrap();
    assert!(!r.finished && r.events.iter().any(|e| e.id == target.id), "per filter");
    let r = crate::nostr::read_whole(t.fetch_client(), &of_tag("cccc"), 5_000, 64 << 20).await.unwrap();
    assert!(r.finished && r.events.len() == 40, "one a second, under a cap of 500: whole");
}

/// A relay that gives one event at a time cannot be read whole, and says so within a few dozen
/// requests, not after one per event (16 s for 65 on 5f9e6a6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_giving_one_at_a_time_is_cannot_tell_quickly() {
    let now = nostr_sdk::Timestamp::now().as_u64();
    let keys = Keys::generate();
    let held: Vec<Event> = (0..400).map(|i| tagged("dddd", &keys, now - 1000 - i, i)).collect();
    let url = super::test_net::spawn_small_relay(held, u64::MAX, 1).await;
    let t = reader(&url).await;
    let from = std::time::Instant::now();
    let r = crate::nostr::read_whole(t.fetch_client(), &of_tag("dddd"), 5_000, 64 << 20).await.unwrap();
    assert!(!r.finished);
    assert!(from.elapsed() < std::time::Duration::from_secs(10), "{:?}", from.elapsed());
}

/// RELAY_GIVES_AT_LEAST (20, decision 72): a single event, and 19 in one second, are whole; 20 in
/// one second from a relay that gives 20 at once is not (cl-deposits: `*least-cap*`, the same).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fewer_than_a_relay_must_give_is_all_there_is() {
    let now = nostr_sdk::Timestamp::now().as_u64();
    let keys = Keys::generate();
    for (tag, n, cap, whole) in [("e1", 1u64, 500usize, true), ("e19", 19, 500, true), ("e20", 20, 20, false)] {
        let held: Vec<Event> = (0..n).map(|i| tagged(tag, &keys, now - 77, i)).collect();
        let url = super::test_net::spawn_small_relay(held, u64::MAX, cap).await;
        let t = reader(&url).await;
        let r = crate::nostr::read_whole(t.fetch_client(), &of_tag(tag), 5_000, 64 << 20).await.unwrap();
        assert_eq!((r.events.len() as u64, r.finished), (n, whole), "{n} in one second, cap {cap}");
    }
}

// The caps of the relay of the case being read (relay_gives_at_least_vector reads its cases one
// after another): per answer, to one second alone, and after the first two answers.
static V_CAP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static V_ALONE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static V_AFTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static V_ANSWERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// vectors/relay_gives_at_least.json (cl-deposits: the missed gate of the same name): what a
/// reader may call whole from a relay that gives `cap` at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_gives_at_least_vector() {
    use std::sync::atomic::Ordering::SeqCst;
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/relay_gives_at_least.json")).unwrap();
    assert_eq!(v["least_cap"].as_u64(), Some(crate::nostr::RELAY_GIVES_AT_LEAST as u64));
    let now = nostr_sdk::Timestamp::now().as_u64();
    let keys = Keys::generate();
    for (i, c) in v["cases"].as_array().unwrap().iter().enumerate() {
        let n = |k: &str| c[k].as_u64().unwrap_or(0);
        let tag = format!("v{i}");
        let mut held: Vec<Event> = (0..n("newer")).map(|j| tagged(&tag, &keys, now - 10 - j, 2000 + j)).collect();
        held.extend((0..n("in_one_second")).map(|j| tagged(&tag, &keys, now - 100, j)));
        held.extend((0..n("older")).map(|j| tagged(&tag, &keys, now - 200 - j, 1000 + j)));
        let all = held.len() as u64;
        let url = super::test_net::spawn_small_relay(held, u64::MAX, n("cap") as usize).await;
        let t = reader(&url).await;
        V_CAP.store(n("cap") as usize, SeqCst);
        V_ALONE.store(c["cap_alone"].as_u64().map_or(usize::MAX, |x| x as usize), SeqCst);
        V_AFTER.store(c["cap_after_two"].as_u64().map_or(usize::MAX, |x| x as usize), SeqCst);
        V_ANSWERS.store(0, SeqCst);
        super::test_net::cap_by(&url, |f| {
            let k = V_CAP.load(SeqCst);
            let alone = serde_json::to_string(f).unwrap().contains("since");
            let k = if alone { k.min(V_ALONE.load(SeqCst)) } else { k };
            Some(if V_ANSWERS.fetch_add(1, SeqCst) >= 2 { k.min(V_AFTER.load(SeqCst)) } else { k })
        });
        let r = crate::nostr::read_whole(t.fetch_client(), &of_tag(&tag), 5_000, 64 << 20).await.unwrap();
        assert_eq!(r.finished, c["whole"].as_bool().unwrap(), "{}", c["name"]);
        if r.finished {
            assert_eq!(r.events.len() as u64, all, "{}", c["name"]);
        }
    }
}

/// Within RELAY_GIVES_AT_LEAST: no finished read misses anything, at caps 20 to 25 over a crowded
/// second of 19 to 30 between newer and older singles, and over two adjacent crowded seconds
/// (the reviewer's sweep on d247dd0).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_read_within_the_least_cap_is_called_whole_short() {
    let now = nostr_sdk::Timestamp::now().as_u64();
    let keys = Keys::generate();
    for cap in 20usize..=25 {
        for crowd in [19u64, 20, 21, 22, 25, 30] {
            let tag = format!("b{cap}x{crowd}");
            let mut held: Vec<Event> = (0..3).map(|i| tagged(&tag, &keys, now - 10 - i, i)).collect();
            held.extend((0..crowd).map(|i| tagged(&tag, &keys, now - 50, 100 + i)));
            held.extend((0..5).map(|i| tagged(&tag, &keys, now - 100 - i, 1000 + i)));
            let all = held.len();
            let url = super::test_net::spawn_small_relay(held, u64::MAX, cap).await;
            let t = reader(&url).await;
            let r = crate::nostr::read_whole(t.fetch_client(), &of_tag(&tag), 5_000, 64 << 20).await.unwrap();
            assert!(!r.finished || r.events.len() == all, "cap {cap} crowd {crowd}: {}/{all}", r.events.len());
        }
    }
    let mut held: Vec<Event> = (0..30).map(|i| tagged("adj", &keys, now - 50, i)).collect();
    held.extend((0..30).map(|i| tagged("adj", &keys, now - 51, 100 + i)));
    held.push(tagged("adj", &keys, now - 200, 999));
    let url = super::test_net::spawn_small_relay(held, u64::MAX, 22).await;
    let t = reader(&url).await;
    let r = crate::nostr::read_whole(t.fetch_client(), &of_tag("adj"), 5_000, 64 << 20).await.unwrap();
    assert!(!r.finished || r.events.len() == 61);
}

static MID_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A relay within the MUST whose answer to one second alone is smaller than an earlier page (25
/// for a page, 20 with `since`), or whose cap drops mid-read (25, then 20): the crowded second is
/// not whole. On d247dd0 both read 31 of 46 and called it whole (the reviewer's RUN).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_smaller_answer_to_one_second_alone_is_crowded() {
    use std::sync::atomic::Ordering::SeqCst;
    let now = nostr_sdk::Timestamp::now().as_u64();
    let keys = Keys::generate();
    let layout = |tag: &str| {
        let mut held: Vec<Event> = (0..5).map(|i| tagged(tag, &keys, now - 10 - i, i)).collect();
        held.extend((0..40).map(|i| tagged(tag, &keys, now - 50, 100 + i)));
        let target = tagged(tag, &keys, now - 200, 999);
        held.push(target.clone());
        (held, target)
    };
    let (held, target) = layout("pf");
    let url = super::test_net::spawn_small_relay(held, u64::MAX, 25).await;
    super::test_net::cap_by(&url, |f| Some(if serde_json::to_string(f).unwrap().contains("since") { 20 } else { 25 }));
    let t = reader(&url).await;
    let r = crate::nostr::read_whole(t.fetch_client(), &of_tag("pf"), 5_000, 64 << 20).await.unwrap();
    assert!(!r.finished, "25 a page, 20 alone: {}/46", r.events.len());
    assert!(r.events.iter().any(|e| e.id == target.id));
    let (held, _) = layout("mid");
    let url = super::test_net::spawn_small_relay(held, u64::MAX, 25).await;
    let t = reader(&url).await;
    MID_CALLS.store(0, SeqCst);
    super::test_net::cap_by(&url, |_| Some(if MID_CALLS.fetch_add(1, SeqCst) < 2 { 25 } else { 20 }));
    let r = crate::nostr::read_whole(t.fetch_client(), &of_tag("mid"), 5_000, 64 << 20).await.unwrap();
    assert!(!r.finished, "25 then 20: {}/46", r.events.len());
}
