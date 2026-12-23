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

/// A whole read asks with a limit, and a page that comes back as full as a relay may cap it is
/// "more may exist", never finished: the pool's fetch took a relay's silent cap for all there was.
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
    for (held, whole) in [(300, false), (50, true)] {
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
