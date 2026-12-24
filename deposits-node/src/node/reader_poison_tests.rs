//! A copy of an update with one key's parity byte flipped: the byte is in no hash, so the copy
//! has the genuine update's content and chain hash and its signatures verify, but its key is not
//! the seated one. Found by review 2026-12-16. Nothing here may stall on such a copy.

use super::test_net::{Chain, TestNet, TestNode};
use super::verified_inbound_tests::{arrived, id, kp, member, publish_old, request, until, OP};
use bitcoin::secp256k1::{Keypair, PublicKey};
use deposits_core::messages::LedgerOperation;
use deposits_core::SignedLedgerUpdate;

/// `u` with its operator key's parity byte flipped.
pub(super) fn operator_flipped(u: &SignedLedgerUpdate) -> SignedLedgerUpdate {
    let mut k = u.operator_id.serialize();
    k[0] ^= 1;
    let mut c = u.clone();
    c.operator_id = PublicKey::from_slice(&k).unwrap();
    assert!(c.verify_authentic().is_ok());
    assert_eq!(c.chain_hash(), u.chain_hash());
    assert_ne!(&c, u);
    c
}

/// Every copy of `u` that differs from it only in parity bytes and still verifies: its
/// operator's, and whichever of its cosigners' leave the signed order standing.
pub(super) fn copies(u: &SignedLedgerUpdate) -> Vec<SignedLedgerUpdate> {
    let n = u.cosignatures.len();
    let mut out = Vec::new();
    for mask in 1u32..(1 << (n + 1)) {
        let mut c = u.clone();
        let flip = |k: &PublicKey| {
            let mut b = k.serialize();
            b[0] ^= 1;
            PublicKey::from_slice(&b).unwrap()
        };
        if mask & 1 == 1 {
            c.operator_id = flip(&c.operator_id);
        }
        for (i, sig) in c.cosignatures.iter_mut().enumerate() {
            if mask >> (i + 1) & 1 == 1 {
                sig.cosigner_pubkey = flip(&sig.cosigner_pubkey);
            }
        }
        // as it comes off the wire
        use deposits_core::tlv::{TlvDecode, TlvEncode};
        let Ok(c) = SignedLedgerUpdate::tlv_decode(&c.tlv_encode()) else {
            continue;
        };
        if c.verify_authentic().is_ok() && c.chain_hash() == u.chain_hash() && &c != u {
            out.push(c);
        }
    }
    out
}

/// Two of the three members of `c` (in wire order) whose cosigned update has a cosigner's copy.
fn flippable_pair(m: &TestNode, c: &Chain) -> [Keypair; 2] {
    let mut all = [m.kp, kp(11), kp(12)];
    all.sort_by_key(|k| k.public_key().serialize());
    [[all[0], all[1]], [all[0], all[2]], [all[1], all[2]]]
        .into_iter()
        .find(|[a, b]| {
            let mut t = c.clone();
            t.push(&kp(OP), open(40), 100, &[a, b]);
            copies(t.updates.last().unwrap()).len() > 1
        })
        .expect("a pair of members with a copy")
}

fn open(seed: u8) -> LedgerOperation {
    let descriptor = format!("pk({})", hex::encode(kp(seed).public_key().serialize()));
    LedgerOperation::DepositOpen {
        deposit_id: deposits_core::compute_deposit_id(&descriptor),
        descriptor,
        fees: None,
        transfer_fees: None,
        payment_hash: None,
        invoice: None,
        cosigner_guarantee_signature: None,
        receive_requires_sig: false,
        fee_change_after_blocks: None,
        fee_change_notice_blocks: None,
        fee_change_limit_bps: None,
        commitment: Some(deposits_core::messages::BalanceCommitment {
            balance_after: 0,
            locked_after: 0,
        }),
    }
}

fn tip(m: &TestNode, lid: &str) -> Option<SignedLedgerUpdate> {
    m.ledger(lid).history.last().cloned()
}

/// Live: the copy arrives first, then the genuine update.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_copy_first_then_the_update_live() {
    let net = TestNet::new(100).await;
    let (mut m, mut c) = member(&net, 3, 0).await;
    let lid = id(&c);
    m.start().await;
    // cosigned by a pair one of whose parity bytes can be flipped under the signed order
    let pair = flippable_pair(&m, &c);
    c.push(&kp(OP), open(40), 100, &[&pair[0], &pair[1]]);
    let genuine = c.updates.last().unwrap().clone();
    let all = copies(&genuine);
    assert!(all.len() > 1, "a cosigner's copy too: {}", all.len());
    for copy in &all {
        m.node.handle_ledger_update(arrived(copy)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    m.node.handle_ledger_update(arrived(&genuine)).await;
    assert!(
        until(300, || tip(&m, &lid).as_ref() == Some(&genuine)).await,
        "the replica is at {} of {}",
        m.ledger(&lid).state.sequence,
        genuine.sequence_number
    );
    // and the chain goes on
    c.push(&kp(OP), open(41), 100, &[&kp(11), &kp(12)]);
    let next = c.updates.last().unwrap().clone();
    m.node.handle_ledger_update(arrived(&next)).await;
    assert!(until(300, || tip(&m, &lid).as_ref() == Some(&next)).await);
}

/// Live, the other way round: the copies come after the update the replica holds. None is a second
/// update at that sequence: the replica keeps the update, publishes no fraud proof, and a proof of
/// the pair verifies nowhere (one operator digest; or another operator id).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copies_after_the_update_are_no_equivocation() {
    let net = TestNet::new(100).await;
    let (mut m, mut c) = member(&net, 3, 0).await;
    let lid = id(&c);
    m.start().await;
    let pair = flippable_pair(&m, &c);
    c.push(&kp(OP), open(40), 100, &[&pair[0], &pair[1]]);
    let genuine = c.updates.last().unwrap().clone();
    m.node.handle_ledger_update(arrived(&genuine)).await;
    assert!(until(10, || tip(&m, &lid).as_ref() == Some(&genuine)).await);
    let all = copies(&genuine);
    assert!(all.len() > 1, "a cosigner's copy too: {}", all.len());
    for copy in &all {
        assert!(!super::inbound::inbound_equivocates(&genuine, copy));
        use deposits_core::fraud::*;
        use deposits_core::tlv::TlvEncode;
        let proof = FraudProof {
            proof_type: FraudProofType::Equivocation,
            accused: hex::encode(genuine.operator_id.serialize()),
            ledger_id: lid.clone(),
            evidence: FraudEvidence::Equivocation {
                sequence: genuine.sequence_number,
                update_a_hex: hex::encode(genuine.tlv_encode()),
                update_b_hex: hex::encode(copy.tlv_encode()),
            },
        };
        assert!(verify_equivocation(&proof, &c.updates).is_err());
        m.node.handle_ledger_update(arrived(copy)).await;
    }
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(tip(&m, &lid).as_ref(), Some(&genuine));
    let kind = nostr_sdk::Kind::Custom(deposits_nostr::KIND_FRAUD_PROOF);
    let got = m
        .node
        .nostr
        .fetch_client()
        .fetch_events(
            vec![nostr_sdk::Filter::new().kind(kind)],
            Some(std::time::Duration::from_secs(2)),
        )
        .await
        .unwrap();
    assert_eq!(got.len(), 0, "a fraud proof was published");
    // and the chain goes on
    c.push(&kp(OP), open(41), 100, &[&kp(11), &kp(12)]);
    let next = c.updates.last().unwrap().clone();
    m.node.handle_ledger_update(arrived(&next)).await;
    assert!(until(10, || tip(&m, &lid).as_ref() == Some(&next)).await);
}

/// A member that holds `c` as it was, and what the operator recorded since with every copy of
/// each update: the copies come first in the list, as a relay that got them first returns them.
async fn behind(net: &TestNet) -> (TestNode, Chain, Vec<SignedLedgerUpdate>) {
    let (m, mut c) = member(net, 3, 0).await;
    let held = c.updates.len();
    let pair = flippable_pair(&m, &c);
    for seed in 40..44 {
        c.push(&kp(OP), open(seed), 100, &[&pair[0], &pair[1]]);
    }
    let mut us: Vec<SignedLedgerUpdate> = c.updates[held..].iter().flat_map(copies).collect();
    assert!(us.len() >= 8, "an operator's and a cosigner's copy of each: {}", us.len());
    us.extend(c.updates[held..].iter().cloned());
    (m, c, us)
}

/// Behind, and the relay holds the copies beside the updates.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_behind_catches_up_past_the_copies() {
    let net = TestNet::new(100).await;
    let (m, c, us) = behind(&net).await;
    let lid = id(&c);
    publish_old(&net, &us).await;
    m.node.start().await.unwrap();
    // a deadline load cannot beat; it ends as soon as the condition holds
    let patient = std::time::Instant::now() + std::time::Duration::from_secs(300);
    while std::time::Instant::now() < patient {
        let _ = m.node.reimport_joined_ledger(&lid).await;
        if tip(&m, &lid).as_ref() == c.updates.last() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    assert_eq!(tip(&m, &lid).as_ref(), c.updates.last());
}

/// The same, caught up to answer a cosign request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cosign_catch_up_gets_past_the_copies() {
    let net = TestNet::new(100).await;
    let (m, c, us) = behind(&net).await;
    let lid = id(&c);
    publish_old(&net, &us).await;
    m.node.start().await.unwrap();
    let _ = m.node.cosign_catch_up_from_relay(&lid, c.updates.len() as u64).await;
    assert!(
        until(300, || tip(&m, &lid).as_ref() == c.updates.last()).await,
        "at {} of {}",
        m.ledger(&lid).state.sequence,
        c.updates.len() - 1
    );
}

/// A replica that holds nothing imports the ledger from genesis, the copies beside every update.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_import_from_genesis_gets_past_the_copies() {
    let net = TestNet::new(100).await;
    let (m, c) = member(&net, 3, 8).await;
    let lid = id(&c);
    let mut us: Vec<SignedLedgerUpdate> = c.updates.iter().flat_map(copies).collect();
    us.extend(c.updates.iter().cloned());
    publish_old(&net, &us).await;
    m.node.start().await.unwrap();
    let held = || {
        let ledgers = m.node.handler.ledgers.lock().unwrap();
        ledgers.get(&lid).map(|l| l.read().unwrap().history.clone())
    };
    // a deadline load cannot beat; it ends as soon as the condition holds
    let patient = std::time::Instant::now() + std::time::Duration::from_secs(300);
    while std::time::Instant::now() < patient {
        let _ = m.node.reimport_joined_ledger(&lid).await;
        if held().is_some_and(|h| h.len() >= c.updates.len()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    assert_eq!(held().unwrap_or_default(), c.updates);
}

/// Updates that arrive ahead of their predecessors are held; a copy among them does not keep
/// the update out when the gap closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_early_updates_apply_past_the_copies() {
    let net = TestNet::new(100).await;
    let (mut m, c, us) = behind(&net).await;
    let lid = id(&c);
    m.start().await;
    // newest first: every copy of the last update, then the last update, and so back
    let mut order = us.clone();
    order.sort_by_key(|u| std::cmp::Reverse(u.sequence_number));
    for u in &order {
        m.node.handle_ledger_update(arrived(u)).await;
    }
    assert!(
        until(300, || tip(&m, &lid).as_ref() == c.updates.last()).await,
        "at {} of {}",
        m.ledger(&lid).state.sequence,
        c.updates.len() - 1
    );
}

/// The updates a cosign request carries (`previous_updates`), a copy standing where each should.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cosign_request_that_carries_copies_is_answered() {
    use deposits_core::tlv::TlvEncode;
    let net = TestNet::new(100).await;
    let (mut m, mut c, us) = behind(&net).await;
    let lid = id(&c);
    m.start().await;
    c.push(&kp(OP), open(60), 100, &[]);
    let u = c.updates.last().unwrap();
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    let carried: Vec<String> = us.iter().map(|u| BASE64.encode(u.tlv_encode())).collect();
    let mut req = request(
        "cosign_update",
        &c,
        serde_json::json!({
            "sequence_number": u.sequence_number,
            "cosign_data_hex": hex::encode(u.cosign_data()),
            "content_hash_hex": hex::encode(u.content_hash),
            "message_type": u.message_type,
            "previous_updates": carried,
        }),
    );
    req.sender = kp(OP).x_only_public_key().0.to_string();
    let _ = m.node.process_cosign_request(&req).await;
    let prior = &c.updates[c.updates.len() - 2];
    assert!(
        until(300, || tip(&m, &lid).as_ref() == Some(prior)).await,
        "at {} of {}",
        m.ledger(&lid).state.sequence,
        prior.sequence_number
    );
}

/// A wallet that kept updates by chain hash may have saved a copy in an update's place, and it
/// asks the relays only for what is new. It reads the whole history once more and recovers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_that_saved_a_copy_recovers() {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    use deposits_core::tlv::TlvEncode;
    use deposits_wallet::wallet_cli::view::LedgerView;
    let net = TestNet::new(100).await;
    let (_m, c) = member(&net, 3, 0).await;
    let lid = id(&c);
    publish_old(&net, &c.updates).await;
    let w = crate::nostr::NostrTransport::new(kp(88).secret_key(), vec![net.relay.clone()])
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let chains = dir.path().join("chains");
    std::fs::create_dir_all(&chains).unwrap();
    // as the wallet of 2026-12 left it: the last update's place taken by its copy
    let mut kept = c.updates.clone();
    let last = kept.pop().unwrap();
    kept.push(operator_flipped(&last));
    let log: String = kept
        .iter()
        .map(|u| BASE64.encode(u.tlv_encode()) + "\n")
        .collect();
    std::fs::write(chains.join(format!("{lid}.log")), log).unwrap();
    let now = nostr_sdk::Timestamp::now().as_u64();
    std::fs::write(chains.join(format!("{lid}.at")), now.to_string()).unwrap();

    let view = LedgerView::read(&w, &lid, Some(dir.path())).await;
    assert_eq!(
        view.standing(),
        format!("verified through seq {}", last.sequence_number)
    );
    // and the next read asks only for what is new, and still holds it
    let at = std::fs::read_to_string(chains.join(format!("{lid}.at"))).unwrap();
    assert!(at.starts_with("2 "), "{at}");
    let view = LedgerView::read(&w, &lid, Some(dir.path())).await;
    assert_eq!(
        view.standing(),
        format!("verified through seq {}", last.sequence_number)
    );
}

/// What a stranger can publish under `c`'s tag that is no update of `c`'s, as event contents.
fn strangers_contents(c: &Chain) -> Vec<(&'static str, String)> {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    use deposits_core::tlv::{TlvBuilder, TlvEncode};
    let b64 = |h: &str| BASE64.encode(hex::decode(h).unwrap());
    // signed by its own key over any message, on any ledger id
    let signed = |id: [u8; 32], op: Option<Vec<u8>>| {
        let mut s = Chain::open(&kp(99), "bcrt1qstranger", 1, 1);
        s.id = id;
        s.updates = c.updates.clone();
        s.push(&kp(99), open(41), 100, &[]);
        let mut u = s.updates.pop().unwrap();
        if let Some(message) = op {
            u.message = message;
            let digest = bitcoin::secp256k1::Message::from_digest(u.operator_digest());
            u.operator_signature = bitcoin::secp256k1::Secp256k1::new()
                .sign_schnorr_no_aux_rand(&digest, &kp(99))
                .serialize();
            u.content_hash = u.compute_hash();
        }
        u.verify_authentic().unwrap();
        BASE64.encode(u.tlv_encode())
    };
    let mut deep = LedgerOperation::LedgerClose.tlv_encode();
    for _ in 0..2_800 {
        let mut blob = vec![0u8, 1];
        blob.extend_from_slice(&(deep.len() as u32).to_be_bytes());
        blob.extend_from_slice(&deep);
        deep = TlvBuilder::new().u8_field(0, 90).bytes_field(298, &blob).build();
    }
    vec![
        ("empty", String::new()),
        ("not base64", "!!!".into()),
        ("does not decode", b64("00")),
        ("huge declared length", b64("00ff7fffffffffffffff00")),
        ("huge length within the decoder's cap", b64("00fe0100000003")),
        ("another ledger's", signed([0x0f; 32], None)),
        ("its own update at the next sequence", signed(c.id, None)),
        ("thousands of nested batches", signed(c.id, Some(deep))),
    ]
}

/// `contents` under `c`'s tag at its next sequence, stored by the relay when this returns.
async fn strangers_events(net: &TestNet, c: &Chain, contents: &[(&str, String)]) {
    use nostr_sdk::{Client, EventBuilder, Filter, Keys, Kind, Tag, Timestamp};
    let client = Client::new(Keys::generate());
    client.add_relay(&net.relay).await.unwrap();
    client.connect().await;
    let mut ids = Vec::new();
    for (what, content) in contents {
        let e = EventBuilder::new(Kind::Custom(crate::nostr::KIND_LEDGER_UPDATE), content.clone())
            .tag(Tag::parse(["d", &id(c)[..16]]).unwrap())
            .tag(Tag::parse(["n", &c.updates.len().to_string()]).unwrap())
            .custom_created_at(Timestamp::now());
        let sent = client.send_event_builder(e).await;
        ids.push(sent.unwrap_or_else(|e| panic!("{what}: {e}")).val);
    }
    let stored = client
        .fetch_events(
            vec![Filter::new().ids(ids.clone())],
            Some(std::time::Duration::from_secs(10)),
        )
        .await
        .unwrap();
    assert_eq!(stored.len(), ids.len(), "the relay stored them");
    client.disconnect().await.unwrap();
}

/// Anyone publishes under a ledger's tag. A node that follows the ledger reads each of these off
/// its live subscription and in its catch-up, and goes on following.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_events_stop_nobody_following() {
    let net = TestNet::new(100).await;
    let (mut m, mut c) = member(&net, 3, 0).await;
    let lid = id(&c);
    // behind by one, which only a read of the relay's history brings
    c.push(&kp(OP), open(40), 100, &[&kp(11), &kp(12)]);
    publish_old(&net, &c.updates).await;
    strangers_events(&net, &c, &strangers_contents(&c)).await;
    m.start().await;
    // a deadline load cannot beat; it ends as soon as the condition holds
    let patient = std::time::Instant::now() + std::time::Duration::from_secs(300);
    while std::time::Instant::now() < patient {
        let _ = m.node.reimport_joined_ledger(&lid).await;
        if tip(&m, &lid).as_ref() == c.updates.last() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    assert_eq!(tip(&m, &lid).as_ref(), c.updates.last(), "caught up");
    // live
    strangers_events(&net, &c, &strangers_contents(&c)).await;
    c.push(&kp(OP), open(42), 100, &[&kp(11), &kp(12)]);
    let p = super::verified_inbound_tests::publisher(&net).await;
    p.broadcast_ledger_update(c.updates.last().unwrap()).await.unwrap();
    assert!(
        until(300, || tip(&m, &lid).as_ref() == c.updates.last()).await,
        "live: at {} of {}",
        m.ledger(&lid).state.sequence,
        c.updates.len() - 1
    );
}

/// A window reads as the whole (review 2026-12-23): the relay holds only what the operator recorded
/// since the member's tip, with every copy of each update first, and no `LedgerOpen`. The window
/// fetch takes its key forms from what the member's own replica seats (`held_seats`), so each copy
/// is restored to the update it copies: the window is exactly those updates, as a set.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_window_without_the_ledger_open_restores_the_copies() {
    use deposits_core::tlv::TlvEncode;
    let net = TestNet::new(100).await;
    let (m, c, us) = behind(&net).await;
    let lid = id(&c);
    let held = c.updates.len() - 4;
    publish_old(&net, &us).await;
    let mut want: Vec<Vec<u8>> = c.updates[held..].iter().map(|u| u.tlv_encode()).collect();
    want.sort();
    let mut got = Vec::new();
    // a deadline load cannot beat; it ends as soon as the condition holds
    let patient = std::time::Instant::now() + std::time::Duration::from_secs(300);
    while std::time::Instant::now() < patient {
        let w = m.node.fetch_ledger_updates_window(&lid, &[], None).await.updates;
        got = w.iter().map(|u| u.tlv_encode()).collect::<Vec<_>>();
        got.sort();
        if got.len() >= want.len() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    assert_eq!(got, want, "the window holds exactly the updates, every copy restored to its update");
}

/// Only the copy comes (review 2026-12-23, the twin bus): the relay delivers the operator-flipped
/// copy of the operator's next update and never the update. The copy is that update, so the replica
/// takes it, restored to the key its ledger seats, and the chain goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_copy_comes_live_and_the_replica_follows() {
    let net = TestNet::new(100).await;
    let (mut m, mut c) = member(&net, 3, 0).await;
    let lid = id(&c);
    m.start().await;
    for seed in [40, 41] {
        c.push(&kp(OP), open(seed), 100, &[&kp(11), &kp(12)]);
        let genuine = c.updates.last().unwrap().clone();
        m.node.handle_ledger_update(arrived(&operator_flipped(&genuine))).await;
        assert!(
            until(300, || tip(&m, &lid).as_ref() == Some(&genuine)).await,
            "the replica is at {} of {}, or holds the copy as it came",
            m.ledger(&lid).state.sequence,
            genuine.sequence_number
        );
    }
}

/// The updates a cosign request carries (`previous_updates`), each only as its operator-flipped copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cosign_request_that_carries_only_copies_is_caught_up_from() {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    use deposits_core::tlv::TlvEncode;
    let net = TestNet::new(100).await;
    let (mut m, mut c) = member(&net, 3, 0).await;
    let lid = id(&c);
    let held = c.updates.len();
    m.start().await;
    for seed in 40..43 {
        c.push(&kp(OP), open(seed), 100, &[&kp(11), &kp(12)]);
    }
    let carried: Vec<String> = c.updates[held..]
        .iter()
        .map(|u| BASE64.encode(operator_flipped(u).tlv_encode()))
        .collect();
    c.push(&kp(OP), open(60), 100, &[]);
    let u = c.updates.last().unwrap();
    let mut req = request(
        "cosign_update",
        &c,
        serde_json::json!({
            "sequence_number": u.sequence_number,
            "cosign_data_hex": hex::encode(u.cosign_data()),
            "content_hash_hex": hex::encode(u.content_hash),
            "message_type": u.message_type,
            "previous_updates": carried,
        }),
    );
    req.sender = kp(OP).x_only_public_key().0.to_string();
    let _ = m.node.process_cosign_request(&req).await;
    let prior = &c.updates[c.updates.len() - 2];
    assert!(
        until(300, || tip(&m, &lid).as_ref() == Some(prior)).await,
        "at {} of {}",
        m.ledger(&lid).state.sequence,
        prior.sequence_number
    );
}

/// The event a relay that holds only the copy holds in the place of `e`: for an update (each one
/// with `all`, else those whose sha256(chain hash) is odd), its operator-flipped copy under a
/// stranger's name, with `e`'s tags and time (cl-deposits' twin bus, inspect/reader-poison-test.lisp).
fn twin_event(e: &nostr_sdk::Event, all: bool) -> Option<nostr_sdk::Event> {
    use base64::Engine as _;
    use bitcoin::hashes::{sha256, Hash};
    use deposits_core::tlv::{TlvDecode, TlvEncode};
    if e.kind.as_u16() != 9100 {
        return None;
    }
    let bytes = base64::engine::general_purpose::STANDARD.decode(&e.content).ok()?;
    let u = SignedLedgerUpdate::tlv_decode(&bytes).ok()?;
    if !all && sha256::Hash::hash(&u.chain_hash()).to_byte_array()[0] & 1 == 0 {
        return None;
    }
    let mut k = u.operator_id.serialize();
    k[0] ^= 1;
    let mut c = u.clone();
    c.operator_id = PublicKey::from_slice(&k).ok()?;
    let c = SignedLedgerUpdate::tlv_decode(&c.tlv_encode()).ok()?;
    if c.verify_authentic().is_err() || c == u {
        return None;
    }
    TWINS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let stranger = nostr_sdk::Keys::parse(&hex::encode([0x5e; 32])).unwrap();
    nostr_sdk::EventBuilder::new(
        e.kind,
        base64::engine::general_purpose::STANDARD.encode(c.tlv_encode()),
    )
    .tags(e.tags.clone())
    .custom_created_at(e.created_at)
    .sign_with_keys(&stranger)
    .ok()
}
static TWINS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static LIVE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A lapsed ledger's three members dispute it, confiscate, draw the lottery and one claims, all
/// over the relay: what each has seen of the others, who won, and who each then takes for the
/// ledger's operator.
/// `twin`: 0 on a plain relay, 1 on one that holds a copy in the place of about half the updates,
/// 2 of every update.
async fn live_dispute(parity: u8, twin: u8) {
    use super::named_dispute_tests::Spread;
    let _one = LIVE.lock().await; // TWINS is counted per world
    let s = Spread::of_parity(parity, &[], |relay| {
        if twin > 0 {
            super::test_net::swap(relay, move |e| twin_event(e, twin == 2));
        }
    })
    .await;
    // from here on, what the members publish as they go
    let before = TWINS.load(std::sync::atomic::Ordering::Relaxed);
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    quiet(&s.net.relay).await; // every entry and arm is on the relay
    s.mine(6); // the arm window closes
    let claim_pass = async || {
        for m in &s.ms {
            m.node.auto_reveal_on_confiscation().await;
            m.node.auto_lottery_claim_or_yield().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
    // deadlines load cannot beat (as Spread::confiscate); each ends as soon as its condition holds
    let patient = || std::time::Instant::now() + std::time::Duration::from_secs(300);
    let by = patient();
    while std::time::Instant::now() < by {
        if s.net.chain.spender(s.vault).is_some() {
            break;
        }
        s.ms[0].node.initiate_confiscations().await;
        s.ms[0].node.collect_confiscation_signatures().await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let tx = s.net.chain.spender(s.vault).expect("confiscated");
    s.mine(1);
    let h = s.net.chain.tip();
    // a read that a loaded machine cut short gives no verdict, and is made again: what is asserted
    // is what every member comes to read, within a deadline load cannot beat
    let by = patient();
    loop {
        let (mut drawn, mut excused) = (true, true);
        for m in &s.ms {
            let ups = m.node.fetch_settled_updates(&s.id).await;
            let manifests = m.node.arm_manifests(&s.id, 1, &ups, None).await.unwrap_or_default();
            let named = m.node.named_disputes(&ups, &manifests, Some(h)).await;
            drawn &= named.iter().any(|n| n.manifest.len() == 3);
            excused &= s.excused(m, &tx, h).await;
        }
        if (drawn && excused) || std::time::Instant::now() >= by {
            if !(drawn && excused) {
                for m in &s.ms {
                    super::named_dispute_tests::judged(&s, m, &tx, h).await; // says why
                }
            }
            assert!(drawn, "every member's arm is in a draw each member reads");
            assert!(excused, "each member excuses the confiscation");
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    let output = bitcoin::OutPoint::new(tx.compute_txid(), 0);
    let mut claim = None;
    let (by, mut blocks) = (patient(), 0);
    while std::time::Instant::now() < by {
        // forty blocks at most, as before; past them the passes go on without mining
        if blocks < 40 {
            s.mine(1);
            blocks += 1;
        }
        claim_pass().await;
        claim = s.net.chain.spender(output);
        if claim.is_some() {
            break;
        }
    }
    let claim = claim.expect("somebody won").compute_txid();
    let path = format!("lottery_claim_{claim}.hex");
    let w = s.ms.iter().position(|m| m.node.data_dir.join(&path).exists()).expect("the winner");
    let winner = s.ms[w].pk();
    s.mine(1);
    // every member comes to hold the winner's DisputeAcquire: the winner is its ledger's operator
    let follows = |m: &TestNode| {
        deposits_core::acceptance::same_party(&m.ledger(&s.id).state.operator_key, &winner)
    };
    let (by, mut blocks) = (patient(), 0);
    while std::time::Instant::now() < by {
        for m in &s.ms {
            m.node.auto_lottery_claim_or_yield().await;
            m.node.auto_post_win_cleanup().await;
            if !follows(m) {
                let _ = m.node.reimport_joined_ledger(&s.id).await;
            }
        }
        if s.ms.iter().all(follows) {
            break;
        }
        if blocks < 40 {
            s.mine(1);
            blocks += 1;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    for (i, m) in s.ms.iter().enumerate() {
        assert!(follows(m), "member {i} holds the winner's ({w}) DisputeAcquire");
    }
    let swapped = TWINS.load(std::sync::atomic::Ordering::Relaxed) - before;
    println!("live dispute (parity {parity:02x}, twin {twin}): winner {w}; copies in place of the dispute's own updates: {swapped}");
    if twin == 2 {
        assert!(swapped >= 6, "the relay held a copy in the place of each entry and each arm");
    }
}

/// The plain relay, for what the others are held to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_dispute_runs_to_its_winner() {
    live_dispute(2, 0).await;
}

/// A relay that holds a parity copy in the place of about half the updates (review 2026-12-23; the
/// cl-deposits twin bus, where the live ingest dropped a member's arm and the operator's update):
/// the dispute runs as on the plain relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_dispute_on_a_relay_of_copies_runs_as_on_the_plain_one() {
    live_dispute(2, 1).await;
}

/// And one that holds a copy in the place of every update: no member's entry, arm or acquire reaches
/// another as it was signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_dispute_on_a_relay_of_nothing_but_copies_runs_as_on_the_plain_one() {
    live_dispute(2, 2).await;
}

/// The same where every member's key has an odd y.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_dispute_of_odd_keys_runs_to_its_winner() {
    live_dispute(3, 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_dispute_of_odd_keys_on_a_relay_of_copies_runs_as_on_the_plain_one() {
    live_dispute(3, 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_dispute_of_odd_keys_on_a_relay_of_nothing_but_copies_runs_as_on_the_plain_one() {
    live_dispute(3, 2).await;
}

/// What the relay at `url` holds.
fn held(url: &str) -> Vec<nostr_sdk::Event> {
    let all = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let a = all.clone();
    super::test_net::lose(url, move |e| {
        a.lock().unwrap().push(e.clone());
        false
    });
    let v = all.lock().unwrap().clone();
    v
}

/// Wait until the relay at `url` has taken nothing new for a second and a half (five minutes at
/// most): what the nodes were publishing is there, however loaded the machine.
async fn quiet(url: &str) {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(300);
    let (mut n, mut same) = (held(url).len(), 0);
    while same < 3 && std::time::Instant::now() < until {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let now = held(url).len();
        same = if now == n { same + 1 } else { 0 };
        n = now;
    }
}

/// Have the relay at `url` hold exactly `events`.
fn hold(url: &str, events: Vec<nostr_sdk::Event>) {
    super::test_net::lose(url, |_| true);
    super::test_net::give(url, events);
}

/// The update `e` carries, if it carries one.
fn update_of(e: &nostr_sdk::Event) -> Option<SignedLedgerUpdate> {
    use base64::Engine as _;
    use deposits_core::tlv::TlvDecode;
    if e.kind.as_u16() != 9100 {
        return None;
    }
    let bytes = base64::engine::general_purpose::STANDARD.decode(&e.content).ok()?;
    SignedLedgerUpdate::tlv_decode(&bytes).ok()
}

/// "Windowed vs whole" (review 2026-12-23). After a dispute and its confiscation the relay's update
/// events are swapped, in place, for their operator-flipped copies (those whose sha256(chain hash)
/// is odd, the others, all of them). Every read a member makes of that relay gives, restored as the
/// node restores it, exactly what it gave of the plain relay: the dispute acts by name and by page
/// (`dispute_acts`), a window, the whole paged walk, the settled set. A fresh judge excuses the
/// confiscation and convicts no signer, as on the plain relay. Then each member's updates signed
/// again by the member (another nonce: a second encoding of one update, which only its signer can
/// make) stand beside the first, and half of that relay is swapped: the same verdicts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_read_of_a_relay_of_copies_is_the_plain_relays() {
    use super::named_dispute_tests::{convicts, judged, Spread};
    use bitcoin::hashes::{sha256, Hash};
    use deposits_core::tlv::TlvEncode;
    let _one = LIVE.lock().await;
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    let (tx, h) = s.confiscate(0).await;
    // the relay is copied once it holds all a judge needs: a fresh judge excuses the confiscation
    // (the manifests are there), and nothing more is coming
    let by = std::time::Instant::now() + std::time::Duration::from_secs(300);
    let mut seed = 110u8;
    while std::time::Instant::now() < by {
        seed += 1;
        if judged(&s, &s.net.node(seed.min(127)).await, &tx, h).await == (true, true) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    quiet(&s.net.relay).await;
    let url = s.net.relay.clone();
    let plain = held(&url);
    let xs: Vec<[u8; 32]> =
        s.ms.iter().map(|m| m.pk().x_only_public_key().0.serialize()).collect();
    let enc = |us: Vec<SignedLedgerUpdate>| {
        let mut v: Vec<Vec<u8>> = us.iter().map(|u| u.tlv_encode()).collect();
        v.sort();
        v.dedup();
        v
    };
    let reads = async || {
        let mut out: Vec<(String, Vec<Vec<u8>>)> = Vec::new();
        for (i, m) in s.ms.iter().enumerate() {
            let n = &m.node;
            out.push((format!("{i} acts"), enc(n.dispute_acts(&s.id, &xs).await.unwrap())));
            out.push((
                format!("{i} window"),
                enc(n.fetch_ledger_updates_window(&s.id, &[], None).await.updates),
            ));
            out.push((
                format!("{i} window of acts"),
                enc(n.fetch_ledger_updates_window(&s.id, &[54, 57], None).await.updates),
            ));
            out.push((format!("{i} whole"), enc(n.fetch_all_ledger_updates_paginated(&s.id).await)));
            out.push((format!("{i} settled"), enc(n.fetch_settled_updates(&s.id).await)));
            // the raw read by sequence: no node code calls it (only tests do), so there is no door of
            // the node's it passes; restored as the node restores a window, by its own seats
            let range = n.nostr.fetch_ledger_updates_range(&s.id, 0, u64::MAX).await.unwrap();
            out.push((
                format!("{i} range, restored by its seats"),
                enc(deposits_core::acceptance::one_per_update_from(range, &n.held_seats(&s.id))),
            ));
            // a catch-up of the ledger and of every member's fork of it from the relay: what the
            // member then holds, the ledger and each fork by its key
            let _ = n.reimport_joined_ledger(&s.id).await;
            let mut held: Vec<Vec<u8>> = {
                let ledgers = n.handler.ledgers.lock().unwrap();
                ledgers
                    .iter()
                    .filter(|(k, _)| k.starts_with(&s.id))
                    .flat_map(|(k, l)| {
                        let h = l.read().unwrap().history.clone();
                        h.into_iter().map(move |u| [k.as_bytes(), &u.tlv_encode()[..]].concat())
                    })
                    .collect()
            };
            held.sort();
            out.push((format!("{i} held after catch-up, forks too"), held));
        }
        out
    };
    let mut seed = 130u8;
    let mut verdicts = async || {
        seed += 2;
        let a = judged(&s, &s.net.node(seed).await, &tx, h).await;
        let b = convicts(&s, &s.net.node(seed + 1).await, &tx, h, &s.ms[0]).await;
        (a, b)
    };
    let reads0 = reads().await;
    let want = ((true, true), false);
    // a judge whose read a loaded machine cut short gives no verdict and is asked again (a fresh
    // judge each time), within a deadline load cannot beat; a verdict that is wrong stays wrong
    let mut settled = async |want: ((bool, bool), bool)| {
        let by = std::time::Instant::now() + std::time::Duration::from_secs(180);
        loop {
            let v = verdicts().await;
            if v == want || std::time::Instant::now() >= by {
                return v;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    };
    let v0 = settled(want).await;
    assert_eq!(v0, want, "the plain relay: excused, and no signer convicted");
    for (name, r) in &reads0 {
        assert!(!r.is_empty(), "{name}: the plain relay gives something");
    }
    assert!(reads0[0].1.len() >= 6, "each member's entry and arm are among the acts");
    let odd = |u: &SignedLedgerUpdate| sha256::Hash::hash(&u.chain_hash()).to_byte_array()[0] & 1 == 1;
    let swapped = |base: &[nostr_sdk::Event], pick: &dyn Fn(&SignedLedgerUpdate) -> bool| {
        let mut n = 0;
        let v: Vec<nostr_sdk::Event> = base
            .iter()
            .map(|e| match update_of(e).filter(|u| pick(u)).and_then(|_| twin_event(e, true)) {
                Some(t) => {
                    n += 1;
                    t
                }
                None => e.clone(),
            })
            .collect();
        (v, n)
    };
    let picks: [(&str, Box<dyn Fn(&SignedLedgerUpdate) -> bool>); 3] = [
        ("the odd half", Box::new(odd)),
        ("the other half", Box::new(move |u| !odd(u))),
        ("every update", Box::new(|_| true)),
    ];
    for (name, pick) in &picks {
        let (events, n) = swapped(&plain, pick.as_ref());
        assert!(n > 0, "{name}: copies were put in");
        hold(&url, events);
        let got = reads().await;
        let differing: Vec<&String> = reads0
            .iter()
            .zip(got.iter())
            .filter(|(a, b)| a.1 != b.1)
            .map(|(a, _)| &a.0)
            .collect();
        assert!(differing.is_empty(), "{name} swapped for copies ({n}): these reads differ: {differing:?}");
        assert_eq!(settled(v0).await, v0, "{name} swapped for copies: the verdicts");
        println!("relay of copies, {name}: {n} copies in place; {} reads equal; verdicts equal", got.len());
    }
    // every member's own updates signed again by it, beside the first
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let stranger = nostr_sdk::Keys::parse(&hex::encode([0x5e; 32])).unwrap();
    let mut again = Vec::new();
    for e in &plain {
        let Some(u) = update_of(e) else { continue };
        let Some(m) = s.ms.iter().find(|m| deposits_core::acceptance::same_party(&m.pk(), &u.operator_id))
        else {
            continue;
        };
        let mut r = u.clone();
        r.operator_signature = *secp
            .sign_schnorr_with_aux_rand(
                &bitcoin::secp256k1::Message::from_digest(u.operator_digest()),
                &m.kp,
                &[7; 32],
            )
            .as_ref();
        assert!(r.verify_authentic().is_ok() && r != u, "signed again, another signature");
        use base64::Engine as _;
        again.push(
            nostr_sdk::EventBuilder::new(
                e.kind,
                base64::engine::general_purpose::STANDARD.encode(r.tlv_encode()),
            )
            .tags(e.tags.clone())
            .custom_created_at(e.created_at)
            .sign_with_keys(&stranger)
            .unwrap(),
        );
    }
    assert!(again.len() >= 6, "each member's entry and arm were signed again");
    let mut beside = plain.clone();
    beside.extend(again.iter().cloned());
    hold(&url, beside.clone());
    assert_eq!(settled(v0).await, v0, "every member's updates signed again beside them: the verdicts");
    let (events, n) = swapped(&beside, &odd);
    hold(&url, events);
    assert_eq!(settled(v0).await, v0, "and the odd half of that relay swapped for copies ({n}): the verdicts");
    println!("signed again: {} updates beside the first; verdicts equal, also with {n} copies in place", again.len());
}

/// A set that holds a ledger's `LedgerOpen` only as its parity copy still has its origin, and the
/// operator is the key the operation names (whole-lib runs 2026-12-23: with another test's
/// `SYNTHETIC_ORIGIN` set, the copy's header key was taken, and the confiscation's change went to
/// the hash of the key's other form).
#[test]
fn a_copy_of_the_ledger_open_names_the_operator_the_operation_names() {
    let op = kp(1);
    let c = Chain::open(&op, "bcrt1qorigin", 0, 0);
    let of = |u: &SignedLedgerUpdate| {
        deposits_core::custody::Custody::of(std::slice::from_ref(u)).map(|c| c.operator())
    };
    assert_eq!(of(&c.updates[0]), Some(op.public_key()), "the update itself");
    let mut copy = c.updates[0].clone();
    let mut k = copy.operator_id.serialize();
    k[0] ^= 1;
    copy.operator_id = PublicKey::from_slice(&k).unwrap();
    assert!(copy.verify_authentic().is_ok());
    assert_eq!(of(&copy), Some(op.public_key()), "its parity copy");
}
