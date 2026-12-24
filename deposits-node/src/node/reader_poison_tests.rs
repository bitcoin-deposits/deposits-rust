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
