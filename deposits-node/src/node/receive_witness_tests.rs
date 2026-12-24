//! DEP-08 §Receive Authorization, on a whole operator with its quorum: a deposit that asks for it takes
//! no offer, invoice or incoming transfer without its owner's `receive_witness`, and `deposit_open` keeps
//! what it asked. (cl-deposits inspect/receive-witness-test.lisp is the same, on its operator.)
use super::acquisition_tests::kp;
use super::pending_ids_tests::{dep, desc, ledger_with, lock, params, ALICE, BOB, MALLORY};

use deposits_core::dep16::operations::{network_name, receive_op_sighash, ReceiveRequest, ReceiveScope};

/// The tip the operator judges at, and the expiry a wallet signs there.
fn tip_of(l: &super::pending_ids_tests::L) -> u32 {
    l.op.node.wallet.get_block_height().unwrap_or(0)
}

/// What a wallet sends: `key`'s signature of the receive by Bob's deposit of `asked` on `l`'s
/// ledger, under `nonce`, good until `expiry`.
fn witness_for(
    l: &super::pending_ids_tests::L,
    key: u8,
    asked: ReceiveRequest,
    nonce: u64,
    expiry: u32,
) -> serde_json::Value {
    let scope = ReceiveScope {
        ledger_id: hex::decode(&l.id).unwrap().try_into().unwrap(),
        network: network_name(l.op.node.wallet.network()),
        request: asked,
    };
    let sighash = receive_op_sighash(&dep(BOB), nonce, expiry, &scope);
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let sig = secp.sign_ecdsa(
        &bitcoin::secp256k1::Message::from_digest(sighash),
        &kp(key).secret_key(),
    );
    serde_json::json!({
        "nonce": nonce, "expiry": expiry,
        "signatures": { kp(key).public_key().to_string(): hex::encode(sig.serialize_compact()) },
    })
}

fn witness(l: &super::pending_ids_tests::L, key: u8, asked: ReceiveRequest, nonce: u64) -> serde_json::Value {
    witness_for(l, key, asked, nonce, tip_of(l) + 144)
}

fn with(mut p: serde_json::Value, w: serde_json::Value) -> serde_json::Value {
    p["receive_witness"] = w;
    p
}

fn on_the_witness(r: Result<(), String>) -> bool {
    matches!(r, Err(e) if e.contains("receive_witness"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flagged_deposit_is_credited_on_request_only_with_its_owners_witness() {
    // An invoice not refused goes on to Lightning, which the process environment names: our own fake,
    // held as every test with one holds it. Without it, ours reached the bridge test's fake LND, which
    // counts any request it does not know as a payment ("nothing is paid against a forged lock", seen
    // once in a full run, 2026-12-22).
    let (_lnd, _one) = super::ln_settle_tests::fake_lnd().await;
    let l = ledger_with(true).await;
    // an incoming transfer
    let id = [0xd1; 32];
    let t = |id: &'static [u8; 32]| ReceiveRequest::Transfer { transfer_id: id };
    let inv = ReceiveRequest::Invoice { amount_msats: 1000 };
    let p = params(&lock(1, ALICE, BOB, 1_000_000, id));
    assert!(on_the_witness(l.ask("transfer_lock", p.clone()).await), "none");
    for (w, what) in [
        (witness(&l, MALLORY, t(&[0xd1; 32]), 1), "a stranger's"),
        (witness(&l, BOB, inv, 1), "an invoice's"),
        (witness(&l, BOB, t(&[0xd2; 32]), 1), "another transfer's"),
        (witness_for(&l, BOB, t(&[0xd1; 32]), 1, tip_of(&l) + 1009), "one past the window"),
    ] {
        assert!(on_the_witness(l.ask("transfer_lock", with(p.clone(), w)).await), "{what}");
    }
    assert_eq!(l.locked(ALICE), 0, "nothing was locked");
    l.ask("transfer_lock", with(p, witness(&l, BOB, t(&[0xd1; 32]), 1)))
        .await
        .unwrap();
    assert!(l.locked(ALICE) > 0, "with the owner's it is locked");
    // another lock, with the witness already taken: its nonce is spent, whatever it signs
    let p2 = params(&lock(2, ALICE, BOB, 1_000_000, [0xd3; 32]));
    let r = l.ask("transfer_lock", with(p2, witness(&l, BOB, t(&[0xd3; 32]), 1))).await;
    assert!(
        matches!(&r, Err(e) if e.contains("used already")),
        "a spent nonce: {r:?}"
    );
    // an invoice and an offer: refused on the witness, and with it not on the witness (the harness has
    // no Esplora to make an offer); then the same witness again is refused
    let off = ReceiveRequest::Offer {
        max_sats: 2000,
        min_sats: 1,
        blocks_valid: 144,
        descriptor: Box::leak(desc(BOB).into_boxed_str()),
    };
    let other_off = ReceiveRequest::Offer {
        max_sats: 3000,
        min_sats: 1,
        blocks_valid: 144,
        descriptor: Box::leak(desc(BOB).into_boxed_str()),
    };
    let inv_p = serde_json::json!({"deposit_id": hex::encode(dep(BOB)), "amount_msats": 1000});
    let off_p = serde_json::json!({"descriptor": desc(BOB), "max_sats": 2000, "min_sats": 1, "blocks_valid": 144});
    for (n, action, p, asked, other) in [
        (10, "make_invoice", inv_p, inv, ReceiveRequest::Invoice { amount_msats: 999 }),
        (20, "make_offer", off_p, off, other_off),
    ] {
        assert!(on_the_witness(l.ask(action, p.clone()).await), "{action}: none");
        for (w, what) in [
            (witness(&l, MALLORY, asked, n), "a stranger's"),
            (witness(&l, BOB, t(&[0xd1; 32]), n), "a transfer's"),
            (witness(&l, BOB, other, n), "one for another request"),
            (witness_for(&l, BOB, asked, n, tip_of(&l) + 1009), "one past the window"),
            (witness_for(&l, BOB, asked, n, u32::MAX), "one that never expires"),
        ] {
            assert!(on_the_witness(l.ask(action, with(p.clone(), w)).await), "{action}: {what}");
        }
        let ok = witness(&l, BOB, asked, n);
        let r = l.ask(action, with(p.clone(), ok.clone())).await;
        assert!(!on_the_witness(r.clone()), "{action}: the owner's: {r:?}");
        // another request for the same thing (the same request twice is one event, answered once)
        let mut again = with(p, ok);
        again["description"] = serde_json::json!("again");
        let r = l.ask(action, again).await;
        assert!(
            matches!(&r, Err(e) if e.contains("used already")),
            "{action}: the same witness again: {r:?}"
        );
    }
    // Alice's deposit did not ask: an invoice to it is not refused on a witness
    let r = l
        .ask(
            "make_invoice",
            serde_json::json!({"deposit_id": hex::encode(dep(ALICE)), "amount_msats": 1000}),
        )
        .await;
    assert!(!on_the_witness(r.clone()), "{r:?}");
}

/// The vector's sequences: one operator's memory of spent nonces, which a restart reads back from
/// disk (cl-deposits inspect/receive-witness-test.lisp runs the same).
#[test]
fn receive_witness_vector_sequences() {
    let text = include_str!("../../../deposits-protocol/tests/vectors/receive_witness.json");
    let v: serde_json::Value = serde_json::from_str(text).unwrap();
    let seqs = v["sequences"].as_array().unwrap();
    assert!(seqs.len() >= 10);
    let mut wrong = Vec::new();
    for c in seqs {
        let dir = tempfile::tempdir().unwrap();
        let open = || {
            super::receive_nonces::ReceiveNonces::open(Some(dir.path()))
                .unwrap()
                .compacting_always()
        };
        // two operator instances on the one data dir (`instance`)
        let mut nonces = [open(), open()];
        let ledger = c["ledger_id"].as_str().unwrap();
        let deposit = c["deposit_id"].as_str().unwrap();
        for (i, st) in c["steps"].as_array().unwrap().iter().enumerate() {
            if st["restart_before"].as_bool().unwrap() {
                nonces = [open(), open()];
            }
            let height = st["height"].as_u64().unwrap() as u32;
            let w = &st["receive_witness"];
            let refused = deposits_core::receive_witness_vector::refusal(c, &st["request"], w, height);
            let ok = refused.is_none()
                && nonces[st["instance"].as_u64().unwrap() as usize]
                    .spend(
                        ledger,
                        deposit,
                        w["nonce"].as_u64().unwrap(),
                        w["expiry"].as_u64().unwrap() as u32,
                        height,
                    )
                    .is_ok();
            if ok != st["accepted"].as_bool().unwrap() {
                wrong.push(format!("{}, step {}: {:?}", c["name"].as_str().unwrap(), i + 1, refused));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deposit_open_keeps_what_the_owner_asked() {
    let l = ledger_with(false).await;
    for (k, asks) in [(0x67u8, true), (0x68u8, false)] {
        let p = serde_json::json!({"descriptor": desc(k), "receive_requires_sig": asks});
        l.ask("deposit_open", p).await.unwrap();
        assert_eq!(
            l.op.ledger(&l.id).state.deposits[&dep(k)].receive_requires_sig,
            asks
        );
    }
}

/// One signed request delivered twice (a relay's redelivery, or a resend past the operator's
/// memory of the event ids it has handled) makes one invoice: the second delivery finds the
/// witness's nonce spent. And an unchanged resend through the relay is one event: the same
/// event id, handled once, its answer fetched again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_request_delivered_twice_makes_one_invoice() {
    let (lnd, _one) = super::ln_settle_tests::fake_lnd().await;
    let l = ledger_with(true).await;
    let asked = ReceiveRequest::Invoice { amount_msats: 1000 };
    let p = with(
        serde_json::json!({"deposit_id": hex::encode(dep(BOB)), "amount_msats": 1000}),
        witness(&l, BOB, asked, 40),
    );
    let mut req = super::acquisition_tests::request("make_invoice", &l.id, p.clone());
    req.event_id = "ab".repeat(32);
    let before = lnd.lock().unwrap().invoices_added.len();
    let (ok, _, e) = l.op.node.process_make_invoice_request(&req).await;
    assert!(ok, "the first delivery: {e:?}");
    let (ok, _, e) = l.op.node.process_make_invoice_request(&req).await;
    assert!(!ok, "the second delivery is refused");
    assert!(e.as_deref().unwrap_or("").contains("used already"), "{e:?}");
    assert_eq!(lnd.lock().unwrap().invoices_added.len() - before, 1, "one invoice");
    // through the relay: the same signed event, twice
    let t = crate::nostr::NostrTransport::new(kp(0x31).secret_key(), vec![l.net.relay.clone()])
        .await
        .unwrap();
    let p2 = with(
        serde_json::json!({"deposit_id": hex::encode(dep(BOB)), "amount_msats": 1000}),
        witness(&l, BOB, asked, 41),
    );
    let ev = t.signed_ledger_request(&l.id, "make_invoice", p2).unwrap();
    let before = lnd.lock().unwrap().invoices_added.len();
    for _ in 0..2 {
        t.send_signed_ledger_request(&l.id, ev.clone()).await.unwrap();
    }
    let id = ev.id.to_hex();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(25);
    let mut answer = None;
    while answer.is_none() && std::time::Instant::now() < end {
        let _ = t.process_events_with_timeout(20).await;
        answer = t.fetch_response(&id).await.ok().flatten();
    }
    let answer = answer.expect("an answer");
    assert!(answer.success, "{:?}", answer.error);
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert_eq!(lnd.lock().unwrap().invoices_added.len() - before, 1, "one invoice for one event");
}
