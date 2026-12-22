//! DEP-08 §Receive Authorization, on a whole operator with its quorum: a deposit that asks for it takes
//! no offer, invoice or incoming transfer without its owner's `receive_witness`, and `deposit_open` keeps
//! what it asked. (cl-deposits inspect/receive-witness-test.lisp is the same, on its operator.)
use super::acquisition_tests::kp;
use super::pending_ids_tests::{dep, desc, ledger_with, lock, params, ALICE, BOB, MALLORY};

/// What a wallet sends: `key`'s signature of the receive of Bob's deposit (of `transfer`, when given).
fn witness(key: u8, transfer: Option<[u8; 32]>) -> serde_json::Value {
    let sighash = deposits_core::dep16::operations::receive_op_sighash(
        &dep(BOB),
        1,
        100_000,
        transfer.as_ref().map(|t| &t[..]),
    );
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let sig = secp.sign_ecdsa(
        &bitcoin::secp256k1::Message::from_digest(sighash),
        &kp(key).secret_key(),
    );
    serde_json::json!({
        "nonce": 1, "expiry": 100_000,
        "signatures": { kp(key).public_key().to_string(): hex::encode(sig.serialize_compact()) },
    })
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
    let p = params(&lock(1, ALICE, BOB, 1_000_000, id));
    assert!(
        on_the_witness(l.ask("transfer_lock", p.clone()).await),
        "none"
    );
    assert!(
        on_the_witness(
            l.ask("transfer_lock", with(p.clone(), witness(MALLORY, Some(id))))
                .await
        ),
        "a stranger's"
    );
    assert!(
        on_the_witness(
            l.ask("transfer_lock", with(p.clone(), witness(BOB, None)))
                .await
        ),
        "one for no transfer"
    );
    assert!(
        on_the_witness(
            l.ask(
                "transfer_lock",
                with(p.clone(), witness(BOB, Some([0xd2; 32])))
            )
            .await
        ),
        "another transfer's"
    );
    assert_eq!(l.locked(ALICE), 0, "nothing was locked");
    l.ask("transfer_lock", with(p, witness(BOB, Some(id))))
        .await
        .unwrap();
    assert!(l.locked(ALICE) > 0, "with the owner's it is locked");
    // an invoice and an offer: refused on the witness, and with it not on the witness (the harness has
    // no Lightning node or Esplora to make either)
    let inv = serde_json::json!({"deposit_id": hex::encode(dep(BOB)), "amount_msats": 1000});
    let off = serde_json::json!({"descriptor": desc(BOB), "max_sats": 2000, "min_sats": 1, "blocks_valid": 144});
    for (action, p) in [("make_invoice", inv), ("make_offer", off)] {
        assert!(
            on_the_witness(l.ask(action, p.clone()).await),
            "{action}: none"
        );
        assert!(
            on_the_witness(l.ask(action, with(p.clone(), witness(MALLORY, None))).await),
            "{action}: a stranger's"
        );
        assert!(
            on_the_witness(l.ask(action, with(p.clone(), witness(BOB, Some(id)))).await),
            "{action}: a transfer's"
        );
        let r = l.ask(action, with(p, witness(BOB, None))).await;
        assert!(!on_the_witness(r.clone()), "{action}: the owner's: {r:?}");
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
