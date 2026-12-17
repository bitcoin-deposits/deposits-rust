//! DEP-20 §8.3 migrations across a custody change (DEP-06 Phase 4), over whole nodes: the winner
//! rotates again after a confiscation over a credited migration, and a migration it accepts itself
//! is credited and spliced like any receiver's. (As cl-deposits' `inspect/swept-migration-test.lisp`.)

use super::*;
use deposits_core::messages::{encode_manifest, ManifestEntry};
use deposits_core::types::SignedLedgerUpdate;
use deposits_core::TlvEncode;

/// A source's chain whose `DormancyNotice` carries `accept`, and whose `QuorumBegin`, its last
/// update, migrates `entry` to `to`, at output 0 of `made`; both around `height`.
pub(super) fn migrated(
    accept: &SignedLedgerUpdate,
    to: bitcoin::secp256k1::PublicKey,
    manifest_hash: [u8; 32],
    entry: &ManifestEntry,
    made: OutPoint,
    height: u32,
) -> Chain {
    let source = kp(40);
    let mut src = Chain::open(&source, "bcrt1qsource", 0, 0);
    let notice = LedgerOperation::DormancyNotice {
        rotation_height: height + 50,
        migration_receiver: Some(to),
        manifest_hash: Some(manifest_hash),
        migration_manifest: vec![entry.clone()],
        dormancy_accept: Some(accept.tlv_encode()),
        premium: None,
        receiver_quorum_begin: None,
    };
    src.push(&source, notice, height, &[]);
    let spec = VaultSpec {
        members: vec![kp(41).public_key().to_string()],
        quorum_expiry: 9000,
        ledger_hash: hex::encode([1; 32]),
        protocol_version: deposits_core::ruleset::CURRENT.into(),
    };
    let mut qb = begin("bcrt1qnew".into(), made, &spec, Vec::new(), 0, 0);
    if let LedgerOperation::QuorumBegin {
        consumed_notice,
        migration_manifest,
        migration_receiver,
        migration_vout,
        ..
    } = &mut qb
    {
        let nu = src.updates.last().unwrap();
        *consumed_notice = Some(bitcoin::hashes::sha256::Hash::hash(&nu.message).to_byte_array());
        *migration_manifest = vec![entry.clone()];
        *migration_receiver = Some(to);
        *migration_vout = Some(made.vout);
    }
    src.push(&source, qb, height + 10, &[]);
    src
}

fn entry(seed: u8) -> ManifestEntry {
    let descriptor = format!("pk({})", kp(seed).public_key());
    ManifestEntry {
        deposit_id: deposits_core::compute_deposit_id(&descriptor),
        amount: 1_000_000,
        fees: Default::default(),
        descriptor,
    }
}

fn manifest_hash(e: &ManifestEntry) -> [u8; 32] {
    bitcoin::hashes::sha256::Hash::hash(&encode_manifest(std::slice::from_ref(e))).to_byte_array()
}

/// A ledger whose deposed operator had accepted and credited a migration, its output not spliced,
/// and swept by the confiscation or not.
async fn world(swept: bool) -> World {
    let before = |net: &TestNet, c: &mut Chain, op: &Keypair, signers: &[&Keypair]| {
        let Some(LedgerOperation::QuorumBegin { reserves_id, .. }) = ops(&c.updates)
            .into_iter()
            .rfind(|o| matches!(o, LedgerOperation::QuorumBegin { .. }))
        else {
            panic!("no vault")
        };
        let vault = reserves_id
            .parse::<bitcoin::Address<_>>()
            .unwrap()
            .assume_checked()
            .script_pubkey();
        let e = entry(95);
        let accept = LedgerOperation::DormancyAccept {
            premium_deposit: None,
            exit_address: vault.to_bytes(),
            expires_at_height: 800,
            manifest_hash: manifest_hash(&e),
            offer_event_id: [0; 32],
            accepted_total: e.amount,
            source_ledger_id: None,
        };
        c.push(op, accept, 310, signers);
        let made = net.chain.fund_at(330, vault, 1000);
        let accept = c.updates.last().unwrap().clone();
        let src = migrated(&accept, op.public_key(), manifest_hash(&e), &e, made, 320);
        let n = src.updates.len();
        let credit = LedgerOperation::MigrationCredit {
            source_notice_update: src.updates[n - 2].tlv_encode(),
            source_qb_update: src.updates[n - 1].tlv_encode(),
            confiscation_tx: None,
        };
        c.push(op, credit, 340, signers);
        swept.then_some(made).into_iter().collect()
    };
    World::after(4, 2_000_000_000, 49_000_000, &[], before, |_| Vec::new()).await
}

async fn rotates_after(swept: bool) {
    let w = world(swept).await;
    rotates_again(&w).await;
    for t in w.everyone() {
        assert_eq!(
            t.ledger(&w.id).state.deposits[&entry(95).deposit_id].balance,
            1_000_000
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_winner_rotates_again_after_its_confiscation_swept_a_migration() {
    rotates_after(true).await;
}

/// One confirmed too late for the confiscation is at the old vault's script: not the winner's to
/// splice either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_winner_rotates_again_after_a_migration_its_confiscation_did_not_sweep() {
    rotates_after(false).await;
}

/// A dormancy action as the winner's own CLI asks it.
async fn own(w: &World, action: &str, params: serde_json::Value) -> Result<String, String> {
    let mut r = request(action, &w.id, params);
    r.sender = hex::encode(w.w.pk().x_only_public_key().0.serialize());
    let (ok, done, why) = w.w.node.process_dormancy_request(&r).await;
    if ok {
        Ok(done.unwrap_or_default())
    } else {
        Err(why.unwrap_or_default())
    }
}

/// The confiscation its ledger was won by is still the last one it names: nothing of a migration
/// the winner accepts since is that confiscation's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_winner_credits_and_splices_a_migration_of_its_own() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    rotates_again(&w).await;
    w.mine(3);
    let e = entry(94);
    let tip = w.net.chain.tip();
    let accepted = own(
        &w,
        "dormancy_accept",
        serde_json::json!({
            "manifest": hex::encode(encode_manifest(std::slice::from_ref(&e))),
            "total_msats": e.amount,
        }),
    )
    .await;
    accepted.unwrap();
    let l = w.w.ledger(&w.id);
    let accept = l.history.last().unwrap().clone();
    let vault = ScriptBuf::from_bytes(l.state.dormancy_accept.clone().unwrap().spk);
    let made = w.net.chain.fund(vault, 1000);
    let src = migrated(&accept, w.w.pk(), manifest_hash(&e), &e, made, tip);
    for u in &src.updates {
        w.publish(&w.w, u).await;
    }
    let source = hex::encode(src.id);
    // a publish returns once the update is on its socket, and the credit reads the chain over
    // another: wait until the relay serves all of it
    for _ in 0..100 {
        if w.w.node.receiver_history(&source).await.len() == src.updates.len() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let credited = own(
        &w,
        "dormancy_credit",
        serde_json::json!({ "source": source }),
    )
    .await;
    credited.unwrap();
    let state = w.w.ledger(&w.id).state;
    assert_eq!(state.deposits[&e.deposit_id].balance, e.amount);
    let at = (made.txid.to_byte_array(), made.vout);
    assert_eq!(state.dormancy_accept.unwrap().outpoint, Some(at));
    in_step(&w).await;

    let no = rotated(&w).await.unwrap_err();
    assert!(no.contains("spliced"), "{no}");
    let splices = &w.w.node.handler.requested_splices;
    splices.lock().unwrap().insert(w.id.clone(), at);
    rotated(&w).await.unwrap();
    in_step(&w).await;
    assert!(w.net.chain.spender(made).is_some());
    for t in w.everyone() {
        assert!(t.ledger(&w.id).state.dormancy_accept.is_none());
    }
}
