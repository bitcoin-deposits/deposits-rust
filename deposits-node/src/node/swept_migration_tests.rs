//! DEP-20 §8.3 migrations across a custody change (DEP-06 Phase 4), over whole nodes: the winner
//! rotates again after a confiscation over a credited migration, and a migration it accepts itself
//! is credited and spliced like any receiver's. (As cl-deposits' `inspect/swept-migration-test.lisp`.)

use super::*;
use deposits_core::messages::{encode_manifest, ManifestEntry};
use deposits_core::types::SignedLedgerUpdate;
use deposits_core::{TlvDecode, TlvEncode};

/// A source's chain whose `DormancyNotice` carries `accept`, and whose `QuorumBegin`, its last
/// update, migrates `entry` to `to`, at output 0 of `made`; both around `height`.
pub(in crate::node) fn migrated(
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
        assert_eq!(t.ledger(&w.id).state.deposits[&entry(95).deposit_id].balance, 1_000_000);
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
    let e = super::super::sweep_3_tests::entry(94, 420_000);
    let mut src = super::super::sweep_3_tests::source(&w.net, &kp(40), &e);
    let accepted = own(
        &w,
        "dormancy_accept",
        serde_json::json!({
            "manifest": hex::encode(encode_manifest(std::slice::from_ref(&e))),
            "total_msats": e.amount,
            "source": hex::encode(src.id),
        }),
    )
    .await;
    accepted.unwrap();
    let l = w.w.ledger(&w.id);
    let accept = l.history.last().unwrap().clone();
    let vaulted = l.history.iter().rfind(|u| {
        matches!(LedgerOperation::tlv_decode(&u.message), Ok(LedgerOperation::QuorumBegin { .. }))
    });
    let made = super::super::sweep_3_tests::migrates(
        &w.net,
        &mut src,
        &kp(40),
        &accept,
        vaulted.unwrap(),
        &e,
    );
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
    let credited = own(&w, "dormancy_credit", serde_json::json!({ "source": source })).await;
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

/// One of the three members' records of a migration (none: it holds no such evidence).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Says {
    Nothing,
    /// The source's own notice and `QuorumBegin`.
    Real,
    /// Its own of a deposit of its own, over 400 sats it paid the vault.
    Invented,
    /// Its own of that, with the accepted manifest offered.
    InventedUnderTheManifest,
    /// Its own over the migration's real output, to the same deposit, with more sats.
    RealWithMore,
    /// The same as the source's, of an output paid somewhere the vault's quorum cannot spend.
    Elsewhere,
}

/// The sats the confiscation pays the migrated deposit, and the liar, and how many inputs it has.
async fn confiscated_with(real: bool, says: [Says; 3]) -> (Vec<u64>, u64, usize) {
    use super::super::sweep_3_tests as s3;
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    let qb = rotates_again(&w).await;
    w.mine(3);
    let e = s3::entry(94, 420_000);
    let mut src = s3::source(&w.net, &kp(40), &e);
    let params = serde_json::json!({
        "manifest": hex::encode(encode_manifest(std::slice::from_ref(&e))),
        "total_msats": e.amount,
        "source": hex::encode(src.id),
    });
    own(&w, "dormancy_accept", params).await.unwrap();
    in_step(&w).await;
    let l = w.w.ledger(&w.id);
    let accept = l.history.last().unwrap().clone();
    let rqb = l.history.iter().rfind(|u| {
        matches!(LedgerOperation::tlv_decode(&u.message), Ok(LedgerOperation::QuorumBegin { .. }))
    });
    let vault = ScriptBuf::from_bytes(l.state.dormancy_accept.clone().unwrap().spk);
    let made = real.then(|| s3::migrates(&w.net, &mut src, &kp(40), &accept, rqb.unwrap(), &e));
    let seated = w.vault_of(&qb).3;
    let members = w.ms.iter().filter(|m| seated.contains(&m.pk()));
    let (id, lie, offered) = (src.id, s3::entry(77, 9_000_000), [e.clone()]);
    for (m, say) in members.zip(says) {
        let own = |script: ScriptBuf, sats| w.net.chain.fund(script, sats);
        let more = ManifestEntry { amount: 4_200_000, ..e.clone() };
        let c = match say {
            Says::Nothing => continue,
            Says::Real => src.clone(),
            Says::Invented => {
                let lie = [lie.clone()];
                s3::forged(id, &accept, &lie, &lie, own(vault.clone(), 400))
            }
            Says::InventedUnderTheManifest => {
                let at = own(vault.clone(), 400);
                s3::forged(id, &accept, &offered, &[lie.clone()], at)
            }
            Says::RealWithMore => s3::forged(id, &accept, &offered, &[more], made.unwrap()),
            Says::Elsewhere => {
                s3::forged(id, &accept, &offered, &offered, own(m.script(), 420))
            }
        };
        // What it records is what its own copy of the source says; nobody else has any.
        m.hold(&src);
        let copy = m.node.handler.ledgers.lock().unwrap()[&hex::encode(id)].clone();
        copy.write().unwrap().history = c.updates;
    }
    let tx = cheats_and_is_confiscated(&w, &qb).await;
    let paid = |seed: u8| {
        let key = kp(seed).x_only_public_key().0;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let to = ScriptBuf::new_p2tr(&secp, key, None);
        let outs = tx.output.iter().filter(move |o| o.script_pubkey == to);
        outs.map(|o| o.value.to_sat()).collect::<Vec<_>>()
    };
    (paid(94), paid(77).iter().sum(), tx.input.len())
}

/// Nothing migrated. One member's word for a migration of 9,000 sats to itself was paid out of the
/// vault (sweep 3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confiscation_pays_no_migration_one_member_invented() {
    use Says::*;
    let got = confiscated_with(false, [Invented, Nothing, Nothing]).await;
    assert_eq!(got, (vec![], 0, 1));
}

/// The migration one honest member recorded is swept and paid, once, whatever the others recorded,
/// and none of theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confiscation_pays_the_recorded_migration_whatever_stands_beside_it() {
    use Says::*;
    let mut seen = Vec::new();
    for says in [
        [Nothing, Real, Nothing],
        [Real, Real, Real],
        [Invented, RealWithMore, Real],
        [InventedUnderTheManifest, Real, Elsewhere],
    ] {
        let (paid, liar, inputs) = confiscated_with(true, says).await;
        assert_eq!((paid.len(), liar, inputs), (1, 0, 2), "{says:?}");
        seen.push(paid[0]);
    }
    assert!(seen[0] > 0 && seen.iter().all(|s| *s == seen[0]), "{seen:?}");
}

/// cl-deposits docs/RULINGS.md 15: an accept names its source, at the receiver's door and before its
/// members' signatures.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_accept_that_names_no_source_is_refused() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    rotates_again(&w).await;
    let e = entry(94);
    let params = serde_json::json!({
        "manifest": hex::encode(encode_manifest(std::slice::from_ref(&e))),
        "total_msats": e.amount,
    });
    let no = own(&w, "dormancy_accept", params).await.unwrap_err();
    assert!(no.contains("source"), "{no}");
    let state = w.w.ledger(&w.id).state;
    assert!(state.dormancy_accept.is_none());
    let vault = state.reserves_key.parse::<bitcoin::Address<_>>().unwrap();
    let accept = LedgerOperation::DormancyAccept {
        premium_deposit: None,
        exit_address: vault.assume_checked().script_pubkey().to_bytes(),
        expires_at_height: w.net.chain.tip() + 288,
        manifest_hash: manifest_hash(&e),
        offer_event_id: [0; 32],
        accepted_total: e.amount,
        source_ledger_id: None,
    };
    let no = cosign_refusal(&w, &accept).await.unwrap();
    assert!(no.contains("source ledger"), "{no}");
}

/// A source that pays its migration and keeps its `QuorumBegin` to itself until its receiver's
/// deadline has passed: shown the proof, the receiver credits the migration, and no member enters.
/// Left unanswered, every member does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receiver_answers_a_migration_kept_from_it() {
    use super::super::sweep_3_tests as s3;
    use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
    for answers in [true, false] {
        let w = World::new(4, 2_000_000_000, 49_000_000).await;
        let began = rotates_again(&w).await;
        w.mine(3);
        let e = s3::entry(94, 420_000);
        let mut src = s3::source(&w.net, &kp(40), &e);
        let params = serde_json::json!({
            "manifest": hex::encode(encode_manifest(std::slice::from_ref(&e))),
            "total_msats": e.amount,
            "source": hex::encode(src.id),
        });
        own(&w, "dormancy_accept", params).await.unwrap();
        let l = w.w.ledger(&w.id);
        let accept = l.history.last().unwrap().clone();
        let is_qb = |u: &&deposits_core::SignedLedgerUpdate| {
            matches!(LedgerOperation::tlv_decode(&u.message), Ok(LedgerOperation::QuorumBegin { .. }))
        };
        let rqb = l.history.iter().rfind(is_qb).unwrap();
        s3::migrates(&w.net, &mut src, &kp(40), &accept, rqb, &e);
        let paid = w.net.chain.tip();
        w.mine(80);
        // anything it signs past its deadline
        let goes_on = LedgerOperation::QuorumJoin {
            operator_id: w.w.pk(),
            ledger_id: "x".into(),
            membership_expires: 5000,
        };
        w.w.node.commit_operation(&w.id, goes_on).await.unwrap();
        in_step(&w).await;
        let history = w.w.ledger(&w.id).history;
        let (notice, qb) = s3::pair(&src);
        let proof = FraudProof {
            proof_type: FraudProofType::UncreditedOnchainPayment,
            accused: w.w.pk().to_string(),
            ledger_id: w.id.clone(),
            evidence: FraudEvidence::UncreditedMigration {
                source_notice_update: hex::encode(notice),
                source_qb_update: hex::encode(qb),
                proof_update: hex::encode(history.last().unwrap().tlv_encode()),
                confirmed_at_block_hash: super::super::test_net::FakeChain::hash_at(paid),
                source_chain: Vec::new(),
            },
        }
        .with_source_chain(&src.updates);
        let said = || crate::nostr::FraudProofEvent {
            broadcast: FraudBroadcast {
                embedding: None,
                causal_chain: vec![],
                proof: proof.clone(),
            },
            event_id: String::new(),
            sender: String::new(),
        };
        let seated = w.vault_of(&began).3;
        let members: Vec<_> = w.ms.iter().filter(|m| seated.contains(&m.pk())).collect();
        let entered = || {
            let on = |m: &&&super::super::test_net::TestNode| {
                m.node.entered_own_fork(&w.id, history.last().unwrap().sequence_number)
            };
            members.iter().filter(on).count()
        };
        for m in &members {
            m.node.handle_fraud_proof(said()).await;
            assert!(m.node.accusations.lock().unwrap().as_ref().is_some_and(|a| a.len() == 1));
        }
        assert_eq!(entered(), 0);
        if answers {
            w.w.node.handle_fraud_proof(said()).await;
            for _ in 0..50 {
                if w.w.ledger(&w.id).state.deposits.contains_key(&e.deposit_id) {
                    break;
                }
                // the relay took what the proof carried, and serves it over another socket
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                w.mine(1);
                w.w.node.drive_accusations().await;
            }
            let state = w.w.ledger(&w.id).state;
            assert_eq!(state.deposits[&e.deposit_id].balance, e.amount);
            in_step(&w).await;
        }
        w.mine(deposits_core::fraud::answer_window(&proof, &history));
        for m in &members {
            m.node.drive_accusations().await;
        }
        assert_eq!(entered(), if answers { 0 } else { members.len() }, "answers: {answers}");
    }
}

/// A whole rotation that splices in a P2WPKH coin of the custodian's key, in the form its key has
/// or in the other (what a respectful confiscation's change is to a custodian the ledger names in
/// its other form, DEP-03 §Confiscation): the members cosign it, the coin goes into the new vault,
/// and its witness is that form's key with an ECDSA signature that verifies under it.
async fn splices_a_coin_of_its_key(flipped: bool) {
    use bitcoin::sighash::{EcdsaSighashType, SighashCache};
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    rotates_again(&w).await;
    w.mine(3);
    let mut k = w.w.pk().serialize();
    if flipped {
        k[0] ^= 1;
    }
    let key = bitcoin::CompressedPublicKey::from_slice(&k).unwrap();
    let spk = ScriptBuf::new_p2wpkh(&key.wpubkey_hash());
    let coin = w.net.chain.fund(spk.clone(), 600_000);
    let paid = w.net.chain.output(coin);
    w.mine(6);
    in_step(&w).await;
    let splices = &w.w.node.handler.requested_splices;
    splices.lock().unwrap().insert(w.id.clone(), (coin.txid.to_byte_array(), coin.vout));
    rotated(&w).await.unwrap();
    in_step(&w).await;
    let tx = w.net.chain.spender(coin).expect("the rotation spends the coin");
    let i = tx.input.iter().position(|i| i.previous_output == coin).unwrap();
    let witness = &tx.input[i].witness;
    assert_eq!(witness.nth(1), Some(&k[..]), "the key the output commits to");
    let sig = bitcoin::ecdsa::Signature::from_slice(witness.nth(0).unwrap()).unwrap();
    let h = SighashCache::new(&tx)
        .p2wpkh_signature_hash(i, &spk, paid.value, EcdsaSighashType::All)
        .unwrap();
    let msg = bitcoin::secp256k1::Message::from_digest(*h.as_ref());
    let mut s = sig.signature;
    s.normalize_s();
    bitcoin::secp256k1::Secp256k1::verification_only()
        .verify_ecdsa(&msg, &s, &key.0)
        .expect("its signature verifies under that key");
    let qb = ops(&w.w.ledger(&w.id).history)
        .into_iter()
        .rfind(|o| matches!(o, LedgerOperation::QuorumBegin { .. }))
        .unwrap();
    assert_eq!(w.vault_of(&qb).0.txid, tx.compute_txid(), "into the new vault");
    assert!(
        matches!(qb, LedgerOperation::QuorumBegin { splice_in_outpoint: Some(_), .. }),
        "recorded, and cosigned by the members in step"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_splices_in_a_coin_of_the_custodians_key() {
    splices_a_coin_of_its_key(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_splices_in_a_coin_of_the_custodians_key_in_its_other_form() {
    splices_a_coin_of_its_key(true).await;
}

/// The custodian of a ledger it won keeps a signed mark of it as of its own: the highest sequence
/// it has signed on it as its operator (`signed_marks`), its dispute fork's updates not counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_custodian_keeps_the_signed_mark_of_the_ledger_it_won() {
    use deposits_signer_api::Signer as _;
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    rotates_again(&w).await;
    let l = w.w.ledger(&w.id);
    let last_of_ours = l
        .history
        .iter()
        .rfind(|u| deposits_core::acceptance::same_party(&u.operator_id, &w.w.pk()))
        .unwrap()
        .sequence_number;
    assert_eq!(last_of_ours, l.state.sequence);
    let mark = w.w.node.handler.signer.operator_mark(&l.ledger_id()).unwrap();
    assert_eq!(mark, Some(l.state.sequence), "the mark is its tip");
    let ctx = deposits_signer_api::SignContext::operator_update(l.ledger_id(), l.state.sequence);
    let e = w.w.node.handler.signer.bip340_sign(&ctx, &[7; 32]).unwrap_err();
    assert!(e.to_string().contains("seq regression"), "{e}");
}
