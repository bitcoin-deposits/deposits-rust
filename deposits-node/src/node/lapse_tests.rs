//! The operator of a lapsed quorum signs one update to keep its members from disputing it, on whole
//! nodes (test_net.rs): DEP-05 §"A replica that is behind". From `quorum_expiry + 720` one signature,
//! the operator's too, spends the vault of a quorum of three.

use super::acquisition_tests::kp;
use super::expiry_watch::{judge_lapse, Lapse, VaultSays, BEHIND_GRACE_BLOCKS};
use super::named_dispute_tests::Spread;
use super::test_net::Chain;
use crate::chain_backend::ChainBackend;
use bitcoin::secp256k1::Keypair;
use deposits_core::messages::LedgerOperation;
use deposits_core::SignedLedgerUpdate;

/// An update of the ledger `s` is about, at `seq`, signed by `by`: `linked` to the chain's tip or
/// following nothing there is.
fn one(s: &Spread, by: &Keypair, seq: u64, linked: bool) -> SignedLedgerUpdate {
    let mut before = s.chain.updates.last().unwrap().clone();
    before.sequence_number = seq - 1;
    if !linked {
        before.block_height += 1;
    }
    let mut c = Chain {
        id: s.chain.id,
        opener: s.chain.opener,
        reserves: s.chain.reserves.clone(),
        updates: vec![before],
    };
    c.push(by, LedgerOperation::LedgerClose, s.net.chain.tip(), &[]);
    c.updates.pop().unwrap()
}

/// Publish `u`, and wait until every member reads it off the relay: a publisher is not told that the
/// relay holds it, and a sweep before it does is no attack.
async fn put(s: &Spread, u: &SignedLedgerUpdate) {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::TlvEncode;
    s.publish(&s.ms[0], u).await;
    let content = STANDARD.encode(u.tlv_encode());
    let at = nostr_sdk::Filter::new()
        .kind(nostr_sdk::Kind::Custom(crate::nostr::KIND_LEDGER_UPDATE))
        .custom_tag(crate::nostr::TAG_SEQUENCE, [u.sequence_number.to_string()]);
    for m in &s.ms {
        let mut tries = 0;
        loop {
            let read = crate::nostr::read_whole(m.node.nostr.fetch_client(), &at, 100, 1 << 20).await;
            if read.is_ok_and(|r| r.events.iter().any(|e| e.content == content)) {
                break;
            }
            tries += 1;
            assert!(tries < 100, "the relay never held it");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }
}

/// How many of the members hold a dispute of their own after the sweep.
async fn disputing(s: &Spread) -> usize {
    let mut n = 0;
    for m in &s.ms {
        // a read that did not finish is asked for again
        for _ in 0..3 {
            m.node.auto_dispute_expired_quorums().await;
        }
        let ledgers = m.node.handler.ledgers.lock().unwrap();
        n += usize::from(ledgers.keys().any(|k| k.len() > 64 && k.starts_with(&s.id)));
    }
    n
}

/// Somebody spends the vault; the fake chain asks for no signature.
fn spend_vault(s: &Spread) {
    let tx = bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: s.vault,
            ..Default::default()
        }],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(40_000_000),
            script_pubkey: s.ms[0].script(),
        }],
    };
    s.net.chain.broadcast_tx(&tx).unwrap();
    s.mine(1);
}

/// The height from which a member disputes on a replica that is current.
fn due() -> u32 {
    1000 + crate::node::expiry_watch::auto_dispute_grace_blocks() + 1
}

fn mine_to(s: &Spread, h: u32) {
    s.mine(h - s.net.chain.tip());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_does_not_sign_its_expiry_dispute_away() {
    let op = kp(1);
    for (what, ahead, linked) in [
        ("far ahead, following nothing", 5_000_000, false),
        ("next, following nothing", 1, false),
        ("next, following the tip, cosigned by nobody", 1, true),
    ] {
        let s = Spread::new().await;
        put(&s, &one(&s, &op, s.tip + ahead, linked)).await;
        mine_to(&s, due());
        assert_eq!(disputing(&s).await, 0, "{what}: time to catch up");
        mine_to(&s, due() + BEHIND_GRACE_BLOCKS);
        assert_eq!(disputing(&s).await, 3, "{what}");
    }
}

/// Nobody else holds it off at all: not a stranger, not a member, and not a signature that is not
/// the operator's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_else_puts_an_expiry_dispute_off() {
    let s = Spread::new().await;
    let mut forged = one(&s, &kp(77), s.tip + 5_000_000, false);
    forged.operator_id = kp(1).public_key();
    forged.content_hash = forged.compute_hash();
    for u in [
        forged,
        one(&s, &kp(77), s.tip + 5_000_000, false),
        one(&s, &kp(77), s.tip + 1, true),
        one(&s, &s.ms[1].kp, s.tip + 5_000_000, false),
        one(&s, &s.ms[1].kp, s.tip + 1, true),
    ] {
        put(&s, &u).await;
    }
    mine_to(&s, due());
    assert_eq!(disputing(&s).await, 3);
}

/// A vault that was spent says the quorum was renewed, and one the chain does not answer for says
/// nothing: no dispute on either. Once it answers, the dispute is entered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_chain_decides_for_a_replica_that_is_behind() {
    // nor where the relays show nothing past our tip: they may not hold yet that we are behind
    let s = Spread::new().await;
    s.net.chain.unread.lock().unwrap().insert(s.vault.txid);
    mine_to(&s, due());
    assert_eq!(disputing(&s).await, 0, "current, and the chain does not answer");
    s.net.chain.unread.lock().unwrap().clear();
    assert_eq!(disputing(&s).await, 3);

    let s = Spread::new().await;
    put(&s, &one(&s, &kp(1), s.tip + 5_000_000, false)).await;
    mine_to(&s, due() + BEHIND_GRACE_BLOCKS);
    s.net.chain.unread.lock().unwrap().insert(s.vault.txid);
    assert_eq!(s.ms[0].node.vault_says(&s.id), VaultSays::Unread);
    assert_eq!(disputing(&s).await, 0, "the chain does not answer");
    s.net.chain.unread.lock().unwrap().clear();
    s.net.chain.hidden.lock().unwrap().insert(s.vault.txid);
    assert_eq!(s.ms[0].node.vault_says(&s.id), VaultSays::Unread);
    assert_eq!(disputing(&s).await, 0, "the chain does not know the vault");
    s.net.chain.hidden.lock().unwrap().clear();
    assert_eq!(s.ms[0].node.vault_says(&s.id), VaultSays::NotRenewed);
    assert_eq!(disputing(&s).await, 3);

    let s = Spread::new().await;
    put(&s, &one(&s, &kp(1), s.tip + 5_000_000, false)).await;
    spend_vault(&s);
    mine_to(&s, due() + BEHIND_GRACE_BLOCKS);
    assert_eq!(s.ms[0].node.vault_says(&s.id), VaultSays::Renewed);
    assert_eq!(disputing(&s).await, 0, "its vault was spent");
}

/// A read that did not finish is no sign that our replica is current.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relays_that_do_not_answer_show_no_replica_current() {
    let s = Spread::new().await;
    put(&s, &one(&s, &kp(1), s.tip + 5_000_000, false)).await;
    let n = &s.ms[1].node;
    for _ in 0..50 {
        if n.relay_tip_seq(&s.id, &kp(1).public_key()).await == Some(Some(s.tip + 5_000_000)) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let tip = n.relay_tip_seq(&s.id, &kp(1).public_key()).await;
    assert_eq!(tip, Some(Some(s.tip + 5_000_000)));
    assert_eq!(n.relay_tip_seq(&s.id, &kp(99).public_key()).await, Some(None));
    n.nostr.fetch_client().disconnect().await.unwrap();
    assert_eq!(n.relay_tip_seq(&s.id, &kp(1).public_key()).await, None);
}

#[test]
fn expired_replica_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/expired_replica.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 17);
    for c in cases {
        let is = |k: &str| c[k].as_bool().unwrap();
        let linked = match c["next"].as_str().unwrap() {
            "follows" => Some(true),
            "none" => Some(false),
            "unread" => None,
            other => panic!("{other}"),
        };
        let vault = || match c["vault"].as_str().unwrap() {
            "unspent" => VaultSays::NotRenewed,
            "spent" => VaultSays::Renewed,
            "unread" => VaultSays::Unread,
            other => panic!("{other}"),
        };
        let says = match judge_lapse(is("shown_current"), linked, is("late"), is("advancing"), vault) {
            Lapse::Dispute => "dispute",
            Lapse::CatchUp => "catch up",
            Lapse::RelaysUnread => "relays unread",
            Lapse::ChainUnread => "chain unread",
        };
        assert_eq!(says, c["then"].as_str().unwrap(), "{}", c["name"]);
    }
}

/// The two waits together, against the quorum's own tiers: `expired_replica.json`, `waits`.
#[test]
fn the_waits_together_stay_within_the_bound() {
    use super::expiry_watch::{expiry_dispute_bound, late_after};
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/expired_replica.json")).unwrap();
    let waits = v["waits"].as_array().unwrap();
    assert_eq!(waits.len(), 9);
    for c in waits {
        let n = |k: &str| c[k].as_u64().unwrap() as u32;
        let declared = c["declared_arm_blocks"].as_array().unwrap();
        let members: Vec<deposits_core::types::QuorumMember> = (11..)
            .zip(declared)
            .map(|(i, blocks)| {
                serde_json::from_value(serde_json::json!({
                    "pubkey": kp(i).public_key().serialize().to_vec(),
                    "ledger_id": "cd".repeat(32),
                    "dispute_arm_blocks": blocks,
                }))
                .unwrap()
            })
            .collect();
        assert_eq!(members.len() as u32, n("members"));
        let ruleset = deposits_core::ruleset::CURRENT;
        assert_eq!(late_after(n("wait"), ruleset, &members), n("late"), "{}", c["name"]);
        assert!(n("late") <= expiry_dispute_bound(ruleset, &members).unwrap());
    }
}
