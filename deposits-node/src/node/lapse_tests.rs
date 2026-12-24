//! The operator of a lapsed quorum signs one update to keep its members from disputing it, on whole
//! nodes (test_net.rs): DEP-05 §"A replica that is behind". From `quorum_expiry + 720` one signature,
//! the operator's too, spends the vault of a quorum of three.

use super::acquisition_tests::kp;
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

fn mine_to(s: &Spread, h: u32) {
    s.mine(h - s.net.chain.tip());
}

