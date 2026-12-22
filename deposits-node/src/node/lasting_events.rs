//! Until when an event sent once is sent again to a relay that has not confirmed it (DEP-04 §What is
//! sent once). The transport keeps them; what use one still has, only the node knows.

use super::vault_watch::vault_spend_key;
use deposits_core::fraud::{FraudBroadcast, FraudEvidence};
use deposits_core::types::DisputeState;
use nostr_sdk::Event;

const WEED_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

impl super::Node {
    /// Once a minute: give up the events nobody needs any more.
    pub(crate) async fn weed_outbox(&self) {
        {
            let mut last = self.outbox_weeded.lock().unwrap();
            if last.is_some_and(|t| t.elapsed() < WEED_EVERY) {
                return;
            }
            *last = Some(std::time::Instant::now());
        }
        for (event, _) in self.nostr.unconfirmed_events().await {
            if let Some(why) = self.has_no_use(&event).await {
                tracing::info!("a kind {} event is not sent again: {why}", event.kind.as_u16());
                self.nostr.give_up(&event.id);
            }
        }
    }

    /// Why nobody needs `event` any more. A proof of a fault, an entry into a dispute, an arm and an
    /// answer are needed for as long as a relay lacks them: however late they come, they convict or
    /// excuse somebody.
    pub(crate) async fn has_no_use(&self, event: &Event) -> Option<&'static str> {
        let v = || serde_json::from_str::<serde_json::Value>(&event.content).ok();
        let text = |v: &serde_json::Value, k: &str| v[k].as_str().map(String::from);
        match event.kind.as_u16() {
            deposits_nostr::KIND_FRAUD_PROOF => {
                let b: FraudBroadcast = serde_json::from_str(&event.content).ok()?;
                let FraudEvidence::QuorumExpired { quorum_expiry, .. } = b.proof.evidence else {
                    return None;
                };
                let ledgers = self.handler.ledgers.lock().unwrap();
                let now = ledgers.get(&b.proof.ledger_id)?.read().unwrap().state.quorum_expiry?;
                (now > quorum_expiry).then_some("the quorum has been renewed")
            }
            deposits_nostr::KIND_CUSTODY_LOTTERY_REVEAL => {
                let key = self.handler.find_our_fork(&text(&v()?, "ledger_id")?)?;
                let ledgers = self.handler.ledgers.lock().unwrap();
                let state = ledgers.get(&key)?.read().unwrap().state.dispute_state;
                let over = !matches!(state, DisputeState::Armed | DisputeState::Disputed);
                over.then_some("our part in the lottery is over")
            }
            deposits_nostr::KIND_ROTATION_TX => {
                let v = v()?;
                let tx = hex::decode(v["tx"].as_str()?).ok()?;
                let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&tx).ok()?;
                let begun = {
                    let ledgers = self.handler.ledgers.lock().unwrap();
                    let l = ledgers.get(v["ledger_id"].as_str()?)?.read().unwrap();
                    l.state.quorum_begin_sequence
                };
                if begun > Some(v["sequence"].as_u64()?) {
                    return Some("a later QuorumBegin has followed");
                }
                let chain = self.wallet.chain_backend();
                let at = tokio::task::spawn_blocking(move || {
                    chain.get_tx_block_height(&tx.compute_txid()).ok().flatten()
                });
                at.await.ok()?.map(|_| "it is in a block")
            }
            deposits_nostr::KIND_SPEND_CHALLENGE => {
                let (ledger, txid) = {
                    let v = v()?;
                    (text(&v, "challenged_ledger_id")?, text(&v, "txid")?)
                };
                // (our key for it has the txid as it is shown, the challenge as it is hashed)
                let mut txid = hex::decode(txid).ok()?;
                txid.reverse();
                let key = format!("{ledger}:{}", hex::encode(txid));
                (self.reported_vault_spends.lock().unwrap().contains(&key))
                    .then_some("the spend is settled")
            }
            _ => None,
        }
    }

    /// Whether no relay has taken our challenge of this spend yet: its window has not begun, and
    /// nobody who could answer has heard it.
    pub(super) async fn challenge_unheard(&self, ledger_id: &str, tx: &bitcoin::Transaction) -> bool {
        let key = vault_spend_key(ledger_id, tx);
        let of_it = |e: &Event| {
            let v = serde_json::from_str::<serde_json::Value>(&e.content).ok()?;
            let mut txid = hex::decode(v["txid"].as_str()?).ok()?;
            txid.reverse();
            Some(format!("{}:{}", v["challenged_ledger_id"].as_str()?, hex::encode(txid)) == key)
        };
        self.nostr.unconfirmed_events().await.iter().any(|(e, everywhere)| {
            *everywhere && e.kind.as_u16() == deposits_nostr::KIND_SPEND_CHALLENGE && of_it(e) == Some(true)
        })
    }
}
