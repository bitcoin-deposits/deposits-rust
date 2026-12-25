//! What other modules read of a replica, a relay set and the next quorum's staging: helpers that
//! stood in the dispute, vault-watch and acquisition modules and are used outside them.

use super::*;
use bitcoin::secp256k1::PublicKey;
use deposits_core::messages::LedgerOperation;
use deposits_core::{SignedLedgerUpdate, TlvDecode};

/// Confirmations asked of a `QuorumBegin`'s vault in a test, by data dir.
#[cfg(test)]
pub(crate) static TEST_CONFS: std::sync::Mutex<
    std::collections::BTreeMap<std::path::PathBuf, u32>,
> = std::sync::Mutex::new(std::collections::BTreeMap::new());

/// One spend of a ledger's vault: by ledger and spending txid.
pub(crate) fn vault_spend_key(ledger_id: &str, tx: &bitcoin::Transaction) -> String {
    format!("{}:{}", ledger_id, tx.compute_txid())
}

/// The vault outpoint of the newest `QuorumBegin` on the ledger's own chain in `history`, with its
/// sequence. A relay set holds anyone's `QuorumBegin` at a high sequence: only the chain's count.
pub(crate) fn current_vault(history: &[SignedLedgerUpdate]) -> Option<(bitcoin::OutPoint, u64)> {
    use bitcoin::hashes::Hash;
    use deposits_core::vault_spend::{op_is, QUORUM_BEGIN};
    let custody = deposits_core::custody::Custody::of(history);
    history
        .iter()
        .filter(|u| op_is(&u.message, QUORUM_BEGIN))
        .filter(|u| custody.as_ref().is_none_or(|c| c.on_chain(u)))
        .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::QuorumBegin {
                new_outpoint_txid,
                new_outpoint_vout,
                ..
            }) => Some((
                bitcoin::OutPoint::new(
                    bitcoin::Txid::from_byte_array(new_outpoint_txid),
                    new_outpoint_vout,
                ),
                u.sequence_number,
            )),
            _ => None,
        })
        .max_by_key(|(_, seq)| *seq)
}

/// The x-only keys of everyone a ledger's own chain has seated (members and standbys) or been
/// operated by, among `updates`. A stranger's `QuorumBegin` under the ledger's id seats nobody.
pub(crate) fn ledger_parties(updates: &[SignedLedgerUpdate]) -> Vec<[u8; 32]> {
    let Some(custody) = deposits_core::custody::Custody::of(updates) else {
        return Vec::new();
    };
    let mut out: Vec<[u8; 32]> = Vec::new();
    for u in updates.iter().filter(|u| custody.on_chain(u)) {
        let mut keys = vec![u.operator_id];
        if let Ok(LedgerOperation::QuorumBegin {
            quorum_members,
            quorum_standbys,
            ..
        }) = LedgerOperation::tlv_decode(&u.message)
        {
            keys.extend(quorum_members.iter().map(|m| m.pubkey));
            keys.extend(quorum_standbys.iter().map(|m| m.pubkey));
        }
        for k in keys {
            let x = k.x_only_public_key().0.serialize();
            if !out.contains(&x) {
                out.push(x);
            }
        }
    }
    out
}

/// The `ledger_sequence` a request names, if any. Anybody's word: one no update can have is refused
/// (DEP-02, `sequence_bounds.json`).
pub(crate) fn asked_sequence(params: &serde_json::Value) -> Result<Option<u64>, String> {
    match params.get("ledger_sequence") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .filter(|s| *s < u64::MAX)
            .map(Some)
            .ok_or_else(|| "ledger_sequence is no sequence".to_string()),
    }
}

/// Whether a `QuorumJoin` can go on a ledger of ours in this `state` at `height` (DEP-05
/// §Consent): its quorum can still cosign one, or it has none (a ledger just opened).
pub(crate) fn takes_join(
    state: &deposits_core::types::LedgerState,
    us: &PublicKey,
    height: u32,
) -> bool {
    state.operator_key == *us
        && state.dispute_state == deposits_core::types::DisputeState::Normal
        && deposits_core::cosign_threshold::cosign_requirement(
            state,
            &LedgerOperation::QuorumJoin {
                operator_id: *us,
                ledger_id: String::new(),
                membership_expires: 0,
            },
            height,
        )
        .allowed
}

fn local_request(
    action: &str,
    ledger_id: &str,
    params: serde_json::Value,
) -> crate::nostr::LedgerRequest {
    crate::nostr::LedgerRequest {
        action: action.into(),
        ledger_id: ledger_id.to_string(),
        params,
        event_id: String::new(),
        sender: String::new(),
        timestamp: 0,
        gift_wrap_sender: None,
        subkey_account: None,
        subkey_attestation: None,
        addressee: None,
    }
}

impl Node {
    /// Why no funding offer is given or cosigned on `ledger_id` now, if it is not (DEP-10 §Offers): its
    /// quorum's term is over, or it has no operator that may take a payment. (A key that holds grounds
    /// for a removal of the operator cosigns none either: `process_cosign_offer_request` says so first.)
    pub(crate) fn offer_term_refusal(&self, ledger_id: &str) -> Option<String> {
        let height = self.wallet.get_block_height().unwrap_or(0);
        let ledgers = self.handler.ledgers.lock().unwrap();
        let state = ledgers.get(ledger_id)?.read().unwrap().state.clone();
        deposits_core::offer_term::offer_term_refusal_of(&state, height)
            .map(|why| why.sentence(state.quorum_expiry, height))
    }

    /// [`crate::handler::DepositsHandler::whole_replica`], read off the async threads.
    pub(crate) async fn whole_replica(&self, ledger_id: &str) -> Vec<SignedLedgerUpdate> {
        let (handler, id) = (std::sync::Arc::clone(&self.handler), ledger_id.to_string());
        tokio::task::spawn_blocking(move || handler.whole_replica(&id))
            .await
            .unwrap_or_default()
    }

    /// The chain's height, no later than which any update is taken to be signed.
    pub(crate) fn tip(&self) -> Option<u32> {
        self.wallet.get_block_height().ok()
    }

    /// What is judged of `ledger_id` among `updates`: on the chain we hold if we hold the ledger,
    /// since its operator can sign another beside it ([`deposits_core::custody::of_held_vault`]).
    pub(crate) async fn settled_updates(
        &self,
        ledger_id: &str,
        updates: Vec<SignedLedgerUpdate>,
    ) -> Vec<SignedLedgerUpdate> {
        // All it reads of our chain: where it starts, and its QuorumBegins, however old.
        let held = {
            let (handler, id) = (std::sync::Arc::clone(&self.handler), ledger_id.to_string());
            tokio::task::spawn_blocking(move || {
                let mut held = handler.ledger_open(&id);
                held.extend(handler.quorum_begins_held(&id));
                held
            })
            .await
            .unwrap_or_default()
        };
        deposits_core::custody::of_held_vault(&updates, &held, self.tip()).into_owned()
    }

    /// Confirmations every cosigner will ask of a `QuorumBegin`'s vault (DEP-03).
    pub(crate) fn quorum_begin_confs(&self) -> u32 {
        #[cfg(test)]
        if let Some(n) = TEST_CONFS.lock().unwrap().get(&self.data_dir) {
            return *n;
        }
        deposits_core::quorum_policy::default_quorum_begin_confs(self.wallet.network()).max(1)
    }

    /// The keys of everyone seated on or operating `ledger_id`, as our replica has it.
    pub(crate) fn parties_held(&self, ledger_id: &str) -> Vec<[u8; 32]> {
        let mut out: Vec<[u8; 32]> = Vec::new();
        let mut add = |k: &PublicKey| {
            let x = k.x_only_public_key().0.serialize();
            if !out.contains(&x) {
                out.push(x);
            }
        };
        if let Some(l) = self.handler.ledgers.lock().unwrap().get(ledger_id) {
            add(&l.read().unwrap().state.operator_key);
        }
        // Our replica is the ledger's chain: whoever one of its QuorumBegins names is a party.
        for u in self.handler.quorum_begins_held(ledger_id) {
            add(&u.operator_id);
            if let Ok(LedgerOperation::QuorumBegin {
                quorum_members,
                quorum_standbys,
                ..
            }) = LedgerOperation::tlv_decode(&u.message)
            {
                quorum_members.iter().for_each(|m| add(&m.pubkey));
                quorum_standbys.iter().for_each(|m| add(&m.pubkey));
            }
        }
        out
    }

    /// Those, and whom the chain that `read`, what a relay gave of it, proves has seated.
    pub(crate) fn parties_known(&self, ledger_id: &str, read: &[SignedLedgerUpdate]) -> Vec<[u8; 32]> {
        let mut out = self.parties_held(ledger_id);
        for p in ledger_parties(read) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
        out
    }

    /// The ledger of ours a `QuorumJoin` goes on: the one asked for while it can take one, else
    /// another that can.
    pub(crate) fn joining_ledger(&self, asked: &str) -> String {
        let height = self.wallet.get_block_height().unwrap_or(0);
        let ledgers = self.handler.ledgers.lock().unwrap();
        let takes = |id: &str, arc: &Arc<std::sync::RwLock<deposits_core::Ledger>>| {
            takes_join(&arc.read().unwrap().state, &self.node_id, height) && !self.joins_stall(id)
        };
        if ledgers.get(asked).map_or(true, |arc| takes(asked, arc)) {
            return asked.to_string();
        }
        ledgers
            .iter()
            .filter(|(id, arc)| id.len() == 64 && takes(id, arc))
            .map(|(id, _)| id.clone())
            .min()
            .unwrap_or_else(|| asked.to_string())
    }

    /// Take `pk` off the next quorum of `ledger_id`.
    pub(crate) async fn unstage(&self, ledger_id: &str, pk: &PublicKey) -> Result<(), Error> {
        let req = local_request(
            "quorum_remove",
            ledger_id,
            serde_json::json!({ "member_pubkey": pk.to_string() }),
        );
        match self.process_quorum_remove_request(&req).await {
            (true, _, _) => Ok(()),
            (_, _, e) => Err(Error::Protocol(format!(
                "unstaging {}: {}",
                &pk.to_string()[..16],
                e.unwrap_or_default()
            ))),
        }
    }
}
