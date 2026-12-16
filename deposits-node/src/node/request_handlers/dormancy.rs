//! DEP-20 §8 operator actions: a DormancyNotice (with an optional §8.3 migration), and the
//! receiver's side of a migration — the offer's manifest, the DormancyAccept, and the credits.
//! Mirrors cl-deposits' `:dormancy-offer`, `:dormancy-accept`, `:dormancy-notice` and
//! `:dormancy-credit` control commands.

use super::super::*;
use bitcoin::hashes::{sha256, Hash};
use deposits_core::messages::{decode_manifest, encode_manifest, LedgerOperation};
use deposits_core::TlvEncode;

type Reply = (bool, Option<String>, Option<String>);

fn err(msg: impl std::fmt::Display) -> Reply {
    (false, None, Some(msg.to_string()))
}

/// The chain of a ledger we hold no replica of, out of everything the relays hold under its tag,
/// ascending: the updates its custodians signed, from the `LedgerOpen` its id derives from
/// ([`deposits_core::custody::Custody`]). Never the whole set: anyone signs a `DormancyNotice`, a
/// `QuorumBegin` or a `MigrationCredit` under the tag, and what picked "the notice carrying our
/// accept", "the receiver's latest QuorumBegin" or "a credit of this migration" out of the set
/// took a stranger's (a `MigrationCredit` committed for a stranger's manifest; an honest notice
/// refused; an uncredited migration never proven). Empty when the set does not hold the
/// `LedgerOpen`: nothing is read from a set whose chain cannot be told.
pub(crate) fn relay_chain(
    updates: Vec<deposits_core::SignedLedgerUpdate>,
) -> Vec<deposits_core::SignedLedgerUpdate> {
    let Some(custody) = deposits_core::custody::Custody::of(&updates) else {
        return Vec::new();
    };
    let mut chain: Vec<_> = updates.into_iter().filter(|u| custody.on_chain(u)).collect();
    chain.sort_by_key(|u| u.sequence_number);
    chain
}

impl Node {
    /// A receiver ledger's history, ascending: our replica if we hold one, whole (memory keeps the
    /// newest updates only), else its chain as the relays give it ([`relay_chain`]).
    pub(crate) async fn receiver_history(
        &self,
        ledger_id: &str,
    ) -> Vec<deposits_core::SignedLedgerUpdate> {
        match self.replica_window(ledger_id) {
            Some(h) => {
                let (handler, id) = (self.handler.clone(), ledger_id.to_string());
                let held = h.clone();
                tokio::task::spawn_blocking(move || handler.complete_history(&id, h))
                    .await
                    .unwrap_or(held)
            }
            None => relay_chain(
                self.fetch_ledger_updates_paginated_filtered(ledger_id, &[])
                    .await,
            ),
        }
    }

    /// The updates of `ledger_id` we hold in memory: the newest only, on a busy ledger.
    fn replica_window(&self, ledger_id: &str) -> Option<Vec<deposits_core::SignedLedgerUpdate>> {
        let arc = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned()?;
        let l = arc.read().unwrap();
        Some(l.history.clone())
    }

    /// DEP-20 §8.3 (L4), a source cosigner: the accept is in the receiver's canonical history, the
    /// carried QuorumBegin is the receiver's latest (its quorum is current), and that vault is
    /// funded and unspent on chain.
    pub(crate) async fn check_migration_receiver(
        &self,
        accept: &deposits_core::SignedLedgerUpdate,
        qb: &deposits_core::SignedLedgerUpdate,
    ) -> Result<(), String> {
        use deposits_core::TlvDecode;
        let receiver = hex::encode(accept.ledger_id);
        // A request: the accept is recent, and the latest QuorumBegin, when it is older than what
        // we hold in memory, is read from the disk once and remembered.
        let hist = match self.replica_window(&receiver) {
            Some(h) => h,
            None => self.receiver_history(&receiver).await,
        };
        if !hist.iter().any(|u| {
            u.sequence_number == accept.sequence_number && u.chain_hash() == accept.chain_hash()
        }) {
            return Err("the accept is not in the receiver's history".into());
        }
        let latest = hist.iter().rfind(|u| {
            matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::QuorumBegin { .. })
            )
        });
        let latest = latest
            .cloned()
            .or_else(|| self.latest_quorum_begin(&receiver));
        if latest.map(|u| u.chain_hash()) != Some(qb.chain_hash()) {
            return Err("the carried QuorumBegin is not the receiver's current one".into());
        }
        let Ok(LedgerOperation::QuorumBegin {
            new_outpoint_txid,
            new_outpoint_vout,
            amount,
            collateral_amount,
            ..
        }) = LedgerOperation::tlv_decode(&qb.message)
        else {
            return Err("receiver_quorum_begin is not a QuorumBegin".into());
        };
        match self.wallet.get_outpoint_value_and_confs(
            bitcoin::Txid::from_byte_array(new_outpoint_txid),
            new_outpoint_vout,
        ) {
            Ok(Some((sats, confs))) if confs > 0 && sats == (amount + collateral_amount) / 1000 => {
                Ok(())
            }
            Ok(_) => Err("the receiver's vault is not funded and unspent on chain".into()),
            Err(e) => Err(format!("the receiver's vault cannot be checked: {e}")),
        }
    }

    pub(crate) async fn process_dormancy_request(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> Reply {
        // The operator's own CLI only: these append and credit on our ledger.
        let (ours, _) = self.node_id.x_only_public_key();
        if request.sender != hex::encode(ours.serialize()) {
            return err("dormancy actions are the operator's own");
        }
        let p = &request.params;
        let ledger_id = request.ledger_id.clone();
        let height = self.wallet.get_block_height().unwrap_or(0);
        let state = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            match ledgers.get(&ledger_id) {
                Some(arc) => arc.read().unwrap().state.clone(),
                None => {
                    return err(format!(
                        "Ledger not found: {}",
                        &ledger_id[..16.min(ledger_id.len())]
                    ))
                }
            }
        };
        let manifest_param =
            || -> Result<(Vec<u8>, Vec<deposits_core::messages::ManifestEntry>), String> {
                let b = p
                    .get("manifest")
                    .and_then(|v| v.as_str())
                    .and_then(|h| hex::decode(h).ok())
                    .ok_or("manifest (hex) required")?;
                let m = decode_manifest(&b)?;
                Ok((b, m))
            };
        match request.action.as_str() {
            "dormancy_offer" => {
                let m = state.dormancy_offer(height);
                let enc = encode_manifest(&m);
                let total: u64 = m.iter().map(|e| e.amount).sum();
                (
                    true,
                    Some(
                        serde_json::json!({
                            "manifest": hex::encode(&enc),
                            "manifest_hash": hex::encode(sha256::Hash::hash(&enc).to_byte_array()),
                            "total_msats": total,
                            "count": m.len(),
                        })
                        .to_string(),
                    ),
                    None,
                )
            }
            "dormancy_accept" => {
                let (bytes, _) = match manifest_param() {
                    Ok(x) => x,
                    Err(e) => return err(e),
                };
                let Some(total) = p.get("total_msats").and_then(|v| v.as_u64()) else {
                    return err("total_msats required");
                };
                // The accept it took over may still wait for what the confiscation left (DEP-06
                // §Residue).
                if self.residue_held(&ledger_id) != Ok(0) {
                    return err("the residue of its confiscation is not credited yet");
                }
                let hash = sha256::Hash::hash(&bytes).to_byte_array();
                // DEP-20 §8.3: the migration pays our current vault script.
                let Some(spk) = state
                    .reserves_key
                    .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                    .ok()
                    .map(|a| a.assume_checked().script_pubkey())
                else {
                    return err("no current vault to name");
                };
                let offer_event_id: [u8; 32] = p
                    .get("offer_event_id")
                    .and_then(|v| v.as_str())
                    .and_then(|h| hex::decode(h).ok())
                    .and_then(|b| b.try_into().ok())
                    .unwrap_or([0; 32]);
                let premium_deposit = p
                    .get("premium_deposit")
                    .and_then(|v| v.as_str())
                    .and_then(|h| hex::decode(h).ok())
                    .and_then(|b| b.try_into().ok());
                let expiry = p
                    .get("expiry_blocks")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(288) as u32;
                let op = LedgerOperation::DormancyAccept {
                    premium_deposit,
                    exit_address: spk.to_bytes(),
                    expires_at_height: height + expiry,
                    manifest_hash: hash,
                    offer_event_id,
                    accepted_total: total,
                    source_ledger_id: p
                        .get("source")
                        .and_then(|v| v.as_str())
                        .and_then(|h| hex::decode(h).ok())
                        .and_then(|b| b.try_into().ok()),
                };
                self.handler
                    .pending_migration_manifests
                    .lock()
                    .unwrap()
                    .insert(ledger_id.clone(), bytes);
                let r = self.commit_operation(&ledger_id, op).await;
                self.handler
                    .pending_migration_manifests
                    .lock()
                    .unwrap()
                    .remove(&ledger_id);
                if let Err(e) = r {
                    return err(format!("dormancy_accept failed: {e}"));
                }
                let accept = {
                    let ledgers = self.handler.ledgers.lock().unwrap();
                    ledgers
                        .get(&ledger_id)
                        .and_then(|arc| arc.read().unwrap().history.last().cloned())
                };
                let Some(accept) = accept else {
                    return err("the accept is not in our history");
                };
                let address = bitcoin::Address::from_script(&spk, self.wallet.network())
                    .map(|a| a.to_string())
                    .unwrap_or_default();
                (
                    true,
                    Some(
                        serde_json::json!({
                            "accept": hex::encode(accept.tlv_encode()),
                            "address": address,
                            "seq": accept.sequence_number,
                        })
                        .to_string(),
                    ),
                    None,
                )
            }
            "dormancy_notice" => {
                let Some(rotation_height) = p.get("rotation_height").and_then(|v| v.as_u64())
                else {
                    return err("rotation_height required");
                };
                let receiver = match p.get("receiver").and_then(|v| v.as_str()) {
                    None => None,
                    Some(h) => match hex::decode(h)
                        .ok()
                        .and_then(|b| bitcoin::secp256k1::PublicKey::from_slice(&b).ok())
                    {
                        Some(pk) => Some(pk),
                        None => return err("receiver: bad pubkey"),
                    },
                };
                let (manifest_hash, migration_manifest) = if receiver.is_some() {
                    match manifest_param() {
                        Ok((b, m)) => (Some(sha256::Hash::hash(&b).to_byte_array()), m),
                        Err(e) => return err(e),
                    }
                } else {
                    (None, Vec::new())
                };
                let dormancy_accept = p
                    .get("accept")
                    .and_then(|v| v.as_str())
                    .and_then(|h| hex::decode(h).ok());
                // L4: the receiver's governing QuorumBegin (the latest before the accept).
                let receiver_quorum_begin =
                    match &dormancy_accept {
                        None => None,
                        Some(b) => {
                            use deposits_core::TlvDecode;
                            let Ok(au) = deposits_core::SignedLedgerUpdate::tlv_decode(b) else {
                                return err("accept does not decode");
                            };
                            let hist = self.receiver_history(&hex::encode(au.ledger_id)).await;
                            match hist.iter().rfind(|u| {
                                u.sequence_number < au.sequence_number
                                    && matches!(
                                        LedgerOperation::tlv_decode(&u.message),
                                        Ok(LedgerOperation::QuorumBegin { .. })
                                    )
                            }) {
                                Some(q) => Some(q.tlv_encode()),
                                None => return err(
                                    "the receiver's ledger has no QuorumBegin before the accept",
                                ),
                            }
                        }
                    };
                let op = LedgerOperation::DormancyNotice {
                    rotation_height: rotation_height as u32,
                    migration_receiver: receiver,
                    manifest_hash,
                    migration_manifest,
                    dormancy_accept,
                    premium: p.get("premium_msats").and_then(|v| v.as_u64()),
                    receiver_quorum_begin,
                };
                match self.commit_operation(&ledger_id, op).await {
                    Ok(h) => (
                        true,
                        Some(serde_json::json!({"content_hash": h}).to_string()),
                        None,
                    ),
                    Err(e) => err(format!("dormancy_notice failed: {e}")),
                }
            }
            "dormancy_credit" => {
                // Positive evidence: the source's notice carrying our accept and the QuorumBegin
                // that consumed it (MigrationCredit); the fold credits exactly what migrated.
                use deposits_core::TlvDecode;
                let Some(accept) = state.dormancy_accept.clone() else {
                    return err("no accept to resolve");
                };
                let Some(source) = p.get("source").and_then(|v| v.as_str()) else {
                    return err("source (the source ledger id) required");
                };
                let hist = self.receiver_history(source).await;
                let nu = hist.iter().rev().find(|u| {
                    matches!(LedgerOperation::tlv_decode(&u.message),
                        Ok(LedgerOperation::DormancyNotice { manifest_hash: Some(h), .. }) if h == accept.manifest_hash)
                });
                let Some(nu) = nu.cloned() else {
                    return err("the source has no notice for this accept");
                };
                let id: [u8; 32] = sha256::Hash::hash(&nu.message).to_byte_array();
                let qu = hist.iter().find(|u| {
                    matches!(LedgerOperation::tlv_decode(&u.message),
                        Ok(LedgerOperation::QuorumBegin { consumed_notice: Some(c), .. }) if c == id)
                });
                let Some(qu) = qu.cloned() else {
                    return err("the source has not yet consumed the notice");
                };
                let op = LedgerOperation::MigrationCredit {
                    source_notice_update: nu.tlv_encode(),
                    source_qb_update: qu.tlv_encode(),
                    confiscation_tx: None,
                };
                match self.commit_operation(&ledger_id, op).await {
                    Ok(_) => (
                        true,
                        Some(serde_json::json!({"credited": true}).to_string()),
                        None,
                    ),
                    Err(e) => err(format!("dormancy_credit failed: {e}")),
                }
            }
            a => err(format!("unknown dormancy action {a}")),
        }
    }
}
