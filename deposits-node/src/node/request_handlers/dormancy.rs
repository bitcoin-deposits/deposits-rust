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

/// The chain of `ledger_id` that `settled` proves, ascending; empty when it proves none (DEP-02 §A
/// reader without a replica). `settled` is whatever the relays hold under the ledger's tag, without
/// what follows a `DisputeAcquire` our chain does not uphold ([`Node::settled_updates`]): the
/// custodians' own updates of it, folded from the `LedgerOpen` the id derives from, every
/// cosignature and rule checked. The custodians' signatures alone were not enough: an operator
/// alone signs any `QuorumBegin`, and a stranger's `DisputeEnter`, `DisputeAcquire` and copied
/// `QuorumBegin` made it the custodian (sweep 3, 2026-12-16). Never the whole set: anyone signs a
/// `DormancyNotice`, a `QuorumBegin` or a `MigrationCredit` under the tag.
pub(crate) fn proved_chain(
    settled: &[deposits_core::SignedLedgerUpdate],
    ledger_id: &str,
) -> Vec<deposits_core::SignedLedgerUpdate> {
    let Some(custody) = deposits_core::custody::Custody::of(settled) else {
        return Vec::new();
    };
    let own: Vec<_> = settled
        .iter()
        .filter(|u| custody.on_chain(u))
        .cloned()
        .collect();
    deposits_core::chain::verified_ledger(&own, ledger_id)
        .map(|l| l.history)
        .unwrap_or_default()
}

/// What a migration proof's verifier asks beyond the accused's history: the source ledger's
/// verified chains, and the vault a `QuorumBegin` declares.
pub(crate) struct MigrationView(pub Vec<Vec<deposits_core::SignedLedgerUpdate>>);

impl deposits_core::fraud::LedgerProvider for MigrationView {
    fn ledger_history(&self, _: &str) -> Option<Vec<deposits_core::SignedLedgerUpdate>> {
        None
    }
    fn source_chains(
        &self,
        _: &[u8; 32],
        _: &[deposits_core::SignedLedgerUpdate],
    ) -> Vec<Vec<deposits_core::SignedLedgerUpdate>> {
        self.0.clone()
    }
    fn vault_script(
        &self,
        qb: &deposits_core::SignedLedgerUpdate,
    ) -> Result<Vec<u8>, deposits_core::fraud::Unproven> {
        deposits_core::vault_spend::vault_script(qb)
    }
}

/// [`deposits_core::fraud::migration_fault`] on `chain`: nothing when `ev` is a migration that paid
/// `accept`; else why not, or that our chain cannot say yet.
pub(crate) fn migration_on_chain(
    chain: &dyn crate::chain_backend::ChainBackend,
    accept: &deposits_core::types::AcceptState,
    ev: &deposits_core::types::MigrationEvidence,
) -> Result<(), deposits_core::fraud::Unproven> {
    let oracle = crate::chain_backend::ChainOracle(chain);
    deposits_core::fraud::migration_fault(
        accept,
        ev,
        &|vout| deposits_core::fraud::migration_output(&oracle, ev, vout),
        &deposits_core::vault_spend::vault_script,
    )
    .map(|_| ())
}

/// cl-deposits docs/RULINGS.md 15: the source ledger `id` takes only an accept that names it as its
/// source. Asked at the door and of the cosigners, not by the fold: a recorded notice replays whatever
/// its accept says.
fn check_accept_source(accept: &deposits_core::SignedLedgerUpdate, id: &str) -> Result<(), String> {
    use deposits_core::TlvDecode;
    match LedgerOperation::tlv_decode(&accept.message) {
        Ok(LedgerOperation::DormancyAccept {
            source_ledger_id: Some(s),
            ..
        }) if hex::encode(s) == id => Ok(()),
        _ => Err("the accept does not name this ledger as its source".into()),
    }
}

impl Node {
    /// `ledger_id`'s chain as `updates` (anyone's) prove it ([`proved_chain`]).
    pub(crate) async fn chain_proved_by(
        &self,
        ledger_id: &str,
        updates: Vec<deposits_core::SignedLedgerUpdate>,
    ) -> Vec<deposits_core::SignedLedgerUpdate> {
        let settled = self.custody_settled(ledger_id, updates).await;
        let id = ledger_id.to_string();
        tokio::task::spawn_blocking(move || proved_chain(&settled, &id))
            .await
            .unwrap_or_default()
    }

    /// The chain the relays prove of a ledger we hold no replica of.
    pub(crate) async fn relay_chain(
        &self,
        ledger_id: &str,
    ) -> Vec<deposits_core::SignedLedgerUpdate> {
        let updates = self
            .fetch_ledger_updates_paginated_filtered(ledger_id, &[])
            .await;
        self.chain_proved_by(ledger_id, updates).await
    }

    /// A receiver ledger's history, ascending: our replica if we hold one, whole (memory keeps the
    /// newest updates only), else its chain as the relays prove it ([`Self::relay_chain`]).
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
            None => self.relay_chain(ledger_id).await,
        }
    }

    /// The verified chains of the source ledger `source`: our replica's, and what `carried`, the
    /// updates a proof brought of it, proves alone and with the relays'. A relay that withholds the
    /// ledger so hides nothing from whoever is given its chain.
    pub(crate) async fn source_chains(
        &self,
        source: &str,
        carried: Vec<deposits_core::SignedLedgerUpdate>,
    ) -> Vec<Vec<deposits_core::SignedLedgerUpdate>> {
        #[cfg(test)]
        {
            let slow = *self.slow_reads.lock().unwrap();
            tokio::time::sleep(slow.unwrap_or_default()).await;
        }
        let held = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .get(source)
                .map(|a| a.read().unwrap().history.clone())
        };
        let mut out: Vec<_> = held
            .map(|h| self.handler.complete_history(source, h))
            .into_iter()
            .collect();
        if !carried.is_empty() {
            out.push(self.chain_proved_by(source, carried.clone()).await);
        }
        let mut all = self
            .fetch_ledger_updates_paginated_filtered(source, &[])
            .await;
        if !all.is_empty() {
            all.extend(carried);
            out.push(self.chain_proved_by(source, all).await);
        }
        out.retain(|c| !c.is_empty());
        out
    }

    /// Whether this ledger's members may stand behind a `MigrationCredit` of `notice` and `qb` in
    /// `state`. The fold asks only that its evidence be signed by one key, and anyone has one: a
    /// credit of invented deposits, or one that ends the accept with nothing credited while the
    /// real migration is on its way, passed (sweep 3). A migration must be borne out by the accept
    /// and our chain ([`migration_on_chain`]); and, unless `conf`, the confiscation, swept it, its
    /// evidence stand on `chains`, those of the ledger the accept names as its source.
    pub(crate) fn check_migration_credit(
        &self,
        state: &deposits_core::LedgerState,
        notice: &[u8],
        qb: &[u8],
        conf: Option<&bitcoin::Transaction>,
        chains: &[Vec<deposits_core::SignedLedgerUpdate>],
    ) -> Result<(), String> {
        use deposits_core::fraud::{on_source_chain, OnChain};
        let a = state
            .dormancy_accept
            .as_ref()
            .ok_or("no accept to resolve")?;
        let ev = deposits_core::types::migration_evidence(&state.ledger_id, notice, qb)?;
        let migrates = ev.to_us && ev.qb_update.block_height < a.expires;
        if migrates {
            migration_on_chain(&*self.wallet.chain_backend(), a, &ev).map_err(|e| match e {
                deposits_core::fraud::Unproven::NoVerdict(e) => format!("not yet: {e}"),
                e => e.to_string(),
            })?;
        }
        let swept = conf.is_some_and(|tx| {
            tx.input.iter().any(|i| {
                i.previous_output.txid.to_byte_array() == ev.txid
                    && i.previous_output.vout == ev.vout
            })
        });
        // An accept that names no source: its migration rests on the chain alone.
        if (ev.to_us && swept) || (migrates && a.source.is_none()) {
            return Ok(());
        }
        if a.source != Some(ev.qb_update.ledger_id) {
            return Err("the evidence is not of the source ledger the accept names".into());
        }
        match on_source_chain(chains, &[&ev.notice_update, &ev.qb_update]) {
            OnChain::On => Ok(()),
            OnChain::Off => Err("the evidence is not on the source ledger's chain".into()),
            OnChain::Unknown => Err(format!(
                "not yet: the source ledger's chain is not read as far as seq {}",
                ev.qb_update.sequence_number
            )),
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
        source: &str,
    ) -> Result<(), String> {
        use deposits_core::TlvDecode;
        check_accept_source(accept, source)?;
        let receiver = hex::encode(accept.ledger_id);
        // A request: the accept is recent, and the latest QuorumBegin, when it is older than what
        // we hold in memory, is read from the disk once and remembered.
        let hist = match self.replica_window(&receiver) {
            Some(h) => h,
            None => self.history_soon(&receiver).await?,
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

    /// DEP-20 §8.3 receiver: resolve `ledger_id`'s accept with positive evidence, the notice
    /// carrying it and the `QuorumBegin` that consumed it, off `source`'s chain
    /// (`MigrationCredit`); the fold credits exactly what migrated.
    pub(crate) async fn credit_migration(
        &self,
        ledger_id: &str,
        source: &str,
    ) -> Result<(), String> {
        use bitcoin::hashes::{sha256, Hash};
        use deposits_core::{TlvDecode, TlvEncode};
        let state = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers.get(ledger_id).map(|l| l.read().unwrap().state.clone())
        };
        let state = state.ok_or("ledger gone")?;
        let accept = state
            .dormancy_accept
            .as_ref()
            .ok_or("no accept to resolve")?;
        let hist = self.history_soon(source).await?;
        let nu = hist.iter().rev().find(|u| {
            matches!(LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::DormancyNotice { manifest_hash: Some(h), .. }) if h == accept.manifest_hash)
        });
        let nu = nu.ok_or("the source has no notice for this accept")?;
        let id: [u8; 32] = sha256::Hash::hash(&nu.message).to_byte_array();
        let qu = hist.iter().find(|u| {
            matches!(LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::QuorumBegin { consumed_notice: Some(c), .. }) if c == id)
        });
        let qu = qu.ok_or("the source has not yet consumed the notice")?;
        let op = LedgerOperation::MigrationCredit {
            source_notice_update: nu.tlv_encode(),
            source_qb_update: qu.tlv_encode(),
            confiscation_tx: None,
        };
        self.credit_depth_refusal(&state, &op)?;
        self.commit_operation(ledger_id, op)
            .await
            .map(|_| ())
            .map_err(|e| format!("dormancy_credit failed: {e}"))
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
                let Some(source_ledger_id) = p
                    .get("source")
                    .and_then(|v| v.as_str())
                    .and_then(|h| hex::decode(h).ok())
                    .and_then(|b| b.try_into().ok())
                else {
                    return err("source required: a DormancyAccept names its source ledger");
                };
                if let Err(e) = self.check_migration_terms(&self.complete_ledger_history(&ledger_id)) {
                    return err(e);
                }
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
                    source_ledger_id: Some(source_ledger_id),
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
                            if let Err(e) = check_accept_source(&au, &ledger_id) {
                                return err(e);
                            }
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
                    skipped: Vec::new(),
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
                let Some(source) = p.get("source").and_then(|v| v.as_str()) else {
                    return err("source (the source ledger id) required");
                };
                match self.credit_migration(&ledger_id, source).await {
                    Ok(()) => (
                        true,
                        Some(serde_json::json!({"credited": true}).to_string()),
                        None,
                    ),
                    Err(e) => err(e),
                }
            }
            a => err(format!("unknown dormancy action {a}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use deposits_core::{SignedLedgerUpdate, TlvDecode};

    /// The source takes an accept that names it, and no other.
    #[test]
    fn the_source_takes_only_an_accept_that_names_it() {
        use deposits_core::{LedgerOperation, TlvEncode};
        let mut u = SignedLedgerUpdate::tlv_decode(
            &hex::decode(
                include_str!("../../../../deposits-core/tests/vectors/migration_proof.txt")
                    .lines()
                    .find_map(|l| l.strip_prefix("notice "))
                    .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        for (source, id, ok) in [
            (Some([7; 32]), [7; 32], true),
            (Some([7; 32]), [8; 32], false),
            (None, [7; 32], false),
        ] {
            u.message = LedgerOperation::DormancyAccept {
                premium_deposit: None,
                exit_address: Vec::new(),
                expires_at_height: 1,
                manifest_hash: [0; 32],
                offer_event_id: [0; 32],
                accepted_total: 0,
                source_ledger_id: source,
            }
            .tlv_encode();
            let got = super::check_accept_source(&u, &hex::encode(id));
            assert_eq!(got.is_ok(), ok, "{source:?}");
        }
    }

    /// `stranger_custody.json`, cl-deposits' inspect/vectors/ file byte for byte: one key's claim to a
    /// ledger's custody, its acquire one our chain does not uphold, leaves the chain read what it was.
    #[test]
    fn a_strangers_custody_change_moves_no_ledger_we_hold_no_replica_of() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/vectors/stranger_custody.json"
        ))
        .unwrap();
        let cases = v["cases"].as_array().unwrap();
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let hexes = |k: &str| -> Vec<Vec<u8>> {
                let all = c[k].as_array().unwrap().iter();
                all.map(|h| hex::decode(h.as_str().unwrap()).unwrap())
                    .collect()
            };
            let updates: Vec<SignedLedgerUpdate> = hexes("updates")
                .iter()
                .map(|b| SignedLedgerUpdate::tlv_decode(b).unwrap())
                .collect();
            let settled = deposits_core::custody::settled(&updates, |_| false);
            let chain = super::proved_chain(&settled, c["ledger_id"].as_str().unwrap());
            let got: Vec<Vec<u8>> = chain.iter().map(|u| u.chain_hash().to_vec()).collect();
            assert_eq!(got, hexes("chain"), "{name}");
        }
        assert_eq!(cases.len(), 5);
    }
}
