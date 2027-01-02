//! Custody request handlers — split out of the monolithic
//! request_handlers.rs. See the sibling mod.rs.

use super::super::*;

impl Node {
    /// DEP-23 §4 `rotation_sign`: sign the rungs of the move a FINAL record names, and no other
    /// spend of the vault. The record (carried in `quorum_begin`) is a `QuorumBegin`, signed by
    /// the ledger's operator, or a `QuorumRemoval`, signed by a key of the vault; it must carry
    /// the signatures §4 asks, extend our replica, and name the move we build ourselves from
    /// the replica as it stood before it. One signature per rung, and one more per rung for a
    /// splice-in that sits at the vault's own script. Mirrors cl-deposits'
    /// `handle-rotation-sign` and `handle-removal-sign`.
    pub(crate) async fn process_rotation_sign_request(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> (bool, Option<String>, Option<String>) {
        use crate::node::one_vault;
        use deposits_core::{LedgerOperation, TlvDecode};
        use deposits_signer_api::{SigPurpose, SignContext};

        let ledger_prefix = &request.ledger_id[..16.min(request.ledger_id.len())];
        let refuse = |m: String| {
            tracing::info!("[rotation_sign] refused for {}: {}", ledger_prefix, m);
            (false, None, Some(m))
        };
        let Some(rec) = request
            .params
            .get("quorum_begin")
            .and_then(|v| v.as_str())
            .and_then(|b| {
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b).ok()
            })
            .and_then(|b| deposits_core::types::SignedLedgerUpdate::tlv_decode(&b).ok())
        else {
            return refuse("no record: a key signs only rungs a final record names".into());
        };
        // as every update that enters singly (cl-deposits restores here too): a copy is the update
        let rec = self.restored_at_the_door(&request.ledger_id, rec);
        let Ok(op) = LedgerOperation::tlv_decode(&rec.message) else {
            return refuse("the record does not decode".into());
        };
        let removal = match &op {
            LedgerOperation::QuorumBegin { .. } => false,
            LedgerOperation::QuorumRemoval { .. } => true,
            _ => return refuse("the record is neither a QuorumBegin nor a QuorumRemoval".into()),
        };

        // §4: a key that signed a removal signs no sibling for the same vault
        if !removal {
            if let Some(why) = crate::node::unsent::bound(&self.data_dir, &request.ledger_id) {
                return refuse(why);
            }
        }

        // Our replica as it stood before the record. A removal extends the ledger's last
        // conforming update (DEP-23 §5), which may lie below our tip: what we hold from its
        // sequence on is then no part of what we judge.
        let (pre, live, applied, snapshot, holds) = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let Some(arc) = ledgers.get(&request.ledger_id) else {
                return refuse("ledger not locally held".into());
            };
            let l = arc.read().unwrap();
            if rec.ledger_id != l.state.ledger_id {
                return refuse("the record is not this ledger's".into());
            }
            let applied = l
                .history
                .last()
                .is_some_and(|u| u.sequence_number >= rec.sequence_number);
            // Our replica already took this very record. Its parent may then be another
            // cosignature variant of the same update than the one the record's previous_hash
            // names (the content hash covers the cosignatures): the chain was judged when we
            // applied it.
            let holds = l.history.iter().rev().any(|u| {
                u.sequence_number == rec.sequence_number
                    && u.operator_signature == rec.operator_signature
                    && u.message == rec.message
            });
            let pre: Vec<deposits_core::types::SignedLedgerUpdate> = l
                .history
                .iter()
                .filter(|u| u.sequence_number < rec.sequence_number)
                .cloned()
                .collect();
            let snapshot = l
                .pre_quorum_begin
                .as_ref()
                .filter(|(seq, _)| *seq == rec.sequence_number && holds)
                .map(|(_, st)| st.clone());
            (pre, l.state.clone(), applied, snapshot, holds)
        };
        // Disk reads below, outside the ledgers lock: the genesis and the record that made the
        // vault may have left the capped in-memory history, and so may this record and
        // everything below it (signet, 2026-12-16: refs refused their rungs as "empty replica").
        let history =
            self.handler
                .complete_history_below(&request.ledger_id, rec.sequence_number, pre);
        let state = if !applied {
            live
        } else if let Some(st) = snapshot.or_else(|| {
            self.handler
                .persisted_state_before(&request.ledger_id, rec.sequence_number)
        }) {
            st
        } else {
            let mut st = deposits_core::LedgerState::new(
                history.first().map_or(live.operator_key, |u| u.operator_id),
                live.reserves_key.clone(),
                live.genesis_block,
            );
            for u in &history {
                if let Err(e) = st.apply_update_in_place(u) {
                    return refuse(format!("replay before the record: {e}"));
                }
            }
            st
        };
        let Some(tip) = history.last() else {
            return refuse("empty replica".into());
        };
        // A replica behind the record is a gap, not a mismatch: queue it for the background
        // gap-fill and answer "not yet"; whoever gathers the signatures asks again.
        if tip.sequence_number + 1 < rec.sequence_number {
            self.stale_joined_ledgers
                .lock()
                .unwrap()
                .insert(request.ledger_id.clone());
            return refuse(format!(
                "not yet: our replica is at seq {}, behind the record at {}; catching up, retry",
                tip.sequence_number, rec.sequence_number
            ));
        }
        if tip.sequence_number + 1 != rec.sequence_number
            || (state.chain_tip_hash != rec.previous_hash && !holds)
        {
            return refuse(format!(
                "the record does not extend our replica: it is seq {} on {}, our tip before it \
                 is seq {} at {}",
                rec.sequence_number,
                hex::encode(&rec.previous_hash[..8]),
                tip.sequence_number,
                hex::encode(&state.chain_tip_hash[..8]),
            ));
        }
        // Who recorded it (DEP-23 §4, §5).
        let vault_keys = state.vault_keys();
        if removal {
            let LedgerOperation::QuorumRemoval { removed_keys, .. } = &op else {
                unreachable!()
            };
            let by = |keys: &[bitcoin::secp256k1::PublicKey]| crate::node::one_vault::of_party(keys, &rec.operator_id);
            if !by(&vault_keys) || by(removed_keys) {
                return refuse(
                    "the QuorumRemoval is not recorded by a key of the vault it leaves in".into(),
                );
            }
        } else if !(state.seated_operator())
            .is_some_and(|o| deposits_core::acceptance::same_party(&o, &rec.operator_id))
        {
            return refuse("the QuorumBegin is not this ledger's operator's".into());
        }
        if rec.verify_operator_signature().is_err() {
            return refuse("the record's signature by its recorder does not verify".into());
        }
        if !vault_keys.iter().any(|k| self.is_me(k)) {
            return refuse("we hold no key of the spent vault".into());
        }
        // Final: signed by the keys §4 names, to the number it asks.
        let need = state.cosign_requirement(&op, rec.block_height);
        if let Err(e) = rec.verify_cosign_signatures(&need.signers, need.required) {
            return refuse(format!("the record is not final: {e}"));
        }
        // The ledger's own rules, on the replica it extends (a QuorumBegin's were judged when
        // it was cosigned and applied; a removal may never reach our replica by the relay).
        if removal {
            let ctx = deposits_core::types::ApplyCtx {
                height: rec.block_height,
                seq: rec.sequence_number,
                hash: [0u8; 32],
                operator: Some(rec.operator_id),
            };
            let violations = deposits_core::types::with_apply_ctx(ctx, || {
                state.check_speculative_at(
                    &op,
                    &deposits_core::dep16::Dep16Authorizer::new(),
                    rec.block_height,
                    rec.block_height,
                )
            });
            if !violations.is_empty() {
                return refuse(format!(
                    "the QuorumRemoval does not conform: {violations:?}"
                ));
            }
        }

        // The move, rebuilt.
        let chain = self.chain();
        let built = if removal {
            // final: its splice-in was asked for the policy depth before the record was signed
            one_vault::check_removal_move(&*chain, &history, &state, &op, rec.previous_hash, 1)
        } else {
            let proposed: Result<Vec<crate::vault_chain::MoveTx>, String> = request
                .params
                .get("unsigned_rungs")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "no unsigned_rungs".to_string())
                .and_then(|a| {
                    a.iter()
                        .map(|v| {
                            let b = v
                                .as_str()
                                .and_then(|h| hex::decode(h).ok())
                                .ok_or("unsigned_rungs is not hex")?;
                            chain.parse_tx(&b)
                        })
                        .collect()
                });
            proposed.and_then(|proposed| {
                one_vault::check_signed_rotation(
                    &*chain,
                    &history,
                    &state,
                    &op,
                    &proposed,
                    rec.block_height,
                    rec.previous_hash,
                )
            })
        };
        let ladder = match built {
            Ok(l) => l,
            Err(e) => {
                return refuse(format!(
                    "the rungs are not the move the record names: {e}"
                ))
            }
        };
        let signer = |h: &[u8; 32]| self.sign_on_chain(h);
        let sign_input = |i: usize| -> Result<Vec<String>, String> {
            ladder
                .rungs
                .iter()
                .map(|tx| {
                    chain
                        .sign_rung(tx, i, &ladder.spent, &ladder.current.vault, &signer)
                        .map(hex::encode)
                })
                .collect()
        };
        let signatures = match sign_input(0) {
            Ok(s) => s,
            Err(e) => return refuse(e),
        };
        // DEP-03: a splice-in at the vault's own script is signed through the same leaf.
        let splice_vault = !removal
            && ladder
                .splice
                .as_ref()
                .is_some_and(|s| s.destination == ladder.current.vault.destination);
        let splice_signatures = if splice_vault {
            match sign_input(1) {
                Ok(s) => Some(s),
                Err(e) => return refuse(e),
            }
        } else {
            None
        };
        tracing::info!(
            "[rotation_sign] signed the {} rungs of the {} on {} (seq {})",
            ladder.rungs.len(),
            if removal { "removal" } else { "rotation" },
            ledger_prefix,
            rec.sequence_number,
        );
        let mut result = serde_json::json!({
            "signer": hex::encode(self.key_on(&request.ledger_id).serialize()),
            "signatures": signatures,
        });
        if let Some(s) = splice_signatures {
            result["splice_signatures"] = serde_json::json!(s);
        }
        (true, Some(result.to_string()), None)
    }

    pub(crate) async fn process_custodian_query_request(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> (bool, Option<String>, Option<String>) {
        // Get ledger
        let (reserves_id, ledger) = match self
            .get_ledger_by_ledger_id(&request.ledger_id)
            .or_else(|| self.get_ledger_by_reserves_key(&request.ledger_id))
        {
            Some(l) => l,
            None => return (false, None, Some("Ledger not found".to_string())),
        };

        let custodian_hex = hex::encode(ledger.operator_key().serialize());
        let attester_hex = hex::encode(self.node_id.serialize());

        let result = serde_json::json!({
            "status": "SUCCESS",
            "custodian": custodian_hex,
            "attester": attester_hex,
            "reserves_id": reserves_id,
            "ledger_id": ledger.ledger_id_hex(),
        });
        (true, Some(result.to_string()), None)
    }

    // ========================================================================
    // Daemon-mediated CLI request handlers
    // ========================================================================
}
