//! DEP-05 §When a rotation takes effect (`confirmed-vault-v10`): a rotating QuorumBegin is
//! pending until a `RotationConfirm` records the rung that confirmed. The operator appends it
//! once its chain shows a rung at the depth it asks of a vault; a member cosigns it only on its
//! own chain's word (`rotation_confirm_verdict`, shared with cl-deposits), and supersedes a
//! pending rotation only after its ladder's window, never once a rung of it confirmed.

use super::Node;
use crate::Error;
use deposits_core::messages::LedgerOperation;
use deposits_core::types::{rotation_confirm_verdict, CosignVerdict, LedgerState};

/// DEP-03 §Fee ladder: blocks a rung may stay unconfirmed before the next replaces it.
const RUNG_BUMP_BLOCKS: u32 = 6;

impl Node {
    /// The block (height, hash) our chain holds `txid` (internal byte order) in, or `None` when
    /// it has not seen it confirmed or cannot name the block.
    pub(crate) fn rung_observation(&self, txid: [u8; 32]) -> Option<(u32, [u8; 32])> {
        use bitcoin::hashes::Hash;
        let t = bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(txid));
        let h = self.wallet.tx_block_height(t).ok().flatten()?;
        Some((h, self.wallet.block_hash_at(h)?))
    }

    fn vault_depth(&self) -> u32 {
        deposits_core::quorum_policy::default_quorum_begin_confs(self.wallet.network())
    }

    /// Member: cosign `op`, a RotationConfirm, only as `rotation_confirm_verdict` says.
    pub(crate) fn check_rotation_confirm(
        &self,
        state: &LedgerState,
        op: &LedgerOperation,
    ) -> Result<(), String> {
        let LedgerOperation::RotationConfirm {
            confirmed_rung_txid,
            ..
        } = op
        else {
            return Ok(());
        };
        let tip = self.wallet.get_block_height().unwrap_or(0);
        let (v, why) = rotation_confirm_verdict(
            &state.active_ruleset_name,
            &state.pending_rotation_rungs(),
            op,
            self.rung_observation(*confirmed_rung_txid),
            tip,
            self.vault_depth(),
        );
        match v {
            CosignVerdict::Sign => Ok(()),
            CosignVerdict::Retry => Err(format!("not yet: {why}")),
            CosignVerdict::Refuse => Err(why),
        }
    }

    /// Member policy: a QuorumBegin may supersede the pending rotations only once each had its
    /// ladder's window (tip >= h + 6 x rungs), and never once our chain shows a rung of one.
    pub(crate) fn check_supersession(&self, state: &LedgerState) -> Result<(), String> {
        let tip = self.wallet.get_block_height().unwrap_or(0);
        for p in &state.pending_rotations {
            let window = p
                .block_height
                .saturating_add(RUNG_BUMP_BLOCKS.saturating_mul(p.rungs.len() as u32));
            if tip < window || p.rungs.iter().any(|t| self.rung_observation(*t).is_some()) {
                return Err(
                    "not yet: a pending rotation of this vault has not had its ladder's \
                            window, or a rung of it confirmed"
                        .to_string(),
                );
            }
        }
        Ok(())
    }

    /// The vault of the `QuorumBegin` in effect on `ledger_id`, which we operate, rebuilt from the
    /// ledger: what the next rotation spends under `confirmed-vault-v10`. `None` under an earlier
    /// ruleset or with no vault to rotate.
    pub(crate) fn vault_in_effect(
        &self,
        ledger_id: &str,
    ) -> Result<Option<crate::wallet::TaprootReservesInfo>, Error> {
        use bitcoin::hashes::Hash;
        use deposits_core::tapscript_reserves::{TapscriptReservesBuilder, VoterSet};
        use deposits_core::TlvDecode;
        let protocol = |e: String| Error::Protocol(format!("the vault in effect: {e}"));
        let (history, state) = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let Some(l) = ledgers.get(ledger_id) else {
                return Ok(None);
            };
            let l = l.read().unwrap();
            if l.state.quorum_state != deposits_core::QuorumState::Active
                || !deposits_core::types::ruleset_confirmed_rotation(&l.state.active_ruleset_name)
            {
                return Ok(None);
            }
            (l.history.clone(), l.state.clone())
        };
        let Some(seq) = state.quorum_begin_sequence else {
            return Ok(None);
        };
        let history = if history.iter().any(|u| u.sequence_number == seq) {
            history
        } else {
            self.handler.complete_history(ledger_id, history)
        };
        let op = history
            .iter()
            .find(|u| u.sequence_number == seq)
            .and_then(|u| LedgerOperation::tlv_decode(&u.message).ok());
        let Some(LedgerOperation::QuorumBegin {
            new_outpoint_txid,
            new_outpoint_vout,
            amount,
            collateral_amount,
            quorum_members,
            quorum_expiry,
            ledger_hash,
            protocol_version,
            ..
        }) = op
        else {
            return Err(protocol(format!("no QuorumBegin at seq {seq}")));
        };
        let members: Vec<_> = quorum_members.iter().map(|m| m.pubkey).collect();
        let others = members
            .iter()
            .filter(|k| **k != self.node_id)
            .copied()
            .collect();
        let voters = VoterSet::new(self.node_id, others);
        let ruleset_name = protocol_version.unwrap_or_default();
        let ruleset = deposits_core::ruleset::resolve_or_current(Some(&ruleset_name));
        let config = (ruleset.tier_config_factory)(voters.all_voters().len(), quorum_expiry);
        let network = self.wallet.network();
        let taproot_output = TapscriptReservesBuilder::new(voters, config, network, ledger_hash)
            .build()
            .map_err(|e| protocol(format!("{e:?}")))?;
        if taproot_output.address.to_string() != state.reserves_key {
            return Err(protocol(format!(
                "its QuorumBegin (seq {seq}) does not rebuild {}",
                state.reserves_key
            )));
        }
        Ok(Some(crate::wallet::TaprootReservesInfo {
            outpoint: bitcoin::OutPoint::new(
                bitcoin::Txid::from_byte_array(new_outpoint_txid),
                new_outpoint_vout,
            ),
            amount: (amount + collateral_amount) / 1000,
            operator: self.node_id,
            quorum_members: members,
            quorum_expiry,
            ledger_hash,
            taproot_output,
            ruleset_name,
            confirmed: true,
        }))
    }

    /// The vault the next rotation of `state` spends: the unspent one of `rungs`, paying `script`,
    /// with its value. While another rotation is pending, the confirmed one: a rung of the rotation
    /// superseded may wait in the mempool, where the vault then reads as spent.
    pub(crate) fn vault_to_rotate(
        &self,
        state: &LedgerState,
        rungs: &[bitcoin::OutPoint],
        script: &bitcoin::ScriptBuf,
    ) -> Result<Option<(bitcoin::OutPoint, u64)>, Error> {
        let unspent = self.wallet.vault_utxo_rungs(rungs, script)?;
        if unspent.is_some() || state.pending_rotations.is_empty() {
            return Ok(unspent);
        }
        Ok(rungs.iter().find_map(|o| {
            self.wallet.tx_block_height(o.txid).ok().flatten()?;
            let tx = self.wallet.chain_backend().get_tx(&o.txid).ok().flatten()?;
            let out = tx.output.get(o.vout as usize)?;
            (out.script_pubkey == *script).then(|| (*o, out.value.to_sat()))
        }))
    }

    /// The RotationConfirm `state` is owed: a rung of a pending rotation our chain holds at our
    /// depth.
    pub(crate) fn confirmable_rotation(&self, state: &LedgerState) -> Option<LedgerOperation> {
        let tip = self.wallet.get_block_height().ok()?;
        let pending = state.pending_rotation_rungs();
        for (hash, rungs) in &pending {
            for txid in rungs {
                let Some((height, block)) = self.rung_observation(*txid) else {
                    continue;
                };
                let op = LedgerOperation::RotationConfirm {
                    confirmed_quorum_begin: *hash,
                    confirmed_rung_txid: *txid,
                    confirmed_block_height: height,
                    confirmed_block_hash: block,
                };
                let (v, _) = rotation_confirm_verdict(
                    &state.active_ruleset_name,
                    &pending,
                    &op,
                    Some((height, block)),
                    tip,
                    self.vault_depth(),
                );
                if v == CosignVerdict::Sign {
                    return Some(op);
                }
            }
        }
        None
    }

    /// Operator: append the RotationConfirm each ledger of ours is owed (DEP-05: within
    /// service_response_blocks of the rung reaching our depth).
    pub(crate) async fn drive_rotation_confirms(&self) {
        let owed: Vec<(String, LedgerOperation)> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter(|(k, _)| k.len() == 64)
                .filter_map(|(k, arc)| {
                    let l = arc.read().unwrap();
                    if l.operator_key() != self.node_id || l.state.pending_rotations.is_empty() {
                        return None;
                    }
                    Some((k.clone(), l.state.clone()))
                })
                .collect::<Vec<_>>()
        }
        .into_iter()
        .filter_map(|(k, state)| self.confirmable_rotation(&state).map(|op| (k, op)))
        .collect();
        for (ledger_id, op) in owed {
            match self.commit_operation(&ledger_id, op).await {
                Ok(_) => tracing::info!(
                    "rotation of {} took effect: RotationConfirm appended",
                    &ledger_id[..8]
                ),
                Err(e) => {
                    tracing::warn!("RotationConfirm of {} not appended: {}", &ledger_id[..8], e)
                }
            }
        }
    }
}
