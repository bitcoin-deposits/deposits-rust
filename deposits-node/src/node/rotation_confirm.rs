//! DEP-05 §When a rotation takes effect (`confirmed-vault-v10`): a rotating QuorumBegin is
//! pending until a `RotationConfirm` records the rung that confirmed. The operator appends it
//! once its chain shows a rung at the depth it asks of a vault; a member cosigns it only on its
//! own chain's word (`rotation_confirm_verdict`, shared with cl-deposits), and supersedes a
//! pending rotation only after its ladder's window, never once a rung of it confirmed.

use super::Node;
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
