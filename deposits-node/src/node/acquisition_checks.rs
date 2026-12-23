//! What a member checks before it lets a ledger's funds into a new vault (DEP-05 §QuorumBegin,
//! DEP-06 §Phase 4): that a `QuorumBegin` names the vault of the quorum it declares, that an
//! acquirer's first one moves the claim whole, and, for a vault whose quorum lapsed before its
//! `QuorumBegin` was recorded, that the spend we are asked to sign (`acquisition_sign`) goes into
//! the next quorum's vault. What our chain view cannot say refuses for now ("not yet").
//! These run when a member is asked to sign, never when a recorded chain is replayed.

use super::acquisition_rules::{
    claim_descent, declared_vault_script, fee_allowance, first_vault_due, least_moved, least_vault_sats,
    value_refusal, Descent,
    VaultSpec,
};
use super::*;
use bitcoin::hashes::Hash;
use bitcoin::{Transaction, Txid};
use deposits_core::messages::LedgerOperation;
use deposits_core::types::{collateral_floor_bps, LedgerState};
use deposits_core::{SignedLedgerUpdate, TlvDecode};

/// The `DisputeAcquire` no `QuorumBegin` has followed, as `(claim_txid, its sequence)`.
pub(crate) fn open_acquire(history: &[SignedLedgerUpdate]) -> Option<(Txid, u64)> {
    let mut found = None;
    for u in history {
        match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::QuorumBegin { .. }) => found = None,
            Ok(LedgerOperation::DisputeAcquire { claim_txid, .. }) => {
                found = Some((Txid::from_byte_array(claim_txid), u.sequence_number))
            }
            _ => {}
        }
    }
    found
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

fn is_acquire(u: &SignedLedgerUpdate) -> bool {
    use deposits_core::vault_spend::{op_is, DISPUTE_ACQUIRE};
    op_is(&u.message, DISPUTE_ACQUIRE)
}

impl Node {
    /// A transaction of our chain view, or `None` while it cannot be had.
    pub(super) fn known_tx(&self, txid: &Txid) -> Option<Transaction> {
        self.wallet.chain_backend().get_tx(txid).ok().flatten()
    }

    /// DEP-06 §Phase 4 "An acquire binds once its claim confirms": the acquire `history` ends in
    /// (no `QuorumBegin` after it) names its author's own claim of the lottery that vault's
    /// confiscation locked. A vault that descends from the claim is not enough: the winner's claim
    /// may pay a loser's address, and anybody can make a spend that looks like one.
    /// The round it closes.
    pub(super) fn check_acquire_binds(&self, history: &[SignedLedgerUpdate]) -> Result<u32, String> {
        use super::acquire_binding::{acquires_in, judge_own_acquire_on, AcquireVerdict};
        let acquire = acquires_in(history, usize::MAX, None)
            .pop()
            .ok_or("no DisputeAcquire")?;
        let vault = acquire
            .vault
            .ok_or("not yet: our replica lacks the QuorumBegin whose vault was confiscated")?;
        let backend = self.wallet.chain_backend();
        match judge_own_acquire_on(backend.as_ref(), &vault, &acquire.claim) {
            (AcquireVerdict::Binds, round) if round >= acquire.min_round => Ok(round),
            (AcquireVerdict::Unconfirmed, _) => Err(format!(
                "not yet: the claim {} is unconfirmed or unknown to our chain view",
                Txid::from_byte_array(acquire.claim.txid)
            )),
            (v, _) => Err(format!(
                "the DisputeAcquire does not bind: {} ({})",
                Txid::from_byte_array(acquire.claim.txid),
                v.reason()
            )),
        }
    }

    /// [`first_vault_due`] of the claim `history` ends in, which closed `round`: what it spent and paid
    /// from the chain, its pledge from its author's arm in that lottery, dated no later than the block
    /// that locked it.
    pub(crate) fn claim_due(
        &self,
        state: &LedgerState,
        history: &[SignedLedgerUpdate],
        round: u32,
    ) -> Result<u64, String> {
        let (claim, seq) = open_acquire(history).ok_or("no DisputeAcquire")?;
        let author = (history.iter())
            .find(|u| u.sequence_number == seq && is_acquire(u))
            .map(|u| u.operator_id)
            .ok_or("no DisputeAcquire")?;
        let known = |t: &Txid| {
            self.known_tx(t)
                .ok_or_else(|| format!("not yet: {t} is unknown to our chain view"))
        };
        let tx = known(&claim)?;
        let mut spent = Vec::new();
        for i in &tx.input {
            let o = i.previous_output;
            let out = known(&o.txid)?.output.get(o.vout as usize).map(|o| o.value.to_sat());
            spent.push(out.ok_or_else(|| format!("the claim {claim} spends {o}, which does not exist"))?);
        }
        let paid: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        let lottery = *spent.first().ok_or("the claim spends nothing")?;
        let locked = (self.wallet.chain_backend())
            .get_tx_block_height(&tx.input[0].previous_output.txid)
            .ok()
            .flatten()
            .ok_or("not yet: the lottery's block is unknown to our chain view")?;
        let then: Vec<SignedLedgerUpdate> = (history.iter())
            .filter(|u| u.operator_id == author && u.block_height <= locked)
            .cloned()
            .collect();
        let pledge = |u: &SignedLedgerUpdate| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::DisputeArmed { replacement_collateral, .. }) => {
                Some(replacement_collateral.map(|c| c.amount))
            }
            _ => None,
        };
        let arms: Vec<Option<u64>> = then.iter().filter_map(pledge).collect();
        if arms.is_empty() {
            return Err("not yet: our replica lacks the winner's arm".into());
        }
        let counted = super::rearm::our_round_arm(&then, &author, round);
        let declared = counted.and_then(|u| pledge(&u).flatten());
        let declared = declared.or(arms.iter().any(|a| a.is_some()).then_some(0));
        Ok(first_vault_due(
            lottery,
            declared,
            state.total_deposit_balance(),
            state.reserves_amount,
            state.collateral_amount,
            spent.iter().sum::<u64>().saturating_sub(paid),
        ))
    }

    /// [`Self::check_new_vault`] on our replica `history` (in memory, capped). A custodian's first
    /// `QuorumBegin` is judged on the custody rows where they settle it: the whole log took a member
    /// 55 to 65 s (2.4 GB, signet rehearsal 2026-12-17), and the custodian waits 30. They do when the
    /// acquire is in memory, no payment is on record and no migration is waited for: what the
    /// whole history adds is then read by nothing.
    pub(crate) fn check_new_vault_of(
        &self,
        ledger_id: &str,
        op: &LedgerOperation,
        state: &LedgerState,
        history: Vec<SignedLedgerUpdate>,
    ) -> Result<(), String> {
        let acquired = open_acquire(&history).is_some();
        let rows = self.handler.custody_history(ledger_id, history.clone());
        let record = |u: &SignedLedgerUpdate| {
            matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::ObligationRecord { .. })
            )
        };
        if acquired
            && state.accept_taken_over().is_none()
            && !rows.iter().any(record)
            && self.check_new_vault(op, state, &rows).is_ok()
        {
            return Ok(());
        }
        let whole = self.handler.complete_history(ledger_id, history);
        self.check_new_vault(op, state, &whole)
    }

    /// DEP-05 §QuorumBegin, for one with no vault to rotate: its `reserves_id` is the script of
    /// the quorum it declares and its outpoint pays that script. After a `DisputeAcquire` also:
    /// the vault is the claim's output moved whole, the reserves cover what the ledger owes, and
    /// nothing but the quorum's own operations was recorded since. (Its value and confirmations
    /// are the caller's to check.)
    pub(crate) fn check_new_vault(
        &self,
        op: &LedgerOperation,
        state: &LedgerState,
        history: &[SignedLedgerUpdate],
    ) -> Result<(), String> {
        let LedgerOperation::QuorumBegin {
            new_outpoint_txid,
            new_outpoint_vout,
            amount,
            ..
        } = op
        else {
            return Err("not a QuorumBegin".into());
        };
        let acquire = open_acquire(history);
        if let Some(why) = acquire.and_then(|(_, seq)| acquired_begin_seat_refusal(history, seq, op)) {
            return Err(why);
        }
        let script = declared_vault_script(op, &state.operator_key, self.wallet.network())?;
        if let Some((_, seq)) = acquire {
            self.check_chain_since(state, history, seq)?;
        }
        let txid = Txid::from_byte_array(*new_outpoint_txid);
        let funding = self
            .known_tx(&txid)
            .ok_or_else(|| format!("not yet: {txid} is unknown to our chain view"))?;
        let out = funding
            .output
            .get(*new_outpoint_vout as usize)
            .filter(|o| o.script_pubkey == script)
            .ok_or_else(|| {
                format!("QuorumBegin outpoint {txid}:{new_outpoint_vout} does not pay its vault")
            })?;
        let Some((claim, _)) = acquire else {
            return Ok(());
        };
        let round = self.check_acquire_binds(history)?;
        if *new_outpoint_vout != 0 {
            return Err("the vault is not output 0 of its funding transaction".into());
        }
        let claim_sats = self
            .known_tx(&claim)
            .and_then(|t| t.output.first().map(|o| o.value.to_sat()))
            .ok_or_else(|| format!("not yet: the claim {claim} is unknown to our chain view"))?;
        let hops = match claim_descent(|t| self.known_tx(t), &claim, &txid) {
            Descent::Hops(n) => n,
            Descent::No => {
                return Err(format!(
                    "the vault is not funded by output 0 of the claim {claim}"
                ))
            }
            Descent::Unknown => {
                return Err(
                    "not yet: a transaction between the claim and the vault is unknown to our \
                     chain view"
                        .into(),
                )
            }
        };
        let owed = self.recorded_owed(state, history)?;
        let due = self.claim_due(state, history, round)?;
        match value_refusal(claim_sats, due, hops, out.value.to_sat(), *amount, owed) {
            None => Ok(()),
            Some("vault_below_claim") => Err(format!(
                "the vault's {} sats are less than the claim output, whole but for the fees",
                out.value.to_sat()
            )),
            Some("vault_below_declared") => Err(format!(
                "the vault's {} sats are less than the {due} the lottery and the winner's declared \
                 pledge come to, whole but for the fees",
                out.value.to_sat()
            )),
            Some(_) => Err(format!(
                "reserves {amount} are below the {owed} msat the ledger owes, its confiscation's \
                 residue included"
            )),
        }
    }

    /// DEP-06 §Phase 4 `acquisition_sign`: a custodian moves a vault it funded, whose quorum
    /// lapsed before its `QuorumBegin` was recorded, into the vault of the quorum staged now. We
    /// sign for a vault we are a member of, that descends from the claim, spent through an open
    /// tier, into exactly the next quorum's vault, whole. The sender is not checked: the
    /// transaction is fixed by the ledger and the chain, whoever asks.
    pub(crate) async fn process_acquisition_sign_request(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> (bool, Option<String>, Option<String>) {
        if self.is_operator_of_ledger(&request.ledger_id) {
            return (false, None, None);
        }
        match asked_sequence(&request.params) {
            Ok(Some(want)) => {
                let _ = self
                    .cosign_catch_up_from_relay(&request.ledger_id, want + 1)
                    .await;
            }
            Ok(None) => {}
            Err(e) => return (false, None, Some(e)),
        }
        let short = &request.ledger_id[..16.min(request.ledger_id.len())];
        match self.sign_lapsed_vault_move(request) {
            Ok(result) => {
                tracing::info!(
                    "signing {short}...'s move of its lapsed vault to its next quorum's"
                );
                (true, Some(result), None)
            }
            Err(e) => {
                tracing::warn!("Refusing acquisition_sign for {short}...: {e}");
                (false, None, Some(e))
            }
        }
    }

    fn sign_lapsed_vault_move(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> Result<String, String> {
        use deposits_core::tapscript_reserves::ReservesSpendBuilder;
        use deposits_signer_api::{SigPurpose, SignContext};
        let p = &request.params;
        let network = self.wallet.network();
        let (state, history) = {
            let arc = self
                .handler
                .ledgers
                .lock()
                .unwrap()
                .get(&request.ledger_id)
                .cloned()
                .ok_or("ledger not locally held")?;
            let l = arc.read().unwrap();
            (l.state.clone(), l.history.clone())
        };
        let history = self.handler.complete_history(&request.ledger_id, history);
        let (claim, seq) = open_acquire(&history)
            .ok_or("its custody did not change, or its custodian has begun a quorum")?;
        self.check_chain_since(&state, &history, seq)?;
        let round = self.check_acquire_binds(&history)?;
        let vault = |k: &str| -> Result<VaultSpec, String> {
            serde_json::from_value(p.get(k).cloned().unwrap_or_default())
                .map_err(|e| format!("{k}: {e}"))
        };
        let (cur, next) = (vault("vault")?, vault("next_vault")?);
        let cur_out = cur.output(&state.operator_key, network)?;
        let next_out = next.output(&state.operator_key, network)?;
        let tx: Transaction = p
            .get("unsigned_tx")
            .and_then(|v| v.as_str())
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| bitcoin::consensus::deserialize(&b).ok())
            .ok_or("unsigned_tx does not decode")?;
        let tier_index = p
            .get("tier_index")
            .and_then(|v| v.as_u64())
            .ok_or("no tier_index")? as usize;
        let tier = cur_out
            .config
            .tiers
            .get(tier_index)
            .cloned()
            .ok_or("no such tier")?;
        let height = self
            .wallet
            .get_block_height()
            .map_err(|e| format!("not yet: {e}"))?;

        if !cur.keys()?.contains(&self.node_id) {
            return Err("not a member of the vault".into());
        }
        let mut prevouts = Vec::new();
        for i in &tx.input {
            let o = self
                .known_tx(&i.previous_output.txid)
                .and_then(|t| t.output.get(i.previous_output.vout as usize).cloned())
                .ok_or("not yet: an input of the spend is unknown to our chain view")?;
            prevouts.push(o);
        }
        let (Some(in0), Some(out0)) = (tx.input.first(), tx.output.first()) else {
            return Err("the spend has no input or no output".into());
        };
        let script = cur_out.script_pubkey();
        if in0.previous_output.vout != 0 || prevouts[0].script_pubkey != script {
            return Err("input 0 is not the vault named".into());
        }
        if cur.quorum_expiry > height {
            return Err(
                "the vault's quorum has not lapsed: its QuorumBegin can be recorded".into(),
            );
        }
        if tx.lock_time.to_consensus_u32() != tier.timelock_blocks || tier.timelock_blocks > height
        {
            return Err(format!(
                "nLockTime {} is not that of an open tier",
                tx.lock_time
            ));
        }
        if out0.script_pubkey != next_out.script_pubkey() {
            return Err("output 0 is not the next vault".into());
        }
        let set = |v: Vec<PublicKey>| -> std::collections::BTreeSet<PublicKey> {
            v.into_iter().collect()
        };
        let staged: Vec<PublicKey> = state.next_quorum_members.iter().map(|m| m.pubkey).collect();
        if staged.len() != next.members.len() || set(staged) != set(next.keys()?) {
            return Err("the next vault's members are not the ones staged".into());
        }
        let ceiling = deposits_core::types::quorum_expiry_ceiling(state.next_quorum_members.iter());
        if next.quorum_expiry <= height || ceiling.is_some_and(|c| next.quorum_expiry > c) {
            return Err(format!(
                "the next vault's quorum_expiry {} is past, or past its members' commitments",
                next.quorum_expiry
            ));
        }
        let Descent::Hops(hops) =
            claim_descent(|t| self.known_tx(t), &claim, &in0.previous_output.txid)
        else {
            return Err("the vault does not descend from the claim".into());
        };
        let due = least_moved(self.claim_due(&state, &history, round)?, hops + 1);
        let sats = prevouts[0].value.to_sat();
        let least = (sats - fee_allowance(sats).min(sats)).max(least_vault_sats(
            self.recorded_owed(&state, &history)?,
            collateral_floor_bps(&state.next_quorum_members),
        ));
        let least = least.max(due);
        if out0.value.to_sat() < least {
            return Err(
                "the next vault would hold less than the vault, whole but for the fee, or than \
                 the claim should have paid, or than the ledger owes"
                    .into(),
            );
        }
        let leaf = deposits_core::TapscriptReservesBuilder::new(
            cur_out.voter_set.clone(),
            cur_out.config.clone(),
            network,
            cur_out.ledger_hash,
        )
        .build_threshold_leaf(&tier)
        .map_err(|e| format!("tier leaf: {e:?}"))?;
        let hash = ReservesSpendBuilder::compute_sighash_with(
            &tx,
            0,
            sats,
            &script,
            &leaf,
            &prevouts[1..],
        )
        .map_err(|e| format!("sighash: {e:?}"))?;
        let sig = self
            .handler
            .signer
            .bip340_sign(
                &SignContext::no_ledger(SigPurpose::OnchainSighash),
                hash.as_ref(),
            )
            .map_err(|e| format!("sign: {e}"))?;
        Ok(serde_json::json!({
            "signer": self.node_id.to_string(),
            "signature": hex::encode(sig),
        })
        .to_string())
    }
}

/// The latest `QuorumAddMember` of `member` in `history` above sequence `since`, by its writer:
/// whether it carries the member's consent ([`deposits_core::seat_consent::seat_consented`]).
pub(crate) fn stage_consented(
    history: &[SignedLedgerUpdate],
    ledger_id: &str,
    member: &bitcoin::secp256k1::PublicKey,
    since: Option<u64>,
    require_blob: bool,
) -> bool {
    history
        .iter()
        .rev()
        .filter(|u| since.is_none_or(|s| u.sequence_number > s))
        .find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::QuorumAddMember {
                quorum_member,
                quorum_member_signature,
                member_response,
                member_signature,
                ..
            }) if quorum_member == *member => Some(deposits_core::seat_consent::seat_consented(
                &u.operator_id,
                ledger_id,
                member,
                &quorum_member_signature,
                member_response.as_deref(),
                member_signature.as_ref(),
                require_blob,
            )),
            _ => None,
        })
        .unwrap_or(false)
}

/// What a member asked to cosign a custodian's first `QuorumBegin` `op` checks of whom it seats
/// (node behaviour, DEP-06 §Phase 4 "Whom it seats"; awaits decision 62 for any rule of validity):
/// each is of the quorum at the fork point, or its stage since the acquire at `seq` carries its
/// consent and member-response, verified for this operator and ledger. The quorum at the fork point
/// is the one of the `QuorumBegin` in force below the acquire, as cl's `acquired-begin-seat-refusal`.
pub(crate) fn acquired_begin_seat_refusal(
    history: &[SignedLedgerUpdate],
    seq: u64,
    op: &LedgerOperation,
) -> Option<String> {
    let LedgerOperation::QuorumBegin { quorum_members, .. } = op else {
        return None;
    };
    let former: Vec<_> = history
        .iter()
        .rev()
        .filter(|u| u.sequence_number < seq)
        .find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::QuorumBegin { quorum_members, .. }) => {
                Some(quorum_members.iter().map(|m| m.pubkey).collect())
            }
            _ => None,
        })
        .unwrap_or_default();
    let seated: Vec<_> = quorum_members.iter().map(|m| m.pubkey).collect();
    let id = history.first().map(|u| hex::encode(u.ledger_id)).unwrap_or_default();
    let custodian = history.iter().find(|u| u.sequence_number == seq)?.operator_id;
    deposits_core::seat_consent::acquisition_seat_refusal(&custodian, &former, &seated, |m| {
        stage_consented(history, &id, m, Some(seq), true)
    })
}
