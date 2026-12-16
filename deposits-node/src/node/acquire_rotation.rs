//! DEP-06 §Phase 4 "The acquirer's rotation": a lottery winner that recorded its
//! `DisputeAcquire` rotates the claimed output into a fresh quorum's vault within
//! `service_response_blocks`. Mirrors cl-deposits' `src/acquire.lisp`.
//!
//! The order is fixed and is what makes a phantom impossible: consents, then the spend of the
//! claim output (persisted, then broadcast), then its confirmations, and only then the
//! `QuorumBegin` naming that vault, cosigned by the members it seats. Nothing is recorded for a
//! vault that does not exist, and every step is found again after a restart.

use super::*;
use bitcoin::secp256k1::PublicKey;
use deposits_core::ledger::LedgerRole;
use deposits_core::messages::LedgerOperation;
use deposits_core::types::{DisputeState, LedgerState, QuorumState};
use deposits_core::{SignedLedgerUpdate, TlvDecode};

/// Blocks an unconfirmed acquisition spend waits before its fee is raised.
const BUMP_BLOCKS: u32 = 6;
/// A consent counts when it runs this far past the tip (as `trim_staged_to_valid_size`).
const CONSENT_MARGIN: u32 = 72;

/// Our acquire that no `QuorumBegin` has followed: `(claim_txid, its block_height, sequence)`.
pub(crate) fn unrotated_acquire(
    history: &[SignedLedgerUpdate],
    us: &PublicKey,
) -> Option<([u8; 32], u32, u64)> {
    let mut found = None;
    for u in history {
        match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::QuorumBegin { .. }) => found = None,
            Ok(LedgerOperation::DisputeAcquire {
                claim_txid,
                new_custodian,
                ..
            }) => {
                found = (new_custodian == *us).then_some((
                    claim_txid,
                    u.block_height,
                    u.sequence_number,
                ))
            }
            _ => {}
        }
    }
    found
}

/// The block an acquisition rotation is due by: the `service_response_blocks` governing at the
/// acquire (DEP-05) after its `block_height` (DEP-06 §Phase 4).
pub(crate) fn rotation_due(history: &[SignedLedgerUpdate], acquired_at: u32, seq: u64) -> u32 {
    acquired_at.saturating_add(deposits_core::fraud::governing_service_response_blocks(
        history, seq,
    ))
}

/// Whom to ask, in order: the quorum the dispute ended (`members` with their ledgers), then
/// `outsiders`. Never ourselves, never an operator whose custody of this ledger was taken.
pub(crate) fn candidates(
    members: &[(PublicKey, String)],
    outsiders: &[(PublicKey, String)],
    us: &PublicKey,
    deposed: &[PublicKey],
) -> Vec<(PublicKey, String)> {
    let mut out: Vec<(PublicKey, String)> = Vec::new();
    for (pk, lid) in members.iter().chain(outsiders) {
        if pk != us && !deposed.contains(pk) && lid.len() == 64 && !out.iter().any(|(p, _)| p == pk)
        {
            out.push((*pk, lid.clone()));
        }
    }
    out
}

/// Staged members whose consent cannot seat them: none recorded (a dispute fork's carried
/// `QuorumAddMember` rows have no term), or one ending within `CONSENT_MARGIN` of `height`.
pub(crate) fn without_consent(state: &LedgerState, height: u32) -> Vec<PublicKey> {
    state
        .next_quorum_members
        .iter()
        .filter(|m| {
            m.membership_until
                .map_or(true, |u| u <= height.saturating_add(CONSENT_MARGIN))
        })
        .map(|m| m.pubkey)
        .collect()
}

/// The fee of a spend whose previous fee was `last` (0: the first): the feerate's, raised by half
/// for each replacement, at most 2% of the value and never above what leaves the vault standing.
pub(crate) fn spend_fee(value: u64, feerate: u64, last: u64) -> u64 {
    const VBYTES: u64 = 125; // one P2WPKH input, one P2TR output
    let base = VBYTES * feerate.max(2);
    let next = if last == 0 {
        base
    } else {
        base.max(last + (last / 2).max(VBYTES))
    };
    next.min((value / 50).max(VBYTES * 2))
}

/// Whether `state`, a ledger custody of which changed and whose vault is current again, still owes
/// exits requested on the chain of the operator it was taken from: the first rotation after the
/// acquirer's `QuorumBegin` pays them (DEP-20 §3), and it goes out at once.
pub(crate) fn inherited_exits_due(state: &LedgerState, height: u32) -> bool {
    let Some(fork) = state.custody_fork_sequence else {
        return false;
    };
    let cutoff = height.saturating_sub(deposits_core::types::EXIT_CUTOFF_MARGIN_BLOCKS);
    state.vault_current
        && state
            .due_exits(height, cutoff)
            .iter()
            .any(|(_, e)| e.seq <= fork)
}

/// Whether `script` is what `reserves_id` (an address) pays.
pub(crate) fn pays_reserves(
    script: &bitcoin::Script,
    reserves_id: &str,
    network: bitcoin::Network,
) -> bool {
    reserves_id
        .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
        .ok()
        .and_then(|a| a.require_network(network).ok())
        .is_some_and(|a| a.script_pubkey().as_script() == script)
}

/// The broadcast spend, beside the ledger's vault record, so a restart re-sends the same bytes.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct PendingSpend {
    pub claim_txid: String,
    pub fee: u64,
    pub height: u32,
    pub tx_hex: String,
    /// Every version broadcast, oldest first: any of them may confirm.
    #[serde(default)]
    pub earlier: Vec<String>,
}

/// Whether `state` may take `op` now: between our acquire and its `QuorumBegin` the ledger has no
/// quorum to cosign and its vault is being funded, so only what seats the quorum goes on it, and
/// a `QuorumJoin` (which commits nothing of it). `Err` names why, for the requester.
pub(crate) fn between_custodians_allows(
    state: &LedgerState,
    op: &LedgerOperation,
) -> Result<(), String> {
    use deposits_core::cosign_threshold::OperationClass;
    let between = state.custody_fork_sequence.is_some()
        && state.quorum_members.is_empty()
        && state.dispute_state == DisputeState::Normal;
    if between
        && OperationClass::of(op) != OperationClass::Establishment
        && !matches!(op, LedgerOperation::QuorumJoin { .. })
    {
        return Err(
            "we took custody of this ledger and are establishing its new quorum; retry".into(),
        );
    }
    Ok(())
}

/// Whether a `QuorumJoin` can go on a ledger of ours in this `state` at `height` (DEP-05
/// §Consent): its quorum can still cosign one, or it has none (a ledger just opened or acquired).
pub(crate) fn takes_join(state: &LedgerState, us: &PublicKey, height: u32) -> bool {
    state.operator_key == *us
        && state.dispute_state == DisputeState::Normal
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

impl Node {
    /// The ledger of ours a `QuorumJoin` goes on: the one asked for while it can take one, else
    /// another that can (on signet every ledger's quorum had lapsed, December 2026, and no
    /// winner could have been consented to by anyone).
    pub(crate) fn joining_ledger(&self, asked: &str) -> String {
        let height = self.wallet.get_block_height().unwrap_or(0);
        let ledgers = self.handler.ledgers.lock().unwrap();
        let takes = |arc: &Arc<std::sync::RwLock<deposits_core::Ledger>>| {
            takes_join(&arc.read().unwrap().state, &self.node_id, height)
        };
        if ledgers.get(asked).map_or(true, takes) {
            return asked.to_string();
        }
        ledgers
            .iter()
            .filter(|(id, arc)| id.len() == 64 && takes(arc))
            .map(|(id, _)| id.clone())
            .min()
            .unwrap_or_else(|| asked.to_string())
    }

    fn acquisition_path(&self, ledger_id: &str) -> std::path::PathBuf {
        self.data_dir
            .join(format!("acquisition_{}.json", &ledger_id[..16]))
    }

    pub(crate) fn load_acquisition(&self, ledger_id: &str) -> Option<PendingSpend> {
        let raw = std::fs::read_to_string(self.acquisition_path(ledger_id)).ok()?;
        serde_json::from_str(&raw).ok()
    }

    fn save_acquisition(&self, ledger_id: &str, p: &PendingSpend) -> Result<(), Error> {
        use std::io::Write;
        let path = self.acquisition_path(ledger_id);
        let tmp = path.with_extension("json.tmp");
        let io = |e: std::io::Error| Error::Protocol(format!("persist acquisition: {e}"));
        let mut f = std::fs::File::create(&tmp).map_err(io)?;
        f.write_all(serde_json::to_string(p).unwrap_or_default().as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(io)?;
        std::fs::rename(&tmp, &path).map_err(io)
    }

    /// Every ledger we operate by an acquire no `QuorumBegin` has followed: one detached drive
    /// each, retried every periodic pass until the rotation is recorded.
    pub(crate) fn drive_acquisition_rotations(self: &Arc<Self>) {
        let due: Vec<String> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter(|(id, arc)| {
                    id.len() == 64 && {
                        let l = arc.read().unwrap();
                        l.role == LedgerRole::Operator
                            && l.state.operator_key == self.node_id
                            && l.state.dispute_state == DisputeState::Normal
                            && !l.state.vault_current
                            && (l.state.custody_fork_sequence.is_some()
                                || l.state.confiscation_txid.is_some())
                    }
                })
                .map(|(id, _)| id.clone())
                .collect()
        };
        for id in due {
            if !self.rotating_ledgers.lock().unwrap().insert(id.clone()) {
                continue;
            }
            let node = Arc::clone(self);
            tokio::spawn(async move {
                let _guard = super::auto_tasks::InFlightGuard {
                    set: Arc::clone(&node.rotating_ledgers),
                    id: id.clone(),
                };
                if let Err(e) = node.rotate_acquired_ledger(&id).await {
                    tracing::warn!("acquisition of {}...: {}; retrying", &id[..16], e);
                }
            });
        }
    }

    /// One pass of the acquisition rotation of `ledger_id`: gathers consents, or carries on from
    /// the spend already broadcast, and records the `QuorumBegin` once its vault has confirmed.
    pub(crate) async fn rotate_acquired_ledger(
        self: &Arc<Self>,
        ledger_id: &str,
    ) -> Result<(), Error> {
        let arc = self
            .handler
            .ledgers
            .lock()
            .unwrap()
            .get(ledger_id)
            .cloned()
            .ok_or_else(|| Error::Protocol("ledger gone".into()))?;
        let history = {
            let h = arc.read().unwrap().history.clone();
            self.handler.complete_history(ledger_id, h)
        };
        let Some((claim, acquired_at, acquired_seq)) = unrotated_acquire(&history, &self.node_id)
        else {
            return Ok(());
        };
        let height = self.wallet.get_block_height()?;

        // A ledger acquired under an earlier build still carries the deposed operator's quorum:
        // the fold ends it with the acquire (DEP-05 §Dispute), so end it here.
        {
            let mut l = arc.write().unwrap();
            if l.state.quorum_state != QuorumState::PreQuorum || !l.state.quorum_members.is_empty()
            {
                l.state.quorum_at_fork = std::mem::take(&mut l.state.quorum_members);
                l.state.quorum_state = QuorumState::PreQuorum;
            }
        }

        // The quorum the dispute ended, and the operators custody was taken from.
        let mut former = Vec::new();
        let mut deposed: Vec<PublicKey> = Vec::new();
        for u in &history {
            match LedgerOperation::tlv_decode(&u.message) {
                Ok(LedgerOperation::LedgerOpen { operator_id, .. }) => deposed.push(operator_id),
                Ok(LedgerOperation::QuorumBegin { quorum_members, .. }) => {
                    former = quorum_members
                        .into_iter()
                        .map(|m| (m.pubkey, m.member_ledger_id))
                        .collect()
                }
                Ok(LedgerOperation::DisputeAcquire { new_custodian, .. })
                    if new_custodian != self.node_id =>
                {
                    deposed.push(new_custodian)
                }
                _ => {}
            }
        }
        deposed.retain(|p| *p != self.node_id);
        let due = rotation_due(&history, acquired_at, acquired_seq);
        if height > due {
            tracing::warn!(
                "acquisition of {}...: OVERDUE, its rotation was due by block {} (now {})",
                &ledger_id[..16],
                due,
                height
            );
        }

        if let Some(pending) = self.load_acquisition(ledger_id) {
            if pending.claim_txid == hex::encode(claim) {
                return self.finish_acquisition(ledger_id, pending, height).await;
            }
        }

        // Consents: ask everyone not freshly staged, then seat the largest valid size.
        let outsiders = self.known_operators(ledger_id);
        let fresh = |arc: &Arc<std::sync::RwLock<deposits_core::Ledger>>| {
            let l = arc.read().unwrap();
            let stale = without_consent(&l.state, height);
            l.state
                .next_quorum_members
                .iter()
                .map(|m| m.pubkey)
                .filter(|p| !stale.contains(p))
                .collect::<Vec<_>>()
        };
        // The carried rows of our own dispute fork hold no consent; they also count to the cap.
        let stale = without_consent(&arc.read().unwrap().state, height);
        for pk in stale {
            self.unstage(ledger_id, &pk).await?;
        }
        let want = former.len().clamp(3, 7);
        for (pk, lid) in candidates(&former, &outsiders, &self.node_id, &deposed) {
            let have = fresh(&arc);
            if have.contains(&pk) {
                continue;
            }
            if have.len() >= want {
                break;
            }
            let req = local_request(
                "quorum_add",
                ledger_id,
                serde_json::json!({
                    "member_pubkey": pk.to_string(),
                    "member_ledger_id": lid,
                    "membership_until": height.saturating_add(
                        crate::node::DEFAULT_QUORUM_EXPIRY_BLOCKS),
                }),
            );
            let (ok, _, err) = self.process_quorum_add_request(&req).await;
            if !ok {
                tracing::info!(
                    "acquisition of {}...: no consent from {}: {}",
                    &ledger_id[..16],
                    &pk.to_string()[..16],
                    err.unwrap_or_default()
                );
            }
        }
        let snap = super::auto_tasks::LedgerRefreshSnapshot {
            ledger_id: ledger_id.to_string(),
            quorum_expiry: 0,
            active_members: Vec::new(),
            pending_members: Vec::new(),
            ruleset_name: String::new(),
        };
        self.trim_staged_to_valid_size(&snap, height)
            .await
            .map_err(Error::Protocol)?;
        self.broadcast_acquisition(ledger_id, claim, height, None)?;
        Ok(())
    }

    /// Operators we hold a live ledger of: whom a small quorum's winner recruits from, with the
    /// configured candidate queue first.
    fn known_operators(&self, ledger_id: &str) -> Vec<(PublicKey, String)> {
        use std::str::FromStr;
        let mut out: Vec<(PublicKey, String)> =
            crate::candidate_queue::CandidateQueue::load(&self.data_dir)
                .entries
                .iter()
                .filter_map(|c| {
                    Some((
                        PublicKey::from_str(&c.pubkey).ok()?,
                        c.member_ledger_id.clone(),
                    ))
                })
                .collect();
        let ledgers = self.handler.ledgers.lock().unwrap();
        for (id, arc) in ledgers.iter() {
            if id.len() == 64 && id != ledger_id {
                let l = arc.read().unwrap();
                if l.state.dispute_state == DisputeState::Normal {
                    out.push((l.state.operator_key, id.clone()));
                }
            }
        }
        out
    }

    async fn unstage(&self, ledger_id: &str, pk: &PublicKey) -> Result<(), Error> {
        let req = local_request(
            "quorum_remove",
            ledger_id,
            serde_json::json!({ "quorum_member": pk.to_string() }),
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

    /// Build, persist and broadcast the spend of our claim output into the staged quorum's vault
    /// (`replace`: the same vault at a higher fee).
    fn broadcast_acquisition(
        &self,
        ledger_id: &str,
        claim: [u8; 32],
        height: u32,
        replace: Option<(&PendingSpend, crate::wallet::TaprootReservesInfo)>,
    ) -> Result<(), Error> {
        use bitcoin::hashes::Hash;
        use deposits_core::{TapscriptReservesBuilder, VoterSet};

        let compressed = bitcoin::CompressedPublicKey(self.node_id);
        let script = bitcoin::Address::p2wpkh(&compressed, self.wallet.network()).script_pubkey();
        let outpoint = bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array(claim), 0);
        // By outpoint: our other claims and pledged collateral pay the same script.
        let value = match &replace {
            Some((p, info)) => info.amount + p.fee,
            None => {
                self.wallet
                    .unspent_output_paying(outpoint, &script)?
                    .ok_or_else(|| {
                        Error::Protocol(format!(
                            "our claim's output {outpoint} is not an unspent output at our key"
                        ))
                    })?
                    .0
            }
        };
        let feerate = self.wallet.median_feerate(height).unwrap_or(2);
        let fee = spend_fee(value, feerate, replace.as_ref().map_or(0, |(p, _)| p.fee));
        let mut info = match &replace {
            Some((_, info)) => info.clone(),
            None => {
                let arc = self
                    .handler
                    .ledgers
                    .lock()
                    .unwrap()
                    .get(ledger_id)
                    .cloned()
                    .ok_or_else(|| Error::Protocol("ledger gone".into()))?;
                let l = arc.read().unwrap();
                let staged = &l.state.next_quorum_members;
                let members: Vec<PublicKey> = staged.iter().map(|m| m.pubkey).collect();
                let expiry = deposits_core::types::planned_quorum_expiry(
                    staged.iter(),
                    height,
                    crate::node::DEFAULT_QUORUM_EXPIRY_BLOCKS,
                );
                let declared: Vec<Vec<String>> = staged
                    .iter()
                    .map(|m| m.supported_rulesets.clone())
                    .collect();
                let ruleset_name =
                    deposits_core::types::planned_ruleset(&l.state.active_ruleset_name, &declared);
                let ledger_hash = l.hash();
                let ruleset = deposits_core::ruleset::resolve_or_current(Some(&ruleset_name));
                let config = (ruleset.tier_config_factory)(members.len() + 1, expiry);
                let output = TapscriptReservesBuilder::new(
                    VoterSet::new(self.node_id, members.clone()),
                    config,
                    self.wallet.network(),
                    ledger_hash,
                )
                .build()
                .map_err(|e| Error::Protocol(format!("build the new vault: {e:?}")))?;
                crate::wallet::TaprootReservesInfo {
                    outpoint: bitcoin::OutPoint::null(),
                    amount: 0,
                    operator: self.node_id,
                    quorum_members: members,
                    quorum_expiry: expiry,
                    ledger_hash,
                    taproot_output: output,
                    ruleset_name,
                    confirmed: false,
                }
            }
        };
        let tx = self.sign_claim_spend(
            outpoint,
            value,
            &script,
            &compressed,
            info.taproot_output.script_pubkey(),
            fee,
        )?;
        info.outpoint = bitcoin::OutPoint::new(tx.compute_txid(), 0);
        info.amount = value - fee;
        let tx_hex = bitcoin::consensus::encode::serialize_hex(&tx);
        let mut earlier = Vec::new();
        if let Some((p, _)) = &replace {
            earlier = p.earlier.clone();
            earlier.push(p.tx_hex.clone());
        }
        // The vault record, then the transaction, then the broadcast: a kill anywhere leaves
        // either nothing on chain or everything needed to spend and record what is. With the
        // record alone the next pass starts over (no transaction exists to contradict it).
        self.ensure_ledger_wallet(ledger_id)?
            .commit_taproot_reserves(info.clone())?;
        self.save_acquisition(
            ledger_id,
            &PendingSpend {
                claim_txid: hex::encode(claim),
                fee,
                height,
                tx_hex,
                earlier,
            },
        )?;
        self.wallet.broadcast(&tx)?;
        tracing::info!(
            "acquisition of {}...: claim output spent into its new vault {} ({} sats, {} members)",
            &ledger_id[..16],
            info.outpoint,
            info.amount,
            info.quorum_members.len()
        );
        Ok(())
    }

    fn sign_claim_spend(
        &self,
        outpoint: bitcoin::OutPoint,
        value: u64,
        script: &bitcoin::ScriptBuf,
        key: &bitcoin::CompressedPublicKey,
        to: bitcoin::ScriptBuf,
        fee: u64,
    ) -> Result<bitcoin::Transaction, Error> {
        use bitcoin::sighash::{EcdsaSighashType, SighashCache};
        use deposits_signer_api::{SigPurpose, SignContext};
        let mut tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: outpoint,
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(value.saturating_sub(fee)),
                script_pubkey: to,
            }],
        };
        let sighash = SighashCache::new(&tx)
            .p2wpkh_signature_hash(
                0,
                script,
                bitcoin::Amount::from_sat(value),
                EcdsaSighashType::All,
            )
            .map_err(|e| Error::Protocol(format!("sighash: {e}")))?;
        let sig = self
            .handler
            .signer
            .ecdsa_sign_sighash(
                &SignContext::no_ledger(SigPurpose::OnchainSighash),
                sighash.as_ref(),
            )
            .map_err(|e| Error::Protocol(format!("sign the claim spend: {e}")))?;
        let mut der = sig.serialize_der().to_vec();
        der.push(EcdsaSighashType::All as u8);
        tx.input[0].witness.push(der);
        tx.input[0].witness.push(key.to_bytes());
        Ok(tx)
    }

    /// The spend is broadcast: keep it in the mempool, raise its fee while it waits, and once a
    /// version of it has the confirmations a cosigner demands, record the `QuorumBegin`.
    async fn finish_acquisition(
        self: &Arc<Self>,
        ledger_id: &str,
        pending: PendingSpend,
        height: u32,
    ) -> Result<(), Error> {
        let wallet = self.ensure_ledger_wallet(ledger_id)?;
        let mut info = wallet
            .taproot_reserves()
            .ok_or_else(|| Error::Protocol("no record of the vault we funded".into()))?;
        let decode = |h: &str| -> Result<bitcoin::Transaction, Error> {
            let raw = hex::decode(h).map_err(|e| Error::Protocol(e.to_string()))?;
            bitcoin::consensus::deserialize(&raw).map_err(|e| Error::Protocol(e.to_string()))
        };
        let need = deposits_core::quorum_policy::default_quorum_begin_confs(self.wallet.network());
        let script = info.taproot_output.script_pubkey();
        let mut confs = 0;
        for h in std::iter::once(&pending.tx_hex).chain(&pending.earlier) {
            let tx = decode(h)?;
            if tx.output[0].script_pubkey != script {
                return Err(Error::Protocol(
                    "the recorded vault is not the one our spend pays".into(),
                ));
            }
            let op = bitcoin::OutPoint::new(tx.compute_txid(), 0);
            if let Some((sats, c)) = self.wallet.unspent_output_paying(op, &script)? {
                if c > 0 {
                    confs = c;
                    if info.outpoint != op {
                        info.outpoint = op;
                        info.amount = sats;
                        wallet.commit_taproot_reserves(info.clone())?;
                    }
                    break;
                }
            }
        }
        if confs == 0 {
            let tx = decode(&pending.tx_hex)?;
            if height >= pending.height.saturating_add(BUMP_BLOCKS) {
                info.amount = tx.output[0].value.to_sat();
                let claim: [u8; 32] = hex::decode(&pending.claim_txid)
                    .ok()
                    .and_then(|v| v.try_into().ok())
                    .ok_or_else(|| Error::Protocol("bad claim txid".into()))?;
                return self.broadcast_acquisition(
                    ledger_id,
                    claim,
                    height,
                    Some((&pending, info)),
                );
            }
            if let Err(e) = self.wallet.broadcast(&tx) {
                tracing::debug!("acquisition of {}...: rebroadcast: {}", &ledger_id[..16], e);
            }
            return Ok(());
        }
        if confs < need {
            return Ok(());
        }
        // The vault names its members and expiry: the set staged now must still be that set.
        let staged: Vec<PublicKey> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .get(ledger_id)
                .map(|a| {
                    a.read()
                        .unwrap()
                        .state
                        .next_quorum_members
                        .iter()
                        .map(|m| m.pubkey)
                        .collect()
                })
                .unwrap_or_default()
        };
        if staged != info.quorum_members {
            return Err(Error::Protocol(format!(
                "the staged members changed since vault {} was funded",
                info.outpoint
            )));
        }
        let ruleset = info.ruleset_name.clone();
        self.rotate_reserves_to_quorum(ledger_id, None, None, Some(&ruleset), None)
            .await?;
        let _ = std::fs::remove_file(self.acquisition_path(ledger_id));
        tracing::info!(
            "acquisition of {}...: its quorum began over {}",
            &ledger_id[..16],
            info.outpoint
        );
        Ok(())
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use deposits_core::cosign_threshold::cosign_requirement;
    use deposits_core::messages::QuorumMemberRef;
    use std::collections::BTreeSet;

    fn key(name: &str) -> PublicKey {
        let mut b = [7u8; 32];
        b[..name.len()].copy_from_slice(name.as_bytes());
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&b).unwrap())
    }

    fn add(name: &str, until: Option<u32>) -> LedgerOperation {
        LedgerOperation::QuorumAddMember {
            quorum_member: key(name),
            quorum_member_signature: [0u8; 64],
            member_ledger_id: "ab".repeat(32),
            min_fee_bps: None,
            min_fee_fixed: None,
            max_fee_period: None,
            membership_until: until,
            dispute_response_blocks: None,
            dispute_arm_blocks: None,
            service_response_blocks: None,
            max_transfer_timeout_blocks: None,
            max_descriptor_bytes: None,
            compensation_bps: None,
            compensation_deposit_id: None,
            compensation_frequency_blocks: None,
            min_collateral_bps: None,
            dormancy_blocks: None,
            dormancy_notice_blocks: None,
            member_response: None,
            member_signature: None,
        }
    }

    fn begin(members: &[String], expiry: u32) -> LedgerOperation {
        LedgerOperation::QuorumBegin {
            exit_cutoff_height: None,
            exit_outputs: Vec::new(),
            splice_in_outpoint: None,
            splice_in_amount: None,
            reference_feerate: None,
            dormancy_outputs: Vec::new(),
            migration_manifest: Vec::new(),
            migration_receiver: None,
            migration_vout: None,
            consumed_notice: None,
            rotation_rungs: vec![],
            max_op_expiry_blocks: None,
            reserves_id: "bcrt1qvault".into(),
            spending_txid: [1; 32],
            new_outpoint_txid: [1; 32],
            new_outpoint_vout: 0,
            amount: 1_000_000,
            quorum_expiry: expiry,
            ledger_hash: [2; 32],
            quorum_members: members
                .iter()
                .map(|m| QuorumMemberRef::pubkey_only(key(m)))
                .collect(),
            collateral_amount: 1_000_000,
            protocol_version: Some("strict-lottery-v8".into()),
        }
    }

    fn enter() -> LedgerOperation {
        LedgerOperation::DisputeEnter {
            last_valid_sequence: 3,
            reason: "quorum_expired".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: None,
            fraud_proof: None,
        }
    }

    fn acquire(who: &str) -> LedgerOperation {
        LedgerOperation::DisputeAcquire {
            new_custodian: key(who),
            claim_txid: [3; 32],
            new_reserves_address: "bcrt1qclaim".into(),
            confiscation_txid: Some([4; 32]),
        }
    }

    fn names(v: &serde_json::Value) -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect()
    }
    fn set(v: &[String]) -> BTreeSet<PublicKey> {
        v.iter().map(|n| key(n)).collect()
    }
    fn keys(v: &[deposits_core::types::QuorumMember]) -> BTreeSet<PublicKey> {
        v.iter().map(|m| m.pubkey).collect()
    }

    /// `acquisition_quorum.json`, shared with cl-deposits and the spec.
    #[test]
    fn acquisition_quorum_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/acquisition_quorum.json"))
                .unwrap();
        for c in v["cases"].as_array().unwrap() {
            let name = c["name"].as_str().unwrap();
            let expiry = c["inherited_expiry"].as_u64().unwrap() as u32;
            let height = c["height"].as_u64().unwrap() as u32;
            let mut s = LedgerState::new(key("op"), "bcrt1qopen".into(), 0);
            let on = |s: &mut LedgerState, op: LedgerOperation| {
                let ctx = deposits_core::types::ApplyCtx {
                    height: 10,
                    seq: s.sequence + 1,
                    hash: [0; 32],
                };
                deposits_core::types::with_apply_ctx(ctx, || s.apply_in_place(&op))
                    .unwrap_or_else(|e| panic!("{name}: {e}"));
                declare(s);
                s.sequence += 1;
            };
            let quorum = names(&c["quorum"]);
            for m in &quorum {
                on(&mut s, add(m, None));
            }
            on(&mut s, begin(&quorum, expiry));
            for m in names(&c["staged_before"]) {
                on(&mut s, add(&m, None));
            }
            on(&mut s, enter());
            for m in names(&c["staged_on_fork"]) {
                on(&mut s, add(&m, None));
            }
            on(&mut s, acquire("w"));
            for m in names(&c["staged_after"]) {
                on(&mut s, add(&m, None));
            }
            for m in names(&c["removed_after"]) {
                on(
                    &mut s,
                    LedgerOperation::QuorumRemoveMember {
                        quorum_member: key(&m),
                        operator_signature: [0; 64],
                    },
                );
            }
            assert_eq!(
                s.operator_key,
                key(c["operator"].as_str().unwrap()),
                "{name}"
            );
            for (asker, grant) in c["consent"].as_object().unwrap() {
                assert_eq!(
                    s.operator_key == key(asker),
                    grant.as_bool().unwrap(),
                    "{name}"
                );
            }
            assert_eq!(
                keys(s.disputing_quorum()),
                set(&names(&c["disputing"])),
                "{name}"
            );
            let signers = names(&c["begin"]["signers"]);
            assert!(s.quorum_members.is_empty(), "{name}");
            assert_eq!(keys(&s.next_quorum_members), set(&signers), "{name}");
            let qb = begin(&signers, height + 4000);
            let req = cosign_requirement(&s, &qb, height);
            assert!(req.allowed, "{name}");
            assert_eq!(
                req.required_sigs as u64,
                c["begin"]["required"].as_u64().unwrap(),
                "{name}"
            );
            let value = cosign_requirement(&s, &LedgerOperation::LedgerClose, height);
            assert_eq!(
                value.required_sigs as u64,
                c["value_required"].as_u64().unwrap()
            );
            on(&mut s, qb);
            assert_eq!(s.quorum_state, QuorumState::Active, "{name}");
            assert_eq!(
                keys(&s.quorum_members),
                set(&names(&c["after"]["quorum"])),
                "{name}"
            );
            assert_eq!(
                keys(s.disputing_quorum()),
                set(&names(&c["after"]["disputing"])),
                "{name}"
            );
        }
    }

    /// What a `member_response` declares (DEP-18), which no case here turns on.
    fn declare(s: &mut LedgerState) {
        for m in &mut s.next_quorum_members {
            m.supported_rulesets = deposits_core::ruleset::all_supported_names()
                .iter()
                .map(|s| s.to_string())
                .collect();
        }
    }
    fn run(s: &mut LedgerState, op: LedgerOperation) {
        s.apply_in_place(&op).unwrap();
        declare(s);
    }

    fn acquired_state() -> LedgerState {
        let mut s = LedgerState::new(key("op"), "bcrt1qopen".into(), 0);
        let q: Vec<String> = ["m0", "w", "m2"].iter().map(|s| s.to_string()).collect();
        for m in &q {
            run(&mut s, add(m, None));
        }
        run(&mut s, begin(&q, 100));
        run(&mut s, enter());
        run(&mut s, add("y0", None));
        run(&mut s, acquire("w"));
        s
    }

    #[test]
    fn between_custodians_only_the_quorum_is_established() {
        let mut s = acquired_state();
        assert!(between_custodians_allows(&s, &LedgerOperation::LedgerClose).is_err());
        assert!(between_custodians_allows(&s, &add("m0", Some(9999))).is_ok());
        run(&mut s, add("m0", Some(9999)));
        run(&mut s, begin(&["m0".into()], 9000));
        assert!(between_custodians_allows(&s, &LedgerOperation::LedgerClose).is_ok());
    }

    /// The carried rows of a dispute fork hold no consent and never seat anyone.
    #[test]
    fn rows_without_a_live_consent_are_unstaged() {
        let mut s = acquired_state();
        run(&mut s, add("m0", Some(5000)));
        run(&mut s, add("m2", Some(1010)));
        let gone: BTreeSet<_> = without_consent(&s, 1000).into_iter().collect();
        assert_eq!(gone, set(&["y0".into(), "m2".into()]));
    }

    /// A member whose own ledger lapsed joins on the one it acquired.
    #[test]
    fn a_lapsed_ledger_takes_no_join_and_an_acquired_one_does() {
        let mut lapsed = LedgerState::new(key("w"), "bcrt1qopen".into(), 0);
        run(&mut lapsed, add("m0", None));
        run(&mut lapsed, begin(&["m0".into()], 100));
        assert!(takes_join(&lapsed, &key("w"), 99));
        assert!(!takes_join(&lapsed, &key("w"), 12000));
        assert!(takes_join(&acquired_state(), &key("w"), 12000));
        assert!(!takes_join(&acquired_state(), &key("op"), 12000));
    }

    #[test]
    fn candidates_are_the_old_quorum_then_outsiders_never_us_or_the_deposed() {
        let l = "ab".repeat(32);
        let p = |n: &str| (key(n), l.clone());
        let got = candidates(
            &[p("m0"), p("w"), (key("m2"), String::new())],
            &[p("m2"), p("op"), p("m0"), p("z0")],
            &key("w"),
            &[key("op")],
        );
        let got: Vec<_> = got.into_iter().map(|(k, _)| k).collect();
        assert_eq!(got, vec![key("m0"), key("m2"), key("z0")]);
    }

    /// DEP-20 §3: exits the deposed operator left due are paid by the rotation after the
    /// acquirer's QuorumBegin, not a refresh cycle later.
    #[test]
    fn inherited_exits_call_for_a_rotation_once_the_vault_stands() {
        let exit = |seq: u64| deposits_core::types::PendingExit {
            deposit_id: Default::default(),
            amount: 1_000_000,
            exit_address: key("m0").serialize()[..22].to_vec(),
            expires_at: None,
            block_height: 10,
            seq,
        };
        let spk = bitcoin::Address::p2wpkh(
            &bitcoin::CompressedPublicKey(key("m0")),
            bitcoin::Network::Regtest,
        )
        .script_pubkey()
        .to_bytes();
        let mut s = acquired_state(); // its dispute forked at 3
        s.pending_exits.insert(
            [9; 32],
            deposits_core::types::PendingExit {
                exit_address: spk.clone(),
                ..exit(2)
            },
        );
        assert!(!inherited_exits_due(&s, 1000), "no vault to pay them from");
        s.vault_current = true;
        assert!(inherited_exits_due(&s, 1000));
        s.custody_fork_sequence = None;
        assert!(!inherited_exits_due(&s, 1000), "custody never changed");
        s.custody_fork_sequence = Some(3);
        s.pending_exits.get_mut(&[9; 32]).unwrap().seq = 8;
        assert!(!inherited_exits_due(&s, 1000), "asked of us: the next refresh");
    }

    /// Our acquire stands unrotated until a QuorumBegin follows it, and only ours.
    #[test]
    fn the_unrotated_acquire_is_ours_and_not_yet_followed() {
        use deposits_core::TlvEncode;
        let upd = |seq: u64, op: &LedgerOperation| SignedLedgerUpdate {
            message: op.tlv_encode(),
            message_type: 0,
            operator_signature: [0; 64],
            cosignatures: vec![],
            operator_id: key("w"),
            ledger_id: [0; 32],
            sequence_number: seq,
            previous_hash: [0; 32],
            content_hash: [0; 32],
            block_height: 1000 + seq as u32,
            block_hash: [0; 32],
        };
        let mut h = vec![
            upd(1, &begin(&["m0".into()], 100)),
            upd(2, &enter()),
            upd(3, &acquire("w")),
            upd(4, &add("m0", None)),
        ];
        assert_eq!(unrotated_acquire(&h, &key("w")), Some(([3; 32], 1003, 3)));
        assert_eq!(unrotated_acquire(&h, &key("m0")), None);
        // DEP-06 §Phase 4: service_response_blocks (72 by default) after the acquire.
        assert_eq!(rotation_due(&h, 1003, 3), 1075);
        h.push(upd(5, &begin(&["m0".into()], 9000)));
        assert_eq!(unrotated_acquire(&h, &key("w")), None);
    }

    #[test]
    fn a_replacement_pays_more_and_never_the_vault() {
        let first = spend_fee(50_000_000, 2, 0);
        assert_eq!(first, 250);
        let mut fee = first;
        for _ in 0..40 {
            let next = spend_fee(50_000_000, 2, fee);
            assert!(next > fee || next == 1_000_000);
            fee = next;
        }
        assert_eq!(fee, 1_000_000); // 2% of the value
    }

    #[test]
    fn an_outpoint_pays_its_reserves_or_is_refused() {
        let addr = |n: &str| {
            bitcoin::Address::p2wpkh(
                &bitcoin::CompressedPublicKey(key(n)),
                bitcoin::Network::Regtest,
            )
        };
        let (a, b) = (addr("m0"), addr("m1"));
        let net = bitcoin::Network::Regtest;
        assert!(pays_reserves(&a.script_pubkey(), &a.to_string(), net));
        assert!(!pays_reserves(&b.script_pubkey(), &a.to_string(), net));
        assert!(!pays_reserves(&a.script_pubkey(), "nonsense", net));
    }
}
