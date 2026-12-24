//! DEP-06 §Phase 4 "The acquirer's rotation": a lottery winner that recorded its
//! `DisputeAcquire` rotates the claimed output into a fresh quorum's vault within
//! `service_response_blocks`. Mirrors cl-deposits' `src/acquire.lisp`.
//!
//! The order is fixed and is what makes a phantom impossible: consents, then the spend of the
//! claim output (persisted, then broadcast), then its confirmations, and only then the
//! `QuorumBegin` naming that vault, cosigned by the members it seats. Nothing is recorded for a
//! vault that does not exist, and every step is found again after a restart.

use super::acquisition_rules::{
    fee_allowance, least_vault_sats, outsider_collateral_floor, seat_acquisition, size_vault,
    VaultSpec, CONSENT_MARGIN,
};
use super::*;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use deposits_core::ledger::LedgerRole;
use deposits_core::messages::LedgerOperation;
use deposits_core::types::{collateral_floor_bps, DisputeState, LedgerState, QuorumState};
use deposits_core::{SignedLedgerUpdate, TlvDecode};
use deposits_signer_api::{SigPurpose, SignContext};

/// Blocks an unconfirmed acquisition spend waits before its fee is raised.
const BUMP_BLOCKS: u32 = 6;
/// The membership an acquisition asks its members for, and its quorum's window.
const MEMBERSHIP_BLOCKS: u32 = crate::node::DEFAULT_QUORUM_EXPIRY_BLOCKS;
/// Strangers asked for consent in one pass, at most.
const OUTSIDERS_PER_PASS: usize = 8;
/// vbytes: one P2WPKH input and one P2TR output; and what a coin of ours adds, its input and the
/// change.
const SPEND_VBYTES: u64 = 125;
const COIN_VBYTES: u64 = 101;
const DUST_SATS: u64 = 330;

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
                found = (deposits_core::acceptance::same_party(&new_custodian, us)).then_some((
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

/// Whom to ask: `(former, outsiders)`, the quorum the dispute ended (`members` with their ledgers)
/// and everyone else of `known`. Never ourselves, never an operator whose custody of this ledger
/// was taken.
pub(crate) fn candidates(
    members: &[(PublicKey, String)],
    known: &[(PublicKey, String)],
    us: &PublicKey,
    deposed: &[PublicKey],
) -> (Vec<(PublicKey, String)>, Vec<(PublicKey, String)>) {
    let mut seen: Vec<PublicKey> = Vec::new();
    let mut pick = |from: &[(PublicKey, String)]| -> Vec<(PublicKey, String)> {
        let mut out = Vec::new();
        for (pk, lid) in from {
            // by x: nobody is seated twice, under the other form of a key that is ours, deposed or taken
            let among = |ks: &[PublicKey]| ks.iter().any(|k| deposits_core::acceptance::same_party(k, pk));
            if !deposits_core::acceptance::same_party(pk, us) && !among(deposed) && lid.len() == 64 && !among(&seen) {
                seen.push(*pk);
                out.push((*pk, lid.clone()));
            }
        }
        out
    };
    let former = pick(members);
    (former, pick(known))
}

/// `list` in an order nobody outside can predict or grind for: a key chosen to sort first gains
/// nothing.
fn shuffled<T>(mut list: Vec<T>) -> Vec<T> {
    use bitcoin::secp256k1::rand::{seq::SliceRandom, thread_rng};
    list.shuffle(&mut thread_rng());
    list
}

/// The order strangers are tried in (DEP-06 §Phase 4, "Whom it seats"): the operator's own candidate
/// queue as it stands (only the admin API and the CLI write it), then operators of ledgers we hold,
/// then those only an advertisement names, the last two each shuffled. A ledger we hold is one we
/// replicate and have checked; an advertisement costs its author nothing, and a devnet's relays
/// carried 568 of them, nearly all from nodes long stopped (regtest 1216-smoke2,
/// quorum-freeze-outsider: the one live operator whose ledger the winner cosigned was never asked).
pub(crate) fn leads_in_order(
    queued: Vec<(PublicKey, String)>,
    held: Vec<(PublicKey, String)>,
    advertised: Vec<(PublicKey, String)>,
) -> Vec<(PublicKey, String)> {
    let mut out = queued;
    out.extend(shuffled(held));
    out.extend(shuffled(advertised));
    out
}

/// Whether a failed ask (`process_quorum_add_request`'s error) says nothing of the member's will:
/// no answer came, or the member does not operate the ledger it was asked at.
pub(crate) fn asked_the_wrong_ledger(err: &str) -> bool {
    err.contains("Consent request timed out") || err.contains("do not operate")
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

/// What the next version of a spend of `source` sats pays, and who pays it: `(fee, coin)`. It pays
/// `feerate` over `vbytes`, and over `last`, the previous version's fee, half as much again. The
/// source pays while that leaves the vault `least` sats and stays within the allowance (2%); else
/// a coin of ours pays, of at least `coin` sats: that fee, its own input's included, and what the
/// vault is short.
pub(crate) fn spend_fee(
    source: u64,
    least: u64,
    feerate: u64,
    vbytes: u64,
    last: u64,
) -> (u64, Option<u64>) {
    let want = |vb: u64| {
        let over = if last > 0 {
            last + (last / 2).max(2 * vb)
        } else {
            0
        };
        (feerate * vb).max(over)
    };
    let fee = want(vbytes);
    if fee <= fee_allowance(source) && source >= least && fee <= source - least {
        return (fee, None);
    }
    let fee = want(vbytes + COIN_VBYTES);
    (fee, Some(fee + least.saturating_sub(source)))
}

/// The index of the tier of `vault` open at `height` that takes the fewest signatures.
fn open_tier(
    vault: &deposits_core::tapscript_reserves::TaprootReservesOutput,
    height: u32,
) -> usize {
    let tiers = &vault.config.tiers;
    let mut best = 0;
    for (i, t) in tiers.iter().enumerate() {
        if t.timelock_blocks <= height && t.threshold <= tiers[best].threshold {
            best = i;
        }
    }
    best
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

/// Tests: the confirmations the node at a data directory asks of its acquisition's vault, where
/// the network's own (1 on regtest) leave nothing to wait for.
#[cfg(test)]
pub(crate) static TEST_CONFS: std::sync::Mutex<
    std::collections::BTreeMap<std::path::PathBuf, u32>,
> = std::sync::Mutex::new(std::collections::BTreeMap::new());

/// The spend of a claim (or of a vault whose quorum lapsed) into a quorum's vault, on disk before
/// it is broadcast: everything needed to send it again, to raise its fee, to record what it
/// funded, and to spend that vault should its own quorum lapse first.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Plan {
    /// Our acquire's claim.
    pub claim: Txid,
    /// The transaction whose output 0 this moves, and its value: the claim, or an earlier vault.
    pub source: Txid,
    pub sats: u64,
    /// The vault that output is, when it is not the claim's.
    #[serde(default)]
    pub from: Option<VaultSpec>,
    /// The vault this funds.
    pub vault: VaultSpec,
    /// The plan whose unconfirmed spend of the same source this one outbids: that one may
    /// confirm all the same.
    #[serde(default)]
    pub replaces: Option<Box<Plan>>,
    pub fee: u64,
    pub height: u32,
    /// Every version broadcast, newest first: any of them may confirm.
    pub txs: Vec<String>,
}

impl Plan {
    fn transactions(&self) -> Result<Vec<Transaction>, Error> {
        self.txs
            .iter()
            .map(|h| {
                hex::decode(h)
                    .ok()
                    .and_then(|b| bitcoin::consensus::deserialize(&b).ok())
                    .ok_or_else(|| Error::Protocol("a saved spend does not decode".into()))
            })
            .collect()
    }
}

fn protocol(e: impl std::fmt::Display) -> Error {
    Error::Protocol(e.to_string())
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
    deposits_core::acceptance::same_party(&state.operator_key, us)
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
        let takes = |id: &str, arc: &Arc<std::sync::RwLock<deposits_core::Ledger>>| {
            takes(arc) && !self.joins_stall(id)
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

    fn acquisition_path(&self, ledger_id: &str) -> std::path::PathBuf {
        self.data_dir
            .join(format!("acquisition_{}.json", &ledger_id[..16]))
    }

    pub(crate) fn load_acquisition(&self, ledger_id: &str) -> Option<Plan> {
        let raw = std::fs::read_to_string(self.acquisition_path(ledger_id)).ok()?;
        match serde_json::from_str(&raw) {
            Ok(p) => Some(p),
            Err(e) => {
                tracing::error!("acquisition of {}...: its plan: {}", &ledger_id[..16], e);
                None
            }
        }
    }

    fn save_acquisition(&self, ledger_id: &str, p: &Plan) -> Result<(), Error> {
        let json = serde_json::to_vec_pretty(p).map_err(protocol)?;
        crate::write_durably(&self.acquisition_path(ledger_id), &json)
            .map_err(|e| Error::Protocol(format!("persist acquisition: {e}")))
    }

    /// The coins of ours that pay for acquisitions still under way (but not `except`'s): no
    /// dispute may pledge them, nor another acquisition spend them.
    pub(crate) fn acquisition_coins(&self, except: &str) -> Vec<OutPoint> {
        let Ok(dir) = std::fs::read_dir(&self.data_dir) else {
            return Vec::new();
        };
        let mut coins = Vec::new();
        for f in dir.flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            let Some(id) = name
                .strip_prefix("acquisition_")
                .and_then(|n| n.strip_suffix(".json"))
            else {
                continue;
            };
            if except.starts_with(id) {
                continue;
            }
            let plan: Option<Plan> = std::fs::read(f.path())
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok());
            for tx in plan.and_then(|p| p.transactions().ok()).unwrap_or_default() {
                coins.extend(tx.input.iter().skip(1).map(|i| i.previous_output));
            }
        }
        coins
    }

    /// Every ledger we operate by an acquire no `QuorumBegin` has followed, or whose confiscation's
    /// residue is not credited yet: one detached drive each, retried every periodic pass until the
    /// rotation is recorded and the residue credited.
    pub(crate) fn drive_acquisition_rotations(self: &Arc<Self>) {
        let height = self.wallet.get_block_height().unwrap_or(0);
        let due: Vec<String> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter(|(id, arc)| {
                    id.len() == 64 && {
                        let l = arc.read().unwrap();
                        l.role == LedgerRole::Operator
                            && self.is_me(&l.state.operator_key)
                            && l.state.dispute_state == DisputeState::Normal
                            && ((!l.state.vault_current
                                && (l.state.custody_fork_sequence.is_some()
                                    || l.state.confiscation_txid.is_some()))
                                || self.residue_pending(id, &l, height))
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
                if let Err(e) = node.drive_acquired(&id).await {
                    tracing::warn!("acquisition of {}...: {}; retrying", &id[..16], e);
                }
            });
        }
    }

    /// One pass over an acquired ledger: its rotation, then, its quorum begun, what its
    /// confiscation left unpaid.
    pub(crate) async fn drive_acquired(self: &Arc<Self>, ledger_id: &str) -> Result<(), Error> {
        self.rotate_acquired_ledger(ledger_id).await?;
        let height = self.wallet.get_block_height()?;
        let arc = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned();
        if arc.is_some_and(|a| self.residue_pending(ledger_id, &a.read().unwrap(), height)) {
            self.drive_residue(ledger_id).await?;
        }
        Ok(())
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
                    if !self.is_me(&new_custodian) =>
                {
                    deposed.push(new_custodian)
                }
                _ => {}
            }
        }
        deposed.retain(|p| !self.is_me(p));
        let due = rotation_due(&history, acquired_at, acquired_seq);
        if height > due {
            tracing::warn!(
                "acquisition of {}...: OVERDUE, its rotation was due by block {} (now {})",
                &ledger_id[..16],
                due,
                height
            );
        }

        let claim = Txid::from_byte_array(claim);
        let mut plan = match self.load_acquisition(ledger_id) {
            // A plan of an earlier custody of this ledger says nothing of this one.
            Some(p) if p.claim == claim => self.settled_plan(p)?,
            _ => {
                let sats = self.claim_output_sats(claim)?;
                self.stage_acquisition(ledger_id, &former, &deposed, sats, height)
                    .await?;
                self.plan_acquisition(ledger_id, claim, claim, sats, None, None, height)
                    .await?
            }
        };
        let mut vault = self.plan_vault(&plan)?;
        let need = self.acquisition_confs();
        // A vault short of its confirmations is waited on, and every signed plan kept: a
        // reorganisation may yet confirm another's spend in its place, and only that plan says
        // whose vault it funds.
        let stands = vault.is_none_or(|(_, _, confs)| confs >= need);
        if plan.vault.quorum_expiry <= height && stands {
            // Its quorum lapsed before its QuorumBegin was recorded. A vault that stands is moved
            // through its own tiers into a fresh quorum's; a spend that never confirmed is outbid
            // by one into it.
            let (source, sats) = vault.map_or((plan.source, plan.sats), |(t, s, _)| (t, s));
            self.stage_acquisition(ledger_id, &former, &deposed, sats, height)
                .await?;
            tracing::warn!(
                "acquisition of {}...: the quorum of its vault lapsed at {} unrecorded; another \
                 is seated",
                &ledger_id[..16],
                plan.vault.quorum_expiry
            );
            let (from, replaces) = match vault {
                Some(_) => (Some(plan.vault.clone()), None),
                None => (plan.from.clone(), Some(Box::new(plan))),
            };
            plan = self
                .plan_acquisition(ledger_id, claim, source, sats, from, replaces, height)
                .await?;
            vault = None;
        }
        match vault {
            None => self.bump_acquisition(ledger_id, plan, height).await,
            Some((_, _, confs)) if confs < need => Ok(()),
            Some((txid, sats, _)) => {
                self.record_acquisition(ledger_id, &plan, txid, sats, &former)
                    .await
            }
        }
    }

    /// Confirmations every cosigner will ask of the vault (DEP-03).
    pub(super) fn acquisition_confs(&self) -> u32 {
        #[cfg(test)]
        if let Some(n) = TEST_CONFS.lock().unwrap().get(&self.data_dir) {
            return *n;
        }
        deposits_core::quorum_policy::default_quorum_begin_confs(self.wallet.network()).max(1)
    }

    /// The value of our confirmed, unspent claim output.
    fn claim_output_sats(&self, claim: Txid) -> Result<u64, Error> {
        // By outpoint: our other claims and pledged collateral pay the same script.
        let at = OutPoint::new(claim, 0);
        match self.wallet.unspent_output_paying(at, &self.own_script())? {
            Some((sats, confs)) if confs > 0 => Ok(sats),
            Some(_) => {
                self.resend_claim(claim);
                Err(Error::Protocol(format!("our claim {claim} is unconfirmed")))
            }
            None => {
                self.resend_claim(claim);
                Err(Error::Protocol(format!(
                    "our claim's output {at} is not an unspent output at our key"
                )))
            }
        }
    }

    fn claim_path(&self, claim: Txid) -> std::path::PathBuf {
        self.data_dir.join(format!("lottery_claim_{claim}.hex"))
    }

    /// Keep a lottery claim of ours, before it is broadcast: our acquire names its txid.
    pub(super) fn keep_claim(&self, tx: &bitcoin::Transaction) -> Result<(), Error> {
        let path = self.claim_path(tx.compute_txid());
        std::fs::File::create(&path)
            .and_then(|mut f| {
                use std::io::Write;
                f.write_all(bitcoin::consensus::encode::serialize_hex(tx).as_bytes())?;
                f.sync_all()
            })
            .map_err(|e| Error::Wallet(format!("{}: {e}; not claiming", path.display())))
    }

    /// Send our unconfirmed claim again. The claim pass is done with a lottery once it has
    /// broadcast the claim (`lottery_completed`), so one that fell out of the mempool was gone for
    /// good, and the win with it.
    fn resend_claim(&self, claim: Txid) {
        let Ok(kept) = std::fs::read_to_string(self.claim_path(claim)) else {
            return;
        };
        let sent = bitcoin::consensus::encode::deserialize_hex(&kept)
            .map_err(|e| Error::Wallet(e.to_string()))
            .and_then(|tx| self.wallet.broadcast(&tx));
        if let Err(e) = sent {
            tracing::debug!("our claim {claim}, sent again: {e}");
        }
    }

    fn own_script(&self) -> ScriptBuf {
        let key = bitcoin::CompressedPublicKey(self.node_id);
        bitcoin::Address::p2wpkh(&key, self.wallet.network()).script_pubkey()
    }

    /// The configured candidate queue, operators of ledgers we hold and those the relays advertise,
    /// in [`leads_in_order`]: leads only, an advertisement proves nothing.
    async fn known_operators(&self, ledger_id: &str) -> Vec<(PublicKey, String)> {
        let queued: Vec<(PublicKey, String)> =
            crate::candidate_queue::CandidateQueue::load(&self.data_dir)
                .entries
                .iter()
                .filter_map(|c| Some((c.pubkey.parse().ok()?, c.member_ledger_id.clone())))
                .collect();
        let mut held = Vec::new();
        {
            let ledgers = self.handler.ledgers.lock().unwrap();
            for (id, arc) in ledgers.iter() {
                if id.len() == 64 && id != ledger_id {
                    let l = arc.read().unwrap();
                    if l.state.dispute_state == DisputeState::Normal {
                        held.push((l.state.operator_key, id.clone()));
                    }
                }
            }
        }
        let network = match self.wallet.network() {
            bitcoin::Network::Bitcoin => "bitcoin",
            bitcoin::Network::Signet => "signet",
            bitcoin::Network::Regtest => "regtest",
            _ => "testnet",
        };
        let advertised = match self.nostr.fetch_ledger_advertisements(network).await {
            Ok(ads) => ads
                .into_iter()
                .filter(|a| a.ledger_id != ledger_id)
                .filter_map(|a| Some((a.operator_pubkey.parse().ok()?, a.ledger_id)))
                .collect(),
            Err(_) => Vec::new(),
        };
        leads_in_order(queued, held, advertised)
    }

    /// DEP-05 `min_member_collateral`: the msats `operator` has at stake on ledgers of its own, as
    /// our chain view shows them: over the newest `QuorumBegin` of each ledger we hold that it
    /// operates or that the relays advertise as its, what the vault holds beyond the reserves.
    /// One only advertised has to prove that `QuorumBegin` by its whole chain: its operator's
    /// signature alone let it declare depositors' reserves to be its own stake, in a `QuorumBegin`
    /// of a ledger that does not exist copied from the real one. A vault counts once, however many
    /// ledgers name it, at the least any of them shows. Never `except`'s.
    pub(crate) async fn operator_collateral(&self, operator: &PublicKey, except: &str) -> u64 {
        let mut vaults: HashMap<String, LedgerOperation> = HashMap::new();
        let mut held: std::collections::HashSet<String> = Default::default();
        {
            let ledgers = self.handler.ledgers.lock().unwrap().clone();
            for (id, arc) in ledgers.iter().filter(|(id, _)| id.len() == 64) {
                held.insert(id.clone());
                let l = arc.read().unwrap();
                if l.state.operator_key != *operator || id == except {
                    continue;
                }
                let history = self.handler.complete_history(id, l.history.clone());
                if let Some(op) = newest_quorum_begin(&history, None) {
                    vaults.insert(id.clone(), op);
                }
            }
        }
        for id in self
            .nostr
            .fetch_ledger_ids_operated_by(&operator.to_string())
            .await
            .unwrap_or_default()
        {
            if id == except || held.contains(&id) {
                continue;
            }
            let begins = self
                .fetch_ledger_updates_paginated_filtered(
                    &id,
                    &[deposits_core::vault_spend::QUORUM_BEGIN],
                )
                .await;
            // its whole chain is read only where the newest it signed shows something at stake
            let lead = newest_quorum_begin(&begins, Some(operator))
                .and_then(|op| self.vault_collateral(operator, &op));
            if lead.is_none_or(|(_, msats)| msats == 0) {
                continue;
            }
            let all = self.fetch_all_ledger_updates_paginated(&id).await;
            let Ok(proven) = deposits_core::chain::verified_ledger(&all, &id) else {
                continue;
            };
            if proven.state.operator_key == *operator {
                if let Some(op) = newest_quorum_begin(&proven.history, None) {
                    vaults.insert(id, op);
                }
            }
        }
        let mut coins: HashMap<OutPoint, u64> = HashMap::new();
        for (at, msats) in vaults
            .values()
            .filter_map(|op| self.vault_collateral(operator, op))
        {
            let least = coins.entry(at).or_insert(msats);
            *least = msats.min(*least);
        }
        coins.values().sum()
    }

    /// The collateral behind a `QuorumBegin` of `operator`'s: a rung of it is confirmed and unspent
    /// at the script the operator's key and its own fields give, and what that output holds beyond
    /// the reserves, at most what is declared. That output, and the msats.
    fn vault_collateral(
        &self,
        operator: &PublicKey,
        op: &LedgerOperation,
    ) -> Option<(OutPoint, u64)> {
        let LedgerOperation::QuorumBegin {
            new_outpoint_vout,
            amount,
            collateral_amount,
            ..
        } = op
        else {
            return None;
        };
        let network = self.wallet.network();
        let script = VaultSpec::of_quorum_begin(op)?
            .output(operator, network)
            .ok()?
            .script_pubkey();
        let need = deposits_core::quorum_policy::default_quorum_begin_confs(network).max(1);
        deposits_core::vault_spend::quorum_begin_rungs(op)
            .iter()
            .find_map(|t| {
                let at = OutPoint::new(Txid::from_byte_array(*t), *new_outpoint_vout);
                self.wallet
                    .unspent_output_paying(at, &script)
                    .ok()
                    .flatten()
                    .filter(|(_, confs)| *confs >= need)
                    .map(|(sats, _)| (at, sats))
            })
            .map(|(at, sats)| {
                let beyond = (sats * 1000).saturating_sub(*amount);
                (at, beyond.min(*collateral_amount))
            })
    }

    /// The staged members whose commitment runs past the margin.
    fn live_consents(&self, ledger_id: &str, height: u32) -> Result<Vec<PublicKey>, Error> {
        let l = self.ledger_state(ledger_id)?;
        let stale = without_consent(&l, height);
        Ok(l.next_quorum_members
            .iter()
            .map(|m| m.pubkey)
            .filter(|p| !stale.contains(p))
            .collect())
    }

    pub(crate) fn ledger_state(&self, ledger_id: &str) -> Result<LedgerState, Error> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        let arc = ledgers
            .get(ledger_id)
            .ok_or_else(|| Error::Protocol("ledger gone".into()))?;
        let state = arc.read().unwrap().state.clone();
        Ok(state)
    }

    /// The ledgers to ask `pk` at, in order: `recorded` (the last quorum's, or a lead's), then
    /// every other ledger we hold that `pk` operates. Never `asked_for`, the ledger it is asked
    /// into.
    pub(crate) fn member_ledgers(
        &self,
        pk: &PublicKey,
        recorded: &str,
        asked_for: &str,
    ) -> Vec<String> {
        let mut at = Vec::new();
        if recorded.len() == 64 && recorded != asked_for {
            at.push(recorded.to_string());
        }
        let mut held: Vec<String> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter(|(id, _)| id.len() == 64 && id.as_str() != asked_for)
                .filter(|(_, arc)| {
                    let l = arc.read().unwrap();
                    l.state.parent_pubkey == *pk && l.state.dispute_state == DisputeState::Normal
                })
                .map(|(id, _)| id.clone())
                .collect()
        };
        held.sort();
        for id in held {
            if !at.contains(&id) {
                at.push(id);
            }
        }
        // each is a wait of its own when the member's node is down
        at.truncate(3);
        if at.is_empty() {
            // nothing better known: as recorded, and the member's node says what is wrong
            at.push(recorded.to_string());
        }
        at
    }

    /// The consent round open on `ledger_id` (0: none). A consent is recorded under this lock and
    /// only while its own round is the open one, so closing a round is exact: what was recorded
    /// before is on the ledger when the caller reads the staged set, and nothing is after.
    pub(crate) fn consent_round(&self, ledger_id: &str) -> Arc<tokio::sync::Mutex<u64>> {
        type Rounds = std::sync::Mutex<
            std::collections::HashMap<(std::path::PathBuf, String), Arc<tokio::sync::Mutex<u64>>>,
        >;
        static ROUNDS: std::sync::OnceLock<Rounds> = std::sync::OnceLock::new();
        ROUNDS
            .get_or_init(Default::default)
            .lock()
            .unwrap()
            .entry((self.data_dir.clone(), ledger_id.to_string()))
            .or_default()
            .clone()
    }

    /// Ask `who` into the next quorum, all at once, and wait for every answer.
    pub(crate) async fn ask_consents(
        self: &Arc<Self>,
        ledger_id: &str,
        who: &[(PublicKey, String)],
        height: u32,
    ) -> Result<(), Error> {
        self.ask_consents_until(ledger_id, who, height, &|| false)
            .await
    }

    /// Ask `who` into the next quorum, all at once: a member's silence costs its own wait only,
    /// and nothing once `filled` says the seats are filled. We return then without the consents
    /// still out (regtest 1216-smoke4: a cl winner's pass waited the whole timeout for the silent
    /// with its seats filled, 29 of its 72 blocks; this round waited the same way). One that
    /// arrives later is dropped whole by [`Self::consent_round`]; the member's own `QuorumJoin`
    /// stands either way, as for any member we then do not seat.
    pub(crate) async fn ask_consents_until(
        self: &Arc<Self>,
        ledger_id: &str,
        who: &[(PublicKey, String)],
        height: u32,
        filled: &(dyn Fn() -> bool + Sync),
    ) -> Result<(), Error> {
        static ROUND: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let round = ROUND.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let gate = self.consent_round(ledger_id);
        *gate.lock().await = round;
        use deposits_core::types::{DORMANCY_BLOCKS_DEFAULT, DORMANCY_NOTICE_BLOCKS_DEFAULT};
        let state = self.ledger_state(ledger_id)?;
        let mut asks = Vec::new();
        for (pk, lid) in who {
            // A member answers at a ledger it operates: the one recorded for it, and should that
            // be closed or lost since, another of its ledgers we hold.
            let at = self.member_ledgers(pk, lid, ledger_id);
            let mut reqs = Vec::new();
            for lid in at {
                let mut params = serde_json::json!({
                    "member_pubkey": pk.to_string(),
                    "member_ledger_id": lid,
                    "membership_until": height.saturating_add(MEMBERSHIP_BLOCKS),
                    "consent_round": round,
                });
                if state.dormancy_blocks != DORMANCY_BLOCKS_DEFAULT {
                    params["dormancy_blocks"] = state.dormancy_blocks.into();
                }
                if state.dormancy_notice_blocks != DORMANCY_NOTICE_BLOCKS_DEFAULT {
                    params["dormancy_notice_blocks"] = state.dormancy_notice_blocks.into();
                }
                reqs.push(local_request("quorum_add", ledger_id, params));
            }
            let (node, pk) = (Arc::clone(self), *pk);
            asks.push(tokio::spawn(async move {
                for req in reqs {
                    let (ok, _, err) = node.process_quorum_add_request(&req).await;
                    if ok {
                        break;
                    }
                    let err = err.unwrap_or_default();
                    tracing::info!(
                        "acquisition of {}...: no consent from {} at its ledger {:.16}: {}",
                        &req.ledger_id[..16],
                        &pk.to_string()[..16],
                        req.params["member_ledger_id"].as_str().unwrap_or_default(),
                        err
                    );
                    // Another of its ledgers only when this one got no answer, or the answer that
                    // the member does not operate it. A refusal is the member's, whichever ledger.
                    if !asked_the_wrong_ledger(&err) {
                        break;
                    }
                }
            }));
        }
        while asks.iter().any(|a| !a.is_finished()) && !filled() {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        // Closed under the lock a consent is recorded under. The asks still out are left to
        // finish on their own (an abort could stop one between its commit and its return): they
        // find the round closed and record nothing.
        *gate.lock().await = 0;
        let out = asks.iter().filter(|a| !a.is_finished()).count();
        if out > 0 {
            tracing::info!(
                "acquisition of {}...: the seats are filled; not waiting for {} consent(s) still out",
                &ledger_id[..16.min(ledger_id.len())],
                out
            );
        }
        Ok(())
    }

    /// Collect the consents the next quorum needs and cut the staged set to the members
    /// [`seat_acquisition`] seats. Everyone of the quorum it had is asked once before we settle for
    /// fewer; strangers only for the seats those leave short of three, each with
    /// [`outsider_collateral_floor`] of `sats` verified on chain before it is asked and again
    /// before it is seated. Fails, and is retried, while it cannot be met.
    pub(crate) async fn stage_acquisition(
        self: &Arc<Self>,
        ledger_id: &str,
        former: &[(PublicKey, String)],
        deposed: &[PublicKey],
        sats: u64,
        height: u32,
    ) -> Result<(), Error> {
        // The rows our own dispute fork carried hold no consent, and they count to the cap.
        for pk in without_consent(&self.ledger_state(ledger_id)?, height) {
            self.unstage(ledger_id, &pk).await?;
        }
        let asked = |who: &[(PublicKey, String)]| {
            let mut all = self.acquisition_asked.lock().unwrap();
            let set = all.entry(ledger_id.to_string()).or_default();
            set.extend(who.iter().map(|(p, _)| *p));
        };
        let was_asked = |pk: &PublicKey| {
            let all = self.acquisition_asked.lock().unwrap();
            all.get(ledger_id).is_some_and(|s| s.contains(pk))
        };
        let floor = outsider_collateral_floor(sats);
        let former = candidates(former, &[], &self.node_id, deposed).0;
        let is_former = |pk: &PublicKey| former.iter().any(|(p, _)| p == pk);
        let live_former = || -> Result<Vec<PublicKey>, Error> {
            let live = self.live_consents(ledger_id, height)?;
            Ok(former
                .iter()
                .map(|(p, _)| *p)
                .filter(|p| live.contains(p))
                .collect())
        };

        let have = live_former()?;
        let missing: Vec<_> = former
            .iter()
            .filter(|(p, _)| !have.contains(p) && (have.len() < 3 || !was_asked(p)))
            .cloned()
            .collect();
        // The former members first, and alone: no stranger is asked while one of them is still
        // out, so a quick stranger never takes a seat a former member would have had. We stop
        // waiting for them only when those that consented fill the largest quorum the former
        // members can seat, where one more consent would change nothing.
        let most = deposits_core::VALID_QUORUM_SIZES
            .iter()
            .copied()
            .filter(|q| *q as usize <= former.len())
            .max();
        self.ask_consents_until(ledger_id, &missing, height, &|| {
            most.is_some_and(|q| live_former().is_ok_and(|l| l.len() >= q as usize))
        })
        .await?;
        asked(&missing);

        // Strangers, for what is short of three. Their collateral is read again each pass.
        let mut worthy: Vec<PublicKey> = Vec::new();
        for pk in self.live_consents(ledger_id, height)? {
            if !is_former(&pk) && self.operator_collateral(&pk, ledger_id).await >= floor {
                worthy.push(pk);
            }
        }
        if seat_acquisition(&live_former()?, &worthy).1 > 0 {
            let known = self.known_operators(ledger_id).await;
            let others = candidates(&former, &known, &self.node_id, deposed).1;
            let mut pool: Vec<_> = others
                .iter()
                .filter(|(p, _)| !was_asked(p))
                .cloned()
                .collect();
            if pool.is_empty() {
                // All asked: round again.
                if let Some(s) = self.acquisition_asked.lock().unwrap().get_mut(ledger_id) {
                    s.retain(|p| !others.iter().any(|(o, _)| o == p));
                }
                pool = others;
            }
            pool.retain(|(p, _)| !worthy.contains(p));
            // In the order `known_operators` gave, and each done for this round whether or not it
            // has the collateral. Those that have it are asked together: one that never answers
            // costs the pass its own wait (60 s), where one after another took a minute each.
            pool.truncate(OUTSIDERS_PER_PASS);
            asked(&pool);
            let mut batch = Vec::new();
            for (pk, lid) in pool {
                if self.operator_collateral(&pk, ledger_id).await >= floor {
                    batch.push((pk, lid));
                }
            }
            // strangers fill only what the former members left short: enough of them is enough
            self.ask_consents_until(ledger_id, &batch, height, &|| {
                let (Ok(have), Ok(live)) = (live_former(), self.live_consents(ledger_id, height))
                else {
                    return false;
                };
                let mut worthy = worthy.clone();
                worthy.extend(batch.iter().map(|(p, _)| *p).filter(|p| live.contains(p)));
                seat_acquisition(&have, &worthy).0.is_some()
            })
            .await?;
            let live = self.live_consents(ledger_id, height)?;
            worthy.extend(batch.iter().map(|(p, _)| *p).filter(|p| live.contains(p)));
        }
        let have = live_former()?;
        let Some(seats) = seat_acquisition(&have, &worthy).0 else {
            return Err(Error::Protocol(if have.is_empty() {
                "no member of its former quorum consents; strangers alone would control the vault, \
                 so nobody is seated"
                    .into()
            } else {
                format!(
                    "only {} of its former quorum and {} operators with {floor} msat of collateral \
                     consent (3 needed)",
                    have.len(),
                    worthy.len()
                )
            }));
        };
        self.unstage_except(ledger_id, &seats).await
    }

    async fn unstage_except(&self, ledger_id: &str, keep: &[PublicKey]) -> Result<(), Error> {
        for m in self.ledger_state(ledger_id)?.next_quorum_members {
            if !keep.contains(&m.pubkey) {
                self.unstage(ledger_id, &m.pubkey).await?;
            }
        }
        Ok(())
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

    /// The staged quorum's vault and the spend of `source`:0 (`sats`: the claim output, or the
    /// vault `from`) into it, saved.
    #[allow(clippy::too_many_arguments)]
    async fn plan_acquisition(
        &self,
        ledger_id: &str,
        claim: Txid,
        source: Txid,
        sats: u64,
        from: Option<VaultSpec>,
        replaces: Option<Box<Plan>>,
        height: u32,
    ) -> Result<Plan, Error> {
        let state = self.ledger_state(ledger_id)?;
        let staged = &state.next_quorum_members;
        let declared: Vec<Vec<String>> = staged
            .iter()
            .map(|m| m.supported_rulesets.clone())
            .collect();
        let vault = VaultSpec {
            members: staged.iter().map(|m| m.pubkey.to_string()).collect(),
            quorum_expiry: deposits_core::types::planned_quorum_expiry(
                staged.iter(),
                height,
                MEMBERSHIP_BLOCKS,
            ),
            ledger_hash: hex::encode(state.chain_tip_hash),
            protocol_version: deposits_core::types::planned_ruleset(
                &state.active_ruleset_name,
                &declared,
            ),
        };
        let mut plan = Plan {
            claim,
            source,
            sats,
            from,
            vault,
            fee: replaces.as_ref().map_or(0, |p| p.fee),
            replaces,
            height,
            txs: Vec::new(),
        };
        let (tx, fee) = self.acquisition_spend(ledger_id, &plan, height).await?;
        plan.fee = fee;
        plan.txs = vec![bitcoin::consensus::encode::serialize_hex(&tx)];
        self.save_acquisition(ledger_id, &plan)?;
        Ok(plan)
    }

    /// The signed transaction that moves `plan`'s source into its vault, and its fee, over that of
    /// the plan's last version. The source is input 0 and the vault output 0; a coin of ours, when
    /// one pays, is input 1 with its change output 1.
    async fn acquisition_spend(
        &self,
        ledger_id: &str,
        plan: &Plan,
        height: u32,
    ) -> Result<(Transaction, u64), Error> {
        let network = self.wallet.network();
        let state = self.ledger_state(ledger_id)?;
        let ours = self.own_script();
        let cur = match &plan.from {
            Some(v) => Some(v.output(&self.node_id, network).map_err(protocol)?),
            None => None,
        };
        let tier = cur.as_ref().map(|v| open_tier(v, height));
        let locktime = match (&cur, tier) {
            (Some(v), Some(i)) => v.config.tiers[i].timelock_blocks,
            _ => 0,
        };
        let vbytes = cur.as_ref().map_or(SPEND_VBYTES, |v| {
            deposits_core::tapscript_reserves::rotation_vsize(
                v.voter_set.total_count(),
                &[34],
                false,
                false,
            )
        });
        let floor = collateral_floor_bps(&state.next_quorum_members);
        let (owed, _) = self.acquisition_owed(ledger_id).await?;
        let to = plan
            .vault
            .output(&self.node_id, network)
            .map_err(protocol)?
            .script_pubkey();
        let feerate = self.wallet.median_feerate(height).unwrap_or(2).max(2);
        let due = self.due_in_vault(ledger_id, plan).map_err(protocol)?;
        // The slack is wanted beside what is owed, not owed: with no coin of ours to pay for it, go
        // without.
        let (mut least, mut fee, mut need, mut coin) = (0, 0, None, None);
        for slack in [super::promise_policy::repeat_credit_slack_msat(), 0] {
            least = least_vault_sats(owed.saturating_add(slack), floor).max(due);
            (fee, need) = spend_fee(plan.sats, least, feerate, vbytes, plan.fee);
            coin = match need {
                Some(n) => self.acquisition_coin(ledger_id, plan, n).await?,
                None => None,
            };
            if need.is_none() || coin.is_some() {
                break;
            }
        }
        let mut value = match (need, coin) {
            (None, _) => plan.sats - fee,
            (Some(_), Some(_)) => plan.sats.max(least),
            // No coin: what the source can spare, while that still relays and replaces what went
            // before.
            (Some(n), None) => {
                fee = fee_allowance(plan.sats).min(plan.sats.saturating_sub(least));
                if fee < plan.fee + vbytes {
                    let address =
                        bitcoin::Address::from_script(&ours, network).map_err(protocol)?;
                    return Err(Error::Protocol(format!(
                        "its {} sats must leave {least} in the new vault, and a coin of ours must \
                         pay the rest: send {n} sats or more to {address}",
                        plan.sats
                    )));
                }
                plan.sats - fee
            }
        };
        let mut outputs = Vec::new();
        if let Some((_, sats)) = coin {
            let change = plan.sats + sats - value - fee;
            if change >= DUST_SATS {
                outputs.push(TxOut {
                    value: bitcoin::Amount::from_sat(change),
                    script_pubkey: ours.clone(),
                });
            } else {
                value += change;
            }
        }
        outputs.insert(
            0,
            TxOut {
                value: bitcoin::Amount::from_sat(value),
                script_pubkey: to,
            },
        );
        let input = |o: OutPoint| bitcoin::TxIn {
            previous_output: o,
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: bitcoin::Witness::new(),
        };
        let prevout = |sats: u64, script: &ScriptBuf| TxOut {
            value: bitcoin::Amount::from_sat(sats),
            script_pubkey: script.clone(),
        };
        let source_script = cur.as_ref().map_or(ours.clone(), |v| v.script_pubkey());
        let mut inputs = vec![input(OutPoint::new(plan.source, 0))];
        let mut prevouts = vec![prevout(plan.sats, &source_script)];
        if let Some((o, sats)) = coin {
            inputs.push(input(o));
            prevouts.push(prevout(sats, &ours));
        }
        let mut tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::from_consensus(locktime),
            input: inputs,
            output: outputs,
        };
        let unsigned = tx.clone();
        if let (Some(v), Some(i)) = (&cur, tier) {
            tx.input[0].witness = self
                .sign_lapsed_vault(ledger_id, &unsigned, &prevouts, v, i, plan, &state)
                .await?;
        } else {
            tx.input[0].witness = self.sign_own_input(&unsigned, 0, &prevouts)?;
        }
        if coin.is_some() {
            tx.input[1].witness = self.sign_own_input(&unsigned, 1, &prevouts)?;
        }
        for i in 0..tx.input.len() {
            if prevouts[i].script_pubkey == ours {
                deposits_core::rotation_order::verify_simple_input(&tx, i, &prevouts)
                    .map_err(protocol)?;
            }
        }
        Ok((tx, fee))
    }

    /// The least `plan`'s vault must hold for its members to cosign, the claim having paid less than it
    /// should ([`Node::claim_due`]): what a coin of ours makes up.
    fn due_in_vault(&self, ledger_id: &str, plan: &Plan) -> Result<u64, String> {
        use super::acquisition_rules::{claim_descent, least_moved, Descent};
        let (state, history) = self.acquired_chain(ledger_id).map_err(|e| e.to_string())?;
        let round = self.check_acquire_binds(&history)?;
        let due = self.claim_due(&state, &history, round)?;
        let before = if plan.source == plan.claim {
            0
        } else {
            match claim_descent(|t| self.known_tx(t), &plan.claim, &plan.source) {
                Descent::Hops(n) => n,
                _ => return Err("not yet: the way from the claim to our vault is unknown".into()),
            }
        };
        Ok(least_moved(due, before + 1))
    }

    /// The P2WPKH witness of input `i`, at our key.
    fn sign_own_input(
        &self,
        tx: &Transaction,
        i: usize,
        prevouts: &[TxOut],
    ) -> Result<bitcoin::Witness, Error> {
        use bitcoin::sighash::{EcdsaSighashType, SighashCache};
        let hash = SighashCache::new(tx)
            .p2wpkh_signature_hash(
                i,
                &prevouts[i].script_pubkey,
                prevouts[i].value,
                EcdsaSighashType::All,
            )
            .map_err(|e| Error::Protocol(format!("sighash: {e}")))?;
        let sig = self
            .handler
            .signer
            .ecdsa_sign_sighash(
                &SignContext::no_ledger(SigPurpose::OnchainSighash),
                hash.as_ref(),
            )
            .map_err(|e| Error::Protocol(format!("sign the acquisition spend: {e}")))?;
        let mut der = sig.serialize_der().to_vec();
        der.push(EcdsaSighashType::All as u8);
        let mut w = bitcoin::Witness::new();
        w.push(der);
        w.push(self.node_id.serialize());
        Ok(w)
    }

    /// The witness of input 0, `vault`, through its tier `tier_index`: our signature, and its
    /// members' (`acquisition_sign`) while the tier asks for more.
    #[allow(clippy::too_many_arguments)]
    async fn sign_lapsed_vault(
        &self,
        ledger_id: &str,
        tx: &Transaction,
        prevouts: &[TxOut],
        vault: &deposits_core::tapscript_reserves::TaprootReservesOutput,
        tier_index: usize,
        plan: &Plan,
        state: &LedgerState,
    ) -> Result<bitcoin::Witness, Error> {
        use bitcoin::secp256k1::{schnorr::Signature, Message, Secp256k1, XOnlyPublicKey};
        use deposits_core::tapscript_reserves::ReservesSpendBuilder;
        let tier = &vault.config.tiers[tier_index];
        let leaf = deposits_core::TapscriptReservesBuilder::new(
            vault.voter_set.clone(),
            vault.config.clone(),
            vault.network,
            vault.ledger_hash,
        )
        .build_threshold_leaf(tier)
        .map_err(protocol)?;
        let control = vault
            .control_block_for_tier(tier_index)
            .ok_or_else(|| Error::Protocol("no control block for the tier".into()))?;
        let hash = ReservesSpendBuilder::compute_sighash_with(
            tx,
            0,
            prevouts[0].value.to_sat(),
            &prevouts[0].script_pubkey,
            &leaf,
            &prevouts[1..],
        )
        .map_err(protocol)?;
        let msg = Message::from_digest(hash.to_byte_array());
        let us = self.node_id.x_only_public_key().0;
        let keys = if tier.threshold == 1 && tier.requires_tie_breaker {
            vec![us]
        } else {
            vault.voter_set.sorted_x_only_pubkeys()
        };
        let mut sigs: HashMap<XOnlyPublicKey, [u8; 64]> = HashMap::new();
        let ours = self
            .handler
            .signer
            .bip340_sign(
                &SignContext::no_ledger(SigPurpose::OnchainSighash),
                hash.as_ref(),
            )
            .map_err(protocol)?;
        sigs.insert(us, ours);
        if sigs.len() < tier.threshold {
            let params = serde_json::json!({
                "unsigned_tx": bitcoin::consensus::encode::serialize_hex(tx),
                "tier_index": tier_index,
                "ledger_sequence": state.sequence,
                "vault": plan.from,
                "next_vault": plan.vault,
            });
            let (send, mut answers) = tokio::sync::mpsc::unbounded_channel();
            let id = self
                .nostr
                .send_ledger_request(ledger_id, "acquisition_sign", params)
                .await
                .map_err(|e| Error::Protocol(format!("publish acquisition_sign: {e:?}")))?;
            self.track_sent_event(&id);
            self.acquisition_answers
                .lock()
                .unwrap()
                .insert(id.clone(), send);
            let secp = Secp256k1::verification_only();
            let end = tokio::time::Instant::now() + std::time::Duration::from_secs(45);
            while sigs.len() < tier.threshold {
                let Ok(Some(r)) = tokio::time::timeout_at(end, answers.recv()).await else {
                    break;
                };
                let field = |k: &str| r.get(k).and_then(|v| v.as_str()).map(str::to_string);
                let key = field("signer")
                    .and_then(|s| s.parse::<PublicKey>().ok())
                    .map(|k| k.x_only_public_key().0)
                    .filter(|k| keys.contains(k));
                let sig: Option<[u8; 64]> = field("signature")
                    .and_then(|s| hex::decode(s).ok())
                    .and_then(|v| v.try_into().ok());
                if let (Some(k), Some(s)) = (key, sig) {
                    let good = Signature::from_slice(&s)
                        .is_ok_and(|g| secp.verify_schnorr(&g, &msg, &k).is_ok());
                    if good {
                        sigs.insert(k, s);
                    }
                }
            }
            self.acquisition_answers.lock().unwrap().remove(&id);
        }
        if sigs.len() < tier.threshold {
            return Err(Error::Protocol(format!(
                "the vault it funded for a quorum that lapsed: {} of {} signatures to move it \
                 through tier {tier_index}",
                sigs.len(),
                tier.threshold
            )));
        }
        let in_order: Vec<Option<[u8; 64]>> = keys.iter().map(|k| sigs.get(k).copied()).collect();
        Ok(ReservesSpendBuilder::create_checksigadd_witness(
            &in_order, &leaf, &control,
        ))
    }

    /// A confirmed coin of ours of at least `need` sats that no dispute of ours pledges, that is no
    /// ledger's custody, and that pays for no other acquisition.
    async fn acquisition_coin(
        &self,
        ledger_id: &str,
        plan: &Plan,
        need: u64,
    ) -> Result<Option<(OutPoint, u64)>, Error> {
        use super::dispute::{pick_pledge, without_custody_coins, PledgeExclusion};
        let backend = self.wallet.chain_backend();
        let utxos = crate::chain_backend::find_unspent_outputs_retrying(
            &*backend,
            &self.own_script(),
            &crate::chain_backend::ScanRetry::default(),
        )
        .await?;
        let utxos = without_custody_coins(&*backend, utxos);
        let mut taken = self.pledge_exclusion(ledger_id).taken;
        taken.extend(self.acquisition_coins(ledger_id));
        // `pledge_exclusion` counts this acquisition's own coin as taken too: a bump may use it.
        let own: Vec<OutPoint> = self
            .load_acquisition(ledger_id)
            .and_then(|p| p.transactions().ok())
            .unwrap_or_default()
            .iter()
            .flat_map(|t| t.input.iter().skip(1).map(|i| i.previous_output))
            .collect();
        taken.retain(|o| !own.contains(o));
        taken.extend([plan.source, plan.claim].map(|t| OutPoint::new(t, 0)));
        let exclude = PledgeExclusion {
            taken,
            ..Default::default()
        };
        Ok(pick_pledge(&utxos, need, 1, &exclude).map(|u| (u.outpoint, u.value_sats)))
    }

    /// The vault of `plan` that confirmed: `(txid, sats, confirmations)`.
    fn plan_vault(&self, plan: &Plan) -> Result<Option<(Txid, u64, u32)>, Error> {
        let script = plan
            .vault
            .output(&self.node_id, self.wallet.network())
            .map_err(protocol)?
            .script_pubkey();
        for tx in plan.transactions()? {
            let id = tx.compute_txid();
            let found = self
                .wallet
                .unspent_output_paying(OutPoint::new(id, 0), &script)?;
            if let Some((sats, confs)) = found.filter(|(_, c)| *c > 0) {
                return Ok(Some((id, sats, confs)));
            }
        }
        Ok(None)
    }

    /// `plan`, or the plan it replaced (or that one's) when a spend of that one confirmed instead.
    fn settled_plan(&self, plan: Plan) -> Result<Plan, Error> {
        let mut at = Some(&plan);
        while let Some(p) = at {
            if self.plan_vault(p)?.is_some() {
                return Ok(p.clone());
            }
            at = p.replaces.as_deref();
        }
        Ok(plan)
    }

    /// `plan`'s newest transaction is broadcast again, replaced at a higher fee every
    /// [`BUMP_BLOCKS`] blocks it stays unconfirmed, while the fee is not past 2% of what is moved
    /// or four times the going rate.
    async fn bump_acquisition(
        &self,
        ledger_id: &str,
        mut plan: Plan,
        height: u32,
    ) -> Result<(), Error> {
        let rate = self.wallet.median_feerate(height).unwrap_or(2).max(2);
        if height >= plan.height.saturating_add(BUMP_BLOCKS)
            && plan.fee * 3 / 2 < fee_allowance(plan.sats).max(4 * rate * SPEND_VBYTES)
        {
            match self.acquisition_spend(ledger_id, &plan, height).await {
                Ok((tx, fee)) => {
                    plan.txs
                        .insert(0, bitcoin::consensus::encode::serialize_hex(&tx));
                    plan.fee = fee;
                    plan.height = height;
                    self.save_acquisition(ledger_id, &plan)?;
                }
                // What is broadcast stands: a fee it cannot raise is no reason to stop sending it.
                Err(e) => tracing::info!(
                    "acquisition of {}...: its spend waits at {} sats of fee: {}",
                    &ledger_id[..16],
                    plan.fee,
                    e
                ),
            }
        }
        let tx = plan
            .transactions()?
            .into_iter()
            .next()
            .ok_or_else(|| Error::Protocol("a plan with no transaction".into()))?;
        match self.wallet.broadcast(&tx) {
            Ok(_) => tracing::info!(
                "acquisition of {}...: {}:0 spent into its new vault {}:0 ({} sats, {} members)",
                &ledger_id[..16],
                plan.source,
                tx.compute_txid(),
                tx.output[0].value.to_sat(),
                plan.vault.members.len()
            ),
            Err(e) => tracing::debug!("acquisition of {}...: broadcast: {}", &ledger_id[..16], e),
        }
        Ok(())
    }

    /// Record the `QuorumBegin` over `plan`'s confirmed vault, seating exactly its members: whoever
    /// else was staged meanwhile is not in the vault, and one unstaged meanwhile is asked again.
    async fn record_acquisition(
        self: &Arc<Self>,
        ledger_id: &str,
        plan: &Plan,
        txid: Txid,
        sats: u64,
        former: &[(PublicKey, String)],
    ) -> Result<(), Error> {
        let members = plan.vault.keys().map_err(protocol)?;
        let height = self.wallet.get_block_height()?;
        self.unstage_except(ledger_id, &members).await?;
        let staged = || -> Result<Vec<PublicKey>, Error> {
            let s = self.ledger_state(ledger_id)?;
            Ok(s.next_quorum_members.iter().map(|m| m.pubkey).collect())
        };
        let have = staged()?;
        if have.len() < members.len() {
            let mut known = former.to_vec();
            known.extend(self.known_operators(ledger_id).await);
            let again: Vec<_> = members
                .iter()
                .filter(|m| !have.contains(m))
                .filter_map(|m| known.iter().find(|(p, _)| p == m).cloned())
                .collect();
            self.ask_consents(ledger_id, &again, height).await?;
        }
        let staged = staged()?;
        if staged.len() != members.len() {
            return Err(Error::Protocol(format!(
                "its vault is funded for {} members and only {} of them are staged",
                members.len(),
                staged.len()
            )));
        }
        // Checked before the QuorumBegin is drafted as it was before the claim was spent: the
        // members' floors and what is owed cannot have moved, but the vault is what confirmed.
        let state = self.ledger_state(ledger_id)?;
        let (owed, hold) = self.acquisition_owed(ledger_id).await?;
        size_vault(
            sats * 1000,
            state.reserves_amount,
            state.collateral_amount,
            owed,
            hold,
            collateral_floor_bps(&state.next_quorum_members),
        )
        .ok_or_else(|| {
            Error::Protocol(format!(
                "a vault of {sats} sats cannot hold what the ledger owes and the collateral floor"
            ))
        })?;
        let output = plan
            .vault
            .output(&self.node_id, self.wallet.network())
            .map_err(protocol)?;
        self.ensure_ledger_wallet(ledger_id)?
            .commit_taproot_reserves(crate::wallet::TaprootReservesInfo {
                outpoint: OutPoint::new(txid, 0),
                amount: sats,
                operator: self.key_on(ledger_id),
                // The same script, its keys sorted, with the members in the order they are staged.
                quorum_members: staged,
                quorum_expiry: plan.vault.quorum_expiry,
                ledger_hash: plan.vault.hash().map_err(protocol)?,
                taproot_output: output,
                ruleset_name: plan.vault.protocol_version.clone(),
                confirmed: true,
            })?;
        self.rotate_reserves_to_quorum(
            ledger_id,
            None,
            None,
            Some(&plan.vault.protocol_version),
            None,
        )
        .await?;
        let _ = std::fs::remove_file(self.acquisition_path(ledger_id));
        self.acquisition_asked.lock().unwrap().remove(ledger_id);
        tracing::info!(
            "acquisition of {}...: its quorum began over {}:0 ({} sats)",
            &ledger_id[..16],
            txid,
            sats
        );
        Ok(())
    }
}

/// The newest `QuorumBegin` in `updates` (signed by `by`, when given).
fn newest_quorum_begin(
    updates: &[SignedLedgerUpdate],
    by: Option<&PublicKey>,
) -> Option<LedgerOperation> {
    updates
        .iter()
        // by x: a window of a ledger we do not hold names no forms, so its header keys came restored
        // to the even one, and an odd-keyed operator's own QuorumBegin was not its (no collateral
        // read, no stranger of an odd key ever seated; acquisition_tests, on this branch since the
        // windowed restore)
        .filter(|u| {
            by.is_none_or(|k| {
                deposits_core::acceptance::same_party(&u.operator_id, k)
                    && u.verify_operator_signature().is_ok()
            })
        })
        .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(op @ LedgerOperation::QuorumBegin { .. }) => Some((u.sequence_number, op)),
            _ => None,
        })
        .max_by_key(|(seq, _)| *seq)
        .map(|(_, op)| op)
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
            role: None,
            succession_max_msats: None,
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
            collateral_return: None,
            quorum_standbys: Vec::new(),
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
                    operator: None,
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
            assert_eq!(
                !s.awaits_custodian_begin(),
                c["expiry_ground"].as_bool().unwrap(),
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
            assert_eq!(
                !s.awaits_custodian_begin(),
                c["after"]["expiry_ground"].as_bool().unwrap(),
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
        let (former, others) = candidates(
            &[p("m0"), p("w"), (key("m2"), String::new())],
            &[p("m2"), p("op"), p("m0"), p("z0")],
            &key("w"),
            &[key("op")],
        );
        let names = |v: Vec<(PublicKey, String)>| v.into_iter().map(|(k, _)| k).collect::<Vec<_>>();
        assert_eq!(names(former), vec![key("m0")]);
        assert_eq!(names(others), vec![key("m2"), key("z0")]);
    }

    /// The operator's queue as it stands, then ledgers we hold, then advertisements: each of the
    /// last two in no order its members could choose, and none ahead of its group.
    #[test]
    fn our_queue_then_ledgers_we_hold_then_advertisements() {
        let l = "ab".repeat(32);
        let p = |n: String| (key(&n), l.clone());
        let group = |c: char| (0..30).map(|i| p(format!("{c}{i}"))).collect::<Vec<_>>();
        let (q, h, a) = (vec![p("q1".into()), p("q0".into())], group('h'), group('a'));
        let got = leads_in_order(q.clone(), h.clone(), a.clone());
        assert_eq!(got[..2], q[..]);
        let sorted = |v: &[(PublicKey, String)]| v.iter().cloned().collect::<BTreeSet<_>>();
        assert_eq!(sorted(&got[2..32]), sorted(&h));
        assert_eq!(sorted(&got[32..]), sorted(&a));
        assert_ne!(got[2..32], h[..]);
        assert_ne!(got[32..], a[..]);
    }

    #[test]
    fn strangers_come_in_no_order_they_could_choose() {
        let l: Vec<u32> = (0..40).collect();
        assert_ne!(shuffled(l.clone()), shuffled(l.clone()));
        let mut s = shuffled(l.clone());
        s.sort_unstable();
        assert_eq!(s, l);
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
        assert!(
            !inherited_exits_due(&s, 1000),
            "asked of us: the next refresh"
        );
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
    fn a_replacement_pays_more_and_never_out_of_what_is_owed() {
        let (first, coin) = spend_fee(50_000_000, 40_000_000, 2, SPEND_VBYTES, 0);
        assert_eq!((first, coin), (250, None));
        let mut fee = first;
        while let (next, None) = spend_fee(50_000_000, 40_000_000, 2, SPEND_VBYTES, fee) {
            assert!(next > fee && next <= 1_000_000);
            fee = next;
        }
        // At the least the vault may hold, nothing comes out of it: a coin of ours pays the fee,
        // its own input's included, and whatever the source is short.
        assert_eq!(
            spend_fee(40_000_100, 40_000_000, 2, SPEND_VBYTES, 0),
            (452, Some(452))
        );
        assert_eq!(
            spend_fee(39_999_000, 40_000_000, 2, SPEND_VBYTES, 0),
            (452, Some(1452))
        );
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
