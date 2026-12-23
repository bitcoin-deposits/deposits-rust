//! DEP-06 Phase 4 re-arm rounds (strict-lottery-v8): a recovery voter's side.
//!
//! An unclaimed lottery output is spent by the recovery quorum, through the first recovery
//! tier its signers reach, into the next round's lottery output. The next round's
//! participants are the arms for that round (`rearm_round`, TLV 366) signed inside the
//! round's window, through the same grounds, accused exclusion and eligibility cut as
//! round 1. The first window that closed with a non-empty cut counts: the scheduled one,
//! its one reopening, then windows recurring every `k` blocks while the output is unspent.
//!
//! A voter signs a re-arm spend (`lottery_rearm_sign`) only if it is, byte for byte, the
//! spend it rebuilds from public state, through a tier whose CSV has passed. This mirrors
//! cl-deposits' `handle-lottery-rearm-sign`; the spend is the shared `rearm_spend.txt`
//! construction and the windows are `rearm_windows.json`.

use super::*;
use super::arms_exchange::Refusal;

use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::OutPoint;
use deposits_core::tapscript_reserves::{
    rearm_next_window, rearm_round_opens, rearm_round_window, LotteryOutput, LotteryParticipant,
    LotteryScriptBuilder,
};
use std::collections::HashMap;

/// The arm window, in blocks, when no quorum member names one (cl's
/// `*default-dispute-arm-blocks*`).
pub(crate) const DEFAULT_DISPUTE_ARM_BLOCKS: u32 = 6;

/// sat/vB a confiscation and a re-arm spend pay while the QuorumBegin records no
/// `reference_feerate_sat_vb` (cl's `+confiscation-default-feerate+`).
pub(crate) const DEFAULT_REARM_FEERATE: u64 = 2;

/// Most re-arm rounds followed: an armer's arms over every round are bounded by
/// `MAX_ARMS`, so a dispute has at most that many rounds with a participant.
const MAX_ROUNDS: u32 = 8;

/// One round's lottery output on chain.
pub(crate) struct RoundLottery {
    pub round: u32,
    pub lottery: LotteryOutput,
    pub outpoint: OutPoint,
    pub value: u64,
    /// The block the output confirmed in.
    pub height: u32,
    /// Whether any of the round's participants has revealed.
    pub revealed: bool,
    /// Round 1's confiscation: a later round's DisputeAcquire names it, as cl's does.
    pub confiscation_txid: bitcoin::Txid,
}

/// The public state a re-arm decision is made from.
pub(crate) struct RearmView {
    /// Every signer's updates: what a published manifest's arms are looked for in.
    pub every_fork: Vec<deposits_core::SignedLedgerUpdate>,
    pub updates: Vec<deposits_core::SignedLedgerUpdate>,
    pub grounds: super::armers::GroundsVerdicts,
    pub voters: Vec<XOnlyPublicKey>,
    pub threshold: usize,
    pub revealed: Vec<Vec<u8>>,
    pub arm_window: u32,
    pub feerate: u64,
}

/// The chain's newest `QuorumBegin`'s `reference_feerate_sat_vb`, else the default.
pub(crate) fn rearm_feerate(updates: &[deposits_core::SignedLedgerUpdate]) -> u64 {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::tlv::TlvDecode;
    // Of the ledger's own chain only: anyone's QuorumBegin in a relay set named the feerate
    // of every re-arm transaction built and checked.
    let custody = deposits_core::custody::Custody::of(updates);
    let mut by_seq: Vec<&deposits_core::SignedLedgerUpdate> = updates
        .iter()
        .filter(|u| custody.as_ref().is_none_or(|c| c.on_chain(u)))
        .collect();
    by_seq.sort_by_key(|u| u.sequence_number);
    by_seq
        .iter()
        .rev()
        .find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::QuorumBegin {
                reference_feerate, ..
            }) => Some(reference_feerate),
            _ => None,
        })
        .flatten()
        .filter(|f| *f > 0)
        .map(u64::from)
        .unwrap_or(DEFAULT_REARM_FEERATE)
}

/// The dispute's arm window: the largest `dispute_arm_blocks` a quorum member names, else
/// [`DEFAULT_DISPUTE_ARM_BLOCKS`] (cl's `rearm-window`).
pub(crate) fn arm_window_of(named: impl IntoIterator<Item = Option<u32>>) -> u32 {
    named
        .into_iter()
        .flatten()
        .filter(|b| *b > 0)
        .max()
        .unwrap_or(DEFAULT_DISPUTE_ARM_BLOCKS)
}

/// A lottery over `participants` (any order: sorted by x-only key here).
fn lottery_over(
    mut participants: Vec<LotteryParticipant>,
    voters: &[XOnlyPublicKey],
    threshold: usize,
    network: bitcoin::Network,
) -> Result<LotteryOutput, String> {
    participants.sort_by_key(|p| p.pubkey.serialize());
    LotteryScriptBuilder::new(participants, voters.to_vec(), threshold, network)
        .build()
        .map_err(|e| format!("build lottery: {:?}", e))
}

/// Outputs whose spend lies past the chain backend's scan window from where we can start
/// looking (bitcoind walks at most 4320 blocks): unknown to this node, and asked once.
///
/// Kept on disk ([`SPEND_UNKNOWN_FILE`] in the data dir) once [`load_spend_unknown`] has named
/// it. In memory only, every restart re-walked 4320 blocks for each old dispute: 20 of them took
/// about an hour after a restart (regtest, 2026-12-11). cl keeps its equivalent rebuild misses in
/// `rebuild-misses.sexp` (d390361).
///
/// An entry is keyed by everything the answer depends on: the backend (`CHAIN_BACKEND`; only
/// bitcoind has the window, so an entry is not reused if the node moves to an indexed backend),
/// the outpoint, and the height the scan started from (a different start scans a different
/// window). The window is fixed once the tip is past it, and a reorg 4320 blocks deep is not a
/// case. At most [`SPEND_UNKNOWN_MAX`] entries, oldest dropped first.
struct SpendUnknown {
    keys: std::collections::VecDeque<SpendUnknownKey>,
    set: std::collections::HashSet<SpendUnknownKey>,
    path: Option<std::path::PathBuf>,
}

#[derive(Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
struct SpendUnknownKey {
    backend: String,
    outpoint: String,
    from: u32,
}

/// The scan-miss file, in the node's data dir.
pub(crate) const SPEND_UNKNOWN_FILE: &str = "rearm-spend-unknown.json";

/// Most scan misses kept: each is one dispute's vault or lottery output, so this is far more
/// than a node holds, and the file stays a few hundred KB at most.
const SPEND_UNKNOWN_MAX: usize = 4096;

impl SpendUnknown {
    fn contains(&self, k: &SpendUnknownKey) -> bool {
        self.set.contains(k)
    }

    /// Record `k`; true when it is new (and so worth writing out).
    fn insert(&mut self, k: SpendUnknownKey) -> bool {
        if !self.set.insert(k.clone()) {
            return false;
        }
        self.keys.push_back(k);
        while self.keys.len() > SPEND_UNKNOWN_MAX {
            if let Some(old) = self.keys.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }

    fn save(&self) {
        let Some(path) = &self.path else { return };
        let body = serde_json::json!({ "version": 1, "entries": self.keys });
        let tmp = path.with_extension("json.tmp");
        let res = std::fs::write(&tmp, body.to_string()).and_then(|_| std::fs::rename(&tmp, path));
        if let Err(e) = res {
            tracing::warn!("rearm: could not write {}: {}", path.display(), e);
        }
    }
}

fn spend_unknown() -> &'static std::sync::Mutex<SpendUnknown> {
    static SET: std::sync::OnceLock<std::sync::Mutex<SpendUnknown>> = std::sync::OnceLock::new();
    SET.get_or_init(|| {
        std::sync::Mutex::new(SpendUnknown {
            keys: Default::default(),
            set: Default::default(),
            path: None,
        })
    })
}

fn spend_unknown_key(outpoint: &OutPoint, from: u32) -> SpendUnknownKey {
    SpendUnknownKey {
        backend: std::env::var("CHAIN_BACKEND").unwrap_or_else(|_| "esplora".to_string()),
        outpoint: outpoint.to_string(),
        from,
    }
}

/// Load the scan misses kept in `data_dir` and keep later ones there. Called once at startup; a
/// missing or unreadable file is an empty cache.
pub(crate) fn load_spend_unknown(data_dir: &std::path::Path) {
    let path = data_dir.join(SPEND_UNKNOWN_FILE);
    let loaded: Vec<SpendUnknownKey> = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .filter(|v| v.get("version").and_then(|v| v.as_u64()) == Some(1))
        .and_then(|v| v.get("entries").cloned())
        .and_then(|e| serde_json::from_value(e).ok())
        .unwrap_or_default();
    let mut su = spend_unknown().lock().unwrap();
    su.path = Some(path);
    let n = loaded.len();
    for k in loaded {
        su.insert(k);
    }
    if n > 0 {
        tracing::info!("rearm: {} scan miss(es) kept from a previous run", n);
    }
}

/// Whether a `find_spending_tx` error says the spend is beyond the backend's scan window.
pub(crate) fn is_beyond_scan_window(e: &str) -> bool {
    e.contains("scans stop after")
}

/// `find_spending_tx`, except that a spend beyond the backend's scan window is recorded as
/// unknown with ONE warning and is not looked for again: an old re-arm's every pass re-walked
/// 4320 blocks and logged the same error (ref7 on regtest, 2026-11-19).
fn find_spend_or_unknown(
    chain: &dyn crate::chain_backend::ChainBackend,
    ledger_id: &str,
    outpoint: &OutPoint,
    spk: &bitcoin::Script,
    from: u32,
) -> Result<Option<bitcoin::Transaction>, String> {
    let key = spend_unknown_key(outpoint, from);
    if spend_unknown().lock().unwrap().contains(&key) {
        return Ok(None);
    }
    match chain.find_spending_tx(outpoint, spk, from) {
        Ok(t) => Ok(t),
        Err(e) if is_beyond_scan_window(&e.to_string()) => {
            {
                let mut su = spend_unknown().lock().unwrap();
                if su.insert(key) {
                    su.save();
                }
            }
            tracing::warn!(
                "re-arm {}: the spend of {} is beyond this backend's scan window from {}; \
                 treated as unknown and not looked for again ({})",
                &ledger_id[..16.min(ledger_id.len())],
                outpoint,
                from,
                e
            );
            Ok(None)
        }
        Err(e) => Err(e.to_string()),
    }
}

impl Node {
    /// The public state for re-arm decisions on `ledger_id`.
    pub(crate) async fn rearm_view(&self, ledger_id: &str) -> Result<RearmView, String> {
        // The whole chain, as round 1's cut (`lottery_armer_set`): a later round's cut splits
        // the armers' collateral at its window's close by replaying the ledger, which a
        // `t`-filtered fetch cannot ("replay failed at seq 8: DepositNotFound", rearm-mixed).
        // A sign request is rare; the claim task's periodic keeps the filtered fetch.
        let updates = self.fetch_dispute_whole(ledger_id).await?;
        if updates.is_empty() {
            return Err("no ledger updates on the relay".into());
        }
        // DEP-03 §"The dispute", as cl's `%all-arms` reads it through `dispute-forks`: a round's
        // arms, the four-arm bound, the manifests and the voters are the current dispute's. A
        // stale fork's round-2 arms (cld364 on 8082521c, regtest 2026-11-20) are no arms.
        // DEP-03 §When the set is final: a DisputeEnter signed above the confiscation's block
        // takes no part (its grounds convict no later round's armer: regtest 12bc96d2).
        let confiscated_at = super::lottery_recovery::confiscation_height(
            &*self.wallet.chain_backend(),
            &updates,
            self.acquisition_confs().max(1),
        );
        let every_fork = updates;
        let updates =
            deposits_core::rotation_order::dispute_scope_final(&every_fork, confiscated_at);
        let grounds = Box::pin(self.grounds_verdicts(&updates)).await;
        let (voters, threshold) = super::armers::lottery_voters_with(&updates, &grounds)
            .ok_or("no QuorumBegin to derive the recovery voters from")?;
        let revealed = self
            .revealed_lottery_preimages(ledger_id, &updates)
            .await
            .ok_or("the lottery reveals were not all read: no answer yet")?;
        let members = self
            .get_ledger(ledger_id)
            .map(|l| {
                if l.state.quorum_members.is_empty() {
                    l.state.quorum_at_fork.clone()
                } else {
                    l.state.quorum_members.clone()
                }
            })
            .unwrap_or_default();
        let feerate = rearm_feerate(&updates);
        Ok(RearmView {
            every_fork,
            updates,
            grounds,
            voters,
            threshold,
            revealed,
            arm_window: arm_window_of(members.iter().map(|m| m.dispute_arm_blocks)),
            feerate,
        })
    }

    /// Round `round`'s lottery for an output of the previous round confirmed at `prev_height`
    /// (`prev_revealed`: whether any of its participants revealed), as of `tip`: built over
    /// the cut of the first window that closed with a non-empty cut, or `None` while none has.
    /// cl's `rearm-lottery`.
    pub(crate) fn rearm_round_lottery(
        &self,
        view: &RearmView,
        round: u32,
        prev_height: u32,
        prev_revealed: bool,
        tip: u32,
    ) -> Result<Option<(LotteryOutput, Vec<LotteryParticipant>)>, String> {
        let chain = self.wallet.chain_backend();
        let o = rearm_round_opens(prev_height, prev_revealed);
        let rows = super::armers::arm_rows(&view.updates);
        let cut_err: std::cell::RefCell<Option<String>> = std::cell::RefCell::new(None);
        let cut = |opens: u32, closes: u32| -> Option<Vec<LotteryParticipant>> {
            if super::armers::pick_round_arms(&rows, round, opens, closes).is_empty() {
                return None;
            }
            match super::armers::eligible_armers_round(
                &*chain,
                &view.updates,
                round,
                opens,
                closes,
                &view.grounds,
            ) {
                Ok(set) if !set.participants.is_empty() => Some(set.lottery_participants()),
                Ok(_) => None,
                Err(e) => {
                    *cut_err.borrow_mut() = Some(e);
                    None
                }
            }
        };
        let window = rearm_round_window(o, view.arm_window, tip, |a, b| cut(a, b).is_some());
        if let Some(e) = cut_err.borrow_mut().take() {
            return Err(format!("round {} cut: {}", round, e));
        }
        let Some((_, opens, closes)) = window else {
            return Ok(None);
        };
        let participants = cut(opens, closes).ok_or("the window's cut changed")?;
        let lottery = lottery_over(
            participants.clone(),
            &view.voters,
            view.threshold,
            self.wallet.network(),
        )?;
        Ok(Some((lottery, participants)))
    }

    /// Round `round`'s lottery over the arms `named`, as [`Self::rearm_round_lottery`] builds it
    /// over our own cut, or a refusal ([`Self::weigh_proposed_arms`]): each is of the round and of
    /// the window we take, our cut takes it, and no armer is left out whose arm stands.
    fn rearm_named_lottery(
        &self,
        view: &RearmView,
        round: u32,
        prev_height: u32,
        prev_revealed: bool,
        tip: u32,
        named: &[super::armers::NamedArm],
    ) -> Result<LotteryOutput, Refusal> {
        let chain = self.wallet.chain_backend();
        self.weigh_proposed_arms(&view.every_fork, named, None, None)?;
        let o = rearm_round_opens(prev_height, prev_revealed);
        let cut = |a: u32, b: u32| {
            super::armers::eligible_armers_round(&*chain, &view.updates, round, a, b, &view.grounds)
        };
        let window = rearm_round_window(o, view.arm_window, tip, |a, b| {
            cut(a, b).is_ok_and(|s| !s.participants.is_empty())
        });
        let (_, opens, closes) =
            window.ok_or("no re-arm spend is due (no window has closed with a cut)")?;
        let arms = super::armers::collect_manifest_armers(
            &view.every_fork,
            named,
            round,
            opens.into(),
            closes,
        )?;
        let grounds = &view.grounds;
        let taken =
            super::armers::eligible_armers_named(&*chain, &view.updates, arms, closes, grounds)?;
        let ours = cut(opens, closes)?;
        let cuts = (&taken.participants[..], &ours.participants[..]);
        self.weigh_proposed_arms(&view.every_fork, named, Some(cuts), None)?;
        let network = self.wallet.network();
        let over = taken.lottery_participants();
        Ok(lottery_over(over, &view.voters, view.threshold, network)?)
    }

    /// The arm set (key, arm sequence per participant) of round `round`'s cut, as
    /// [`Self::rearm_round_lottery`] picks it: the manifest its spend's signers publish.
    pub(crate) fn rearm_round_arm_set(
        &self,
        view: &RearmView,
        round: u32,
        prev_height: u32,
        prev_revealed: bool,
        tip: u32,
    ) -> Option<Vec<super::armers::NamedArm>> {
        let chain = self.wallet.chain_backend();
        let o = rearm_round_opens(prev_height, prev_revealed);
        let rows = super::armers::arm_rows(&view.updates);
        let set_at = |opens: u32, closes: u32| {
            if super::armers::pick_round_arms(&rows, round, opens, closes).is_empty() {
                return None;
            }
            super::armers::eligible_armers_round(
                &*chain,
                &view.updates,
                round,
                opens,
                closes,
                &view.grounds,
            )
            .ok()
            .filter(|s| !s.participants.is_empty())
        };
        let (_, opens, closes) =
            rearm_round_window(o, view.arm_window, tip, |a, b| set_at(a, b).is_some())?;
        Some(
            set_at(opens, closes)?
                .participants
                .iter()
                .map(|a| (a.key, a.arm_seq, Some(a.digest)))
                .collect(),
        )
    }

    /// Round `round`'s lottery from a published arm manifest: one valid in a window of the round
    /// (opening at `o`) that closed at or before `spend_height`, whose lottery pays `spk`: the
    /// output of `spend`.
    pub(crate) async fn manifest_round_lottery(
        &self,
        ledger_id: &str,
        view: &RearmView,
        round: u32,
        o: u32,
        spend: bitcoin::Txid,
        spend_height: u32,
        spk: &bitcoin::ScriptBuf,
    ) -> Option<(LotteryOutput, Vec<LotteryParticipant>)> {
        let manifests = self.arm_manifests(ledger_id, round, &view.every_fork, Some(spend)).await.unwrap_or_default();
        for m in &manifests {
            for j in 0.. {
                let (opens, closes) =
                    deposits_core::tapscript_reserves::rearm_window_nth(o, view.arm_window, j);
                if closes > spend_height {
                    break;
                }
                let Ok(named) = super::armers::collect_manifest_armers(
                    &view.every_fork,
                    m,
                    round,
                    opens as i64,
                    closes,
                ) else {
                    continue;
                };
                let participants: Vec<LotteryParticipant> =
                    named.into_iter().map(|a| a.participant).collect();
                if let Ok(l) = lottery_over(
                    participants.clone(),
                    &view.voters,
                    view.threshold,
                    self.wallet.network(),
                ) {
                    if &l.script_pubkey() == spk {
                        return Some((l, participants));
                    }
                }
            }
        }
        None
    }

    /// The dispute's newest unspent lottery output: round 1's (the confiscation's first
    /// output), or a later round's, followed through each re-arm spend. `None` once a claim
    /// spent it, or while there is none.
    pub(crate) async fn current_round_lottery(
        &self,
        ledger_id: &str,
        view: &RearmView,
    ) -> Result<Option<RoundLottery>, String> {
        Ok(match self.round_lottery_state(ledger_id, view).await? {
            RoundState::Current(cur) => Some(cur),
            RoundState::Unconfiscated(_) | RoundState::NotYet(_) | RoundState::Ended(_) => None,
        })
    }

    /// `current_round_lottery`, saying why there is none: NOT YET (the vault is unspent, the
    /// confiscation or a re-arm spend is not found or not confirmed: look again soon) or ENDED
    /// (a claim spent it, or no further round can be derived).
    pub(crate) async fn round_lottery_state(
        &self,
        ledger_id: &str,
        view: &RearmView,
    ) -> Result<RoundState, String> {
        let chain = self.wallet.chain_backend();
        let tip = chain.get_tip_height().map_err(|e| e.to_string())?;
        let ctx = self
            .lottery_context(ledger_id)
            .await
            .map_err(|e| e.to_string())?;
        let mut lottery = ctx
            .build_lottery(self.wallet.network())
            .map_err(|e| e.to_string())?;
        let mut revealed = ctx.preimages.iter().any(|p| p.is_some());
        // Round 1's output is the confiscation's output 0.
        let Some((vault, _)) = super::vault_watch::current_vault(&view.updates) else {
            return Ok(RoundState::Unconfiscated("no vault in the ledger yet"));
        };
        // Scan from the block the confiscation landed in when the chunked landed-spender search
        // knows it, else from the dispute's first arm (a confiscation cannot precede the arms
        // it pays). A bitcoind scan walks at most 4320 blocks from there; it used to refuse any
        // range to the tip longer than that, so a dispute armed at 582 failed every pass and
        // every lottery_rearm_sign at tip 19166 (regtest rearm-rust 1119-013201).
        let settled = self.acquisition_confs().max(1);
        // Nor can it precede the vault it spends: an arm's height is its signer's word, and anybody's
        // arm at 0 kept a bitcoind scan short of the confiscation until the chunked search found it.
        let landed = super::lottery_recovery::confiscation_height(&*chain, &view.updates, settled)
            .unwrap_or_else(|| {
                let arm = super::armers::first_arm_height(&view.updates).unwrap_or(0);
                let made = chain.get_tx_block_height(&vault.txid).ok().flatten();
                arm.max(made.unwrap_or(0))
            });
        let confiscation = match round1_confiscation(&*chain, ledger_id, &vault, landed)? {
            Round1::NotYet(why) => return Ok(RoundState::Unconfiscated(why)),
            Round1::Found(tx) => tx,
        };
        let mut outpoint = OutPoint {
            txid: confiscation.compute_txid(),
            vout: 0,
        };
        let mut value = confiscation
            .output
            .first()
            .map(|o| o.value.to_sat())
            .unwrap_or(0);
        if confiscation.output.first().map(|o| &o.script_pubkey) != Some(&lottery.script_pubkey()) {
            let keys: Vec<String> = ctx
                .participants
                .iter()
                .map(|(k, _)| hex::encode(&k.serialize()[..4]))
                .collect();
            let voters: Vec<String> = ctx
                .recovery_voters
                .iter()
                .map(|k| hex::encode(&k.serialize()[..4]))
                .collect();
            tracing::info!(
                "re-arm {}: our round-1 lottery: participants [{}], voters [{}] of {}, ruleset {:?}",
                &ledger_id[..16.min(ledger_id.len())],
                keys.join(" "),
                voters.join(" "),
                ctx.recovery_threshold,
                view.grounds.ruleset
            );
            let verdicts: Vec<String> = view
                .grounds
                .by_key
                .iter()
                .map(|(k, (v, w))| format!("{}={:?}({})", hex::encode(&k.serialize()[..4]), v, w))
                .collect();
            let accused: Vec<String> =
                super::armers::dispute_accused_keys(&view.updates, &view.grounds)
                    .iter()
                    .map(|k| hex::encode(&k.serialize()[..4]))
                    .collect();
            tracing::info!(
                "re-arm {}: grounds {}; accused [{}]; view voters {} of {}",
                &ledger_id[..16.min(ledger_id.len())],
                verdicts.join(", "),
                accused.join(" "),
                view.voters.len(),
                view.threshold
            );
            return Err("the confiscation does not pay the lottery we derive".into());
        }
        let Some(mut height) = chain
            .get_tx_block_height(&outpoint.txid)
            .map_err(|e| e.to_string())?
        else {
            return Ok(RoundState::Unconfiscated(
                "the confiscation is not confirmed",
            ));
        };
        let mut round = 1;
        loop {
            if chain
                .is_output_unspent(&outpoint.txid, outpoint.vout)
                .map_err(|e| e.to_string())?
                == Some(true)
            {
                return Ok(RoundState::Current(RoundLottery {
                    round,
                    lottery,
                    outpoint,
                    value,
                    height,
                    revealed,
                    confiscation_txid: confiscation.compute_txid(),
                }));
            }
            if round >= MAX_ROUNDS {
                return Ok(RoundState::Ended("the last round's output is spent"));
            }
            let Some(spend) = find_spend_or_unknown(
                &*chain,
                ledger_id,
                &outpoint,
                &lottery.script_pubkey(),
                height,
            )?
            else {
                return Ok(RoundState::Ended(
                    "the round's output is spent by an unknown spend",
                ));
            };
            let Some(spend_height) = chain
                .get_tx_block_height(&spend.compute_txid())
                .map_err(|e| e.to_string())?
            else {
                // In the mempool: judged only once it confirms.
                return Ok(RoundState::NotYet("the round's spend is not confirmed"));
            };
            // A re-arm spend has one input and one output paying the next round's lottery;
            // anything else (a claim) ended the dispute.
            if spend.input.len() != 1 || spend.output.len() != 1 {
                return Ok(RoundState::Ended("a claim spent the round's output"));
            }
            // DEP-03 §Arm manifests (DEP-06 Phase 4 step 5): the next round is the output the
            // confirmed spend pays, its set named by a valid published manifest for the round;
            // re-deriving the window's cut (each armer's latest in-window arm) is the fallback.
            let from_manifest = self
                .manifest_round_lottery(
                    ledger_id,
                    view,
                    round + 1,
                    rearm_round_opens(height, revealed),
                    spend.compute_txid(),
                    spend_height,
                    &spend.output[0].script_pubkey,
                )
                .await;
            let (next, participants) = match from_manifest {
                Some(x) => x,
                None => {
                    let Some((next, participants)) =
                        self.rearm_round_lottery(view, round + 1, height, revealed, spend_height)?
                    else {
                        return Ok(RoundState::Ended("no next round derives from the spend"));
                    };
                    if spend.output[0].script_pubkey != next.script_pubkey() {
                        return Ok(RoundState::Ended("the spend pays no round we derive"));
                    }
                    (next, participants)
                }
            };
            revealed = super::lottery_recovery::match_revealed_preimages(
                &participants
                    .iter()
                    .map(|p| {
                        (
                            bitcoin::secp256k1::PublicKey::from_x_only_public_key(
                                p.pubkey,
                                bitcoin::secp256k1::Parity::Even,
                            ),
                            p.clone(),
                        )
                    })
                    .collect::<Vec<_>>(),
                &view.revealed,
            )
            .iter()
            .any(|p| p.is_some());
            round += 1;
            lottery = next;
            outpoint = OutPoint {
                txid: spend.compute_txid(),
                vout: 0,
            };
            value = spend.output[0].value.to_sat();
            height = spend_height;
        }
    }

    /// `lottery_rearm_sign`: sign a re-arm recovery spend as a recovery voter.
    pub(crate) async fn process_lottery_rearm_sign_request(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> (bool, Option<String>, Option<String>) {
        let ledger_prefix = &request.ledger_id[..16.min(request.ledger_id.len())];
        match self.check_lottery_rearm_sign(request).await {
            Ok((sighash, round, tier, spend, arms)) => {
                use deposits_signer_api::{SigPurpose, SignContext};
                let signature = match self.handler.signer.bip340_sign(
                    &SignContext::no_ledger(SigPurpose::OnchainSighash),
                    &sighash,
                ) {
                    Ok(s) => s,
                    Err(e) => return (false, None, Some(format!("re-arm sign: {}", e))),
                };
                tracing::info!(
                    "Signed the re-arm spend of {}'s round-{} lottery (tier {})",
                    ledger_prefix,
                    round,
                    tier
                );
                let result = serde_json::json!({
                    "signer": self.node_id_hex.clone(),
                    "signature": hex::encode(signature),
                });
                // DEP-03 §Arm manifests: the arm set of the round the spend pays into.
                self.publish_arm_manifest(&request.ledger_id, &spend, round + 1, &arms)
                    .await;
                (true, Some(result.to_string()), None)
            }
            Err(reason) => {
                tracing::info!(
                    "Refused lottery_rearm_sign for {}: {}",
                    ledger_prefix,
                    reason
                );
                let says = reason.says.map(|v| v.to_string());
                (false, says, Some(reason.why))
            }
        }
    }

    async fn check_lottery_rearm_sign(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> Result<
        (
            [u8; 32],
            u32,
            usize,
            bitcoin::Transaction,
            Vec<super::armers::NamedArm>,
        ),
        Refusal,
    > {
        use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
        use bitcoin::taproot::{LeafVersion, TapLeafHash};
        let p = &request.params;
        let claimed: [u8; 32] = p
            .get("sighash")
            .and_then(|v| v.as_str())
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| b.try_into().ok())
            .ok_or("missing or invalid sighash")?;
        let tier = p
            .get("tier")
            .and_then(|v| v.as_u64())
            .ok_or("missing tier")? as usize;
        let asked = p
            .get("unsigned_tx")
            .and_then(|v| v.as_str())
            .and_then(|h| hex::decode(h).ok())
            .ok_or_else(|| "missing or invalid unsigned_tx".to_string())
            .and_then(|b| super::lottery_recovery::parse_unsigned_tx(&b))?;

        self.take_request_attachments(request);
        let view = self.rearm_view(&request.ledger_id).await?;
        if !deposits_core::types::ruleset_strict_lottery(&view.grounds.ruleset) {
            return Err(format!(
                "re-arm rounds run under strict-lottery-v8, not {}",
                view.grounds.ruleset
            ).into());
        }
        let cur = self
            .current_round_lottery(&request.ledger_id, &view)
            .await?
            .ok_or("no unclaimed lottery output on chain")?;
        let our_xonly = self.node_id.x_only_public_key().0;
        if !cur.lottery.recovery_voters.contains(&our_xonly) {
            return Err("not a recovery voter".into());
        }
        let leaves = cur.lottery.recovery_leaves();
        let (csv, _, leaf) = leaves
            .get(tier)
            .cloned()
            .ok_or_else(|| format!("no recovery tier {}", tier))?;
        let tip = self
            .wallet
            .chain_backend()
            .get_tip_height()
            .map_err(|e| e.to_string())?;
        // The spend's nSequence is the tier's CSV; it must have passed at the next block.
        if tip + 1 < cur.height + csv {
            return Err(format!("recovery tier {} is not open yet", tier).into());
        }
        let named = match request.params.get("arms") {
            Some(v) => Some(super::armers::parse_manifest(v).ok_or("malformed arms")?),
            None => None, // a build from before the exchange: our own cut
        };
        let next = match &named {
            Some(n) => {
                self.rearm_named_lottery(&view, cur.round + 1, cur.height, cur.revealed, tip, n)?
            }
            None => {
                self.rearm_round_lottery(&view, cur.round + 1, cur.height, cur.revealed, tip)?
                    .ok_or_else(|| {
                        format!(
                            "no re-arm spend is due for round {} (no window has closed with a cut)",
                            cur.round
                        )
                    })?
                    .0
            }
        };
        let (ours, _, _) = cur
            .lottery
            .rearm_spend(
                cur.outpoint,
                cur.value,
                tier,
                next.script_pubkey(),
                view.feerate,
            )
            .map_err(|e| e.to_string())?;
        if bitcoin::consensus::serialize(&asked) != bitcoin::consensus::serialize(&ours) {
            return Err(format!(
                "the re-arm spend is not the one we rebuild (tier {})",
                tier
            ).into());
        }
        let prevouts = [bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(cur.value),
            script_pubkey: cur.lottery.script_pubkey(),
        }];
        let sighash = SighashCache::new(&ours)
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&prevouts),
                TapLeafHash::from_script(&leaf, LeafVersion::TapScript),
                TapSighashType::Default,
            )
            .map_err(|e| format!("sighash: {}", e))?;
        let sighash: [u8; 32] = *sighash.as_ref();
        if sighash != claimed {
            return Err("sighash mismatch".into());
        }
        let arms = named
            .or_else(|| {
                self.rearm_round_arm_set(&view, cur.round + 1, cur.height, cur.revealed, tip)
            })
            .unwrap_or_default();
        Ok((sighash, cur.round, tier, ours, arms))
    }
}

/// A re-arm spend this node proposed, collecting the other voters' signatures over later passes
/// (non-blocking, as `subset_attestations`).
struct PendingRearm {
    request_id: String,
    sighash: [u8; 32],
    tier: usize,
    signatures: HashMap<XOnlyPublicKey, [u8; 64]>,
    created_at: std::time::Instant,
    /// The arms it names, what we attached, and the voters whose refusal we have heeded.
    manifest: Vec<super::armers::NamedArm>,
    attached: Vec<super::armers::NamedArm>,
    heeded: std::collections::HashSet<XOnlyPublicKey>,
}

/// What a pass over one dispute found, for its back-off.
pub(crate) enum RearmPass {
    Progress,
    /// Nothing due yet (no lottery output yet, or no window open): retried in 60 s.
    Idle(&'static str),
    /// Nothing can be due before the tip is at the height named: retried then, or in an hour (an arm
    /// that reached us late may have a window that closed long ago).
    Quiet(&'static str, u32),
    /// The dispute has no unclaimed lottery output and will not get one (claimed, or no
    /// further round derives): retried in an hour.
    NoOutput(&'static str),
}

/// Seconds until the next pass over one dispute, by what this pass found.  "None yet" is
/// Idle, never NoOutput: a pass that runs before the confiscation confirms must not sleep
/// through the round (regtest rearm-rust 1120-160245: a 1 h back-off from a pass ~2 min
/// before the confiscation outlasted the whole round-2 window).
pub(crate) fn rearm_pass_wait(pass: &RearmPass) -> u64 {
    match pass {
        RearmPass::Progress => REARM_PASS_SECS,
        RearmPass::Idle(_) => 60,
        RearmPass::Quiet(..) | RearmPass::NoOutput(_) => 3600,
    }
}

/// Whether a dispute whose next pass was scheduled for `next` is due at `now`.
pub(crate) fn rearm_pass_due(next: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    next.is_none_or(|t| t <= now)
}

/// What the dispute's chain state says about round 1, before any round is walked.
pub(crate) enum Round1 {
    NotYet(&'static str),
    Found(bitcoin::Transaction),
}

/// Round 1's confiscation: NOT YET while the vault is unspent or its spend is not found.
pub(crate) fn round1_confiscation(
    chain: &dyn crate::chain_backend::ChainBackend,
    ledger_id: &str,
    vault: &OutPoint,
    landed: u32,
) -> Result<Round1, String> {
    if chain
        .is_output_unspent(&vault.txid, vault.vout)
        .map_err(|e| e.to_string())?
        == Some(true)
    {
        return Ok(Round1::NotYet("the vault is unspent (no confiscation yet)"));
    }
    Ok(
        match find_spend_or_unknown(chain, ledger_id, vault, bitcoin::Script::new(), landed)? {
            Some(tx) => Round1::Found(tx),
            None => Round1::NotYet("no confiscation found"),
        },
    )
}

/// What `drive_rearm` found about the dispute's current lottery output.
pub(crate) enum RoundState {
    Current(RoundLottery),
    /// No confiscation of the vault has confirmed: round 1 hasn't begun.
    Unconfiscated(&'static str),
    NotYet(&'static str),
    Ended(&'static str),
}

impl RoundState {
    /// The pass outcome when there is no current output.
    pub(crate) fn pass(&self) -> Option<RearmPass> {
        match self {
            RoundState::Current(_) => None,
            RoundState::NotYet(why) | RoundState::Unconfiscated(why) => Some(RearmPass::Idle(why)),
            RoundState::Ended(why) => Some(RearmPass::NoOutput(why)),
        }
    }
}

/// The round-2+ arm decision of `drive_rearm` once the current output is known and no next
/// round is due yet: arm while a window is open and we have not armed it.
pub(crate) fn rearm_arm_decision(
    window_open: bool,
    armed_here: bool,
    our_arms: usize,
) -> Option<RearmPass> {
    if !window_open {
        return Some(RearmPass::Idle("no arm window open"));
    }
    if armed_here || our_arms >= super::armers::MAX_ARMS {
        return Some(RearmPass::Progress);
    }
    None // arm
}

/// How long a `lottery_rearm_sign` request is waited on before the next open tier is tried.
const REARM_SIGN_WAIT_SECS: u64 = 90;
/// Seconds between two passes over one dispute (each fetches the ledger's chain).
const REARM_PASS_SECS: u64 = 30;

/// What the driver remembers of the disputes it drives.
#[derive(Default)]
pub(crate) struct RearmDriver {
    /// Our proposals waiting for signatures, by ledger.
    pending: std::sync::Mutex<HashMap<String, PendingRearm>>,
    /// When each ledger's next pass is due.
    next: std::sync::Mutex<HashMap<String, std::time::Instant>>,
    /// The ledgers whose last pass found nothing to do soon, and the height that changes it, if any.
    calm: std::sync::Mutex<HashMap<String, Option<u32>>>,
    /// Passes in a row that failed, by ledger.
    failed: std::sync::Mutex<HashMap<String, u8>>,
    /// When this process first saw each of our forks (the order in which never-passed disputes are
    /// taken: the newest first).
    first_seen: std::sync::Mutex<HashMap<String, std::time::Instant>>,
    /// (ledger, round, what): reveals published and yields made, once each.
    done: std::sync::Mutex<std::collections::HashSet<(String, u32, &'static str)>>,
}

#[cfg(test)]
impl RearmDriver {
    /// Forget which rounds this node has proposed, so that it proposes again (tests).
    pub(crate) fn forget_proposed(&self) {
        self.done.lock().unwrap().clear();
    }
}

/// Whether we drive later arm rounds at all: unless `DEPOSITS_REARM_DRIVE` is `0`. Until December 2026
/// only when it was `1`, and nobody set it: the lottery of a quorum of ours whose winner went away was
/// never armed again.
pub(crate) fn rearm_drive(setting: Option<&str>) -> bool {
    setting != Some("0")
}

/// The dispute a re-arm pass visits next, of `ids` (our forks now), or None once none is due,
/// which ends the pass (every visit schedules its next pass at least 30 s on).
///
/// Due disputes are taken in the order they became due: one already passed over at its scheduled
/// `next`, one that began after this process first saw its forks (a NEW dispute) at the moment it
/// was first seen.  Ties by id, so the choice is deterministic.  The restart's backlog (the forks
/// first seen together, at the earliest first-seen) comes after both: an old dispute can be a
/// 4320-block walk for a spend beyond the backend's scan window, and a live round must not queue
/// behind those.  Of the backlog, the most recently first seen goes first, then the fork whose
/// newest update names the greatest block height (`recency`), then by id.
///
/// The backlog is ordered by the chain and not by id because "first seen" is when this DRIVER
/// first looked, not when the fork began.  The driver's first pass runs on the main loop's
/// periodic tick, ~2-2.5 min after the node starts, so a dispute that began in between is first
/// seen together with every old fork, and was taken in id order behind them at ~13 s a visit
/// (regtest rearm-rust 1213-135619, 223349, 225028, 230739: forks db7cb970, 7a665e9c, cb2fc94d,
/// 7004d77b began 29-55 s after ref7 started, the driver first looked 2-2.5 min after it, and
/// 12.5 min later it had reached 2c72a4a2, 3f7395e6, 3f7395e6, 3a0a1fb2; n9g's two passes were
/// the two forks whose ids sorted below where that walk had got to).
///
/// A new dispute used to wait until no passed-over dispute was due at all.  A node with dozens of
/// old unclaimed lotteries has one due nearly always (each is re-checked every 60 s, a failing one
/// every 300 s, and a visit fetches the ledger's whole chain), so a dispute that began after a
/// restart was first visited 42-43 minutes later and missed its round-2 arm windows (regtest
/// rearm-rust 1213-081019 and 1213-085842: ref7 restarted 08:12:10 and 09:00:17, never armed W).
///
/// `calm`: those whose last pass found nothing to do before some height (or at all). They come after
/// the backlog, once an hour, until `tip` is there. Each was looked at again after a minute, and before
/// the ones not seen yet: at 13 s a visit the first handful took all the time, and a node with hundreds
/// of unclaimed lotteries never came to the rest after a restart (found 2026-12-17).
pub(crate) fn next_rearm_target(
    ids: &[String],
    calm: &HashMap<String, Option<u32>>,
    tip: u32,
    next: &HashMap<String, std::time::Instant>,
    first_seen: &HashMap<String, std::time::Instant>,
    recency: &HashMap<String, u32>,
    now: std::time::Instant,
) -> Option<String> {
    let startup = first_seen.values().min().copied();
    let woken = |id: &String| matches!(calm.get(id), Some(Some(h)) if *h <= tip);
    let due: Vec<&String> = ids
        .iter()
        .filter(|id| woken(id) || rearm_pass_due(next.get(*id).copied(), now))
        .collect();
    let (routine, due): (Vec<&String>, Vec<&String>) = due
        .into_iter()
        .partition(|id| calm.contains_key(*id) && !woken(id));
    // When each due dispute became due: its scheduled pass, or (a new dispute) when first seen.
    let became_due = |id: &String| -> Option<std::time::Instant> {
        next.get(id).copied().or_else(|| {
            let seen = first_seen.get(id).copied()?;
            (Some(seen) > startup).then_some(seen)
        })
    };
    let ready = due
        .iter()
        .filter_map(|id| became_due(id).map(|t| (t, *id)))
        .min_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    if let Some((_, id)) = ready {
        return Some(id.clone());
    }
    let backlog = due
        .into_iter()
        .filter(|id| !next.contains_key(*id))
        .max_by(|a, b| {
            let sa = first_seen.get(*a).copied().unwrap_or(now);
            let sb = first_seen.get(*b).copied().unwrap_or(now);
            let ra = recency.get(*a).copied().unwrap_or(0);
            let rb = recency.get(*b).copied().unwrap_or(0);
            sa.cmp(&sb).then(ra.cmp(&rb)).then_with(|| b.cmp(a))
        });
    backlog
        .or_else(|| routine.into_iter().min_by_key(|id| (next.get(*id), *id)))
        .cloned()
}

/// Our preimage for re-arm round `round` from round 1's seed: a fresh preimage per round (cl's
/// `lottery-seed` takes the round too); round 1's is unchanged. Implementation-private: only
/// its HASH160 is public, in the round's DisputeArmed.
pub(crate) fn round_seed(round1_seed: &[u8; 32], round: u32) -> [u8; 32] {
    use bitcoin::hashes::{sha256, Hash, HashEngine};
    if round <= 1 {
        return *round1_seed;
    }
    let mut e = sha256::Hash::engine();
    e.input(b"deposits/rust/lottery-seed/rearm-round/v1");
    e.input(round1_seed);
    e.input(&round.to_le_bytes());
    sha256::Hash::from_engine(e).to_byte_array()
}

/// The tier a proposer asks for and whether it starts a fresh request: the pending request's tier
/// while it is waited on and still open; once it timed out (or its tier closed), the next open
/// tier above it, else the lowest open one. `prior` is (tier, timed out).
pub(crate) fn rearm_tier_choice(open: &[usize], prior: Option<(usize, bool)>) -> (usize, bool) {
    match prior {
        Some((t, false)) if open.contains(&t) => (t, false),
        Some((t, _)) => (
            open.iter().copied().find(|x| *x > t).unwrap_or(open[0]),
            true,
        ),
        None => (open[0], true),
    }
}

/// The recovery witness's signatures, parallel to the sorted voters: a threshold-1 leaf names
/// only the lowest sorted voter; otherwise exactly `threshold` of the held signatures, the
/// lowest sorted voters' (the fee was sized for a `threshold`-signature witness).
pub(crate) fn witness_signatures(
    order: &[XOnlyPublicKey],
    held: &HashMap<XOnlyPublicKey, [u8; 64]>,
    threshold: usize,
) -> Vec<Option<[u8; 64]>> {
    if threshold == 1 {
        return order
            .iter()
            .enumerate()
            .map(|(i, v)| if i == 0 { held.get(v).copied() } else { None })
            .collect();
    }
    let mut n = 0;
    order
        .iter()
        .map(|v| match held.get(v) {
            Some(s) if n < threshold => {
                n += 1;
                Some(*s)
            }
            _ => None,
        })
        .collect()
}

/// Of ONE armer's arms, as `(sequence, round, arm)`, the arm that counts for `round`: the latest by
/// sequence among its first [`super::armers::MAX_ARMS`] (by sequence, every round counted against
/// the bound) that is of `round`; `None` if none. Its declaration is what a claim of `round`'s
/// lottery spends as input 1 (DEP-03 §Claim transaction), never an earlier round's: a yield freed
/// that pledge and another dispute may hold it (regtest 1209, cl-deposits cld364: b18ea614's
/// round-2 claim spent its round-1 pledge 5cdf9f09:0, which c9009227 had pledged since, and
/// c9009227's claim was refused bad-txns-inputs-missingorspent). cl's `round-arm-of`; vector
/// `claim_collateral.json`.
pub(crate) fn round_arm_of<T: Clone>(arms: &[(u64, u32, T)], round: u32) -> Option<T> {
    let mut sorted: Vec<&(u64, u32, T)> = arms.iter().collect();
    sorted.sort_by_key(|(seq, _, _)| *seq);
    sorted
        .into_iter()
        .take(super::armers::MAX_ARMS)
        .filter(|(_, r, _)| *r == round)
        .last()
        .map(|(_, _, a)| a.clone())
}

/// Our arm for `round` on our fork (`history`): [`round_arm_of`] over our `DisputeArmed`s after our
/// latest `DisputeEnter` (an earlier dispute's arms on the fork are no arms of this one).
pub(crate) fn our_round_arm(
    history: &[deposits_core::SignedLedgerUpdate],
    me: &bitcoin::secp256k1::PublicKey,
    round: u32,
) -> Option<deposits_core::SignedLedgerUpdate> {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::tlv::TlvDecode;
    let ours: Vec<(&deposits_core::SignedLedgerUpdate, LedgerOperation)> = history
        .iter()
        .filter(|u| u.operator_id == *me)
        .filter_map(|u| LedgerOperation::tlv_decode(&u.message).ok().map(|o| (u, o)))
        .collect();
    let enter = ours
        .iter()
        .filter(|(_, o)| matches!(o, LedgerOperation::DisputeEnter { .. }))
        .map(|(u, _)| u.sequence_number)
        .max();
    let arms: Vec<(u64, u32, deposits_core::SignedLedgerUpdate)> = ours
        .iter()
        .filter(|(u, _)| enter.map_or(true, |e| u.sequence_number > e))
        .filter_map(|(u, o)| match o {
            LedgerOperation::DisputeArmed { rearm_round, .. } => {
                Some((u.sequence_number, rearm_round.unwrap_or(1), (*u).clone()))
            }
            _ => None,
        })
        .collect();
    round_arm_of(&arms, round)
}

/// Whether `key` is a dispute fork of ours: one we armed (arming sets its `parent_pubkey`)
/// or one we entered without arming, whose tracking key names us
/// (`DepositsHandler::fork_tracking_key`). A member that sat out round 1's arms is still a
/// recovery voter and may arm a later round, and the driver passed over its fork because only
/// arming sets `parent_pubkey` (regtest rearm-rust 1119-013201: ref7 never drove 4061136e).
pub(crate) fn is_our_fork(
    key: &str,
    parent_pubkey: &bitcoin::secp256k1::PublicKey,
    me: &bitcoin::secp256k1::PublicKey,
) -> bool {
    key.len() > 64
        && (parent_pubkey == me
            || key.ends_with(&format!("_{}", &hex::encode(me.serialize())[..16])))
}

impl Node {
    /// Our lottery preimage for `ledger_id`'s re-arm round `round`.
    pub(crate) fn round_preimage(&self, ledger_id: &str, round: u32) -> Option<Vec<u8>> {
        if round <= 1 {
            return self.own_lottery_preimage(ledger_id);
        }
        let fork_key = self.handler.find_our_fork(ledger_id)?;
        let lvs = super::fork_publish::fork_key_last_valid_seq(&fork_key)?;
        let seed = self
            .handler
            .signer
            .derive_dispute_lottery_preimage(ledger_id, lvs)
            .ok()?;
        Some(LotteryOutput::derive_lottery_preimage(&round_seed(
            &seed, round,
        )))
    }

    /// DEP-06 Phase 4 for every dispute we hold a fork in (a yielded one included: a yield ends
    /// a round, not the dispute). cl's `drive-rearms`.
    pub(crate) async fn drive_rearms(&self) {
        self.publish_queued_manifests().await;
        if !rearm_drive(std::env::var("DEPOSITS_REARM_DRIVE").ok().as_deref()) {
            return;
        }
        // One dispute at a time, re-chosen after each: the forks are re-read before every choice
        // (a dispute that starts during a pass is seen at once, not at the next pass) and the
        // choice is NEXT-REARM-TARGET's.  A pass used to walk a list snapshotted at its start, in
        // ledger order, and a pass over a restarted node's old disputes walks up to 4320 blocks
        // for each spend it cannot find: regtest rearm-rust 1211-093634, ref7's first pass after
        // its restart ran 09:45 -> past 10:43, the dispute it was there to drive (268aacd8) began
        // at 09:55, and its round-2 arm window (10:00 -> 10:12) closed before any pass saw it.
        loop {
            // Only our forks under strict-lottery-v8 (read locally: the pass itself fetches the
            // ledger's whole chain from the relay).
            // With each, the block height its fork's newest update names (0: none; the last in
            // the history, O(1) under the ledgers lock): the order of the restart's backlog
            // (NEXT-REARM-TARGET).
            let mut recency: HashMap<String, u32> = HashMap::new();
            let ids: Vec<String> = {
                let ledgers = self.handler.ledgers.lock().unwrap();
                ledgers
                    .iter()
                    .filter_map(|(k, arc)| {
                        let l = arc.read().unwrap();
                        if !(is_our_fork(k, &l.state.parent_pubkey, &self.node_id)
                            && deposits_core::types::ruleset_strict_lottery(
                                &l.state.active_ruleset_name,
                            ))
                        {
                            return None;
                        }
                        let id = k[..64].to_string();
                        let h = l.history.last().map_or(0, |u| u.block_height);
                        let e = recency.entry(id.clone()).or_insert(0);
                        *e = (*e).max(h);
                        Some(id)
                    })
                    .collect()
            };
            let now = std::time::Instant::now();
            let tip = self.wallet.chain_backend().get_tip_height().unwrap_or(0);
            let id = {
                let mut seen = self.rearm.first_seen.lock().unwrap();
                for id in &ids {
                    seen.entry(id.clone()).or_insert(now);
                }
                let next = self.rearm.next.lock().unwrap();
                let calm = self.rearm.calm.lock().unwrap();
                match next_rearm_target(&ids, &calm, tip, &next, &seen, &recency, now) {
                    Some(id) => {
                        // A dispute's first visit, with how long it waited for one: the visits
                        // themselves log at DEBUG, and a dispute starved of its first visit
                        // (regtest rearm-rust 1213-081019) left no trace at all.
                        if !next.contains_key(&id) {
                            tracing::info!(
                                "re-arm {}: first pass, {} s after its fork was first seen",
                                &id[..16],
                                seen.get(&id)
                                    .map(|t| now.saturating_duration_since(*t).as_secs())
                                    .unwrap_or(0)
                            );
                        }
                        id
                    }
                    None => break,
                }
            };
            // Back off by outcome: 30 s while a round moves, 60 s while nothing is due, 1 h
            // once the dispute has no unclaimed lottery output (claimed, or none yet).
            let wait = match self.drive_rearm(&id).await {
                Ok(pass) => {
                    let wait = rearm_pass_wait(&pass);
                    self.rearm.failed.lock().unwrap().remove(&id);
                    let mut calm = self.rearm.calm.lock().unwrap();
                    match &pass {
                        RearmPass::Quiet(_, h) => calm.insert(id.clone(), Some(*h)),
                        RearmPass::NoOutput(_) => calm.insert(id.clone(), None),
                        _ => calm.remove(&id),
                    };
                    drop(calm);
                    match &pass {
                        RearmPass::Progress => {}
                        RearmPass::Idle(why) => tracing::debug!(
                            "re-arm {}: idle ({}); next pass in {} s",
                            &id[..16],
                            why,
                            wait
                        ),
                        RearmPass::Quiet(why, h) => tracing::debug!(
                            "re-arm {}: {}; nothing before block {}",
                            &id[..16],
                            why,
                            h
                        ),
                        RearmPass::NoOutput(why) => tracing::debug!(
                            "re-arm {}: no lottery output ({}); next pass in {} s",
                            &id[..16],
                            why,
                            wait
                        ),
                    }
                    wait
                }
                Err(e) => {
                    tracing::info!("re-arm {}: {}", &id[..16], e);
                    // one that fails every time is no live round: after the backlog from now on
                    let mut failed = self.rearm.failed.lock().unwrap();
                    let n = failed.entry(id.clone()).or_insert(0);
                    *n = n.saturating_add(1);
                    if *n >= 3 {
                        let mut calm = self.rearm.calm.lock().unwrap();
                        calm.entry(id.clone()).or_insert(None);
                    }
                    300
                }
            };
            self.rearm.next.lock().unwrap().insert(
                id.clone(),
                std::time::Instant::now() + std::time::Duration::from_secs(wait),
            );
            self.publish_queued_manifests().await;
        }
    }

    /// One pass of the re-arm round for `ledger_id` (cl's `drive-rearm`): in a later round we
    /// are a participant of, reveal and then claim or yield; otherwise arm the next round while
    /// a window of it is open, and once a window has closed with a non-empty cut, as a recovery
    /// voter, propose the spend into that round's lottery and gather the signatures.
    pub(crate) async fn drive_rearm(&self, ledger_id: &str) -> Result<RearmPass, String> {
        let fork_key = self
            .handler
            .find_our_fork(ledger_id)
            .ok_or("no fork of ours")?;
        let view = self.rearm_view(ledger_id).await?;
        if !deposits_core::types::ruleset_strict_lottery(&view.grounds.ruleset) {
            return Ok(RearmPass::NoOutput("not a strict-lottery ruleset"));
        }
        let state = self.round_lottery_state(ledger_id, &view).await?;
        let tip = self
            .wallet
            .chain_backend()
            .get_tip_height()
            .map_err(|e| e.to_string())?;
        if let RoundState::Unconfiscated(why) = state {
            // no round opens sooner than 72 blocks after a confiscation still to come
            return Ok(RearmPass::Quiet(why, tip + 36));
        }
        if let Some(pass) = state.pass() {
            return Ok(pass);
        }
        let RoundState::Current(cur) = state else {
            unreachable!("pass() is None only for Current")
        };
        let me = self.node_id.x_only_public_key().0;
        if cur.round > 1 && cur.lottery.participants.iter().any(|p| p.pubkey == me) {
            return self
                .rearm_reveal_and_claim(ledger_id, &fork_key, &view, &cur, tip)
                .await
                .map(|_| RearmPass::Progress);
        }
        // Round 1 is claimed or yielded by its own path (auto_lottery_claim_or_yield); a round
        // re-arms only once that round's reveal deadline has passed unclaimed.
        let due = self.rearm_round_lottery(&view, cur.round + 1, cur.height, cur.revealed, tip)?;
        match due {
            None => {
                let o = rearm_round_opens(cur.height, cur.revealed);
                let window =
                    deposits_core::tapscript_reserves::rearm_open_window(o, view.arm_window, tip);
                let rows = super::armers::arm_rows(&view.updates);
                let ours = rows.iter().filter(|r| r.armer == self.node_id).count();
                let armed_here = window.is_some_and(|(_, wo, wc)| {
                    super::armers::pick_round_arms(&rows, cur.round + 1, wo, wc)
                        .into_iter()
                        .any(|i| rows[i].armer == self.node_id)
                });
                if let Some(pass) = rearm_arm_decision(window.is_some(), armed_here, ours) {
                    if window.is_none() {
                        // by the sooner of the two schedules: a reveal may still come, or not
                        let opens = [false, true].map(|r| {
                            let o = rearm_round_opens(cur.height, r);
                            rearm_next_window(o, view.arm_window, tip) + 1
                        });
                        let h = opens.into_iter().min().unwrap_or(tip);
                        return Ok(RearmPass::Quiet("no arm window open", h));
                    }
                    return Ok(pass);
                }
                // A fork outside the current dispute (DEP-03 §"The dispute") takes no arm of any
                // round: its arms are no arms, so `armed_here` and `ours` could never see one and
                // it would arm on every pass of every window, as cl's cld364 did (regtest
                // 2026-11-20/21: EYAAAAAA on 8082521c). Vector rearm_round_agree.json.
                if !super::armers::in_current_dispute(&view.updates, &self.node_id) {
                    return Ok(RearmPass::Idle("our fork is not in the current dispute"));
                }
                self.arm_rearm_round(ledger_id, &fork_key, cur.round + 1)
                    .await
                    .map(|_| RearmPass::Progress)
                    .map_err(|e| format!("arm round {}: {}", cur.round + 1, e))
            }
            Some((next, _)) => {
                if !cur.lottery.recovery_voters.contains(&me) {
                    return Ok(RearmPass::Idle("not a recovery voter"));
                }
                self.propose_rearm(ledger_id, &view, &cur, &next, tip)
                    .await
                    .map(|_| RearmPass::Progress)
            }
        }
    }

    /// As a recovery voter: the re-arm spend of the current round's output into `next`, through
    /// the first open tier its signers reach; our signature, the others' by `lottery_rearm_sign`
    /// over later passes, then the witness and the broadcast.
    async fn propose_rearm(
        &self,
        ledger_id: &str,
        view: &RearmView,
        cur: &RoundLottery,
        next: &LotteryOutput,
        tip: u32,
    ) -> Result<(), String> {
        use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
        use bitcoin::taproot::{LeafVersion, TapLeafHash};
        use deposits_signer_api::{SigPurpose, SignContext};
        let pfx = &ledger_id[..16];
        let leaves = cur.lottery.recovery_leaves();
        let open: Vec<usize> = leaves
            .iter()
            .enumerate()
            .filter(|(_, (csv, _, _))| tip + 1 >= cur.height + csv)
            .map(|(i, _)| i)
            .collect();
        if open.is_empty() {
            return Ok(());
        }
        let order = cur.lottery.recovery_voter_order();
        let me = self.node_id.x_only_public_key().0;
        // The tier: the pending request's while it is waited on, else the next open tier after
        // the one that timed out (tier 0 first).
        let (tier, fresh) = {
            let mut pending = self.rearm.pending.lock().unwrap();
            let prior = pending.get(ledger_id).map(|p| {
                (
                    p.tier,
                    p.created_at.elapsed().as_secs() >= REARM_SIGN_WAIT_SECS,
                )
            });
            let (t, fresh) = rearm_tier_choice(&open, prior);
            if fresh {
                pending.remove(ledger_id);
            }
            (t, fresh)
        };
        let (csv, threshold, leaf) = leaves[tier].clone();
        let (mut spend, _, _) = cur
            .lottery
            .rearm_spend(
                cur.outpoint,
                cur.value,
                tier,
                next.script_pubkey(),
                view.feerate,
            )
            .map_err(|e| e.to_string())?;
        let prevouts = [bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(cur.value),
            script_pubkey: cur.lottery.script_pubkey(),
        }];
        let sighash: [u8; 32] = *SighashCache::new(&spend)
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&prevouts),
                TapLeafHash::from_script(&leaf, LeafVersion::TapScript),
                TapSighashType::Default,
            )
            .map_err(|e| format!("sighash: {}", e))?
            .as_ref();
        if fresh {
            let mut signatures = HashMap::new();
            let ours = self
                .handler
                .signer
                .bip340_sign(
                    &SignContext::no_ledger(SigPurpose::OnchainSighash),
                    &sighash,
                )
                .map_err(|e| format!("re-arm sign: {}", e))?;
            signatures.insert(me, ours);
            let manifest = self
                .rearm_round_arm_set(view, cur.round + 1, cur.height, cur.revealed, tip)
                .unwrap_or_default();
            let mut attached = Vec::new();
            let request_id = if signatures.len() < threshold {
                let updates;
                (updates, attached) =
                    self.attach_asked(ledger_id, &view.every_fork, &manifest, &[]);
                self.publish_named_chains(ledger_id, &view.every_fork, &manifest, &attached)
                    .await;
                let mut params = serde_json::json!({
                    "unsigned_tx": hex::encode(bitcoin::consensus::serialize(&spend)),
                    "tier": tier,
                    "sighash": hex::encode(sighash),
                    // DEP-03 §Arm manifests: the arms it was built from, for the voter to check
                    "arms": super::armers::manifest_json(&manifest),
                });
                if !updates.is_empty() {
                    params["attached"] = serde_json::json!(updates);
                }
                let id = self
                    .nostr
                    .send_ledger_request(ledger_id, "lottery_rearm_sign", params)
                    .await
                    .map_err(|e| format!("send lottery_rearm_sign: {:?}", e))?;
                self.track_sent_event(&id);
                tracing::info!(
                    "re-arm {}: proposed round {}'s spend through tier {} (CSV {}); asking for {} more signature(s)",
                    pfx,
                    cur.round + 1,
                    tier,
                    csv,
                    threshold - signatures.len()
                );
                id
            } else {
                String::new()
            };
            self.rearm.pending.lock().unwrap().insert(
                ledger_id.to_string(),
                PendingRearm {
                    request_id,
                    sighash,
                    tier,
                    signatures,
                    created_at: std::time::Instant::now(),
                    manifest,
                    attached,
                    heeded: Default::default(),
                },
            );
        } else {
            let request_id = self
                .rearm
                .pending
                .lock()
                .unwrap()
                .get(ledger_id)
                .map(|p| p.request_id.clone())
                .unwrap_or_default();
            let (responses, refusals) = self.fetch_sign_answers(&request_id).await;
            for (by, response) in refusals {
                let Some(said) = &response.result else {
                    continue;
                };
                let voter = order.iter().copied().find(|x| {
                    nostr_sdk::PublicKey::from_slice(&x.serialize())
                        .is_ok_and(|m| super::arms_exchange::answers_for(&by, &m, &response, ledger_id))
                });
                let (manifest, attached) = {
                    let mut pending = self.rearm.pending.lock().unwrap();
                    let Some((p, v)) = pending.get_mut(ledger_id).zip(voter) else {
                        continue;
                    };
                    if !p.heeded.insert(v) {
                        continue;
                    }
                    (p.manifest.clone(), p.attached.clone())
                };
                if self.heed_refusal(ledger_id, said, &manifest, &attached) {
                    tracing::info!("re-arm {pfx}: a voter holds other arms, proposing again");
                    self.rearm.pending.lock().unwrap().remove(ledger_id);
                    return Ok(());
                }
            }
            let msg = bitcoin::secp256k1::Message::from_digest(sighash);
            let secp = bitcoin::secp256k1::Secp256k1::verification_only();
            let mut pending = self.rearm.pending.lock().unwrap();
            if let Some(p) = pending.get_mut(ledger_id) {
                if p.sighash != sighash {
                    pending.remove(ledger_id);
                    return Ok(());
                }
                for (signer, sig) in responses {
                    let x = signer.x_only_public_key().0;
                    let ok = order.contains(&x)
                        && bitcoin::secp256k1::schnorr::Signature::from_slice(&sig)
                            .map(|s| secp.verify_schnorr(&s, &msg, &x).is_ok())
                            .unwrap_or(false);
                    if ok && !p.signatures.contains_key(&x) {
                        let mut a = [0u8; 64];
                        a.copy_from_slice(&sig);
                        p.signatures.insert(x, a);
                        tracing::info!(
                            "re-arm {}: signature from {} ({}/{})",
                            pfx,
                            &signer.to_string()[..16],
                            p.signatures.len(),
                            threshold
                        );
                    }
                }
            }
        }
        // Enough? Exactly `threshold` signatures, the lowest sorted voters' we hold (the fee was
        // sized for that witness); a threshold-1 leaf names only the lowest sorted voter.
        let held = self
            .rearm
            .pending
            .lock()
            .unwrap()
            .get(ledger_id)
            .map(|p| p.signatures.clone())
            .unwrap_or_default();
        let sigs = witness_signatures(&order, &held, threshold);
        if sigs.iter().flatten().count() < threshold {
            return Ok(());
        }
        spend.input[0].witness = cur
            .lottery
            .recovery_witness(tier, &sigs)
            .map_err(|e| e.to_string())?;
        // before anyone can hold the spend
        if let Some(arms) =
            self.rearm_round_arm_set(view, cur.round + 1, cur.height, cur.revealed, tip)
        {
            self.publish_arm_manifest(ledger_id, &spend, cur.round + 1, &arms)
                .await;
        }
        let txid = self
            .wallet
            .broadcast(&spend)
            .map_err(|e| format!("broadcast: {}", e))?;
        self.rearm.pending.lock().unwrap().remove(ledger_id);
        tracing::info!(
            "re-arm {}: lottery round {} unclaimed; spent into round {}'s lottery (tier {}): {}",
            pfx,
            cur.round,
            cur.round + 1,
            tier,
            txid
        );
        Ok(())
    }

    /// In a later round we are a participant of: reveal, then claim if we drew it, else yield.
    async fn rearm_reveal_and_claim(
        &self,
        ledger_id: &str,
        fork_key: &str,
        view: &RearmView,
        cur: &RoundLottery,
        tip: u32,
    ) -> Result<(), String> {
        use deposits_core::messages::LedgerOperation;
        use deposits_core::tapscript_reserves::LOTTERY_REVEAL_CSV_BLOCKS;
        use deposits_core::tlv::TlvDecode;
        let pfx = &ledger_id[..16];
        let round = cur.round;
        // Our arm that counts for this round (`our_round_arm`): its declared collateral is the
        // claim's input 1 (DEP-03 §Claim transaction; vector claim_collateral.json).
        let our_armed = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let l = ledgers
                .get(fork_key)
                .ok_or("our fork is gone")?
                .read()
                .unwrap();
            our_round_arm(&l.history, &self.node_id, round)
                .ok_or_else(|| format!("no round-{} arm on our fork", round))?
        };
        // DEP-06 "What a yield must say", reason 3: we armed for this round and its lottery (the
        // output `cur.outpoint`, created by its re-arm spend) does not include us. Yield naming
        // that spend; there is nothing to reveal or claim.
        let me_x = self.node_id.x_only_public_key().0;
        if !cur.lottery.participants.iter().any(|p| p.pubkey == me_x) {
            let key = (ledger_id.to_string(), round, "yield");
            if !self.rearm.done.lock().unwrap().contains(&key) {
                let reason = LedgerOperation::DisputeYield {
                    lost_to: None,
                    reestablished: None,
                    excluded_by: Some(cur.outpoint.txid.to_byte_array()),
                    superseded_by: None,
                };
                self.publish_custody_yield(ledger_id, &our_armed, reason)
                    .await
                    .map_err(|e| e.to_string())?;
                self.rearm.done.lock().unwrap().insert(key);
                tracing::info!(
                    "re-arm {}: round {}: armed but not in its lottery ({}); yielded",
                    pfx,
                    round,
                    cur.outpoint.txid
                );
            }
            return Ok(());
        }
        let preimage = self
            .round_preimage(ledger_id, round)
            .ok_or("no preimage for the round")?;
        let key = (ledger_id.to_string(), round, "reveal");
        if !self.rearm.done.lock().unwrap().contains(&key) {
            self.publish_lottery_reveal(ledger_id, &preimage).await;
            self.rearm.done.lock().unwrap().insert(key);
            tracing::info!(
                "re-arm {}: round {}'s lottery on chain; revealed",
                pfx,
                round
            );
        }
        let parts: Vec<(bitcoin::secp256k1::PublicKey, LotteryParticipant)> = cur
            .lottery
            .participants
            .iter()
            .map(|p| {
                (
                    bitcoin::secp256k1::PublicKey::from_x_only_public_key(
                        p.pubkey,
                        bitcoin::secp256k1::Parity::Even,
                    ),
                    p.clone(),
                )
            })
            .collect();
        let mut revealed = view.revealed.clone();
        revealed.push(preimage);
        let preimages = super::lottery_recovery::match_revealed_preimages(&parts, &revealed);
        let past = tip + 1 >= cur.height + LOTTERY_REVEAL_CSV_BLOCKS;
        let (subset, ordered, winner) =
            match super::lottery_recovery::lottery_claim_path(&preimages, past) {
                super::lottery_recovery::LotteryClaimPath::Wait(why) => {
                    tracing::debug!("re-arm {}: round {}: {}", pfx, round, why);
                    return Ok(());
                }
                super::lottery_recovery::LotteryClaimPath::Full(pre) => {
                    let w =
                        LotteryOutput::calculate_winner(&pre).map_err(|e| format!("{:?}", e))?;
                    (None, pre, w)
                }
                super::lottery_recovery::LotteryClaimPath::Subset(idx, pre) => {
                    let w =
                        LotteryOutput::subset_winner(&idx, &pre).map_err(|e| format!("{:?}", e))?;
                    (Some(idx), pre, w)
                }
            };
        let me = self.node_id.x_only_public_key().0;
        if parts[winner].1.pubkey != me {
            let key = (ledger_id.to_string(), round, "yield");
            // DEP-06 "What a yield must say" (yield-evidence-v9): a lost draw is no reason yet;
            // the winner's binding claim is (`lost_to_another`, the claim-or-yield pass).
            if self.our_fork_needs_yield_evidence(ledger_id, &our_armed) {
                tracing::debug!(
                    "re-arm {}: round {}: lost the draw; awaiting the winner's binding claim (yield-evidence-v9)",
                    pfx,
                    round
                );
                return Ok(());
            }
            if !self.rearm.done.lock().unwrap().contains(&key) {
                self.publish_custody_yield(
                    ledger_id,
                    &our_armed,
                    deposits_core::messages::LedgerOperation::dispute_yield(),
                )
                .await
                .map_err(|e| e.to_string())?;
                self.rearm.done.lock().unwrap().insert(key);
                tracing::info!("re-arm {}: re-arm round {}: yielded", pfx, round);
            }
            return Ok(());
        }
        use bitcoin::hashes::Hash;
        let claimed = self
            .claim_lottery(
                ledger_id,
                // The round walk's own outpoint, never a by-script lookup (1120-090836).
                (cur.outpoint, cur.value),
                &parts,
                &ordered,
                winner,
                subset.as_deref(),
                &our_armed,
                cur.lottery.recovery_voters.clone(),
                cur.lottery.recovery_threshold,
                Some(cur.confiscation_txid.to_byte_array()),
            )
            .await
            .map_err(|e| e.to_string())?;
        if claimed {
            tracing::info!("re-arm {}: re-arm round {}: won", pfx, round);
        }
        Ok(())
    }
}

#[cfg(test)]
mod drive_tests {
    use super::*;

    /// On unless turned off: off by default, no quorum of ours armed a second round.
    #[test]
    fn later_rounds_are_driven_unless_turned_off() {
        assert!(rearm_drive(None) && rearm_drive(Some("1")) && rearm_drive(Some("")));
        assert!(!rearm_drive(Some("0")));
    }

    fn key(i: u8) -> XOnlyPublicKey {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[i; 32]).unwrap();
        bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk)
            .x_only_public_key()
            .0
    }

    #[test]
    fn round_seeds_are_fresh_per_round_and_round_1_is_unchanged() {
        let s = [7u8; 32];
        assert_eq!(round_seed(&s, 1), s);
        assert_ne!(round_seed(&s, 2), s);
        assert_ne!(round_seed(&s, 2), round_seed(&s, 3));
        assert_eq!(round_seed(&s, 2), round_seed(&s, 2));
    }

    #[test]
    fn the_tier_waits_then_falls_through() {
        assert_eq!(rearm_tier_choice(&[0], None), (0, true));
        assert_eq!(rearm_tier_choice(&[0, 1], Some((0, false))), (0, false));
        assert_eq!(rearm_tier_choice(&[0, 1], Some((0, true))), (1, true));
        assert_eq!(rearm_tier_choice(&[0, 1], Some((1, true))), (0, true));
        assert_eq!(rearm_tier_choice(&[1], Some((0, false))), (1, true));
    }

    #[test]
    fn the_witness_holds_exactly_the_threshold_lowest_voters() {
        let mut order = vec![key(1), key(2), key(3)];
        order.sort_by_key(|k| k.serialize());
        let held: HashMap<_, _> = [
            (order[0], [1u8; 64]),
            (order[1], [2u8; 64]),
            (order[2], [3u8; 64]),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            witness_signatures(&order, &held, 2),
            vec![Some([1u8; 64]), Some([2u8; 64]), None]
        );
        assert_eq!(
            witness_signatures(&order, &held, 1),
            vec![Some([1u8; 64]), None, None]
        );
        let mut gap = held.clone();
        gap.remove(&order[0]);
        assert_eq!(witness_signatures(&order, &gap, 1), vec![None, None, None]);
        assert_eq!(
            witness_signatures(&order, &gap, 2),
            vec![None, Some([2u8; 64]), Some([3u8; 64])]
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_arm_window_is_the_largest_named_else_six() {
        assert_eq!(arm_window_of([]), DEFAULT_DISPUTE_ARM_BLOCKS);
        assert_eq!(arm_window_of([None, Some(0)]), DEFAULT_DISPUTE_ARM_BLOCKS);
        assert_eq!(arm_window_of([Some(9), None, Some(4)]), 9);
    }
}

#[cfg(test)]
mod our_fork_tests {
    use super::is_our_fork;

    fn key(b: u8) -> bitcoin::secp256k1::PublicKey {
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
    }

    #[test]
    fn an_unarmed_fork_we_entered_is_ours() {
        let (me, op, other) = (key(1), key(2), key(3));
        let id = "ab".repeat(32);
        let ours = crate::handler::DepositsHandler::fork_tracking_key(&id, 10, &me);
        let theirs = crate::handler::DepositsHandler::fork_tracking_key(&id, 10, &other);
        // Unarmed: parent_pubkey is still the ledger's operator.
        assert!(is_our_fork(&ours, &op, &me));
        assert!(!is_our_fork(&theirs, &op, &me));
        // Armed: parent_pubkey names us whatever the key says.
        assert!(is_our_fork(&theirs, &me, &me));
        // The base ledger is never a fork.
        assert!(!is_our_fork(&id, &me, &me));
    }
}

#[cfg(test)]
mod scan_window_tests {
    use super::{find_spend_or_unknown, is_beyond_scan_window};
    use crate::chain_backend::{ChainBackend, UnspentOutput};
    use crate::Error;
    use bitcoin::{OutPoint, Script, Transaction, Txid};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Beyond(AtomicUsize);
    impl ChainBackend for Beyond {
        fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(19_166)
        }
        fn get_block_hash(&self, _: u32) -> Result<bitcoin::BlockHash, Error> {
            Err(Error::Wallet("unused".into()))
        }
        fn get_block_height_if_in_best_chain(
            &self,
            _: &bitcoin::BlockHash,
        ) -> Result<Option<u32>, Error> {
            Ok(None)
        }
        fn get_tx(&self, _: &Txid) -> Result<Option<Transaction>, Error> {
            Ok(None)
        }
        fn get_tx_block_height(&self, _: &Txid) -> Result<Option<u32>, Error> {
            Ok(None)
        }
        fn is_output_unspent(&self, _: &Txid, _: u32) -> Result<Option<bool>, Error> {
            Ok(None)
        }
        fn find_unspent_output_at(&self, _: &Script) -> Result<Option<UnspentOutput>, Error> {
            Ok(None)
        }
        fn broadcast_tx(&self, _: &Transaction) -> Result<Txid, Error> {
            Err(Error::Wallet("unused".into()))
        }
        fn find_spending_tx(
            &self,
            o: &OutPoint,
            _: &Script,
            from: u32,
        ) -> Result<Option<Transaction>, Error> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(Error::Wallet(format!(
                "bitcoind find_spending_tx: no spend of {} in {}..={} and the tip is 19166; \
                 scans stop after 4320 blocks: pass a tighter scan_from_height",
                o,
                from,
                from + 4320
            )))
        }
    }

    /// A spend past the scan window is asked once, then unknown: no second walk, no error.
    #[test]
    fn a_spend_beyond_the_window_is_asked_once() {
        let b = Beyond(AtomicUsize::new(0));
        let o = OutPoint::new(Txid::from_raw_hash(bitcoin::hashes::Hash::all_zeros()), 7);
        for _ in 0..3 {
            assert!(
                find_spend_or_unknown(&b, &"ab".repeat(32), &o, Script::new(), 582)
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(b.0.load(Ordering::SeqCst), 1);
        assert!(!is_beyond_scan_window(
            "bitcoind RPC error: connection refused"
        ));
    }

    /// A miss survives a restart (the store is reloaded from the data dir), a different scan
    /// start is a different question, and the store is bounded.
    #[test]
    fn a_miss_is_kept_across_a_restart_and_keyed_by_its_inputs() {
        use super::{SpendUnknown, SpendUnknownKey, SPEND_UNKNOWN_FILE, SPEND_UNKNOWN_MAX};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SPEND_UNKNOWN_FILE);
        let key = |op: u32, from: u32| SpendUnknownKey {
            backend: "bitcoind".into(),
            outpoint: format!("{}:{}", "ab".repeat(32), op),
            from,
        };
        let mut before = SpendUnknown {
            keys: Default::default(),
            set: Default::default(),
            path: Some(path.clone()),
        };
        assert!(before.insert(key(1, 582)));
        assert!(!before.insert(key(1, 582)), "a repeat is not new");
        before.save();

        // "Restart": a fresh store reads the file back.
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let entries: Vec<SpendUnknownKey> = serde_json::from_value(v["entries"].clone()).unwrap();
        let mut after = SpendUnknown {
            keys: Default::default(),
            set: Default::default(),
            path: None,
        };
        for k in entries {
            after.insert(k);
        }
        assert!(after.contains(&key(1, 582)));
        assert!(
            !after.contains(&key(1, 600)),
            "another start height is asked afresh"
        );
        let mut esplora = key(1, 582);
        esplora.backend = "esplora".into();
        assert!(!after.contains(&esplora), "another backend is asked afresh");

        for i in 0..(SPEND_UNKNOWN_MAX as u32 + 10) {
            after.insert(key(1000 + i, 1));
        }
        assert_eq!(after.keys.len(), SPEND_UNKNOWN_MAX);
        assert!(!after.contains(&key(1, 582)), "the oldest went first");
    }
}

#[cfg(test)]
mod backoff_tests {
    //! A pass that runs before the confiscation confirms backs off 60 s, not an hour, so the
    //! pass after the confiscation confirms is due within 60 s and arms (regtest rearm-rust
    //! 1120-160245).
    use super::{
        next_rearm_target, rearm_arm_decision, rearm_pass_due, rearm_pass_wait,
        round1_confiscation, RearmPass, Round1, RoundState,
    };
    use crate::chain_backend::{ChainBackend, UnspentOutput};
    use crate::Error;
    use bitcoin::{OutPoint, Script, Transaction, Txid};
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    /// A chain where the vault is unspent until `confiscate` mines its spend.
    struct Chain {
        vault: OutPoint,
        confiscation: Mutex<Option<(Transaction, u32)>>,
    }
    impl ChainBackend for Chain {
        fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(31_600)
        }
        fn get_block_hash(&self, _: u32) -> Result<bitcoin::BlockHash, Error> {
            Err(Error::Wallet("unused".into()))
        }
        fn get_block_height_if_in_best_chain(
            &self,
            _: &bitcoin::BlockHash,
        ) -> Result<Option<u32>, Error> {
            Ok(None)
        }
        fn get_tx(&self, _: &Txid) -> Result<Option<Transaction>, Error> {
            Ok(None)
        }
        fn get_tx_block_height(&self, t: &Txid) -> Result<Option<u32>, Error> {
            Ok(self
                .confiscation
                .lock()
                .unwrap()
                .as_ref()
                .filter(|(tx, _)| tx.compute_txid() == *t)
                .map(|(_, h)| *h))
        }
        fn is_output_unspent(&self, t: &Txid, v: u32) -> Result<Option<bool>, Error> {
            if OutPoint::new(*t, v) == self.vault {
                return Ok(Some(self.confiscation.lock().unwrap().is_none()));
            }
            Ok(Some(true))
        }
        fn find_unspent_output_at(&self, _: &Script) -> Result<Option<UnspentOutput>, Error> {
            Ok(None)
        }
        fn broadcast_tx(&self, _: &Transaction) -> Result<Txid, Error> {
            Err(Error::Wallet("unused".into()))
        }
        fn find_spending_tx(
            &self,
            o: &OutPoint,
            _: &Script,
            _: u32,
        ) -> Result<Option<Transaction>, Error> {
            Ok(if *o == self.vault {
                self.confiscation
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|(t, _)| t.clone())
            } else {
                None
            })
        }
    }

    fn confiscation_of(vault: OutPoint) -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: vault,
                ..Default::default()
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_000_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        }
    }

    fn state(chain: &Chain) -> RoundState {
        match round1_confiscation(chain, &"09".repeat(32), &chain.vault, 31_500).unwrap() {
            Round1::NotYet(why) => RoundState::NotYet(why),
            Round1::Found(_) => RoundState::Ended("stand-in: walked by round_lottery_state"),
        }
    }

    #[test]
    fn a_pass_before_the_confiscation_retries_in_a_minute_and_then_arms() {
        let vault = OutPoint::new(Txid::from_raw_hash(bitcoin::hashes::Hash::all_zeros()), 0);
        let chain = Chain {
            vault,
            confiscation: Mutex::new(None),
        };
        let t0 = Instant::now();

        // Pass 1, before the confiscation: NOT YET -> Idle -> 60 s.
        let s = state(&chain);
        assert!(matches!(s, RoundState::NotYet(_)));
        let pass = s.pass().expect("no current output");
        assert!(matches!(pass, RearmPass::Idle(_)));
        let wait = rearm_pass_wait(&pass);
        assert_eq!(wait, 60);
        let next = t0 + Duration::from_secs(wait);
        assert!(!rearm_pass_due(Some(next), t0 + Duration::from_secs(59)));

        // The confiscation confirms; the next pass is due within 60 s of the first.
        let conf = confiscation_of(vault);
        *chain.confiscation.lock().unwrap() = Some((conf.clone(), 31_585));
        assert!(rearm_pass_due(Some(next), t0 + Duration::from_secs(60)));
        match round1_confiscation(&chain, &"09".repeat(32), &vault, 31_500).unwrap() {
            Round1::Found(tx) => assert_eq!(tx.compute_txid(), conf.compute_txid()),
            Round1::NotYet(why) => panic!("still not yet: {}", why),
        }
        // Round 2's window is open and we have not armed it: the pass arms.
        assert!(rearm_arm_decision(true, false, 0).is_none());
        // ... and not while its window is closed, or once armed.
        assert!(matches!(
            rearm_arm_decision(false, false, 0),
            Some(RearmPass::Idle(_))
        ));
        assert!(matches!(
            rearm_arm_decision(true, true, 1),
            Some(RearmPass::Progress)
        ));
    }

    /// regtest rearm-rust 1211-093634: a dispute that begins while a pass is walking a restarted
    /// node's old disputes is the next one visited, and a live round (one already passed over and
    /// due again) is never queued behind the never-passed backlog.
    #[test]
    fn a_dispute_that_begins_mid_pass_is_visited_next() {
        let t0 = Instant::now();
        let id = |c: char| c.to_string().repeat(64);
        let (old_a, old_b, old_c, fresh) = (id('1'), id('2'), id('3'), id('9'));
        let mut next: HashMap<String, Instant> = HashMap::new();
        let mut seen: HashMap<String, Instant> = HashMap::new();
        let rec: HashMap<String, u32> = HashMap::new();
        for o in [&old_a, &old_b, &old_c] {
            seen.insert(o.clone(), t0);
        }
        let mut ids = vec![old_c.clone(), old_a.clone(), old_b.clone()];

        // The restart's backlog: never passed over, all first seen together -> by id.
        assert_eq!(
            next_rearm_target(&ids, &HashMap::new(), 0, &next, &seen, &rec, t0),
            Some(old_a.clone())
        );
        next.insert(old_a.clone(), t0 + Duration::from_secs(3600)); // ended: an hour

        // While old_a's walk ran, a dispute began: it goes before old_b and old_c.
        let t1 = t0 + Duration::from_secs(600);
        ids.push(fresh.clone());
        seen.insert(fresh.clone(), t1);
        assert_eq!(
            next_rearm_target(&ids, &HashMap::new(), 0, &next, &seen, &rec, t1),
            Some(fresh.clone())
        );
        next.insert(fresh.clone(), t1 + Duration::from_secs(60)); // idle: window not open

        // Then the backlog, until the fresh dispute is due again: it goes first, every time.
        let t2 = t1 + Duration::from_secs(10);
        assert_eq!(
            next_rearm_target(&ids, &HashMap::new(), 0, &next, &seen, &rec, t2),
            Some(old_b.clone())
        );
        next.insert(old_b.clone(), t2 + Duration::from_secs(3600));
        let t3 = t1 + Duration::from_secs(300); // old_b's walk took minutes
        assert_eq!(
            next_rearm_target(&ids, &HashMap::new(), 0, &next, &seen, &rec, t3),
            Some(fresh.clone())
        );
        next.insert(fresh.clone(), t3 + Duration::from_secs(30)); // armed: progress
        assert_eq!(
            next_rearm_target(&ids, &HashMap::new(), 0, &next, &seen, &rec, t3),
            Some(old_c.clone())
        );
        next.insert(old_c.clone(), t3 + Duration::from_secs(3600));

        // Nothing due: the pass ends.
        assert_eq!(
            next_rearm_target(&ids, &HashMap::new(), 0, &next, &seen, &rec, t3),
            None
        );
        // A fork gone from the ledgers (pruned) is not chosen even when due.
        let t4 = t3 + Duration::from_secs(7200);
        ids.retain(|i| *i != old_a);
        assert_ne!(
            next_rearm_target(&ids, &HashMap::new(), 0, &next, &seen, &rec, t4),
            Some(old_a.clone())
        );
        // Two passed-over disputes due at once: the earlier-due first.
        assert_eq!(
            next_rearm_target(&ids, &HashMap::new(), 0, &next, &seen, &rec, t4),
            Some(fresh)
        );
    }

    /// regtest rearm-rust 1213-081019 / 1213-085842: old disputes re-checked every 60 s keep one
    /// passed-over dispute due at nearly every choice; a dispute that began after the restart is
    /// taken in its turn (when it became due), not only once none of those is due.
    #[test]
    fn a_new_dispute_is_not_starved_by_due_passed_ones() {
        let t0 = Instant::now();
        let id = |c: char| c.to_string().repeat(64);
        let (old_x, old_y, fresh) = (id('1'), id('2'), id('9'));
        let mut next: HashMap<String, Instant> = HashMap::new();
        let mut seen: HashMap<String, Instant> = HashMap::new();
        let rec: HashMap<String, u32> = HashMap::new();
        seen.insert(old_x.clone(), t0);
        seen.insert(old_y.clone(), t0);
        let t1 = t0 + Duration::from_secs(600);
        next.insert(old_x.clone(), t1 - Duration::from_secs(5)); // due before fresh began
        next.insert(old_y.clone(), t1 + Duration::from_secs(5)); // due after
        seen.insert(fresh.clone(), t1);
        let ids = vec![old_x.clone(), old_y.clone(), fresh.clone()];
        let now = t1 + Duration::from_secs(10);
        assert_eq!(
            next_rearm_target(&ids, &HashMap::new(), 0, &next, &seen, &rec, now),
            Some(old_x.clone())
        );
        next.insert(old_x.clone(), now + Duration::from_secs(60));
        assert_eq!(
            next_rearm_target(&ids, &HashMap::new(), 0, &next, &seen, &rec, now),
            Some(fresh.clone())
        );
        next.insert(fresh.clone(), now + Duration::from_secs(60));
        assert_eq!(
            next_rearm_target(&ids, &HashMap::new(), 0, &next, &seen, &rec, now),
            Some(old_y)
        );
    }

    /// A restarted node with 300 unclaimed lotteries whose windows come round once a day, at 13 s a
    /// visit: it gets round to every one of them, and a dispute that begins meanwhile is visited at once
    /// and never waits long. Looking again at each one after a minute, and at those before the ones not
    /// seen yet, it saw a handful over and over and never the rest.
    #[test]
    fn a_live_dispute_does_not_wait_for_hundreds_of_quiet_ones() {
        for calming in [true, false] {
            let t0 = Instant::now();
            let visit = Duration::from_secs(13);
            let old: Vec<String> = (0..300).map(|i| format!("{i:064x}")).collect();
            let live = "f".repeat(64);
            let (mut ids, mut now) = (old.clone(), t0);
            let (mut next, mut calm) = (HashMap::new(), HashMap::new());
            let mut seen: HashMap<String, Instant> = old.iter().map(|o| (o.clone(), t0)).collect();
            let (mut last, mut worst) = (None, Duration::ZERO);
            let mut visited = std::collections::HashSet::new();
            let begins = t0 + Duration::from_secs(600);
            while now < t0 + Duration::from_secs(5 * 3600) {
                if now >= begins && ids.len() == 300 {
                    ids.push(live.clone());
                    seen.insert(live.clone(), now);
                    last = Some(now);
                }
                let Some(id) =
                    next_rearm_target(&ids, &calm, 0, &next, &seen, &HashMap::new(), now)
                else {
                    now += Duration::from_secs(1);
                    continue;
                };
                now += visit;
                let wait = if id == live {
                    worst = worst.max(now - last.unwrap());
                    last = Some(now);
                    rearm_pass_wait(&RearmPass::Progress)
                } else if calming {
                    visited.insert(id.clone());
                    calm.insert(id.clone(), Some(144));
                    rearm_pass_wait(&RearmPass::Quiet("", 144))
                } else {
                    visited.insert(id.clone());
                    rearm_pass_wait(&RearmPass::Idle(""))
                };
                next.insert(id, now + Duration::from_secs(wait));
            }
            let visited = visited.len();
            println!("calming {calming}: longest wait {worst:?}, {visited} old ones visited");
            assert!(worst < Duration::from_secs(90));
            assert_eq!(visited == 300, calming);
        }
    }

    /// regtest rearm-rust 1213-135619 / 223349 / 225028 / 230739: the dispute began 29-55 s after
    /// the restart, before the driver's first pass (~2-2.5 min), so it was first seen together
    /// with ~180 old forks and taken in id order behind them; 12.5 min later the walk had not
    /// reached it.  The backlog goes newest fork first, by the block height its newest update
    /// names, and the new dispute is the first visit of the pass.
    #[test]
    fn a_dispute_begun_before_the_first_pass_is_not_queued_by_id() {
        let t0 = Instant::now();
        let id = |c: char| c.to_string().repeat(64);
        let (old_a, old_b, old_c, fresh) = (id('0'), id('2'), id('3'), id('7'));
        let next: HashMap<String, Instant> = HashMap::new();
        let mut seen: HashMap<String, Instant> = HashMap::new();
        let mut rec: HashMap<String, u32> = HashMap::new();
        for (o, h) in [
            (&old_a, 77_194),
            (&old_b, 3_261),
            (&old_c, 0),
            (&fresh, 90_925),
        ] {
            seen.insert(o.clone(), t0);
            rec.insert(o.clone(), h);
        }
        let ids = vec![old_a.clone(), old_b.clone(), old_c.clone(), fresh.clone()];
        // Before: by id, so `fresh` came last.  Now newest first, the unnamed (0) last.
        let mut next = next.clone();
        let mut order = Vec::new();
        while let Some(t) = next_rearm_target(&ids, &HashMap::new(), 0, &next, &seen, &rec, t0) {
            next.insert(t.clone(), t0 + Duration::from_secs(3600));
            order.push(t);
        }
        assert_eq!(
            order,
            vec![fresh.clone(), old_a.clone(), old_b.clone(), old_c.clone()]
        );
        // Equal heights tie by id, so the choice stays deterministic.
        rec.insert(old_b.clone(), 77_194);
        let next: HashMap<String, Instant> = HashMap::new();
        rec.insert(fresh.clone(), 0);
        assert_eq!(
            next_rearm_target(&ids, &HashMap::new(), 0, &next, &seen, &rec, t0),
            Some(old_a.clone())
        );
        // Once visited and idle (60 s), it is due again ahead of the whole backlog.
        rec.insert(fresh.clone(), 90_925);
        let mut next: HashMap<String, Instant> = HashMap::new();
        assert_eq!(
            next_rearm_target(&ids, &HashMap::new(), 0, &next, &seen, &rec, t0),
            Some(fresh.clone())
        );
        next.insert(fresh.clone(), t0 + Duration::from_secs(60));
        assert_eq!(
            next_rearm_target(&ids, &HashMap::new(), 0, &next, &seen, &rec, t0),
            Some(old_a.clone())
        );
        next.insert(old_a.clone(), t0 + Duration::from_secs(3600));
        let t1 = t0 + Duration::from_secs(61);
        assert_eq!(
            next_rearm_target(&ids, &HashMap::new(), 0, &next, &seen, &rec, t1),
            Some(fresh)
        );
    }

    #[test]
    fn only_an_ended_dispute_waits_an_hour() {
        assert_eq!(rearm_pass_wait(&RearmPass::NoOutput("claimed")), 3600);
        assert_eq!(rearm_pass_wait(&RearmPass::Idle("not yet")), 60);
        assert_eq!(rearm_pass_wait(&RearmPass::Progress), 30);
        assert!(matches!(
            RoundState::Ended("claimed").pass(),
            Some(RearmPass::NoOutput(_))
        ));
        assert!(matches!(
            RoundState::NotYet("vault unspent").pass(),
            Some(RearmPass::Idle(_))
        ));
        assert!(rearm_pass_due(None, Instant::now()));
    }
}

#[cfg(test)]
mod claim_collateral_vector {
    use super::round_arm_of;

    /// `claim_collateral.json` (shared with cl-deposits and the spec): a round's claim spends the
    /// pledge of the claimant's arm that counts for that round.
    #[test]
    fn the_claimed_rounds_pledge_matches_the_shared_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/claim_collateral.json"))
                .unwrap();
        let mut n = 0;
        for c in v["cases"].as_array().unwrap() {
            let arms: Vec<(u64, u32, Option<String>)> = c["arms"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| {
                    (
                        a["seq"].as_u64().unwrap(),
                        a["round"].as_u64().unwrap() as u32,
                        a["pledge"].as_str().map(str::to_string),
                    )
                })
                .collect();
            let got = round_arm_of(&arms, c["round"].as_u64().unwrap() as u32).flatten();
            assert_eq!(
                got.as_deref(),
                c["expect"].as_str(),
                "claim_collateral: {}",
                c["name"]
            );
            n += 1;
        }
        assert_eq!(n, 9);
    }
}
