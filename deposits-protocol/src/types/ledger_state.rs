// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Ledger state definition and state transition logic.

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::PublicKey;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use super::conformance::ConformanceViolation;
use super::core::*;
use super::serde_helpers::*;

/// Serde default for `LedgerState::active_ruleset_name`: no ruleset until a
/// `QuorumBegin` commits one.
fn default_ruleset_name() -> String {
    String::new()
}

/// Whether a ledger's active ruleset enforces the DEP-07 one-period maintenance
/// fee cap as a consensus rule (`FeeExceedsAssessment`). Version-gated per
/// DEP-18: dormant until a ledger is upgraded (`QuorumUpgrade`/`QuorumBegin`) to
/// `fee-cap-v3`, so an upgraded node never retroactively faults a pre-upgrade
/// `FeeCollect` and trips the DEP-06 confiscation cascade. Keyed by ruleset name
/// (the reserves half of `fee-cap-v3` lives in `deposits-core::ruleset`).
pub fn ruleset_enforces_fee_cap(_ruleset_name: &str) -> bool {
    // DEP-07: the cap is a rule of every ruleset (FINDINGS L6), whatever the
    // ledger's active ruleset (DEP-18 §intrinsic changes of october 2026).
    true
}

/// DEP-18: the ruleset that carries October 2026's convicting rules.
pub const ANCHOR_LADDER_V5: &str = "anchor-ladder-v5";
/// DEP-18: `anchor-ladder-v5`'s rules plus `balance-commit-v4`'s `MissingBalanceCommitment`.
pub const BALANCE_ANCHOR_V6: &str = "balance-anchor-v6";
/// DEP-18: `balance-anchor-v6`'s rules plus grounded arms (DEP-03 §Grounded arms).
pub const GROUNDED_ARMS_V7: &str = "grounded-arms-v7";
/// DEP-18: `grounded-arms-v7`'s rules plus the strict lottery (DEP-03 §The accused never win):
/// a confiscation whose lottery includes a key the dispute's own grounds convict is not
/// authorised.
pub const STRICT_LOTTERY_V8: &str = "strict-lottery-v8";
/// DEP-18 §yield-evidence-v9 (2026-11-23): `strict-lottery-v8`'s rules plus evidence-carrying
/// yields (DEP-06 "What a yield must say"): a `DisputeYield` carries exactly one reason.
pub const YIELD_EVIDENCE_V9: &str = "yield-evidence-v9";
/// DEP-18 §confirmed-vault-v10 (draft, rulings of 2026-12-16): `yield-evidence-v9`'s rules plus
/// the four below. Registered and declared, never named by policy ([`POLICY_TARGET_RULESET`]).
pub const CONFIRMED_VAULT_V10: &str = "confirmed-vault-v10";

/// Whether a ruleset carries `strict-lottery-v8`'s gated rules (v8 itself, v9 and v10).
fn carries_v8_rules(ruleset_name: &str) -> bool {
    ruleset_name == STRICT_LOTTERY_V8 || carries_v9_rules(ruleset_name)
}

/// Whether a ruleset carries `yield-evidence-v9`'s gated rules (v9 itself and v10).
fn carries_v9_rules(ruleset_name: &str) -> bool {
    ruleset_name == YIELD_EVIDENCE_V9 || carries_v10_rules(ruleset_name)
}

/// Whether a ruleset carries `confirmed-vault-v10`'s gated rules.
fn carries_v10_rules(ruleset_name: &str) -> bool {
    ruleset_name == CONFIRMED_VAULT_V10
}

/// Evidence-carrying yields (DEP-06 "What a yield must say", `yield-evidence-v9`), judged under
/// the ruleset in force at the dispute's fork point (the fork's own).
pub fn ruleset_yield_evidence(ruleset_name: &str) -> bool {
    carries_v9_rules(ruleset_name)
}

/// DEP-17 §operation encoding, `confirmed-vault-v10` (ruled 2026-12-16): a depositor's signature
/// names the ledger (operation preimage version `0x02`, carrying `ledger_id`). Judged under the
/// ledger's active ruleset before the carrying update. Shared with cl-deposits'
/// `:ledger-bound-signatures`.
pub fn ruleset_ledger_bound_signatures(ruleset_name: &str) -> bool {
    carries_v10_rules(ruleset_name)
}

/// DEP-03 §"The dispute" and DEP-06 `Equivocation`, `confirmed-vault-v10` (ruled 2026-12-16):
/// sibling updates on a fork count by lowest `content_hash`, and a fork author that signs two is
/// provable as `Equivocation`. Judged under the ruleset at the dispute's fork point. Shared with
/// cl-deposits' `:canonical-arms`.
pub fn ruleset_canonical_arms(ruleset_name: &str) -> bool {
    carries_v10_rules(ruleset_name)
}

/// DEP-05 §"When a rotation takes effect", `confirmed-vault-v10` (ruled 2026-12-16): a rotating
/// `QuorumBegin` takes effect (vault, quorum, expiry, settlement) at its `RotationConfirm`, and
/// until then the effective quorum stays in force. Judged under the ledger's active ruleset
/// before the `QuorumBegin`. Shared with cl-deposits' `:confirmed-rotation`.
pub fn ruleset_confirmed_rotation(ruleset_name: &str) -> bool {
    carries_v10_rules(ruleset_name)
}

/// DEP-06 "What a yield must say", `confirmed-vault-v10` (ruled 2026-12-16): whether a `lost_to`
/// claim is the yielder's own is read from the claim's witness, as an acquire's author is
/// (`acquire_author.json`), not from declared addresses. Judged under the ruleset at the
/// dispute's fork point. Shared with cl-deposits' `:yield-claim-witness`.
pub fn ruleset_yield_claim_witness(ruleset_name: &str) -> bool {
    carries_v10_rules(ruleset_name)
}

/// DEP-09 §Transfer ID, "One lock for an id", `confirmed-vault-v10` (waits for its ruling,
/// decision 41): a lock under an id that is pending does not conform. Judged under the ledger's
/// active ruleset before the carrying update. Shared with cl-deposits' `:one-pending-id`.
pub fn ruleset_one_pending_id(ruleset_name: &str) -> bool {
    carries_v10_rules(ruleset_name)
}

/// Whether a ruleset carries `anchor-ladder-v5`'s gated rules (v5 itself, v6 and v7).
fn carries_v5_rules(ruleset_name: &str) -> bool {
    ruleset_name == ANCHOR_LADDER_V5
        || ruleset_name == BALANCE_ANCHOR_V6
        || ruleset_name == GROUNDED_ARMS_V7
        || carries_v8_rules(ruleset_name)
}

/// Grounded arms (DEP-03 §Grounded arms), judged under the ruleset in force at the dispute's
/// fork point: an arm counts in the eligibility cut, and a `DisputeEnter` in the confiscation's
/// shape, only if its `DisputeEnter` has grounds.
pub fn ruleset_grounds_arms(ruleset_name: &str) -> bool {
    ruleset_name == GROUNDED_ARMS_V7 || carries_v8_rules(ruleset_name)
}

/// The strict lottery (DEP-03 §The accused never win, DEP-18 `strict-lottery-v8`), judged under
/// the ruleset in force at the dispute's fork point, as grounded arms is: a confiscation whose
/// lottery includes a key the dispute's own grounds convict (or the operator at the fork point)
/// is not authorised. Under an earlier ruleset such a lottery is still the cut of a subset of
/// the arms, and authorised.
pub fn ruleset_strict_lottery(ruleset_name: &str) -> bool {
    carries_v8_rules(ruleset_name)
}

/// DEP-05 §Deposed operator under `strict-lottery-v8` (ruled 2026-11-10), judged under the ruleset
/// of the ledger's latest `QuorumBegin`: a rotation does not end a fraud dispute, so a dispute on any
/// ground other than `quorum_expired` freezes co-signing whatever its `last_valid_sequence`.
pub fn ruleset_fraud_survives_rotation(ruleset_name: &str) -> bool {
    carries_v8_rules(ruleset_name)
}

/// DEP-06 §Phase 4 under `strict-lottery-v8` (ruled 2026-11-10): a `DisputeAcquire` moves custody
/// only once its `claim_txid` is confirmed on chain.
pub fn ruleset_acquire_on_confirm(ruleset_name: &str) -> bool {
    carries_v8_rules(ruleset_name)
}

/// DEP-05 §When a `quorum_expired` dispute ends, under `strict-lottery-v8` (ruled 2026-11-15, an
/// amendment to REVIEW 11), judged under the ruleset at the dispute's fork point: a
/// re-establishment ends an expiry dispute only once its spend of the vault confirms. A recorded
/// `QuorumBegin` that is still unspent leaves the dispute standing, and the race goes on.
pub fn ruleset_expiry_ends_on_spend(ruleset_name: &str) -> bool {
    carries_v8_rules(ruleset_name)
}

/// DEP-06 §Spend challenge, `strict-lottery-v8` (ruled 2026-11-19): a rotating `QuorumBegin`
/// that names this ruleset also answers a spend of its rung when its cosignatures met the
/// ledger's own DEP-05 requirement at the height it was recorded, below the spent tier's floor.
/// Gated on the ANSWERING `QuorumBegin`'s ruleset. Shared with cl-deposits'
/// `:recorded-threshold-answer`; vector `rotation_answer_floor.json`.
pub fn ruleset_recorded_threshold_answer(ruleset_name: &str) -> bool {
    carries_v8_rules(ruleset_name)
}

/// DEP-06 §Authorised confiscation, the lottery's participant set: under a ruleset with the
/// strict lottery, no participant may be in `accused` (the keys the dispute's own grounds
/// convict, with the operator at the fork point); under any other, every set is admissible
/// here (the subset-of-the-arms rule is checked by the rebuild). Shared with cl-deposits'
/// `lottery-admissible-p`; vector: the `judge` cases of `lottery_accused.txt`.
pub fn lottery_admissible<K: PartialEq>(
    ruleset_name: &str,
    participants: &[K],
    accused: &[K],
) -> bool {
    !ruleset_strict_lottery(ruleset_name) || participants.iter().all(|p| !accused.contains(p))
}

/// The lottery's recovery voters under `strict-lottery-v8` (provisional, cl-deposits
/// `docs/REVIEW.md`): the governing quorum's voters without `accused` (the keys the dispute's own
/// grounds convict), and the threshold over what remains, the strict majority (`0` when none
/// remain: the lottery then has only its full-set leaf). Pass an empty `accused` under an earlier
/// ruleset. Shared with cl-deposits' `strict-voters`; vector `lottery_voters_accused.txt`.
pub fn strict_voters<K: PartialEq + Clone>(voters: &[K], accused: &[K]) -> (Vec<K>, usize) {
    let v: Vec<K> = voters
        .iter()
        .filter(|k| !accused.contains(k))
        .cloned()
        .collect();
    let t = if v.is_empty() { 0 } else { v.len() / 2 + 1 };
    (v, t)
}

/// DEP-18 gated rules of `anchor-ladder-v5`. Each is dormant under any other
/// ruleset, and under none (`""`, a ledger before its first ruleset).
pub fn ruleset_requires_signed_header(ruleset_name: &str) -> bool {
    carries_v5_rules(ruleset_name)
}
/// Born expired (DEP-05), judged under the ruleset the `QuorumBegin` names.
pub fn ruleset_forbids_born_expired(ruleset_name: &str) -> bool {
    carries_v5_rules(ruleset_name)
}
/// The collateral floor (DEP-05), judged under the ruleset the `QuorumBegin` names.
pub fn ruleset_requires_collateral_floor(ruleset_name: &str) -> bool {
    carries_v5_rules(ruleset_name)
}
/// Proof 10 and spend challenges (DEP-06), judged under the ruleset of the
/// vault's governing `QuorumBegin`.
pub fn ruleset_proves_vault_spends(ruleset_name: &str) -> bool {
    carries_v5_rules(ruleset_name)
}

/// Whether a ledger's active ruleset REQUIRES a balance commitment on every
/// balance-touching op (DEP-02 §Balance Commitments, `MissingBalanceCommitment`).
/// Version-gated per DEP-18: dormant until a ledger is upgraded to
/// `balance-commit-v4`, so commitment-less ops on legacy / `fee-cap-v3` ledgers
/// stay conforming. The *verify-when-present* rule (a declared commitment must
/// match the replayed state) is intrinsic to every ruleset and is NOT gated by
/// this — see `check_conformance`.
pub fn ruleset_requires_balance_commitments(ruleset_name: &str) -> bool {
    matches!(
        ruleset_name,
        "balance-commit-v4"
            | "balance-anchor-v6"
            | "grounded-arms-v7"
            | "strict-lottery-v8"
            | "yield-evidence-v9"
            | "confirmed-vault-v10"
    )
}

/// Whether this binary knows the named ruleset at all. Mirrors the
/// `deposits-core::ruleset` registry's `lookup`, kept here because conformance
/// (which can't depend on deposits-core) needs to reject a `QuorumUpgrade` to an
/// unknown target. Keep the two in sync when adding a ruleset.
pub fn ruleset_known(ruleset_name: &str) -> bool {
    !reserves_family(ruleset_name).is_empty()
}

/// The on-chain reserves-cascade family a ruleset belongs to (DEP-18). Two
/// rulesets in the same family produce byte-identical reserves UTXO scripts and
/// differ only in off-chain op rules, so a ledger may move between them with a
/// cheap `QuorumUpgrade` (no reserves move). Returns "" for unknown names.
/// Mirrors `deposits-core::ruleset`'s reserves factories: `fee-cap-v3` reuses
/// the `cltv-offset-v2` cascade.
pub fn reserves_family(ruleset_name: &str) -> &'static str {
    match ruleset_name {
        "cltv-offset-v2"
        | "fee-cap-v3"
        | "balance-commit-v4"
        | "anchor-ladder-v5"
        | "balance-anchor-v6"
        | "grounded-arms-v7"
        | "strict-lottery-v8"
        | "yield-evidence-v9"
        | "confirmed-vault-v10" => "cltv-offset-v2",
        _ => "",
    }
}

/// DEP-18 (consensus) verdict on naming a ruleset. Rulesets are named, not
/// ordered: nothing here compares names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulesetVerdict {
    Ok,
    /// Not in the registry.
    Unknown,
    /// A `QuorumUpgrade` target in a different reserves-cascade family (only a
    /// `QuorumBegin` may cross families).
    Family,
    /// A member did not declare the named ruleset.
    Unsupported,
}

fn every_declares(ruleset: &str, declarations: &[Vec<String>]) -> bool {
    declarations.iter().all(|d| d.iter().any(|s| s == ruleset))
}

/// DEP-18: a `QuorumBegin` naming `ruleset` that seats members with `declarations`.
pub fn seat_verdict(ruleset: &str, declarations: &[Vec<String>]) -> RulesetVerdict {
    if !ruleset_known(ruleset) {
        RulesetVerdict::Unknown
    } else if !every_declares(ruleset, declarations) {
        RulesetVerdict::Unsupported
    } else {
        RulesetVerdict::Ok
    }
}

/// DEP-18: a `QuorumUpgrade` from `from` ("" for none) to `to`, with the current
/// quorum's `declarations`.
pub fn upgrade_verdict(from: &str, to: &str, declarations: &[Vec<String>]) -> RulesetVerdict {
    if !ruleset_known(to) {
        RulesetVerdict::Unknown
    } else if reserves_family(to) != reserves_family(from) {
        RulesetVerdict::Family
    } else if !every_declares(to, declarations) {
        RulesetVerdict::Unsupported
    } else {
        RulesetVerdict::Ok
    }
}

/// The reference policy's target (DEP-18 §operator policy step 1): what a quorum moves to when
/// every member declares it.
pub const POLICY_TARGET_RULESET: &str = YIELD_EVIDENCE_V9;
/// The ruleset a new ledger's `LedgerOpen` names: the policy target, as cl-deposits'
/// `+current-ruleset+` is both.
pub const NEW_LEDGER_RULESET: &str = POLICY_TARGET_RULESET;

/// DEP-18 §operator policy, not consensus: the ruleset an operator names at its
/// next `QuorumBegin`. `yield-evidence-v9` when every member declares it, else
/// `strict-lottery-v8`, else `grounded-arms-v7`, else `balance-anchor-v6` when every member declares it;
/// otherwise a `balance-commit-v4` ledger keeps it (`anchor-ladder-v5` lacks
/// `MissingBalanceCommitment`), any other moves to `anchor-ladder-v5` when every
/// member declares it; else the current ruleset, else `cltv-offset-v2`.
pub fn planned_ruleset(current: &str, declarations: &[Vec<String>]) -> String {
    // A ledger already on `confirmed-vault-v10` (named explicitly; no policy moves to it) keeps
    // it while every member declares it.
    if current == CONFIRMED_VAULT_V10 && every_declares(current, declarations) {
        current.to_string()
    } else if every_declares(POLICY_TARGET_RULESET, declarations) {
        POLICY_TARGET_RULESET.to_string()
    } else if every_declares(STRICT_LOTTERY_V8, declarations) {
        STRICT_LOTTERY_V8.to_string()
    } else if every_declares(GROUNDED_ARMS_V7, declarations) {
        GROUNDED_ARMS_V7.to_string()
    } else if every_declares(BALANCE_ANCHOR_V6, declarations) {
        BALANCE_ANCHOR_V6.to_string()
    } else if current == "balance-commit-v4" {
        current.to_string()
    } else if every_declares(ANCHOR_LADDER_V5, declarations) {
        ANCHOR_LADDER_V5.to_string()
    } else if !current.is_empty() {
        current.to_string()
    } else {
        "cltv-offset-v2".to_string()
    }
}

/// DEP-18 §operator policy, not consensus: the ruleset a consent request proposes to one
/// member. A proposal is not the QuorumBegin's choice ([`planned_ruleset`] over every member's
/// fresh declaration), and a member may refuse a proposal it does not support, as releases
/// before balance-anchor-v6 do. So the operator proposes only what the member is known to
/// support: the policy target for that member when its last signed `declaration` (None if none
/// is known) lists it, otherwise the ledger's `current` ruleset, else cltv-offset-v2. Without
/// this an upgraded operator proposed balance-anchor-v6 to members still on an older release,
/// which refused, and its rotations failed while versions were mixed (signet soak, 2026-10-30).
pub fn proposed_ruleset(current: &str, declaration: Option<&[String]>) -> String {
    if let Some(decl) = declaration.filter(|d| !d.is_empty()) {
        let target = planned_ruleset(current, &[decl.to_vec()]);
        if decl.iter().any(|r| r == &target) {
            return target;
        }
    }
    if !current.is_empty() {
        current.to_string()
    } else {
        "cltv-offset-v2".to_string()
    }
}

// ============================================================================
// DEP-20 §3 exits
// ============================================================================

/// A pending ExitRequest, keyed in `pending_exits` by its update's `chain_hash`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingExit {
    pub deposit_id: DepositId,
    pub amount: u64,
    pub exit_address: Vec<u8>,
    pub expires_at: Option<u32>,
    pub block_height: u32,
    pub seq: u64,
}

/// DEP-05 §When a rotation takes effect (`confirmed-vault-v10`): a rotating QuorumBegin recorded
/// and not yet confirmed. What it would do was judged when it was recorded (on a copy of the
/// ledger); `RotationConfirm` does it from what is kept here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRotation {
    /// The QuorumBegin update's content hash (`note_quorum_begin` fills it in).
    pub hash: [u8; 32],
    /// Its sequence and block height.
    pub seq: u64,
    pub block_height: u32,
    /// The txids of its rungs (`rotation_rungs`; without them, `new_outpoint_txid`).
    pub rungs: Vec<[u8; 32]>,
    /// The quorum it seats.
    pub promoted: Vec<QuorumMember>,
    /// The exit requests it settles: neither cancelled nor released while it is pending.
    pub exit_ids: Vec<[u8; 32]>,
    /// What it pays deposits from its dormancy outputs and migration manifest (held).
    pub holds: Vec<(DepositId, u64)>,
    /// Everything it pays out of the ledger's obligations (exits and holds).
    pub paid: u64,
    /// Its vault's reserves (`amount`).
    pub reserves: u64,
    /// Whether it consumes the outstanding dormancy notice, and splices in a credited migration.
    pub consumes_notice: bool,
    pub splices: bool,
    /// The terms it seats.
    pub reserves_key: String,
    pub collateral_amount: u64,
    pub quorum_expiry: Option<u32>,
    pub max_op_expiry_blocks: Option<u32>,
    pub ruleset: String,
    pub reference_feerate: Option<u32>,
    pub dormancy_blocks: u32,
    pub dormancy_notice_blocks: u32,
}

thread_local! {
    /// Set while a pending rotation is judged on a copy of the ledger: its QuorumBegin applies
    /// as if in effect.
    static SEATING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// DEP-05 §When a rotation takes effect: whether a member cosigns `RotationConfirm` `op`.
/// `pending` is the ledger's pending rotations as (QuorumBegin content hash, rung txids);
/// `observed` the block (height, hash) the member's chain holds the rung in, `None` when it has
/// not seen it confirmed; `tip` its chain tip and `depth` the confirmations it requires of a
/// vault. Shared with cl-deposits (`rotation-confirm-verdict`), vector rotation_confirm_cosign.json.
pub fn rotation_confirm_verdict(
    ruleset: &str,
    pending: &[([u8; 32], Vec<[u8; 32]>)],
    op: &crate::messages::LedgerOperation,
    observed: Option<(u32, [u8; 32])>,
    tip: u32,
    depth: u32,
) -> (CosignVerdict, String) {
    let crate::messages::LedgerOperation::RotationConfirm {
        confirmed_quorum_begin,
        confirmed_rung_txid,
        confirmed_block_height,
        confirmed_block_hash,
    } = op
    else {
        return (CosignVerdict::Refuse, "not a RotationConfirm".into());
    };
    if !ruleset_confirmed_rotation(ruleset) {
        return (
            CosignVerdict::Refuse,
            "RotationConfirm exists only under a ruleset with confirmed rotations".into(),
        );
    }
    let Some((_, rungs)) = pending.iter().find(|(h, _)| h == confirmed_quorum_begin) else {
        return (CosignVerdict::Refuse, "it names no pending rotation".into());
    };
    if !rungs.contains(confirmed_rung_txid) {
        return (
            CosignVerdict::Refuse,
            "the rung is not one of the rotation's".into(),
        );
    }
    let Some((height, hash)) = observed else {
        return (
            CosignVerdict::Retry,
            "our chain has not seen the rung confirmed".into(),
        );
    };
    if height != *confirmed_block_height || hash != *confirmed_block_hash {
        return (
            CosignVerdict::Refuse,
            "our chain holds the rung in another block".into(),
        );
    }
    let confs = (tip as i64 - height as i64 + 1).max(0);
    if confs < depth as i64 {
        return (
            CosignVerdict::Retry,
            format!("{} of {} confirmations", confs, depth),
        );
    }
    (CosignVerdict::Sign, String::new())
}

/// A member's answer to a cosign request it judges on its own chain's word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CosignVerdict {
    Sign,
    Refuse,
    /// Refused for now; asking again later may be signed.
    Retry,
}

impl CosignVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            CosignVerdict::Sign => "sign",
            CosignVerdict::Refuse => "refuse",
            CosignVerdict::Retry => "retry",
        }
    }
}

/// DEP-11 default `exit_cutoff_margin_blocks`.
pub const EXIT_CUTOFF_MARGIN_BLOCKS: u32 = 144;
/// DEP-20 §3: requests below 330 sats are carried, not settled (the P2TR/P2WSH floor; see
/// `dust_floor_sats` for every standard exit type).
pub const EXIT_DUST_MSATS: u64 = 330_000;

/// DEP-20 §3 exit addresses: the standard output types an exit, spin-out or migration may pay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitSpkType {
    P2pkh,
    P2sh,
    P2wpkh,
    P2wsh,
    P2tr,
}

/// The standard type of `spk`, or `None` for anything else (bare scripts, other witness
/// versions, OP_RETURN, malformed lengths), which would not relay.
pub fn spk_type(spk: &[u8]) -> Option<ExitSpkType> {
    match spk {
        [0x76, 0xa9, 20, rest @ ..] if rest.len() == 22 && rest[20] == 0x88 && rest[21] == 0xac => {
            Some(ExitSpkType::P2pkh)
        }
        [0xa9, 20, rest @ ..] if rest.len() == 21 && rest[20] == 0x87 => Some(ExitSpkType::P2sh),
        [0x00, 20, rest @ ..] if rest.len() == 20 => Some(ExitSpkType::P2wpkh),
        [0x00, 32, rest @ ..] if rest.len() == 32 => Some(ExitSpkType::P2wsh),
        [0x51, 32, rest @ ..] if rest.len() == 32 => Some(ExitSpkType::P2tr),
        _ => None,
    }
}

/// DEP-20 §3: the smallest output to `spk` that relays — Bitcoin Core's dust threshold at the
/// 3 sat/vB dust relay feerate: P2PKH 546, P2SH 540, P2WPKH 294, P2WSH 330, P2TR 330.
pub fn dust_floor_sats(spk: &[u8]) -> Option<u64> {
    Some(match spk_type(spk)? {
        ExitSpkType::P2pkh => 546,
        ExitSpkType::P2sh => 540,
        ExitSpkType::P2wpkh => 294,
        ExitSpkType::P2wsh | ExitSpkType::P2tr => 330,
    })
}

/// `spk` is a standard exit type and `sats` clears its dust floor.
pub fn standard_output(spk: &[u8], sats: u64) -> bool {
    dust_floor_sats(spk).is_some_and(|f| sats >= f)
}

/// The update envelope an operation is applied under (block height, sequence, chain_hash):
/// ExitRequest ids, expiry and the exit due set need it, and `apply_in_place` sees only the op.
#[derive(Clone, Copy, Debug, Default)]
pub struct ApplyCtx {
    pub height: u32,
    pub seq: u64,
    pub hash: [u8; 32],
}

thread_local! {
    static APPLY_CTX: std::cell::Cell<ApplyCtx> = std::cell::Cell::new(ApplyCtx::default());
}

/// Run `f` with `ctx` as the apply context (restored afterwards).
pub fn with_apply_ctx<R>(ctx: ApplyCtx, f: impl FnOnce() -> R) -> R {
    let prev = APPLY_CTX.with(|c| c.replace(ctx));
    let r = f();
    APPLY_CTX.with(|c| c.set(prev));
    r
}

fn apply_ctx() -> ApplyCtx {
    APPLY_CTX.with(|c| c.get())
}

// ============================================================================
// Ledger State
// ============================================================================

/// Complete state of a Bitcoin Deposits ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerState {
    /// Unique ledger identifier (hash of operator + reserves + genesis_block).
    /// This is fixed at genesis and survives operator changes during recovery.
    #[serde(with = "serde_32")]
    pub ledger_id: [u8; 32],
    /// Block height when this ledger was opened.
    /// Used in ledger_id computation and for historical reference.
    pub genesis_block: u32,
    /// Operator's public key.
    #[serde(with = "serde_pubkey")]
    pub operator_key: PublicKey,
    /// Reserves identifier (UTXO address for BDK, partner pubkey string for LDK).
    pub reserves_key: String,
    /// Reserves outpoint ("txid:vout") that backs this ledger.
    /// Used to distinguish reserves when multiple share the same P2WSH address.
    #[serde(default)]
    pub reserves_outpoint: Option<String>,
    /// All deposits in this ledger, keyed by deposit_id.
    ///
    /// `im::OrdMap` (persistent B-tree): `clone()` is O(1) structural sharing,
    /// so the per-op `LedgerState` clone on speculative/verify/re-import paths
    /// doesn't copy the whole map. Mutation is O(log n) copy-on-write.
    #[serde(with = "serde_deposit_id_map")]
    pub deposits: im::OrdMap<DepositId, Deposit>,
    /// Reserves amount backing this ledger (deposit capacity, millisatoshis).
    /// Set at LedgerOpen, updated at QuorumBegin during reserves rotation.
    #[serde(default)]
    pub reserves_amount: u64,
    /// Collateral amount (security bond, millisatoshis).
    /// Set at LedgerOpen, updated at QuorumBegin. reserves + collateral = UTXO value.
    #[serde(default)]
    pub collateral_amount: u64,
    /// Quorum lifecycle state (PreQuorum → Active → Expired).
    /// Determines co-signature requirements and allowed operation types.
    #[serde(default)]
    pub quorum_state: QuorumState,
    /// Active quorum members (confirmed by QuorumBegin).
    /// These are the members whose co-signatures are required for operations.
    #[serde(default)]
    pub quorum_members: Vec<QuorumMember>,
    /// Next quorum members (added by QuorumAddMember, awaiting QuorumBegin).
    /// Promoted to quorum_members when QuorumBegin is applied.
    #[serde(default)]
    pub next_quorum_members: Vec<QuorumMember>,
    /// Block height when the current quorum expires (from QuorumBegin).
    #[serde(default)]
    pub quorum_expiry: Option<u32>,
    /// DEP-05 §Operation expiry window: the active quorum's `max_op_expiry_blocks`
    /// (QuorumBegin TLV 375); `None` when its QuorumBegin carried none. Cosign policy
    /// only: no conformance rule reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_op_expiry_blocks: Option<u32>,
    /// Block height at which the active quorum's `QuorumBegin` was
    /// committed. With `quorum_expiry` this gives the full quorum
    /// *duration* (expiry − begin). Stamped from the update envelope on
    /// commit/replay (the block height isn't carried in the op itself),
    /// so it's `None` until a QuorumBegin lands or on legacy states
    /// reconstructed without block context.
    #[serde(default)]
    pub quorum_begin_block: Option<u32>,
    /// Sequence number of that `QuorumBegin` update — the entry that
    /// established the active quorum. Lets clients jump straight to it.
    #[serde(default)]
    pub quorum_begin_sequence: Option<u64>,
    /// Content hash of that `QuorumBegin` update (the entry's id on the
    /// hash chain), for linking back to it in explorers.
    #[serde(default)]
    pub quorum_begin_hash: Option<[u8; 32]>,
    /// Protocol-ruleset name this ledger is currently governed by.
    /// Set from `QuorumBegin.protocol_version` (required); empty before the
    /// first `QuorumBegin`.
    #[serde(default = "default_ruleset_name")]
    pub active_ruleset_name: String,
    /// Pending conditional transfers between deposits.
    /// Key is the transfer_id (hash of the signing message).
    #[serde(with = "serde_transfer_id_map", default)]
    pub pending_transfers: HashMap<[u8; 32], PendingTransfer>,
    /// Open outbound invoice locks awaiting fulfill or fail.
    /// Key is the payment_id (payment hash). Populated by InvoiceLock,
    /// removed by InvoiceFulfill or InvoiceFail.
    #[serde(with = "serde_transfer_id_map", default)]
    pub open_invoice_locks: HashMap<[u8; 32], OpenInvoiceLock>,
    /// Pending on-chain withdrawals awaiting fulfill or fail.
    /// Key is the withdrawal_id. Populated by OnchainLock, removed by
    /// OnchainFulfill or OnchainFail. Stored so the resolving op (which
    /// only carries withdrawal_id) can recover the locked amount.
    #[serde(with = "serde_transfer_id_map", default)]
    pub pending_withdrawals: HashMap<[u8; 32], PendingWithdrawal>,
    /// Payment hashes that have been credited (InvoiceCredit).
    /// Prevents double-crediting the same lightning payment.
    ///
    /// Append-only (a hash goes in at credit time and is never removed), so an
    /// `im::OrdSet` (persistent B-tree) is the natural fit: clone shares all
    /// prior entries O(1); each credit adds a version pointing at the old. This
    /// set grows one-per-payment and was the dominant per-op clone cost.
    #[serde(default)]
    pub credited_payments: im::OrdSet<String>,
    /// Cached sum of every deposit's `balance` — the operator's total obligation.
    /// Maintained incrementally by `apply_in_place` (the sole production site
    /// that mutates deposit balances) so the reserve-sufficiency conformance
    /// check is O(1) instead of an O(#deposits) fold per credit/withdraw/transfer
    /// op. `total_deposit_balance()` returns this; `fold_deposit_balance()` is
    /// the O(#deposits) ground truth used by the debug-build drift assertion and
    /// `rebuild_balance_cache()`. `#[serde(default)]`: pre-cache ledgers load
    /// with 0, then every production load path (startup replay, from_export,
    /// recompute_state) rebuilds state through `apply_in_place` from genesis,
    /// which repopulates it correctly.
    #[serde(default)]
    pub total_deposit_balance: u64,
    /// Running total of fees the operator has accrued on this ledger
    /// (msats), across both maintenance fees (FeeCollect) and per-transfer
    /// fees captured on TransferComplete. On-chain withdrawal fees are
    /// *not* included — those go to miners, not the operator.
    ///
    /// This is the substrate for quorum-member compensation payouts. It is
    /// monotonically non-decreasing; a future payout operation will be
    /// responsible for debiting it.
    #[serde(default)]
    pub fees_accumulated: u64,
    /// Current sequence number.
    pub sequence: u64,
    /// Hash chain tip — SHA256(prev_hash || update_message) for the latest update.
    #[serde(with = "serde_32", alias = "hash")]
    pub chain_tip_hash: [u8; 32],
    /// Quorums we have joined as a monitoring member.
    /// Records our commitment to monitor other operators' ledgers.
    #[serde(default)]
    pub joined_quorums: Vec<QuorumMembership>,
    // ========================================================================
    // Dispute State
    // ========================================================================
    /// Current dispute state of the ledger.
    /// Determines which operations are allowed and signature requirements.
    #[serde(default)]
    pub dispute_state: DisputeState,
    /// DEP-06 Phase 4 (strict-lottery-v8): the re-arm round of this fork's latest
    /// DisputeArmed (`rearm_round`, TLV 366; round 1 when absent), `None` before any arm.
    /// A DisputeAcquire leaves it set, so a later round can still reopen an acquire whose
    /// claim never confirmed (vector `dispute_rearm.json`).
    #[serde(default)]
    pub arm_round: Option<u32>,
    /// The pubkey that signed the last update.
    /// All subsequent updates must be signed by this same pubkey (except DisputeEnter).
    /// For Normal state this is typically the operator; for Disputed/Ready it's the dispute opener.
    #[serde(with = "serde_pubkey", default = "default_parent_pubkey")]
    pub parent_pubkey: PublicKey,
    /// Quorum members at the point of the last DisputeEnter.
    /// Used to verify that DisputeEnter signers were actually quorum members at the fork point.
    /// Only populated when dispute_state != Normal.
    #[serde(default)]
    pub quorum_at_fork: Vec<QuorumMember>,
    /// Where the dispute of the latest `DisputeAcquire` forked: custody changed hands there, and
    /// no dispute of the deposed operator's chain concerns this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_fork_sequence: Option<u64>,
    /// The sequence of that `DisputeAcquire`: the first of the custodian's own part of the chain. A
    /// dispute that forks below it is over ([`Self::custody_start`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_acquired_sequence: Option<u64>,
    /// Sequence number of the last valid update before the dispute.
    /// Used for dispute validation.
    #[serde(default)]
    pub dispute_fork_sequence: u64,
    /// DEP-20 §3 pending exit requests (id = the ExitRequest update's chain_hash).
    #[serde(with = "serde_transfer_id_map", default)]
    pub pending_exits: HashMap<[u8; 32], PendingExit>,
    /// A QuorumBegin vault the next QuorumBegin rotates (cleared by DisputeAcquire).
    #[serde(default)]
    pub vault_current: bool,
    /// DEP-05 §When a rotation takes effect (`confirmed-vault-v10`): rotating QuorumBegins
    /// recorded and not yet confirmed. The quorum, vault and terms in effect are the last
    /// confirmed one's (`quorum_begin_sequence` names it).
    #[serde(default)]
    pub pending_rotations: Vec<PendingRotation>,
    /// The governing QuorumBegin's reference_feerate_sat_vb (DEP-03; None = 2 sat/vB).
    #[serde(default)]
    pub reference_feerate: Option<u32>,
    /// DEP-20 §8 parameters in force (the largest the promoted members declared).
    #[serde(default = "dormancy_blocks_default")]
    pub dormancy_blocks: u32,
    #[serde(default = "dormancy_notice_blocks_default")]
    pub dormancy_notice_blocks: u32,
    /// The outstanding DormancyNotice: (its block height, rotation_height).
    #[serde(default)]
    pub dormancy_notice: Option<(u32, u32)>,
    /// DEP-20 §8.3 source: the outstanding notice's migration, if it names a receiver.
    #[serde(default)]
    pub migration: Option<MigrationNotice>,
    /// DEP-20 §8.3 receiver: our outstanding DormancyAccept.
    #[serde(default)]
    pub dormancy_accept: Option<AcceptState>,
    /// DEP-20 §8.3: SHA256 of the outstanding notice's operation encoding (what the consuming
    /// QuorumBegin records as consumed_notice).
    #[serde(default)]
    pub notice_id: Option<[u8; 32]>,
    /// DEP-06: the confiscation a custody change followed (DisputeAcquire, TLV 352).
    #[serde(default)]
    pub confiscation_txid: Option<[u8; 32]>,
}

/// DEP-20 §8.3: what a source's DormancyNotice commits to migrate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationNotice {
    #[serde(with = "serde_pubkey")]
    pub receiver: PublicKey,
    pub manifest: Vec<DepositId>,
    pub spk: Vec<u8>,
    pub total: u64,
    pub premium: u64,
    /// The accept's expires_at_height: nothing migrates at or past it.
    #[serde(default)]
    pub expires: u32,
}

/// DEP-20 §8.3: a receiver's accept, its reservation and (after the first credit) the outpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptState {
    pub manifest_hash: [u8; 32],
    pub spk: Vec<u8>,
    pub total: u64,
    pub expires: u32,
    pub premium_deposit: Option<DepositId>,
    /// DEP-20 §8.3 (TLV 354): the source ledger, so members can find its notice.
    #[serde(default)]
    pub source: Option<[u8; 32]>,
    /// Resolved by a MigrationCredit (positive evidence from the source).
    #[serde(default)]
    pub resolved: bool,
    pub outpoint: Option<([u8; 32], u32)>,
}

/// The confiscation's feerate (both implementations build it at the DEP-03 default).
pub const CONFISCATION_FEERATE_SAT_VB: u64 = 2;

/// DEP-06 §Confiscation obligations: the splice-out a confiscation pays an owed entry — its
/// `pk(K)` key-path script and `floor(amount/1000) − feerate × 43` when that is at least 330;
/// `None` (residue) otherwise.
pub fn owed_spk_sats(e: &crate::messages::ManifestEntry) -> Option<(bitcoin::ScriptBuf, u64)> {
    let spk = pk_key_path_spk(&e.descriptor)?;
    let sats = (e.amount / 1000).checked_sub(CONFISCATION_FEERATE_SAT_VB * 43)?;
    (sats >= 330).then_some((spk, sats))
}

/// DEP-06: the `entries` no output of `tx` pays (the splice-out rule's script and value).
pub fn unpaid_entries(
    entries: &[crate::messages::ManifestEntry],
    tx: &bitcoin::Transaction,
) -> Vec<crate::messages::ManifestEntry> {
    entries
        .iter()
        .filter(|e| match owed_spk_sats(e) {
            Some((spk, sats)) => !tx
                .output
                .iter()
                .any(|o| o.script_pubkey == spk && o.value.to_sat() == sats),
            None => true,
        })
        .cloned()
        .collect()
}

/// DEP-20 §8.3 / DEP-06: a source's signed notice carrying an accept of a ledger and the source
/// QuorumBegin that consumed it.
#[derive(Clone, Debug)]
pub struct MigrationEvidence {
    pub manifest_hash: [u8; 32],
    pub premium: Option<u64>,
    pub qb_update: crate::types::SignedLedgerUpdate,
    /// The QuorumBegin migrates to the accept's signer.
    pub to_us: bool,
    pub migrated: Vec<crate::messages::ManifestEntry>,
    pub txid: [u8; 32],
    pub vout: u32,
}

/// Validate a source's notice and consuming QuorumBegin against `ledger_id` (the accept's
/// ledger): both operator-signed by one operator on one ledger, the QuorumBegin later and naming
/// the notice. Mirrors cl-deposits' `migration-evidence`.
pub fn migration_evidence(
    ledger_id: &[u8; 32],
    notice_bytes: &[u8],
    qb_bytes: &[u8],
) -> Result<MigrationEvidence, String> {
    use crate::messages::LedgerOperation;
    use crate::types::SignedLedgerUpdate;
    use crate::TlvDecode;
    let (Ok(nu), Ok(qu)) = (
        SignedLedgerUpdate::tlv_decode(notice_bytes),
        SignedLedgerUpdate::tlv_decode(qb_bytes),
    ) else {
        return Err("the source updates do not decode".into());
    };
    let (Ok(notice), Ok(qb)) = (
        LedgerOperation::tlv_decode(&nu.message),
        LedgerOperation::tlv_decode(&qu.message),
    ) else {
        return Err("the source updates do not decode".into());
    };
    let LedgerOperation::DormancyNotice {
        dormancy_accept: Some(acc_bytes),
        manifest_hash: Some(manifest_hash),
        premium,
        ..
    } = notice
    else {
        return Err("the notice does not carry this ledger's accept".into());
    };
    let acc = SignedLedgerUpdate::tlv_decode(&acc_bytes)
        .map_err(|_| "the notice does not carry this ledger's accept".to_string())?;
    if nu.verify_operator_signature().is_err() || acc.ledger_id != *ledger_id {
        return Err("the notice does not carry this ledger's accept".into());
    }
    let notice_id: [u8; 32] = sha256::Hash::hash(&nu.message).to_byte_array();
    let LedgerOperation::QuorumBegin {
        consumed_notice,
        migration_manifest,
        migration_receiver,
        migration_vout,
        new_outpoint_txid,
        ..
    } = qb
    else {
        return Err("the QuorumBegin did not consume that notice".into());
    };
    if qu.verify_operator_signature().is_err()
        || qu.operator_id != nu.operator_id
        || qu.ledger_id != nu.ledger_id
        || qu.sequence_number <= nu.sequence_number
        || consumed_notice != Some(notice_id)
    {
        return Err("the QuorumBegin did not consume that notice".into());
    }
    let to_us = !migration_manifest.is_empty() && migration_receiver == Some(acc.operator_id);
    Ok(MigrationEvidence {
        manifest_hash,
        premium,
        qb_update: qu,
        to_us,
        migrated: migration_manifest,
        txid: new_outpoint_txid,
        vout: migration_vout.unwrap_or(0),
    })
}

/// DEP-20 §8.3: an accept stays outstanding to `expires_at_height + 6`.
pub const ACCEPT_GRACE_BLOCKS: u32 = 6;

impl AcceptState {
    /// Outstanding at `height`: unresolved and below `expires + 6` — it reserves capacity and
    /// freezes the receiver's rotation.
    pub fn outstanding(&self, height: u32) -> bool {
        !self.resolved && height < self.expires.saturating_add(ACCEPT_GRACE_BLOCKS)
    }
}

/// DEP-20 §8.3 (L4): `qb` is a QuorumBegin signed by `receiver` on the accept's ledger at a lower
/// sequence, cosigned by a strict majority of its quorum_members, and `accept` carries valid
/// cosignatures from a strict majority of those members.
pub fn quorum_backed_accept(
    accept: &crate::types::SignedLedgerUpdate,
    qb: &crate::types::SignedLedgerUpdate,
    receiver: &PublicKey,
) -> Result<(), String> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    let Ok(LedgerOperation::QuorumBegin { quorum_members, .. }) =
        LedgerOperation::tlv_decode(&qb.message)
    else {
        return Err("receiver_quorum_begin is not a QuorumBegin".into());
    };
    let members: Vec<PublicKey> = quorum_members.iter().map(|m| m.pubkey).collect();
    if members.is_empty() {
        return Err("receiver_quorum_begin is not a QuorumBegin".into());
    }
    if qb.operator_id != *receiver || qb.verify_operator_signature().is_err() {
        return Err("receiver_quorum_begin is not signed by the receiver".into());
    }
    if qb.ledger_id != accept.ledger_id || qb.sequence_number >= accept.sequence_number {
        return Err("receiver_quorum_begin is not an earlier update of the accept's ledger".into());
    }
    let majority = |u: &crate::types::SignedLedgerUpdate| {
        use bitcoin::secp256k1::{schnorr::Signature, Message};
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        let mut seen: Vec<PublicKey> = Vec::new();
        for c in &u.cosignatures {
            if !members.contains(&c.cosigner_pubkey) || seen.contains(&c.cosigner_pubkey) {
                continue;
            }
            let ok = Signature::from_slice(&c.cosign_signature).is_ok_and(|sig| {
                secp.verify_schnorr(
                    &sig,
                    &Message::from_digest(u.cosign_digest(&c.member_ledger_hash)),
                    &c.cosigner_pubkey.x_only_public_key().0,
                )
                .is_ok()
            });
            if ok {
                seen.push(c.cosigner_pubkey);
            }
        }
        seen.len() > members.len() / 2
    };
    if !majority(qb) {
        return Err("receiver_quorum_begin lacks its quorum's majority".into());
    }
    if !majority(accept) {
        return Err("the accept lacks a majority of the receiver's quorum".into());
    }
    Ok(())
}

pub const DORMANCY_BLOCKS_DEFAULT: u32 = 26280;
pub const DORMANCY_NOTICE_BLOCKS_DEFAULT: u32 = 2016;
fn dormancy_blocks_default() -> u32 {
    DORMANCY_BLOCKS_DEFAULT
}
fn dormancy_notice_blocks_default() -> u32 {
    DORMANCY_NOTICE_BLOCKS_DEFAULT
}

/// DEP-20 §8: a pk(K) deposit's address, the key-path P2TR with K's x-only key internal.
pub fn pk_key_path_spk(descriptor: &str) -> Option<bitcoin::ScriptBuf> {
    let hex_key = descriptor.strip_prefix("pk(")?.strip_suffix(')')?;
    if hex_key.len() != 66 {
        return None;
    }
    let pk = PublicKey::from_slice(&hex::decode(hex_key).ok()?).ok()?;
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    Some(bitcoin::ScriptBuf::new_p2tr(
        &secp,
        pk.x_only_public_key().0,
        None,
    ))
}

impl LedgerState {
    /// The sequence of the latest `DisputeAcquire` on this chain, 0 when custody has never moved.
    /// A dispute forking below it ended with it. A state saved before
    /// [`Self::custody_acquired_sequence`] was kept gives the lowest it can be: the winner's
    /// `DisputeEnter`, `DisputeArmed` and `DisputeAcquire` follow the fork point.
    pub fn custody_start(&self) -> u64 {
        self.custody_acquired_sequence
            .or(self.custody_fork_sequence.map(|f| f + 3))
            .unwrap_or(0)
    }

    /// Compute a ledger_id from its genesis parameters.
    ///
    /// The ledger_id is SHA256(operator_key || reserves_key || genesis_block).
    /// This is fixed at genesis and survives operator changes during recovery.
    pub fn compute_ledger_id(
        operator_key: &PublicKey,
        reserves_key: &str,
        genesis_block: u32,
    ) -> [u8; 32] {
        use bitcoin::hashes::{sha256, Hash};
        let mut preimage = Vec::new();
        preimage.extend_from_slice(&operator_key.serialize());
        preimage.extend_from_slice(reserves_key.as_bytes());
        preimage.extend_from_slice(&genesis_block.to_le_bytes());
        sha256::Hash::hash(&preimage).to_byte_array()
    }

    /// Create a new empty ledger state.
    pub fn new(operator_key: PublicKey, reserves_key: String, genesis_block: u32) -> Self {
        let ledger_id = Self::compute_ledger_id(&operator_key, &reserves_key, genesis_block);
        Self {
            ledger_id,
            genesis_block,
            operator_key,
            reserves_key,
            reserves_outpoint: None,
            deposits: im::OrdMap::new(),
            reserves_amount: 0,
            quorum_state: QuorumState::PreQuorum,
            quorum_members: Vec::new(),
            next_quorum_members: Vec::new(),
            quorum_expiry: None,
            max_op_expiry_blocks: None,
            quorum_begin_block: None,
            quorum_begin_sequence: None,
            quorum_begin_hash: None,
            active_ruleset_name: default_ruleset_name(),
            collateral_amount: 0,
            pending_transfers: HashMap::new(),
            open_invoice_locks: HashMap::new(),
            pending_withdrawals: HashMap::new(),
            credited_payments: im::OrdSet::new(),
            total_deposit_balance: 0,
            fees_accumulated: 0,
            sequence: 0,
            chain_tip_hash: [0u8; 32],
            joined_quorums: Vec::new(),
            dispute_state: DisputeState::Normal,
            arm_round: None,
            parent_pubkey: operator_key,
            quorum_at_fork: Vec::new(),
            custody_fork_sequence: None,
            custody_acquired_sequence: None,
            dispute_fork_sequence: 0,
            pending_exits: HashMap::new(),
            vault_current: false,
            pending_rotations: Vec::new(),
            reference_feerate: None,
            dormancy_blocks: DORMANCY_BLOCKS_DEFAULT,
            dormancy_notice_blocks: DORMANCY_NOTICE_BLOCKS_DEFAULT,
            dormancy_notice: None,
            migration: None,
            dormancy_accept: None,
            notice_id: None,
            confiscation_txid: None,
        }
    }

    /// DEP-03: the governing QuorumBegin's reference feerate, or 2 sat/vB when none is recorded.
    pub fn rotation_feerate(&self) -> u64 {
        self.reference_feerate.map_or(2, u64::from)
    }

    /// DEP-20 §8: 10 × 34 vB × the governing feerate, msat.
    pub fn dormancy_amount_msats(&self) -> u64 {
        10 * 34 * self.rotation_feerate() * 1000
    }

    /// DEP-20 §8.4: a spin-out's own cost (34-byte P2TR), paid from collateral.
    pub fn dormancy_cost(&self) -> u64 {
        self.rotation_feerate() * (9 + 34)
    }

    /// DEP-20 §8.2: if a rotating QuorumBegin at `height` consumes the outstanding notice, the
    /// addressable bucket deposits at or above the floor, ascending deposit id:
    /// (deposit_id, balance msat, address script).
    pub fn dormancy_spin_outs(&self, cutoff: u32) -> Vec<(DepositId, u64, bitcoin::ScriptBuf)> {
        let Some((notice_height, rotation_height)) = self.dormancy_notice else {
            return Vec::new();
        };
        if !self.vault_current || cutoff < rotation_height {
            return Vec::new();
        }
        let bound = notice_height.saturating_sub(self.dormancy_blocks);
        let floor = self.dormancy_amount_msats();
        let pending: std::collections::HashSet<DepositId> =
            self.pending_exits.values().map(|e| e.deposit_id).collect();
        let mut out: Vec<(DepositId, u64, bitcoin::ScriptBuf)> = self
            .deposits
            .iter()
            .filter(|(id, d)| {
                d.balance > 0
                    && d.locked_balance == 0
                    && !pending.contains(*id)
                    && d.last_signed_activity <= bound
                    && d.balance >= floor
            })
            .filter_map(|(id, d)| pk_key_path_spk(&d.descriptor).map(|s| (*id, d.balance, s)))
            .collect();
        out.sort_by_key(|(id, _, _)| *id);
        out
    }

    /// DEP-20 §8.3: at a rotating QuorumBegin with cutoff `cutoff` consuming a notice that names
    /// a receiver, the migrated deposits (manifest ∩ bucket, not spun out, ascending, capped by
    /// the accepted total), the receiver's script and the output in sats.
    pub fn dormancy_migration(
        &self,
        cutoff: u32,
        height: u32,
    ) -> Option<(Vec<crate::messages::ManifestEntry>, Vec<u8>, u64)> {
        let (notice_height, rotation_height) = self.dormancy_notice?;
        let m = self.migration.as_ref()?;
        // Nothing migrates at or past the accept's expiry.
        if !self.vault_current || cutoff < rotation_height || height >= m.expires {
            return None;
        }
        let bound = notice_height.saturating_sub(self.dormancy_blocks);
        let spun: std::collections::HashSet<DepositId> = self
            .dormancy_spin_outs(cutoff)
            .into_iter()
            .map(|(id, _, _)| id)
            .collect();
        let pending: std::collections::HashSet<DepositId> =
            self.pending_exits.values().map(|e| e.deposit_id).collect();
        let mut cands: Vec<(&DepositId, &Deposit)> = self
            .deposits
            .iter()
            .filter(|(id, d)| {
                d.balance > 0
                    && d.locked_balance == 0
                    && !pending.contains(*id)
                    && d.last_signed_activity <= bound
                    && !spun.contains(*id)
                    && m.manifest.contains(id)
            })
            .collect();
        cands.sort_by_key(|(id, _)| **id);
        let mut total = 0u64;
        let mut out = Vec::new();
        for (id, d) in cands {
            if total + d.balance + m.premium <= m.total {
                total += d.balance;
                out.push(crate::messages::ManifestEntry {
                    deposit_id: *id,
                    amount: d.balance,
                    fees: d.fees.clone(),
                    descriptor: d.descriptor.clone(),
                });
            }
        }
        // Below its dust floor the output would not relay: nothing migrates.
        if out.is_empty() || !standard_output(&m.spk, (total + m.premium) / 1000) {
            None
        } else {
            Some((out, m.spk.clone(), (total + m.premium) / 1000))
        }
    }

    /// DEP-20 §8.3: what a DormancyOffer offers at `height` — the dormant deposits a spin-out
    /// would not pay (no key-path address, or below the floor), ascending deposit id.
    pub fn dormancy_offer(&self, height: u32) -> Vec<crate::messages::ManifestEntry> {
        let bound = height.saturating_sub(self.dormancy_blocks);
        let floor = self.dormancy_amount_msats();
        let pending: std::collections::HashSet<DepositId> =
            self.pending_exits.values().map(|e| e.deposit_id).collect();
        // im::OrdMap iterates in key order: ascending deposit id.
        self.deposits
            .iter()
            .filter(|(id, d)| {
                d.balance > 0
                    && d.locked_balance == 0
                    && !pending.contains(*id)
                    && d.last_signed_activity <= bound
                    && (pk_key_path_spk(&d.descriptor).is_none() || d.balance < floor)
            })
            .map(|(id, d)| crate::messages::ManifestEntry {
                deposit_id: *id,
                amount: d.balance,
                fees: d.fees.clone(),
                descriptor: d.descriptor.clone(),
            })
            .collect()
    }

    /// DEP-20 §3: an exit output's own marginal cost, feerate × (9 + len(spk)) sats.
    pub fn exit_cost(&self, exit_address: &[u8]) -> u64 {
        self.rotation_feerate() * (9 + exit_address.len() as u64)
    }

    /// DEP-20 §3 due set at `height` under `cutoff`: pending requests appended at block
    /// height <= cutoff, at least its address type's dust floor after its own cost, unexpired,
    /// in append order.
    pub fn due_exits(&self, height: u32, cutoff: u32) -> Vec<([u8; 32], PendingExit)> {
        let mut due: Vec<([u8; 32], PendingExit)> = self
            .pending_exits
            .iter()
            .filter(|(_, e)| {
                e.block_height <= cutoff
                    && standard_output(
                        &e.exit_address,
                        (e.amount / 1000).saturating_sub(self.exit_cost(&e.exit_address)),
                    )
                    && e.expires_at.is_none_or(|x| x > cutoff)
            })
            .map(|(k, e)| (*k, e.clone()))
            .collect();
        due.sort_by_key(|(_, e)| e.seq);
        due
    }

    fn has_expired_exits(&self, height: u32) -> bool {
        self.pending_exits
            .values()
            .any(|e| e.expires_at.is_some_and(|x| x <= height))
    }

    /// DEP-20 §3 expiry: release every pending request with expires_at_height <= height.
    fn release_expired_exits(&mut self, height: u32) {
        // DEP-05: a request a pending rotation settles does not expire while it is pending.
        let settling = self.settling_exit_ids();
        let gone: Vec<[u8; 32]> = self
            .pending_exits
            .iter()
            .filter(|(k, e)| e.expires_at.is_some_and(|x| x <= height) && !settling.contains(k))
            .map(|(k, _)| *k)
            .collect();
        for k in gone {
            if let Some(e) = self.pending_exits.remove(&k) {
                if let Some(d) = self.deposits.get_mut(&e.deposit_id) {
                    d.unlock(e.amount);
                }
            }
        }
    }

    /// Record where the active quorum's `QuorumBegin` was committed. The
    /// block height / sequence / content hash live on the update
    /// envelope rather than the op, so the append + replay paths call
    /// this right after applying a QuorumBegin — mirrors how
    /// `opened_at_block` is stamped for DepositOpen.
    pub fn note_quorum_begin(&mut self, block_height: u32, sequence: u64, content_hash: [u8; 32]) {
        // DEP-05: a recorded (pending) rotation is not the QuorumBegin in effect.
        if let Some(p) = self
            .pending_rotations
            .iter_mut()
            .find(|p| p.seq == sequence)
        {
            p.hash = content_hash;
            p.block_height = block_height;
            return;
        }
        self.quorum_begin_block = Some(block_height);
        self.quorum_begin_sequence = Some(sequence);
        self.quorum_begin_hash = Some(content_hash);
    }

    /// One replay step: decode `update`'s operation, apply it in place, then
    /// run the post-hooks that need the update envelope (a DepositOpen's
    /// `opened_at_block`, a QuorumBegin's `note_quorum_begin`) and advance
    /// `sequence` / `chain_tip_hash`. Returns the decoded operation.
    ///
    /// Every replay from genesis goes through this (`Ledger::recompute_state`,
    /// the dispute fork's `fork_state_at`, the `NonConformingUpdate` verifier),
    /// so a state rebuilt for a proof is the state the ledger itself holds.
    /// On error nothing has been mutated.
    pub fn apply_update_in_place(
        &mut self,
        update: &crate::types::SignedLedgerUpdate,
    ) -> crate::DepositsResult<crate::messages::LedgerOperation> {
        use crate::messages::LedgerOperation;
        use crate::tlv::TlvDecode;

        let op = LedgerOperation::tlv_decode(&update.message).map_err(|e| {
            crate::DepositsError::ProtocolViolation {
                violation_type: "replay_decode".to_string(),
                details: format!("seq {}: {}", update.sequence_number, e),
            }
        })?;
        let ctx = ApplyCtx {
            height: update.block_height,
            seq: update.sequence_number,
            hash: update.chain_hash(),
        };
        with_apply_ctx(ctx, || self.apply_in_place(&op))?;
        if matches!(op, LedgerOperation::QuorumBegin { .. }) {
            self.note_quorum_begin(
                update.block_height,
                update.sequence_number,
                update.content_hash,
            );
        }
        self.sequence = update.sequence_number;
        self.chain_tip_hash = update.chain_hash();
        Ok(op)
    }

    /// DEP-05: the exit requests a pending rotation settles.
    pub fn settling_exit_ids(&self) -> Vec<[u8; 32]> {
        let mut v: Vec<[u8; 32]> = self
            .pending_rotations
            .iter()
            .flat_map(|p| p.exit_ids.iter().copied())
            .collect();
        v.sort();
        v.dedup();
        v
    }

    /// DEP-05: the pending rotations as `rotation_confirm_verdict` takes them.
    pub fn pending_rotation_rungs(&self) -> Vec<([u8; 32], Vec<[u8; 32]>)> {
        self.pending_rotations
            .iter()
            .map(|p| (p.hash, p.rungs.clone()))
            .collect()
    }

    /// DEP-05: each deposit's `held`, the most any pending rotation pays it.
    fn recompute_holds(&mut self) {
        let mut want: std::collections::BTreeMap<DepositId, u64> = Default::default();
        for p in &self.pending_rotations {
            for (id, a) in &p.holds {
                let e = want.entry(*id).or_insert(0);
                *e = (*e).max(*a);
            }
        }
        let ids: Vec<DepositId> = self
            .deposits
            .iter()
            .filter(|(id, d)| d.held != 0 || want.contains_key(*id))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(d) = self.deposits.get_mut(&id) {
                d.held = want.get(&id).copied().unwrap_or(0);
            }
        }
    }

    /// DEP-05 obligation limit while a rotation is pending (a validity rule): for every pending
    /// rotation P, obligations − paid(P) ≤ reserves(P).
    fn check_pending_obligations(&self) -> crate::DepositsResult<()> {
        let total = self.total_deposit_balance();
        for p in &self.pending_rotations {
            if total.saturating_sub(p.paid) > p.reserves {
                return Err(crate::DepositsError::ProtocolViolation {
                    violation_type: "over_obligation".to_string(),
                    details: format!(
                        "obligations {} less the {} pending rotation seq {} pays exceed its reserves {}",
                        total, p.paid, p.seq, p.reserves
                    ),
                });
            }
        }
        Ok(())
    }

    /// The most obligations a credit may reach (DEP-05 "Obligation Limits"): the reserves in
    /// effect, and for every pending rotation its own with what it pays.
    pub fn obligation_limit(&self) -> u64 {
        self.pending_rotations
            .iter()
            .map(|p| p.reserves.saturating_add(p.paid))
            .fold(self.reserves_amount, u64::min)
    }

    /// DEP-05: record rotating QuorumBegin `operation` as pending. It is judged as it would
    /// apply, on a copy; its quorum and terms are kept, the staged set consumed, what it pays held.
    fn record_rotation(
        &mut self,
        operation: &crate::messages::LedgerOperation,
    ) -> crate::DepositsResult<()> {
        use crate::messages::LedgerOperation;
        let LedgerOperation::QuorumBegin {
            amount,
            exit_cutoff_height,
            dormancy_outputs,
            migration_manifest,
            consumed_notice,
            splice_in_outpoint,
            rotation_rungs,
            new_outpoint_txid,
            ..
        } = operation
        else {
            unreachable!("record_rotation takes a QuorumBegin");
        };
        let mut trial = self.clone();
        let prev = SEATING.with(|c| c.replace(true));
        let r = trial.apply_op_in_place(operation);
        SEATING.with(|c| c.set(prev));
        r?;
        let ctx = apply_ctx();
        let cutoff =
            exit_cutoff_height.unwrap_or(ctx.height.saturating_sub(EXIT_CUTOFF_MARGIN_BLOCKS));
        let exits = self.due_exits(ctx.height, cutoff);
        let holds: Vec<(DepositId, u64)> = dormancy_outputs
            .iter()
            .map(|o| (o.deposit_id, o.amount))
            .chain(migration_manifest.iter().map(|m| (m.deposit_id, m.amount)))
            .collect();
        let paid = exits
            .iter()
            .map(|(_, e)| e.amount)
            .chain(holds.iter().map(|(_, a)| *a))
            .fold(0u64, |a, b| a.saturating_add(b));
        if trial.total_deposit_balance() > *amount {
            return Err(crate::DepositsError::ProtocolViolation {
                violation_type: "over_obligation".to_string(),
                details: format!(
                    "obligations after the rotation {} exceed its reserves {}",
                    trial.total_deposit_balance(),
                    amount
                ),
            });
        }
        self.pending_rotations.push(PendingRotation {
            hash: [0u8; 32],
            seq: ctx.seq,
            block_height: ctx.height,
            rungs: if rotation_rungs.is_empty() {
                vec![*new_outpoint_txid]
            } else {
                rotation_rungs.clone()
            },
            promoted: trial.quorum_members.clone(),
            exit_ids: exits.into_iter().map(|(k, _)| k).collect(),
            holds,
            paid,
            reserves: *amount,
            consumes_notice: consumed_notice.is_some(),
            splices: splice_in_outpoint.is_some(),
            reserves_key: trial.reserves_key.clone(),
            collateral_amount: trial.collateral_amount,
            quorum_expiry: trial.quorum_expiry,
            max_op_expiry_blocks: trial.max_op_expiry_blocks,
            ruleset: trial.active_ruleset_name.clone(),
            reference_feerate: trial.reference_feerate,
            dormancy_blocks: trial.dormancy_blocks,
            dormancy_notice_blocks: trial.dormancy_notice_blocks,
        });
        self.next_quorum_members.clear();
        self.recompute_holds();
        Ok(())
    }

    /// DEP-05 `RotationConfirm`: the pending rotation it names takes effect; every other is void.
    fn confirm_rotation(
        &mut self,
        operation: &crate::messages::LedgerOperation,
    ) -> crate::DepositsResult<()> {
        use crate::messages::LedgerOperation;
        let LedgerOperation::RotationConfirm {
            confirmed_quorum_begin,
            confirmed_rung_txid,
            ..
        } = operation
        else {
            unreachable!("confirm_rotation takes a RotationConfirm");
        };
        let bad = |details: &str| crate::DepositsError::ProtocolViolation {
            violation_type: "rotation_confirm".to_string(),
            details: details.to_string(),
        };
        if !ruleset_confirmed_rotation(&self.active_ruleset_name) {
            return Err(crate::DepositsError::ProtocolViolation {
                violation_type: "unknown_operation".to_string(),
                details: "RotationConfirm exists only under confirmed-vault-v10".to_string(),
            });
        }
        let p = self
            .pending_rotations
            .iter()
            .find(|p| p.hash == *confirmed_quorum_begin)
            .cloned()
            .ok_or_else(|| bad("names no pending rotation"))?;
        if !p.rungs.contains(confirmed_rung_txid) {
            return Err(bad("the rung is not one of the rotation's"));
        }
        if p.exit_ids
            .iter()
            .any(|k| !self.pending_exits.contains_key(k))
        {
            return Err(bad("a settling request is gone"));
        }
        for k in &p.exit_ids {
            if let Some(e) = self.pending_exits.remove(k) {
                if let Some(d) = self.deposits.get_mut(&e.deposit_id) {
                    let before = d.balance;
                    d.fulfill(e.amount);
                    let after = d.balance;
                    self.add_balance_delta(before, after);
                }
            }
        }
        for (id, a) in &p.holds {
            if let Some(d) = self.deposits.get_mut(id) {
                let before = d.balance;
                d.balance = d.balance.saturating_sub(*a);
                let after = d.balance;
                self.add_balance_delta(before, after);
            }
        }
        if p.consumes_notice {
            self.dormancy_notice = None;
            self.migration = None;
            self.notice_id = None;
        }
        if p.splices
            && self
                .dormancy_accept
                .as_ref()
                .is_some_and(|a| a.outpoint.is_some())
        {
            self.dormancy_accept = None;
        }
        self.pending_rotations.clear();
        self.recompute_holds();
        self.next_quorum_members.clear();
        self.reserves_key = p.reserves_key.clone();
        self.reserves_amount = p.reserves;
        self.collateral_amount = p.collateral_amount;
        self.quorum_expiry = p.quorum_expiry;
        self.max_op_expiry_blocks = p.max_op_expiry_blocks;
        self.active_ruleset_name = p.ruleset.clone();
        self.quorum_members = p.promoted.clone();
        self.quorum_state = QuorumState::Active;
        self.quorum_at_fork.clear();
        self.vault_current = true;
        self.reference_feerate = p.reference_feerate;
        self.dormancy_blocks = p.dormancy_blocks;
        self.dormancy_notice_blocks = p.dormancy_notice_blocks;
        self.quorum_begin_block = Some(p.block_height);
        self.quorum_begin_sequence = Some(p.seq);
        self.quorum_begin_hash = Some(p.hash);
        let h = apply_ctx().height;
        if h > 0 {
            self.release_expired_exits(h);
        }
        Ok(())
    }

    /// Get the ledger_id as a hex string.
    pub fn ledger_id_hex(&self) -> String {
        hex::encode(self.ledger_id)
    }

    /// DEP-17 §"the ledger-bound preimage": the ledger a depositor's signature on the next
    /// operation names (`None`: the preimage that names none), by the ruleset in force now.
    pub fn bound_ledger(&self) -> crate::signing_form::BoundLedger {
        crate::signing_form::bound_under(&self.active_ruleset_name, &self.ledger_id)
    }

    // ========================================================================
    // Immutable State Transition
    // ========================================================================

    /// State-machine primitive: apply a ledger operation against this
    /// state, returning the next state. **No cryptographic validation.**
    /// The caller is responsible for ensuring the operation has been
    /// blessed (operator signature + cosig threshold) — typically by
    /// going through [`apply_signed`] or [`check_speculative`] instead.
    ///
    /// Pure: same state + same operation = same result. The original
    /// state is never mutated — callers replace it atomically:
    ///
    /// ```ignore
    /// self.state = self.state.apply(&operation)?;
    /// ```
    ///
    /// Use this directly only for:
    /// - load-time replay paths where the data is presumed-valid (e.g.
    ///   re-hydrating from a trusted jsonl);
    /// - speculative inspection ("what would the state look like if
    ///   this op were applied?") with no intent to advance the canonical
    ///   chain;
    /// - test scaffolding that builds states bypassing the signing flow.
    ///
    /// Production write paths use [`apply_signed`].
    ///
    /// [`apply_signed`]: Self::apply_signed
    /// [`check_speculative`]: Self::check_speculative
    /// Functional apply: returns a new state, leaving `self` untouched — the
    /// ergonomic form for callers that need before+after (conformance verifier,
    /// speculative checks, tests). One full clone per call, fine off the hot
    /// path. Per-history-op loops (append, replay) should use `apply_in_place`
    /// to stay O(1)/op instead of O(n)/op (the O(n) vs O(n^2) ledger question).
    /// [`apply`](Self::apply) under `update`'s envelope (block height, sequence, chain_hash):
    /// what a replay loop over raw updates needs (DEP-20 exits read all three).
    pub fn apply_for(
        &self,
        update: &crate::types::SignedLedgerUpdate,
        operation: &crate::messages::LedgerOperation,
    ) -> crate::DepositsResult<Self> {
        let ctx = ApplyCtx {
            height: update.block_height,
            seq: update.sequence_number,
            hash: update.chain_hash(),
        };
        let mut next = with_apply_ctx(ctx, || self.apply(operation))?;
        if let crate::messages::LedgerOperation::QuorumBegin { .. } = operation {
            // DEP-05: whether the next one is pending, and what a `RotationConfirm` names.
            next.note_quorum_begin(
                update.block_height,
                update.sequence_number,
                update.content_hash,
            );
        }
        Ok(next)
    }

    pub fn apply(
        &self,
        operation: &crate::messages::LedgerOperation,
    ) -> crate::DepositsResult<Self> {
        let mut next = self.clone();
        next.apply_in_place(operation)?;
        Ok(next)
    }

    /// In-place apply — the actual state machine. Mutates `self` directly so the
    /// growing state isn't cloned on every operation; this is what keeps
    /// building/replaying a large ledger O(n) rather than O(n^2). Single ops
    /// validate before they mutate, so an early `?` leaves state untouched;
    /// Batch keeps all-or-nothing semantics via a scratch copy.
    pub fn apply_in_place(
        &mut self,
        operation: &crate::messages::LedgerOperation,
    ) -> crate::DepositsResult<()> {
        // DEP-20 §3: before an update's operation, release the exit requests that expired at
        // or below its height (on a scratch copy, so a failing op leaves state untouched).
        let h = apply_ctx().height;
        let is_qb = matches!(
            operation,
            crate::messages::LedgerOperation::QuorumBegin { .. }
        );
        let release = h > 0 && !is_qb && self.has_expired_exits(h);
        // DEP-05: the obligation limit while a rotation is pending is checked after the op.
        if release || !self.pending_rotations.is_empty() {
            let mut scratch = self.clone();
            if release {
                scratch.release_expired_exits(h);
            }
            scratch.apply_op_in_place(operation)?;
            scratch.check_pending_obligations()?;
            *self = scratch;
        } else {
            self.apply_op_in_place(operation)?;
        }
        self.note_signed_activity(operation, h);
        Ok(())
    }

    /// DEP-20 §8 signed activity: depositor-signed operations only (a DepositOpen starts it).
    fn note_signed_activity(&mut self, operation: &crate::messages::LedgerOperation, h: u32) {
        use crate::messages::LedgerOperation as O;
        let id = match operation {
            O::DepositOpen { deposit_id, .. }
            | O::InvoiceLock { deposit_id, .. }
            | O::OnchainLock { deposit_id, .. }
            | O::DepositKeyRotate { deposit_id, .. }
            | O::ExitRequest { deposit_id, .. }
            | O::ExitCancel { deposit_id, .. } => deposit_id,
            O::TransferLock {
                source_deposit_id, ..
            } => source_deposit_id,
            _ => return,
        };
        let prune = h > 0 && ruleset_requires_signed_header(&self.active_ruleset_name);
        if let Some(d) = self.deposits.get_mut(id) {
            d.last_signed_activity = h;
            // DEP-17 §nonce and expiry: drop the entries no later operation can meet.
            // Judged at this update's height, which every later update's is at or above
            // (DEP-02 §Block height and hash, a rule of the signed-header rulesets; before
            // them a height may fall, and an expired entry could still be read).
            if prune {
                d.seen_nonces.prune_expired(h);
            }
        }
    }

    fn apply_op_in_place(
        &mut self,
        operation: &crate::messages::LedgerOperation,
    ) -> crate::DepositsResult<()> {
        use crate::messages::LedgerOperation;

        // DEP-05 §When a rotation takes effect: under confirmed-vault-v10 a QuorumBegin that
        // rotates a current vault is recorded, pending, not applied.
        if matches!(operation, LedgerOperation::QuorumBegin { .. })
            && ruleset_confirmed_rotation(&self.active_ruleset_name)
            && self.vault_current
            && !SEATING.with(|c| c.get())
        {
            return self.record_rotation(operation);
        }
        let next = &mut *self;
        match operation {
            LedgerOperation::RotationConfirm { .. } => {
                return next.confirm_rotation(operation);
            }
            LedgerOperation::LedgerOpen {
                operator_id,
                reserves_id,
                genesis_block,
                reserves_amount,
                collateral_amount,
                protocol_version,
            } => {
                // DEP-18: a LedgerOpen may name the ruleset in force before the first QuorumBegin.
                if let Some(v) = protocol_version {
                    if !ruleset_known(v) {
                        return Err(crate::DepositsError::ProtocolViolation {
                            violation_type: "unknown_ruleset".to_string(),
                            details: format!(
                                "LedgerOpen protocol_version '{}' is not a known ruleset",
                                v
                            ),
                        });
                    }
                    next.active_ruleset_name = v.clone();
                }
                next.operator_key = *operator_id;
                next.reserves_key = reserves_id.clone();
                next.genesis_block = *genesis_block;
                next.ledger_id = Self::compute_ledger_id(operator_id, reserves_id, *genesis_block);
                next.reserves_amount = *reserves_amount;
                next.collateral_amount = *collateral_amount;
            }
            LedgerOperation::QuorumBegin {
                reserves_id,
                amount,
                collateral_amount,
                quorum_expiry,
                quorum_members,
                protocol_version,
                exit_cutoff_height,
                exit_outputs,
                reference_feerate,
                dormancy_outputs,
                migration_manifest,
                migration_receiver,
                migration_vout,
                splice_in_outpoint,
                consumed_notice,
                max_op_expiry_blocks,
                ..
            } => {
                // DEP-20 §8.2: dormancy_outputs must be exactly the spin-outs (pre-state), a
                // function of the recorded cutoff (absent: height − margin).
                let qb_cutoff = exit_cutoff_height
                    .unwrap_or(apply_ctx().height.saturating_sub(EXIT_CUTOFF_MARGIN_BLOCKS));
                let spins = next.dormancy_spin_outs(qb_cutoff);
                let nexits = exit_outputs.len() as u32;
                let spins_ok = spins.len() == dormancy_outputs.len()
                    && spins.iter().zip(dormancy_outputs.iter()).enumerate().all(
                        |(j, ((id, bal, _), o))| {
                            o.deposit_id == *id
                                && o.amount == *bal
                                && o.vout == nexits + j as u32 + 1
                        },
                    );
                if !spins_ok {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "dormancy_outputs".to_string(),
                        details: format!(
                            "{} spin-outs due, {} recorded or mismatched",
                            spins.len(),
                            dormancy_outputs.len()
                        ),
                    });
                }
                // DEP-20 §8.3 source: the migration must be exactly the rule's (pre-state).
                let mig = next.dormancy_migration(qb_cutoff, apply_ctx().height);
                let mig_ok = match &mig {
                    None => migration_manifest.is_empty(),
                    Some((entries, _, _)) => {
                        entries.len() == migration_manifest.len()
                            && entries
                                .iter()
                                .zip(migration_manifest.iter())
                                .all(|(a, b)| a.deposit_id == b.deposit_id && a.amount == b.amount)
                            && *migration_receiver == next.migration.as_ref().map(|m| m.receiver)
                            && *migration_vout == Some(nexits + spins.len() as u32 + 1)
                    }
                };
                if !mig_ok {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "migration_manifest".to_string(),
                        details: format!(
                            "{} deposits migrate, {} recorded or mismatched",
                            mig.as_ref().map_or(0, |(e, _, _)| e.len()),
                            migration_manifest.len()
                        ),
                    });
                }
                // DEP-20 §8.3 source: a QuorumBegin consuming a notice names it.
                let consumes =
                    next.vault_current && next.dormancy_notice.is_some_and(|(_, r)| qb_cutoff >= r);
                let expected_notice = if consumes { next.notice_id } else { None };
                if *consumed_notice != expected_notice {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "consumed_notice".to_string(),
                        details: if expected_notice.is_some() {
                            "a QuorumBegin consuming a notice must record consumed_notice"
                                .to_string()
                        } else {
                            "consumed_notice names no notice this QuorumBegin consumes".to_string()
                        },
                    });
                }
                // DEP-20 §8.3 receiver: no rotation while an accept is outstanding.
                if next.vault_current
                    && next
                        .dormancy_accept
                        .as_ref()
                        .is_some_and(|a| a.outstanding(apply_ctx().height))
                {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "migration_freeze".to_string(),
                        details:
                            "a receiver may not rotate while its DormancyAccept is outstanding"
                                .to_string(),
                    });
                }
                // DEP-20 §8.3 receiver: a credited migration must be spliced in at this rotation.
                if next.vault_current {
                    if let Some(op) = next.dormancy_accept.as_ref().and_then(|a| a.outpoint) {
                        if *splice_in_outpoint != Some(op) {
                            return Err(crate::DepositsError::ProtocolViolation {
                                violation_type: "migration_splice".to_string(),
                                details: "a credited migration output must be spliced in at this rotation"
                                    .to_string(),
                            });
                        }
                        next.dormancy_accept = None;
                    }
                }
                if let Some((entries, _, _)) = &mig {
                    for e in entries {
                        if let Some(d) = next.deposits.get_mut(&e.deposit_id) {
                            let before = d.balance;
                            d.balance = 0;
                            next.add_balance_delta(before, 0);
                        }
                    }
                }
                let consumes_notice =
                    next.vault_current && next.dormancy_notice.is_some_and(|(_, r)| qb_cutoff >= r);
                // DEP-20 §3: exit_outputs must be exactly the due set (rotating QuorumBegins).
                let settled: Vec<[u8; 32]> = if next.vault_current {
                    let h = apply_ctx().height;
                    let cutoff =
                        exit_cutoff_height.unwrap_or(h.saturating_sub(EXIT_CUTOFF_MARGIN_BLOCKS));
                    if cutoff > h || cutoff < h.saturating_sub(EXIT_CUTOFF_MARGIN_BLOCKS) {
                        return Err(crate::DepositsError::ProtocolViolation {
                            violation_type: "exit_cutoff".to_string(),
                            details: format!(
                                "cutoff {} outside [{}, {}]",
                                cutoff,
                                h.saturating_sub(EXIT_CUTOFF_MARGIN_BLOCKS),
                                h
                            ),
                        });
                    }
                    let due = next.due_exits(h, cutoff);
                    let matches = due.len() == exit_outputs.len()
                        && due.iter().zip(exit_outputs.iter()).enumerate().all(
                            |(i, ((_, e), o))| {
                                o.deposit_id == e.deposit_id
                                    && o.amount == e.amount
                                    && o.vout as usize == i + 1
                            },
                        );
                    if !matches {
                        return Err(crate::DepositsError::ProtocolViolation {
                            violation_type: "exit_outputs".to_string(),
                            details: format!(
                                "{} due exits, {} settled or mismatched",
                                due.len(),
                                exit_outputs.len()
                            ),
                        });
                    }
                    due.into_iter().map(|(k, _)| k).collect()
                } else {
                    if !exit_outputs.is_empty() {
                        return Err(crate::DepositsError::ProtocolViolation {
                            violation_type: "exit_outputs".to_string(),
                            details: "a QuorumBegin with no current vault settles no exits"
                                .to_string(),
                        });
                    }
                    Vec::new()
                };
                let chosen_ruleset = protocol_version.clone().unwrap_or_default();
                if !ruleset_known(&chosen_ruleset) {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "unknown_ruleset".to_string(),
                        details: format!(
                            "QuorumBegin protocol_version {:?} is not a known ruleset",
                            protocol_version
                        ),
                    });
                }

                // Promote the subset of staged members that the operation
                // declared (validated upstream to be ⊆ next_quorum_members).
                // Members in next_quorum_members that the operation
                // *omitted* are dropped — they never enter the active set.
                //
                // Compute `promoted` by cloning rather than draining
                // next_quorum_members: the ruleset gate below can `return Err`,
                // and apply_in_place must leave state untouched on failure (the
                // documented atomicity invariant). next_quorum_members is only
                // cleared once every check has passed. The clone is bounded by
                // quorum size (handful of members), not by ledger size.
                let declared: std::collections::HashSet<_> =
                    quorum_members.iter().map(|m| m.pubkey).collect();
                let promoted: Vec<QuorumMember> = next
                    .next_quorum_members
                    .iter()
                    .filter(|m| declared.contains(&m.pubkey))
                    .cloned()
                    .collect();

                // Ruleset attestation gate: every promoted member must have
                // signed a `QuorumMemberResponse` declaring support, otherwise
                // we have no proof this member can validate the rules we're
                // about to commit to. Caught here in `apply` so every node that
                // replays the chain enforces it, not just the rotating operator.
                {
                    let unsupported: Vec<String> = promoted
                        .iter()
                        .filter(|m| !m.supported_rulesets.iter().any(|s| s == &chosen_ruleset))
                        .map(|m| hex::encode(m.pubkey.serialize()))
                        .collect();
                    if !unsupported.is_empty() {
                        return Err(crate::DepositsError::ProtocolViolation {
                            violation_type: "ruleset_unsupported_by_member".to_string(),
                            details: format!(
                                "QuorumBegin pinned to ruleset '{}' but {} member(s) did not declare support: {}",
                                chosen_ruleset,
                                unsupported.len(),
                                unsupported.join(", ")
                            ),
                        });
                    }
                }

                // All checks passed — commit. Clearing next_quorum_members here
                // (instead of draining it above) is what makes the failure path
                // leave state untouched.
                next.next_quorum_members.clear();
                next.reserves_key = reserves_id.clone();
                next.reserves_amount = *amount;
                next.collateral_amount = *collateral_amount;
                next.quorum_expiry = Some(*quorum_expiry);
                // DEP-05 §Operation expiry window: the seated quorum's, or none.
                next.max_op_expiry_blocks = *max_op_expiry_blocks;
                next.active_ruleset_name = chosen_ruleset;
                next.quorum_members = promoted;
                next.quorum_state = QuorumState::Active;
                next.quorum_at_fork.clear();
                for k in settled {
                    if let Some(e) = next.pending_exits.remove(&k) {
                        if let Some(d) = next.deposits.get_mut(&e.deposit_id) {
                            let before = d.balance;
                            d.fulfill(e.amount);
                            let after = d.balance;
                            next.add_balance_delta(before, after);
                        }
                    }
                }
                for (id, _, _) in &spins {
                    if let Some(d) = next.deposits.get_mut(id) {
                        let before = d.balance;
                        d.balance = 0;
                        next.add_balance_delta(before, 0);
                    }
                }
                if consumes_notice {
                    next.dormancy_notice = None;
                    next.migration = None;
                    next.notice_id = None;
                    next.notice_id = None;
                }
                // DEP-20 §3 Expiry: a rotating QuorumBegin releases expired requests after it
                // settles (the caller skipped the pre-op release).
                let h = apply_ctx().height;
                if h > 0 {
                    next.release_expired_exits(h);
                }
                next.vault_current = true;
                next.reference_feerate = *reference_feerate;
                next.dormancy_blocks = next
                    .quorum_members
                    .iter()
                    .filter_map(|m| m.dormancy_blocks)
                    .max()
                    .unwrap_or(DORMANCY_BLOCKS_DEFAULT);
                next.dormancy_notice_blocks = next
                    .quorum_members
                    .iter()
                    .filter_map(|m| m.dormancy_notice_blocks)
                    .max()
                    .unwrap_or(DORMANCY_NOTICE_BLOCKS_DEFAULT);
            }
            LedgerOperation::DormancyNotice {
                rotation_height,
                migration_receiver,
                manifest_hash,
                migration_manifest,
                dormancy_accept,
                premium,
                receiver_quorum_begin,
            } => {
                let h = apply_ctx().height;
                if next.dormancy_notice.is_some() {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "dormancy_notice".to_string(),
                        details: "a notice is already outstanding".to_string(),
                    });
                }
                if *rotation_height < h.saturating_add(next.dormancy_notice_blocks) {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "dormancy_notice".to_string(),
                        details: format!(
                            "rotation_height {} is less than {} blocks ahead",
                            rotation_height, next.dormancy_notice_blocks
                        ),
                    });
                }
                next.migration = match migration_receiver {
                    None => None,
                    Some(receiver) => {
                        // DEP-20 §8.3: the receiver's signed accept, verified without its ledger.
                        let bad = |d: &str| crate::DepositsError::ProtocolViolation {
                            violation_type: "dormancy_notice".to_string(),
                            details: d.to_string(),
                        };
                        let u = dormancy_accept
                            .as_ref()
                            .and_then(|b| {
                                <crate::types::SignedLedgerUpdate as crate::TlvDecode>::tlv_decode(
                                    b,
                                )
                                .ok()
                            })
                            .ok_or_else(|| bad("dormancy_accept does not decode"))?;
                        let a = <LedgerOperation as crate::TlvDecode>::tlv_decode(&u.message)
                            .map_err(|_| bad("dormancy_accept does not decode"))?;
                        let LedgerOperation::DormancyAccept {
                            exit_address,
                            expires_at_height,
                            manifest_hash: accept_hash,
                            accepted_total,
                            ..
                        } = a
                        else {
                            return Err(bad("dormancy_accept is not a DormancyAccept"));
                        };
                        if u.operator_id != *receiver || u.verify_operator_signature().is_err() {
                            return Err(bad(
                                "dormancy_accept is not the receiver's signed DormancyAccept",
                            ));
                        }
                        let encoded = crate::messages::encode_manifest(migration_manifest);
                        let digest: [u8; 32] = sha256::Hash::hash(&encoded).to_byte_array();
                        if migration_manifest.is_empty()
                            || *manifest_hash != Some(digest)
                            || accept_hash != digest
                        {
                            return Err(bad("manifest, its hash and the accept disagree"));
                        }
                        if expires_at_height <= *rotation_height {
                            return Err(bad("the accept expires before the rotation"));
                        }
                        if premium.unwrap_or(0) % 1000 != 0 {
                            return Err(bad("premium_msats must be whole satoshis"));
                        }
                        // L4: an update of an existing, quorum-backed receiver ledger, paying its own key.
                        let rqb = receiver_quorum_begin
                            .as_ref()
                            .ok_or_else(|| bad("the notice carries no receiver_quorum_begin"))?;
                        let rqb =
                            <crate::types::SignedLedgerUpdate as crate::TlvDecode>::tlv_decode(rqb)
                                .map_err(|_| bad("receiver_quorum_begin does not decode"))?;
                        quorum_backed_accept(&u, &rqb, receiver).map_err(|e| bad(&e))?;
                        // The migration pays the receiver's current vault script.
                        let vault_spk =
                            match <LedgerOperation as crate::TlvDecode>::tlv_decode(&rqb.message) {
                                Ok(LedgerOperation::QuorumBegin { reserves_id, .. }) => reserves_id
                                    .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                                    .ok()
                                    .map(|a| a.assume_checked().script_pubkey().to_bytes()),
                                _ => None,
                            };
                        if vault_spk.as_ref() != Some(&exit_address) {
                            return Err(bad(
                                "exit_address is not the receiver's current vault script",
                            ));
                        }
                        Some(MigrationNotice {
                            receiver: *receiver,
                            manifest: migration_manifest.iter().map(|e| e.deposit_id).collect(),
                            spk: exit_address,
                            total: accepted_total,
                            premium: premium.unwrap_or(0),
                            expires: expires_at_height,
                        })
                    }
                };
                next.dormancy_notice = Some((h, *rotation_height));
                next.notice_id = Some(
                    sha256::Hash::hash(&crate::TlvEncode::tlv_encode(operation)).to_byte_array(),
                );
            }
            LedgerOperation::DormancyAccept {
                premium_deposit,
                exit_address,
                expires_at_height,
                manifest_hash,
                accepted_total,
                source_ledger_id,
                ..
            } => {
                if spk_type(exit_address).is_none() {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "dormancy_accept".to_string(),
                        details: "migration address is not a standard output script".to_string(),
                    });
                }
                let h = apply_ctx().height;
                if next
                    .dormancy_accept
                    .as_ref()
                    .is_some_and(|a| a.outpoint.is_some() || a.outstanding(h))
                {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "dormancy_accept".to_string(),
                        details: "another migration is outstanding".to_string(),
                    });
                }
                let obligations = next.total_deposit_balance();
                if obligations.saturating_add(*accepted_total) > next.reserves_amount {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "dormancy_accept".to_string(),
                        details: format!(
                            "obligations {} + {} exceed reserves {}",
                            obligations, accepted_total, next.reserves_amount
                        ),
                    });
                }
                next.dormancy_accept = Some(AcceptState {
                    manifest_hash: *manifest_hash,
                    spk: exit_address.clone(),
                    total: *accepted_total,
                    expires: *expires_at_height,
                    premium_deposit: *premium_deposit,
                    source: *source_ledger_id,
                    resolved: false,
                    outpoint: None,
                });
            }
            LedgerOperation::MigrationCredit {
                source_notice_update,
                source_qb_update,
                confiscation_tx,
            } => {
                let bad = |d: &str| crate::DepositsError::ProtocolViolation {
                    violation_type: "migration_credit".to_string(),
                    details: d.to_string(),
                };
                let a = next
                    .dormancy_accept
                    .clone()
                    .ok_or_else(|| bad("no DormancyAccept to resolve"))?;
                if a.resolved {
                    return Err(bad("the accept is already resolved"));
                }
                let ev =
                    migration_evidence(&next.ledger_id, source_notice_update, source_qb_update)
                        .map_err(|e| bad(&e))?;
                if ev.manifest_hash != a.manifest_hash {
                    return Err(bad("the notice does not carry this ledger's accept"));
                }
                if ev.to_us && ev.qb_update.block_height < a.expires {
                    let sum: u64 = ev.migrated.iter().map(|e| e.amount).sum();
                    let premium = ev.premium.unwrap_or(0);
                    if sum + premium > a.total {
                        return Err(bad("the migration exceeds the accepted total"));
                    }
                    // DEP-06: after a custody change only what the confiscation did not pay.
                    let entries = match next.confiscation_txid {
                        None => ev.migrated.clone(),
                        Some(txid) => {
                            let bytes = confiscation_tx.as_ref().ok_or_else(|| {
                                bad("after a custody change a MigrationCredit carries the confiscation")
                            })?;
                            let tx: bitcoin::Transaction =
                                bitcoin::consensus::deserialize(bytes)
                                    .map_err(|_| bad("confiscation_tx does not decode"))?;
                            if tx.compute_txid().to_byte_array() != txid {
                                return Err(bad(
                                    "confiscation_tx is not the recorded confiscation",
                                ));
                            }
                            unpaid_entries(&ev.migrated, &tx)
                        }
                    };
                    let h = apply_ctx().height;
                    for e in &entries {
                        if !next.deposits.contains_key(&e.deposit_id) {
                            let mut d = Deposit::new(e.descriptor.clone(), None);
                            d.deposit_id = e.deposit_id;
                            d.fees = e.fees.clone();
                            // DEP-20 §8.3: opened, and fee-assessed from, the credit's height.
                            d.opened_at_block = h;
                            d.last_fee_assessment = h;
                            d.last_signed_activity = h;
                            next.deposits.insert(e.deposit_id, d);
                        }
                        let d = next.deposits.get_mut(&e.deposit_id).unwrap();
                        let before = d.balance;
                        d.credit(e.amount);
                        let after = d.balance;
                        next.add_balance_delta(before, after);
                    }
                    if premium > 0 && next.confiscation_txid.is_none() {
                        if let Some(d) = a.premium_deposit.and_then(|id| next.deposits.get_mut(&id))
                        {
                            let before = d.balance;
                            d.credit(premium);
                            let after = d.balance;
                            next.add_balance_delta(before, after);
                        }
                    }
                    let swept = next.confiscation_txid.is_some();
                    let st = next.dormancy_accept.as_mut().unwrap();
                    st.resolved = true;
                    // a confiscation swept the output: nothing left to splice
                    st.outpoint = (!swept).then_some((ev.txid, ev.vout));
                } else {
                    // Consumed without migrating to us: resolved, nothing credited.
                    next.dormancy_accept = None;
                }
            }
            LedgerOperation::ObligationRecord {
                source_notice_update,
                source_qb_update,
                uncredited_proof,
            } => {
                // DEP-06 §Confiscation obligations: on a disputing fork, before arming.
                let bad = |d: String| crate::DepositsError::ProtocolViolation {
                    violation_type: "obligation_record".to_string(),
                    details: d,
                };
                if next.dispute_state != DisputeState::Disputed {
                    return Err(bad(
                        "an obligation is recorded on a disputing fork before arming".into(),
                    ));
                }
                match (source_notice_update, source_qb_update, uncredited_proof) {
                    (None, None, Some(json)) => {
                        // DEP-06: the quorum at the fork point.
                        let at_fork = if next.quorum_at_fork.is_empty() {
                            &next.quorum_members
                        } else {
                            &next.quorum_at_fork
                        };
                        let members: Vec<PublicKey> = at_fork.iter().map(|m| m.pubkey).collect();
                        crate::fraud::check_uncredited_record(&next.ledger_id, &members, json)
                            .map_err(bad)?;
                    }
                    (Some(n), Some(q), None) => {
                        migration_evidence(&next.ledger_id, n, q).map_err(bad)?;
                    }
                    _ => {
                        return Err(bad(
                            "an ObligationRecord carries a migration or a payment".into()
                        ))
                    }
                }
            }
            LedgerOperation::ExitRequest {
                deposit_id,
                amount,
                exit_address,
                expires_at_height,
                nonce,
                expiry,
                ..
            } => {
                if spk_type(exit_address).is_none() {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "exit_address".to_string(),
                        details: "not a standard output script (DEP-20 §3)".to_string(),
                    });
                }
                if *amount == 0 {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "exit_amount".to_string(),
                        details: "zero".to_string(),
                    });
                }
                let ctx = apply_ctx();
                let deposit = next
                    .deposits
                    .get_mut(deposit_id)
                    .ok_or(crate::DepositsError::DepositNotFound)?;
                deposit.lock(*amount)?;
                deposit.seen_nonces.insert((*nonce, *expiry));
                // DEP-20 §3: the request id is SHA256 of the operation's TLV bytes.
                let id = {
                    use crate::tlv::TlvEncode;
                    sha256::Hash::hash(&operation.tlv_encode()).to_byte_array()
                };
                next.pending_exits.insert(
                    id,
                    PendingExit {
                        deposit_id: *deposit_id,
                        amount: *amount,
                        exit_address: exit_address.clone(),
                        expires_at: *expires_at_height,
                        block_height: ctx.height,
                        seq: ctx.seq,
                    },
                );
            }
            LedgerOperation::ExitCancel {
                deposit_id,
                exit_request_id,
                nonce,
                expiry,
                ..
            } => {
                let pending = next
                    .pending_exits
                    .get(exit_request_id)
                    .filter(|e| &e.deposit_id == deposit_id)
                    .cloned()
                    .ok_or_else(|| crate::DepositsError::ProtocolViolation {
                        violation_type: "exit_cancel".to_string(),
                        details: "names no pending exit request of this deposit".to_string(),
                    })?;
                if next.settling_exit_ids().contains(exit_request_id) {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "exit_settling".to_string(),
                        details: "the request is settling in a pending rotation (DEP-05 §When a rotation takes effect)".to_string(),
                    });
                }
                let deposit = next
                    .deposits
                    .get_mut(deposit_id)
                    .ok_or(crate::DepositsError::DepositNotFound)?;
                deposit.unlock(pending.amount);
                deposit.seen_nonces.insert((*nonce, *expiry));
                next.pending_exits.remove(exit_request_id);
            }
            LedgerOperation::DepositOpen {
                deposit_id,
                descriptor,
                fees,
                transfer_fees,
                receive_requires_sig,
                fee_change_after_blocks,
                fee_change_notice_blocks,
                fee_change_limit_bps,
                ..
            } => {
                if next.deposits.contains_key(deposit_id) {
                    return Err(crate::DepositsError::DepositAlreadyExists);
                }
                let mut deposit = Deposit::new(descriptor.clone(), fees.clone());
                if let Some(tf) = transfer_fees {
                    deposit.transfer_fees = tf.clone();
                }
                deposit.receive_requires_sig = *receive_requires_sig;
                deposit.fee_change_after_blocks = *fee_change_after_blocks;
                deposit.fee_change_notice_blocks = *fee_change_notice_blocks;
                deposit.fee_change_limit_bps = *fee_change_limit_bps;
                // DEP-07: the open block is the DepositOpen envelope's block_height, and
                // the fee baseline starts there (the ledger's genesis_block if that is 0).
                // Stamped here, in the transition every path runs (operator commit,
                // replica apply, replay), not in one caller: a replica that left both at 0
                // judged fees due at 0 + frequency_blocks, and its operator proposed
                // FeeCollects every cl member refused (signet soak, 2026-10-31).
                let h = apply_ctx().height;
                deposit.opened_at_block = h;
                deposit.last_fee_assessment = if h == 0 { next.genesis_block } else { h };
                let opened_balance = deposit.balance;
                next.deposits.insert(*deposit_id, deposit);
                // Deposits open at zero balance today; fold in whatever they
                // carry so the cache stays correct if that ever changes.
                next.add_balance_delta(0, opened_balance);
            }
            LedgerOperation::DepositClose { deposit_id, .. } => {
                let deposit = next
                    .deposits
                    .get(deposit_id)
                    .ok_or(crate::DepositsError::DepositNotFound)?;
                if deposit.balance > 0 {
                    return Err(crate::DepositsError::NonZeroBalance {
                        balance: deposit.balance,
                    });
                }
                let closed_balance = deposit.balance;
                next.deposits.remove(deposit_id);
                next.add_balance_delta(closed_balance, 0);
            }
            LedgerOperation::FeeChange {
                deposit_id,
                new_fees,
                effective_block,
            } => {
                if let Some(deposit) = next.deposits.get_mut(deposit_id) {
                    deposit.pending_fee_change = Some((new_fees.clone(), *effective_block));
                }
            }
            LedgerOperation::DepositKeyRotate {
                deposit_id,
                new_descriptor,
                nonce,
                expiry,
                ..
            } => {
                if let Some(deposit) = next.deposits.get_mut(deposit_id) {
                    deposit.descriptor = new_descriptor.clone();
                    deposit.seen_nonces.insert((*nonce, *expiry));
                }
            }
            LedgerOperation::InvoiceCredit {
                deposit_id,
                amount,
                payment_hash,
                ..
            } => {
                let hash_hex = hex::encode(payment_hash);
                if next.credited_payments.contains(&hash_hex) {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "duplicate_credit".to_string(),
                        details: format!("Payment {} already credited", &hash_hex[..16]),
                    });
                }
                next.check_reservation(*amount, apply_ctx().height)?;
                let deposit = next
                    .deposits
                    .get_mut(deposit_id)
                    .ok_or(crate::DepositsError::DepositNotFound)?;
                let before = deposit.balance;
                deposit.credit(*amount);
                let after = deposit.balance;
                next.credited_payments.insert(hash_hex);
                next.add_balance_delta(before, after);
            }
            LedgerOperation::InvoiceLock {
                deposit_id,
                amount,
                payment_id,
                sequence_number,
                nonce,
                expiry,
                timeout_height,
                fee,
                witness,
                ..
            } => {
                // Operator fee budget locked on top of the invoice amount
                // (keep-the-spread). None = legacy amount-only lock.
                let fee_msats = fee.unwrap_or(0);
                let deposit = next
                    .deposits
                    .get_mut(deposit_id)
                    .ok_or(crate::DepositsError::DepositNotFound)?;
                deposit.lock(*amount + fee_msats)?;
                deposit.seen_nonces.insert((*nonce, *expiry));
                // Cache the depositor's witness on the open lock so the
                // eventual InvoiceFulfill (committed asynchronously by
                // the background payment-completion task once LDK
                // reports the payment settled) can re-attach it. The
                // conformance verifier requires every InvoiceFulfill
                // carry a witness valid against the deposit's descriptor,
                // and only the depositor can produce one — caching it
                // at lock time is what lets the operator commit a
                // valid Fulfill without round-tripping back to the
                // wallet.
                next.open_invoice_locks.insert(
                    *payment_id,
                    OpenInvoiceLock {
                        deposit_id: *deposit_id,
                        amount: *amount,
                        lock_sequence: *sequence_number,
                        witness: witness.clone(),
                        timeout_height: *timeout_height,
                        fee: fee_msats,
                    },
                );
            }
            LedgerOperation::InvoiceFail {
                payment_id,
                deposit_id,
                ..
            } => {
                // FINDINGS L6: only an open invoice lock of this deposit can fail.
                if next
                    .open_invoice_locks
                    .get(payment_id)
                    .is_none_or(|l| l.deposit_id != *deposit_id)
                {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "invoice_fail".to_string(),
                        details: "names no open invoice lock of this deposit".to_string(),
                    });
                }
                // Release the full locked budget (amount + fee), read from the
                // open lock — the locked amount is authoritative state, not a
                // settable field on the op (matching TransferFail/OnchainFail,
                // which carry no amount). The op's own `amount` field is ignored
                // and slated for removal. The payment never went out, so the
                // operator keeps no spread — only the fixed dust fee below.
                let (locked_amount, fee_msats) = next
                    .open_invoice_locks
                    .get(payment_id)
                    .map(|l| (l.amount, l.fee))
                    .unwrap_or((0, 0));
                let deposit = next
                    .deposits
                    .get_mut(deposit_id)
                    .ok_or(crate::DepositsError::DepositNotFound)?;
                deposit.unlock(locked_amount + fee_msats);
                // Even on failure, the fixed portion of the transfer fee
                // applies (the variable portion is zero since no amount
                // moved). Charged best-effort from current balance —
                // saturating_sub guards the edge where balance dipped
                // below the fixed fee between lock and fail.
                let before = deposit.balance;
                let charged = deposit.transfer_fees.fixed_msats.min(deposit.balance);
                deposit.balance -= charged;
                let after = deposit.balance;
                next.fees_accumulated = next.fees_accumulated.saturating_add(charged);
                next.open_invoice_locks.remove(payment_id);
                next.add_balance_delta(before, after);
            }
            LedgerOperation::InvoiceFulfill {
                payment_id,
                deposit_id,
                amount,
                ..
            } => {
                // FINDINGS L6: an open invoice lock of this deposit, for its exact amount (the
                // preimage is checked in check_conformance).
                match next.open_invoice_locks.get(payment_id) {
                    Some(l) if l.deposit_id == *deposit_id && l.amount == *amount => {}
                    _ => {
                        return Err(crate::DepositsError::ProtocolViolation {
                            violation_type: "invoice_fulfill".to_string(),
                            details: "names no open invoice lock of this deposit and amount"
                                .to_string(),
                        });
                    }
                }
                // Keep-the-spread: consume amount+fee from the deposit; the
                // `amount` funded the LN payment (left the system), and the
                // `fee` becomes operator revenue (the operator paid the actual
                // routing off-ledger and retains fee − actual_routing).
                let fee_msats = next
                    .open_invoice_locks
                    .get(payment_id)
                    .map(|l| l.fee)
                    .unwrap_or(0);
                let deposit = next
                    .deposits
                    .get_mut(deposit_id)
                    .ok_or(crate::DepositsError::DepositNotFound)?;
                let before = deposit.balance;
                deposit.fulfill(*amount + fee_msats);
                let after = deposit.balance;
                next.open_invoice_locks.remove(payment_id);
                next.fees_accumulated = next.fees_accumulated.saturating_add(fee_msats);
                next.add_balance_delta(before, after);
            }
            LedgerOperation::OnchainCredit {
                deposit_id, amount, ..
            } => {
                next.check_reservation(*amount, apply_ctx().height)?;
                let deposit = next
                    .deposits
                    .get_mut(deposit_id)
                    .ok_or(crate::DepositsError::DepositNotFound)?;
                let before = deposit.balance;
                deposit.credit(*amount);
                let after = deposit.balance;
                next.add_balance_delta(before, after);
            }
            LedgerOperation::OnchainLock {
                deposit_id,
                amount,
                fee_sats,
                destination_address,
                withdrawal_id,
                nonce,
                expiry,
                ..
            } => {
                let deposit = next
                    .deposits
                    .get_mut(deposit_id)
                    .ok_or(crate::DepositsError::DepositNotFound)?;
                // Lock both the amount (leaves to destination) and the fee
                // (leaves to miners) — both actually leave the deposit when
                // the withdrawal confirms. Mirrors TransferLock, which locks
                // amount + fee. Saturating_add guards against astronomical
                // inputs from simulator paths.
                let total = amount.saturating_add(*fee_sats);
                deposit.lock(total)?;
                deposit.seen_nonces.insert((*nonce, *expiry));
                next.pending_withdrawals.insert(
                    *withdrawal_id,
                    PendingWithdrawal {
                        deposit_id: *deposit_id,
                        amount: *amount,
                        fee_sats: *fee_sats,
                        destination_address: destination_address.clone(),
                    },
                );
            }
            LedgerOperation::OnchainFail {
                withdrawal_id,
                deposit_id,
                ..
            } => {
                // Ensure the named deposit exists (mirrors prior behavior).
                next.deposits
                    .get(deposit_id)
                    .ok_or(crate::DepositsError::DepositNotFound)?;
                // Release the full lock (amount + fee_sats) recorded at
                // OnchainLock. The withdrawal didn't happen, so both the
                // amount and the reserved miner fee stay with the deposit.
                // If the withdrawal_id isn't tracked (e.g. replay on a state
                // that never saw the lock), silently ignore — mirrors the
                // TransferFail pattern of `if let Some(pending) = ...`.
                if let Some(pending) = next.pending_withdrawals.remove(withdrawal_id) {
                    if let Some(deposit) = next.deposits.get_mut(&pending.deposit_id) {
                        let total = pending.amount.saturating_add(pending.fee_sats);
                        deposit.unlock(total);
                        // Fixed operator fee applies even on failure;
                        // variable portion is zero. fee_sats was the miner
                        // fee, unrelated to operator revenue.
                        let before = deposit.balance;
                        let charged = deposit.transfer_fees.fixed_msats.min(deposit.balance);
                        deposit.balance -= charged;
                        let after = deposit.balance;
                        next.fees_accumulated = next.fees_accumulated.saturating_add(charged);
                        next.add_balance_delta(before, after);
                    }
                }
            }
            LedgerOperation::OnchainFulfill {
                deposit_id,
                withdrawal_id,
                ..
            } => {
                // Ensure the named deposit exists (mirrors prior behavior).
                next.deposits
                    .get(deposit_id)
                    .ok_or(crate::DepositsError::DepositNotFound)?;
                // Fulfill using the total (amount + fee) recorded at
                // OnchainLock. Unlike TransferComplete where the fee is
                // operator income that stays on the ledger, an on-chain
                // fee goes to miners — so both amount and fee_sats actually
                // leave the deposit's obligation.
                if let Some(pending) = next.pending_withdrawals.remove(withdrawal_id) {
                    if let Some(deposit) = next.deposits.get_mut(&pending.deposit_id) {
                        let total = pending.amount.saturating_add(pending.fee_sats);
                        let before = deposit.balance;
                        deposit.fulfill(total);
                        let after = deposit.balance;
                        next.add_balance_delta(before, after);
                    }
                }
            }
            LedgerOperation::FeeCollect {
                deposit_id,
                amount,
                block_height,
                ..
            } => {
                if let Some(deposit) = next.deposits.get_mut(deposit_id) {
                    if let Some((new_fees, effective)) = deposit.pending_fee_change.take() {
                        if *block_height >= effective {
                            deposit.fees = new_fees;
                        } else {
                            deposit.pending_fee_change = Some((new_fees, effective));
                        }
                    }
                    let before = deposit.balance;
                    deposit.balance = deposit.balance.saturating_sub(*amount);
                    deposit.last_fee_assessment = *block_height;
                    let after = deposit.balance;
                    next.fees_accumulated = next.fees_accumulated.saturating_add(*amount);
                    next.add_balance_delta(before, after);
                }
            }
            LedgerOperation::QuorumAddMember {
                quorum_member,
                member_ledger_id,
                min_fee_bps,
                min_fee_fixed,
                max_fee_period,
                membership_until,
                dispute_response_blocks,
                dispute_arm_blocks,
                service_response_blocks,
                max_transfer_timeout_blocks,
                max_descriptor_bytes,
                compensation_bps,
                compensation_deposit_id,
                compensation_frequency_blocks,
                min_collateral_bps,
                dormancy_blocks,
                dormancy_notice_blocks,
                member_response,
                ..
            } => {
                let supported_rulesets = match member_response.as_deref() {
                    Some(blob) => {
                        // Trust the decoded list verbatim. Signature +
                        // loose-vs-blob equality were already checked by
                        // `validate_quorum_add_member_blob` upstream;
                        // by the time we apply here, the blob is
                        // authoritative.
                        use crate::tlv::TlvDecode;
                        crate::types::QuorumMemberResponse::tlv_decode(blob)
                            .map(|r| r.supported_rulesets)
                            .unwrap_or_default()
                    }
                    // QuorumAddMember without a blob: no declared support,
                    // so no QuorumBegin can promote this member.
                    None => Vec::new(),
                };
                let staged = QuorumMember {
                    pubkey: *quorum_member,
                    ledger_id: member_ledger_id.clone(),
                    min_fee_bps: *min_fee_bps,
                    min_fee_fixed: *min_fee_fixed,
                    max_fee_period: *max_fee_period,
                    membership_until: *membership_until,
                    dispute_response_blocks: *dispute_response_blocks,
                    dispute_arm_blocks: *dispute_arm_blocks,
                    service_response_blocks: *service_response_blocks,
                    max_transfer_timeout_blocks: *max_transfer_timeout_blocks,
                    max_descriptor_bytes: *max_descriptor_bytes,
                    compensation_bps: *compensation_bps,
                    compensation_deposit_id: *compensation_deposit_id,
                    compensation_frequency_blocks: *compensation_frequency_blocks,
                    min_collateral_bps: *min_collateral_bps,
                    dormancy_blocks: *dormancy_blocks,
                    dormancy_notice_blocks: *dormancy_notice_blocks,
                    supported_rulesets,
                };
                // Upsert into next_quorum_members. Re-staging an existing
                // entry (whether it's currently active or already pending)
                // overwrites with the new terms — that's how refresh
                // extends `membership_until`. The active set is never
                // touched here; QuorumBegin promotes from next_quorum_members.
                if let Some(existing) = next
                    .next_quorum_members
                    .iter_mut()
                    .find(|m| m.pubkey == *quorum_member)
                {
                    *existing = staged;
                } else {
                    next.next_quorum_members.push(staged);
                }
            }
            LedgerOperation::QuorumRemoveMember { quorum_member, .. } => {
                // Unstage only. The active set (`quorum_members`) reflects
                // the on-chain UTXO's signers; mutating it without an
                // accompanying rotation tx would silently break custody —
                // the on-chain script still requires those keys to spend.
                // Membership in the *active* set leaves only via QuorumBegin
                // (rotation re-declares membership) or QuorumLeave.
                next.next_quorum_members
                    .retain(|m| m.pubkey != *quorum_member);
            }
            LedgerOperation::LedgerClose => {}
            LedgerOperation::QuorumJoin {
                operator_id,
                ledger_id,
                membership_expires,
            } => {
                if let Some(existing) = next
                    .joined_quorums
                    .iter_mut()
                    .find(|m| m.operator_id == *operator_id && m.ledger_id == *ledger_id)
                {
                    existing.membership_expires = *membership_expires;
                } else {
                    next.joined_quorums.push(QuorumMembership {
                        operator_id: *operator_id,
                        ledger_id: ledger_id.clone(),
                        membership_expires: *membership_expires,
                        joined_at_sequence: next.sequence + 1,
                    });
                }
            }
            LedgerOperation::QuorumUpgrade {
                new_protocol_version,
            } => {
                // DEP-18 off-chain version bump: adopt the target op-rules
                // ruleset. Conformance (below) has already enforced that it is
                // a known ruleset in the same reserves-cascade family, so the
                // on-chain reserves UTXO is unaffected.
                next.active_ruleset_name = new_protocol_version.clone();
            }
            LedgerOperation::DisputeEnter {
                last_valid_sequence,
                ..
            } => {
                if !next.quorum_members.is_empty() {
                    next.quorum_at_fork = next.quorum_members.clone();
                }
                // DEP-05 §Dispute: what the deposed operator staged never seats on the fork.
                next.next_quorum_members.clear();
                next.dispute_fork_sequence = *last_valid_sequence;
                // A dispute of a custodian (its acquire left the state Normal) starts at round 1,
                // whatever round the custodian won in.
                if next.dispute_state == DisputeState::Normal {
                    next.arm_round = None;
                }
                next.dispute_state = DisputeState::Disputed;
            }
            LedgerOperation::DisputeArmed { rearm_round, .. } => {
                next.dispute_state = DisputeState::Armed;
                next.arm_round = Some(rearm_round.unwrap_or(1));
            }
            LedgerOperation::DisputeAcquire {
                new_custodian,
                confiscation_txid,
                ..
            } => {
                next.confiscation_txid = *confiscation_txid;
                next.vault_current = false;
                // DEP-05: the confiscation spent the vault every pending rotation spends.
                next.pending_rotations.clear();
                next.recompute_holds();
                next.dormancy_notice = None;
                next.migration = None;
                next.notice_id = None;
                next.operator_key = *new_custodian;
                next.parent_pubkey = *new_custodian;
                next.dispute_state = DisputeState::Normal;
                // DEP-05 §Dispute: the deposed operator's quorum ends with its custody; until the
                // acquirer's QuorumBegin the ledger has none, and that QuorumBegin is cosigned by
                // the members it seats (as a ledger's first). `quorum_at_fork` stays until then:
                // the quorum the dispute ended is who may dispute a custodian that has seated none.
                if !next.quorum_members.is_empty() {
                    next.quorum_at_fork = std::mem::take(&mut next.quorum_members);
                }
                next.quorum_state = QuorumState::PreQuorum;
                next.custody_fork_sequence = Some(next.dispute_fork_sequence);
                // the carrying update's: a replay's `sequence` already reads its last update's
                next.custody_acquired_sequence = Some(match apply_ctx().seq {
                    0 => next.sequence + 1,
                    seq => seq,
                });
                next.dispute_fork_sequence = 0;
            }
            LedgerOperation::DisputeYield { .. } => {
                next.dispute_state = DisputeState::Tombstoned;
            }
            LedgerOperation::TransferLock {
                transfer_nonce,
                source_deposit_id,
                destination_deposit_id,
                amount,
                fee,
                completion_script,
                timeout_height,
                transfer_id,
                nonce,
                expiry,
                ..
            } => {
                let deposit = next
                    .deposits
                    .get_mut(source_deposit_id)
                    .ok_or(crate::DepositsError::DepositNotFound)?;
                let total = amount.saturating_add(*fee);
                if deposit.available_balance() < total {
                    return Err(crate::DepositsError::InsufficientDepositBalance {
                        available: deposit.available_balance(),
                        required: total,
                    });
                }
                // `balance` is the total obligation for this deposit (includes
                // any locked portion). TransferLock just marks more of that
                // balance as locked — it does NOT reduce the obligation.
                deposit.locked_balance = deposit.locked_balance.saturating_add(total);
                deposit.seen_nonces.insert((*nonce, *expiry));
                next.pending_transfers.insert(
                    *transfer_id,
                    PendingTransfer {
                        transfer_id: *transfer_id,
                        nonce: *transfer_nonce,
                        source_deposit_id: *source_deposit_id,
                        destination_deposit_id: *destination_deposit_id,
                        amount: *amount,
                        fee: *fee,
                        completion_script: completion_script.clone(),
                        timeout_height: *timeout_height,
                    },
                );
            }
            LedgerOperation::TransferComplete { transfer_id, .. } => {
                // FINDINGS L6: an operator-only settlement; the witness is checked against the
                // completion script in check_conformance, and an unknown transfer is refused.
                if !next.pending_transfers.contains_key(transfer_id) {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "transfer_complete".to_string(),
                        details: "no such pending transfer".to_string(),
                    });
                }
                if let Some(pending) = next.pending_transfers.remove(transfer_id) {
                    let total = pending.total_locked();
                    if let Some(source) = next.deposits.get_mut(&pending.source_deposit_id) {
                        // Lock released; amount actually left the source.
                        // Fee is operator income (not tracked as per-deposit
                        // obligation), so only `amount` comes off source.balance.
                        source.locked_balance = source.locked_balance.saturating_sub(total);
                        let before = source.balance;
                        source.balance = source.balance.saturating_sub(pending.amount);
                        let after = source.balance;
                        next.add_balance_delta(before, after);
                    }
                    if let Some(dest) = next.deposits.get_mut(&pending.destination_deposit_id) {
                        let before = dest.balance;
                        dest.balance = dest.balance.saturating_add(pending.amount);
                        let after = dest.balance;
                        next.add_balance_delta(before, after);
                    }
                    // The transfer fee is operator income — tally it for later
                    // distribution to quorum members (see QuorumMember.compensation_*).
                    next.fees_accumulated = next.fees_accumulated.saturating_add(pending.fee);
                }
            }
            LedgerOperation::TransferFail { transfer_id, .. } => {
                // FINDINGS L6: only a pending transfer, and only from its timeout_height (the
                // update's block height, when applied under an update envelope).
                let Some(timeout) = next
                    .pending_transfers
                    .get(transfer_id)
                    .map(|p| p.timeout_height)
                else {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "transfer_fail".to_string(),
                        details: "no such pending transfer".to_string(),
                    });
                };
                let h = apply_ctx().height;
                if h > 0 && h < timeout {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "transfer_fail".to_string(),
                        details: format!("block {} is before the lock's timeout {}", h, timeout),
                    });
                }
                if let Some(pending) = next.pending_transfers.remove(transfer_id) {
                    let total = pending.total_locked();
                    let mut charged = 0u64;
                    if let Some(source) = next.deposits.get_mut(&pending.source_deposit_id) {
                        // Lock released — the amount + proportional fee are
                        // refunded to the depositor. The fixed portion of
                        // the fee still applies, since the operator did
                        // real work holding the lock; the variable portion
                        // is zero because no amount moved. Read from the
                        // deposit's current schedule — sufficient for v1.
                        source.locked_balance = source.locked_balance.saturating_sub(total);
                        let before = source.balance;
                        charged = source.transfer_fees.fixed_msats.min(source.balance);
                        source.balance -= charged;
                        let after = source.balance;
                        next.add_balance_delta(before, after);
                    }
                    next.fees_accumulated = next.fees_accumulated.saturating_add(charged);
                }
            }
            LedgerOperation::DeliveryEmbed { .. } => {
                // No state changes — causal ordering only.
            }
            LedgerOperation::QuorumChallenge { .. } => {
                // DEP-06 §Spend challenge: a notice on the challenger's own ledger; no state.
            }
            LedgerOperation::Batch(ops) => {
                // DEP-02 §Batch: bounded, flat, and only the operations a batch may carry.
                // Refused here so that every path that folds an update refuses it.
                if let Some(why) = crate::messages::batch_refusal(ops) {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "batch_shape".to_string(),
                        details: why,
                    });
                }
                // Transactional: build on a scratch copy and commit only when every inner
                // operation applied; a failing one returns Err and leaves `next` untouched.
                let mut scratch = next.clone();
                for inner in ops {
                    scratch.apply_in_place(inner)?;
                }
                *next = scratch;
            }
        }
        // Drift guard: the cached total must always equal the fold. Debug-only,
        // so it costs nothing in release but turns every apply in the whole test
        // suite into a check that the incremental maintenance above stays exact.
        debug_assert_eq!(
            next.total_deposit_balance,
            next.fold_deposit_balance(),
            "total_deposit_balance cache drifted from the deposit fold after {:?}",
            std::mem::discriminant(operation)
        );
        Ok(())
    }

    /// Apply an operation and check conformance.
    ///
    /// Returns the new state and any conformance violations. The state is
    /// always returned (even if non-conforming) so watchers can track
    /// misbehaving operators. `current_height` drives the expiry check
    /// (`op.expiry < current_height` is rejected) and the seen_nonces GC
    /// (entries whose `expiry < current_height` are dropped before the
    /// uniqueness check).
    pub fn apply_with_verifier(
        &self,
        operation: &crate::messages::LedgerOperation,
        authorizer: &impl crate::types::Authorizer,
        current_height: u32,
    ) -> crate::DepositsResult<(Self, Vec<ConformanceViolation>)> {
        let next = self.apply(operation)?;
        let violations = next.check_conformance(operation, Some(self), authorizer, current_height);
        Ok((next, violations))
    }

    /// Populate DEP-02 §Balance Commitments on `op` for the OPERATOR build path.
    ///
    /// Speculatively applies `op` to `self` and writes the resulting post-op
    /// `(balance, locked_balance)` of the deposit(s) `op` touches into its
    /// commitment field(s). This is the counterpart to the cosigner's
    /// verify-when-present check in `check_conformance`: the operator declares
    /// what it computes, the cosigner independently recomputes and compares —
    /// so `fill` MUST agree with `check` by construction (both derive balances
    /// from the same `apply`).
    ///
    /// Safe to call unconditionally under any ruleset (DEP-18): a correct
    /// commitment is conforming everywhere, and `compute_hash` hashes the raw
    /// message bytes, so a cosigner on older code re-derives the same
    /// content_hash while simply skipping the odd tags. Emitting commitments
    /// always means a later `QuorumUpgrade` to `balance-commit-v4` finds the
    /// require-presence rule already satisfied.
    ///
    /// Ops that touch no deposit, or that fail to apply (the caller will
    /// surface the same error at real commit time), are returned unchanged.
    pub fn fill_balance_commitments(
        &self,
        op: crate::messages::LedgerOperation,
    ) -> crate::messages::LedgerOperation {
        let h = apply_ctx().height;
        self.fill_balance_commitments_at(op, h)
    }

    /// [`Self::fill_balance_commitments`] for the update at `height`: the declared
    /// pair is the state after the whole update, including the exit requests its
    /// height releases before the operation (DEP-20 §3, DEP-02 §Semantics).
    pub fn fill_balance_commitments_at(
        &self,
        mut op: crate::messages::LedgerOperation,
        height: u32,
    ) -> crate::messages::LedgerOperation {
        use crate::messages::{BalanceCommitment, LedgerOperation as Op};

        let ctx = ApplyCtx {
            height,
            ..apply_ctx()
        };
        // DEP-02: inside a Batch each inner operation declares the state right after it.
        if let Op::Batch(ops) = &op {
            let mut state = self.clone();
            let mut filled = Vec::with_capacity(ops.len());
            for inner in ops {
                let inner = state.fill_balance_commitments_at(inner.clone(), height);
                match with_apply_ctx(ctx, || state.apply(&inner)) {
                    Ok(n) => state = n,
                    Err(_) => return op,
                }
                filled.push(inner);
            }
            return Op::Batch(filled);
        }
        let next = match with_apply_ctx(ctx, || self.apply(&op)) {
            Ok(n) => n,
            Err(_) => return op,
        };
        // Post-op pair for a deposit id; (0, 0) if the op removed it (close).
        let pair = |id: &DepositId| -> BalanceCommitment {
            let (balance_after, locked_after) = next
                .deposits
                .get(id)
                .map(|d| (d.balance, d.locked_balance))
                .unwrap_or((0, 0));
            BalanceCommitment {
                balance_after,
                locked_after,
            }
        };
        match &mut op {
            Op::DepositOpen {
                deposit_id,
                commitment,
                ..
            }
            | Op::DepositClose {
                deposit_id,
                commitment,
                ..
            }
            | Op::FeeCollect {
                deposit_id,
                commitment,
                ..
            }
            | Op::InvoiceCredit {
                deposit_id,
                commitment,
                ..
            }
            | Op::InvoiceLock {
                deposit_id,
                commitment,
                ..
            }
            | Op::InvoiceFail {
                deposit_id,
                commitment,
                ..
            }
            | Op::InvoiceFulfill {
                deposit_id,
                commitment,
                ..
            }
            | Op::OnchainCredit {
                deposit_id,
                commitment,
                ..
            }
            | Op::OnchainLock {
                deposit_id,
                commitment,
                ..
            }
            | Op::OnchainFail {
                deposit_id,
                commitment,
                ..
            }
            | Op::OnchainFulfill {
                deposit_id,
                commitment,
                ..
            } => {
                *commitment = Some(pair(deposit_id));
            }
            Op::TransferLock {
                source_deposit_id,
                commitment,
                ..
            } => {
                *commitment = Some(pair(source_deposit_id));
            }
            Op::TransferFail {
                transfer_id,
                commitment,
                ..
            } => {
                if let Some(pt) = self.pending_transfers.get(transfer_id) {
                    *commitment = Some(pair(&pt.source_deposit_id));
                }
            }
            Op::TransferComplete {
                transfer_id,
                commitment,
                dest_commitment,
                ..
            } => {
                if let Some(pt) = self.pending_transfers.get(transfer_id) {
                    *commitment = Some(pair(&pt.source_deposit_id));
                    *dest_commitment = Some(pair(&pt.destination_deposit_id));
                }
            }
            _ => {}
        }
        op
    }

    /// The canonical way to advance a `LedgerState`: verify that
    /// `update` carries the threshold of cryptographic blessings the
    /// protocol requires, then apply the embedded operation through
    /// the state machine + conformance pipeline.
    ///
    /// Invariant: every `LedgerState` reachable through this method has
    /// been blessed by (a) the current chain's signing key
    /// (`parent_pubkey`) and (b) — once `quorum_members` is non-empty —
    /// a majority of the active quorum. Callers may chain transitions
    /// purely through this method and trust the resulting state without
    /// re-checking sigs downstream.
    ///
    /// Checks (in order; first failure short-circuits):
    /// 1. Sequence: `update.sequence_number == self.sequence + 1` for
    ///    non-genesis; `== 0` for the LedgerOpen path (when invoked on
    ///    a fresh state where `self.sequence == 0` and chain_tip_hash
    ///    is all-zero).
    /// 2. Chain continuity: `update.previous_hash == self.chain_tip_hash`.
    /// 3. Custody: `update.operator_id == self.parent_pubkey`. After a
    ///    `DisputeAcquire` apply mutates `parent_pubkey`, subsequent
    ///    updates from the new custodian pass naturally.
    /// 4. Content integrity: `update.content_hash == update.compute_hash()`.
    /// 5. Operator BIP-340 Schnorr signature over `content_hash` by
    ///    `operator_id` (delegated to `update.verify_operator_signature()`).
    /// 6. Cosig threshold: when `self.quorum_members` is non-empty (or
    ///    `self.next_quorum_members` for the first `QuorumBegin`),
    ///    `update.cosignatures` must hold valid sigs from a majority
    ///    of distinct members of that set. (Legacy single-cosig form
    ///    accepted when `cosignatures` is empty.)
    /// 7. State machine apply + conformance (`check_and_apply`). For
    ///    a seq-0 `LedgerOpen` the LedgerState's pre-apply identity
    ///    fields (operator_key, reserves_key, genesis_block) are
    ///    overwritten by the operation; we additionally check that
    ///    `update.ledger_id == LedgerState::derive_id(...)` so a writer
    ///    can't publish under a `#d` tag that doesn't match their
    ///    declared operator+reserves+genesis_block tuple.
    /// The quorum that may dispute this ledger: the active one, or, between a `DisputeAcquire`
    /// and its custodian's `QuorumBegin`, the one the dispute ended (DEP-06 §Phase 4).
    pub fn disputing_quorum(&self) -> &[QuorumMember] {
        if self.quorum_members.is_empty() {
            &self.quorum_at_fork
        } else {
            &self.quorum_members
        }
    }

    pub fn apply_signed(
        &self,
        update: &crate::types::SignedLedgerUpdate,
        authorizer: &impl crate::types::Authorizer,
    ) -> crate::DepositsResult<Self> {
        use crate::messages::LedgerOperation;
        use crate::tlv::TlvDecode;

        // 1. Sequence.
        let expected_seq = if self.chain_tip_hash == [0u8; 32] && self.sequence == 0 {
            0 // genesis
        } else {
            self.sequence + 1
        };
        if update.sequence_number != expected_seq {
            return Err(crate::DepositsError::ProtocolViolation {
                violation_type: "sequence_mismatch".to_string(),
                details: format!(
                    "update.sequence_number {} ≠ expected {}",
                    update.sequence_number, expected_seq,
                ),
            });
        }

        // 2. Chain continuity.
        if update.previous_hash != self.chain_tip_hash {
            return Err(crate::DepositsError::ProtocolViolation {
                violation_type: "previous_hash_mismatch".to_string(),
                details: format!(
                    "update.previous_hash {} ≠ chain_tip_hash {}",
                    hex::encode(update.previous_hash),
                    hex::encode(self.chain_tip_hash),
                ),
            });
        }

        // 3. Custody. Genesis exempted because `self.parent_pubkey`
        //    isn't yet meaningful — the LedgerOpen establishes it.
        if update.sequence_number != 0 && update.operator_id != self.parent_pubkey {
            return Err(crate::DepositsError::ProtocolViolation {
                violation_type: "operator_id_mismatch".to_string(),
                details: format!(
                    "update.operator_id {} ≠ chain's current signer {}",
                    update.operator_id, self.parent_pubkey,
                ),
            });
        }

        // 4. Content integrity. Without this, a writer could publish a
        //    SignedLedgerUpdate whose `content_hash` doesn't match its
        //    `message` body — the operator_signature would verify but
        //    the message we'd actually apply isn't what the operator
        //    committed to.
        if update.content_hash != update.compute_hash() {
            return Err(crate::DepositsError::ProtocolViolation {
                violation_type: "content_hash_mismatch".to_string(),
                details: "content_hash doesn't match compute_hash(update)".to_string(),
            });
        }

        // 5. Operator signature. Delegated to `SignedLedgerUpdate::
        //    verify_operator_signature()`, over the DEP-02 v2 operator
        //    digest (`SignedLedgerUpdate::operator_digest`).
        if let Err(e) = update.verify_operator_signature() {
            return Err(crate::DepositsError::ProtocolViolation {
                violation_type: "bad_operator_signature".to_string(),
                details: e,
            });
        }

        // 6. Cosig threshold per DEP-05 §Lifecycle (and DEP-02
        //    §Cosignatures). Empty active quorum → genesis or
        //    pre-QuorumBegin updates; no cosigs required. For the
        //    first QuorumBegin specifically, the quorum is staged in
        //    `next_quorum_members` (not yet promoted) — accept cosigs
        //    from that set. The required threshold comes from
        //    `cosign_threshold::cosign_requirement` so the lifecycle
        //    cascade (majority → minority → single → operator-alone
        //    past quorum_expiry, for establishment ops only) is
        //    applied uniformly. Delegates signature verification to
        //    `SignedLedgerUpdate::verify_cosign_signatures`.
        let cosig_set: Vec<bitcoin::secp256k1::PublicKey> = if !self.quorum_members.is_empty() {
            self.quorum_members.iter().map(|m| m.pubkey).collect()
        } else if matches!(
            LedgerOperation::tlv_decode(&update.message),
            Ok(LedgerOperation::QuorumBegin { .. })
        ) {
            self.next_quorum_members.iter().map(|m| m.pubkey).collect()
        } else {
            Vec::new()
        };
        if !cosig_set.is_empty() {
            let op = LedgerOperation::tlv_decode(&update.message).map_err(|e| {
                crate::DepositsError::ProtocolViolation {
                    violation_type: "bad_operation_payload".to_string(),
                    details: format!("decode operation for threshold check: {:?}", e),
                }
            })?;
            let req = crate::cosign_threshold::cosign_requirement(self, &op, update.block_height);
            if !req.allowed {
                return Err(crate::DepositsError::ProtocolViolation {
                    violation_type: "uncosignable_op_at_tier".to_string(),
                    details: req.reason,
                });
            }
            if !req.operator_alone {
                if let Err(e) = update.verify_cosign_signatures(&cosig_set, req.required_sigs) {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "insufficient_cosignatures".to_string(),
                        details: e,
                    });
                }
            }
        }

        // 7. ledger_id derivation for seq-0 LedgerOpen.
        if update.sequence_number == 0 {
            if let Ok(LedgerOperation::LedgerOpen {
                reserves_id,
                genesis_block,
                ..
            }) = LedgerOperation::tlv_decode(&update.message)
            {
                let derived =
                    Self::compute_ledger_id(&update.operator_id, &reserves_id, genesis_block);
                if derived != update.ledger_id {
                    return Err(crate::DepositsError::ProtocolViolation {
                        violation_type: "ledger_id_derivation".to_string(),
                        details: format!(
                            "ledger_id {} ≠ derived {} (op_pubkey, reserves_id, genesis_block)",
                            hex::encode(update.ledger_id),
                            hex::encode(derived),
                        ),
                    });
                }
            }
        }

        // 8. State machine + conformance.
        let op = LedgerOperation::tlv_decode(&update.message).map_err(|e| {
            crate::DepositsError::ProtocolViolation {
                violation_type: "message_decode".to_string(),
                details: format!("{:?}", e),
            }
        })?;
        let ctx = ApplyCtx {
            height: update.block_height,
            seq: update.sequence_number,
            hash: update.chain_hash(),
        };
        let (mut next, violations) = with_apply_ctx(ctx, || {
            self.apply_with_verifier(&op, authorizer, update.block_height)
        })?;
        if let Some(v) = violations.first() {
            return Err(crate::DepositsError::ProtocolViolation {
                violation_type: "conformance".to_string(),
                details: v.to_string(),
            });
        }

        // The update has been fully blessed — bump sequence and transition
        // chain_tip_hash to `chain_hash()` (= SHA256(content_hash ||
        // operator_signature)), the value subsequent updates' `previous_hash`
        // must link against. Callers that used to do this by hand after
        // `apply_with_verifier` + finalize_chain_hash no longer need to.
        next.sequence = update.sequence_number;
        next.chain_tip_hash = update.chain_hash();
        Ok(next)
    }
    ///
    /// Returns the violations a cosigner would see, without mutating
    /// state. This is the gate every signer (operator before staging,
    /// cosigner before signing) runs against the operation before
    /// committing cryptographic weight to it. If the cosigner refuses
    /// to sign any operation that fails `check_speculative`, then by
    /// induction every `SignedLedgerUpdate` that ever advances state
    /// has already been blessed for conformance — which is what makes
    /// the `LedgerState::apply(SignedLedgerUpdate, ...)` path safe to
    /// apply unconditionally on the threshold-cosig invariant.
    ///
    /// Mechanically: apply the op speculatively, then run conformance
    /// against the post-apply state with `Some(pre_state)` so
    /// pre-state-dependent checks (e.g. `DepositKeyRotate` witness
    /// against the OLD descriptor) work. Either step's failure surfaces
    /// as a violation: state-machine errors (invalid transitions) get
    /// wrapped into a `ConformanceViolation::StateMachineRejected`.
    pub fn check_speculative(
        &self,
        operation: &crate::messages::LedgerOperation,
        authorizer: &impl crate::types::Authorizer,
        current_height: u32,
    ) -> Vec<ConformanceViolation> {
        self.check_speculative_at(operation, authorizer, current_height, current_height)
    }

    /// [`check_speculative`](Self::check_speculative) for an update signed at `update_height`
    /// (a cosigner checking a proposed update): the operation applies at the update's height,
    /// as it will on every replica (DEP-20 rules read it), while signature windows use ours.
    pub fn check_speculative_at(
        &self,
        operation: &crate::messages::LedgerOperation,
        authorizer: &impl crate::types::Authorizer,
        current_height: u32,
        update_height: u32,
    ) -> Vec<ConformanceViolation> {
        let ctx = ApplyCtx {
            height: update_height,
            seq: self.sequence + 1,
            hash: [0u8; 32],
        };
        match with_apply_ctx(ctx, || self.apply(operation)) {
            Ok(next) => next.check_conformance(operation, Some(self), authorizer, current_height),
            Err(e) => vec![ConformanceViolation::StateMachineRejected {
                detail: format!("{:?}", e),
            }],
        }
    }

    /// Check the conformance of this state after an operation was applied.
    ///
    /// `pre_state` is the state before apply() — needed for DepositKeyRotate
    /// where the witness must satisfy the old descriptor. Pass `None` to skip
    /// pre-state-dependent checks.
    ///
    /// Returns an empty vec if the state is conforming.
    pub fn check_conformance(
        &self,
        operation: &crate::messages::LedgerOperation,
        pre_state: Option<&LedgerState>,
        authorizer: &impl crate::types::Authorizer,
        current_height: u32,
    ) -> Vec<ConformanceViolation> {
        use crate::messages::LedgerOperation;

        let mut violations = Vec::new();

        // DEP-02 §Batch: every inner operation is judged exactly as if it stood alone, in
        // order, against the state the ones before it left. Under every ruleset.
        if let LedgerOperation::Batch(ops) = operation {
            match pre_state {
                Some(pre) => violations.extend(pre.check_batch(ops, authorizer, current_height)),
                // No state to judge the inner operations from: never pass one unjudged.
                None => violations.push(ConformanceViolation::StateMachineRejected {
                    detail: "Batch judged without the state before it".to_string(),
                }),
            }
        }

        // DEP-05: obligations never exceed reserves, after any credit (whichever way the
        // value came in) and after a QuorumBegin, which sets the reserves. Collateral is not a
        // cap on credits; it is a floor on the vault's split, checked at QuorumBegin. A
        // MigrationCredit is not judged here: it draws on its accept's reservation and is
        // backed by the migration output it records (DEP-20 §8.3), and the receiver owes it.
        // One recorded as pending sets no reserves yet: `check_pending_obligations` holds it to
        // its own.
        let recorded = pre_state
            .is_some_and(|pre| pre.pending_rotations.len() < self.pending_rotations.len());
        if matches!(operation, LedgerOperation::QuorumBegin { .. }) && !recorded {
            let obligations = self.total_deposit_balance();
            if self.reserves_amount < obligations {
                violations.push(ConformanceViolation::InsufficientReserves {
                    reserves: self.reserves_amount,
                    obligations,
                });
            }
        }
        match operation {
            LedgerOperation::InvoiceCredit { .. }
            | LedgerOperation::OnchainCredit { .. }
            | LedgerOperation::TransferComplete { .. } => {
                let obligations = self.total_deposit_balance();
                if self.reserves_amount < obligations {
                    violations.push(ConformanceViolation::InsufficientReserves {
                        reserves: self.reserves_amount,
                        obligations,
                    });
                }
            }
            // DEP-18: a rule of anchor-ladder-v5, judged under the ruleset the QuorumBegin
            // names (the post-state's active ruleset).
            LedgerOperation::QuorumBegin { .. }
                if ruleset_requires_collateral_floor(&self.active_ruleset_name) =>
            {
                let floor_bps = crate::types::collateral_floor_bps(self.quorum_members.iter());
                if !crate::types::collateral_meets_floor(
                    self.reserves_amount,
                    self.collateral_amount,
                    floor_bps,
                ) {
                    violations.push(ConformanceViolation::CollateralBelowFloor {
                        reserves: self.reserves_amount,
                        collateral: self.collateral_amount,
                        floor_bps,
                    });
                }
            }
            _ => {}
        }

        // Lock-class operations must not be zero-amount. The state
        // machine accepts `lock(0)` silently, so conformance is the
        // gate that catches semantically empty locks.
        match operation {
            LedgerOperation::InvoiceLock { amount, .. } if *amount == 0 => {
                violations.push(ConformanceViolation::ZeroAmount {
                    operation: "InvoiceLock",
                });
            }
            LedgerOperation::OnchainLock { amount, .. } if *amount == 0 => {
                violations.push(ConformanceViolation::ZeroAmount {
                    operation: "OnchainLock",
                });
            }
            LedgerOperation::TransferLock { amount, .. } if *amount == 0 => {
                violations.push(ConformanceViolation::ZeroAmount {
                    operation: "TransferLock",
                });
            }
            _ => {}
        }

        // OnchainLock: destination must be a non-empty string.
        if let LedgerOperation::OnchainLock {
            destination_address,
            ..
        } = operation
        {
            if destination_address.is_empty() {
                violations.push(ConformanceViolation::EmptyDestination);
            }
        }

        // Per-deposit replay protection. Each signature-bearing op carries
        // (nonce, expiry); the deposit tracks a set of (nonce, expiry) pairs
        // already accepted. An op is rejected if:
        //   (a) `op.expiry < current_height` — the signature's window has passed
        //       (ExpiryPassed)
        //   (b) `op.nonce` matches an entry whose expiry is at or above
        //       current_height — replay within an unexpired window (NonceReplay)
        // Entries whose expiry is below current_height are not consulted (the
        // earlier signature can't be applied anyway: ExpiryPassed catches it).
        // On accept, apply() inserts the new (nonce, expiry) pair into the set and
        // drops the deposit's expired entries (`note_signed_activity`).
        //
        // The check needs the deposit's pre-state because apply() has already
        // inserted into seen_nonces by the time conformance runs; comparing against
        // post-state would always self-match. Without pre_state we skip the check
        // (it's available on every apply_with_verifier* / apply_signed* path).
        if let Some(pre) = pre_state {
            let (op_name, deposit_id, op_nonce, op_expiry) = match operation {
                LedgerOperation::InvoiceLock {
                    deposit_id,
                    nonce,
                    expiry,
                    ..
                } => ("InvoiceLock", Some(deposit_id), Some(*nonce), Some(*expiry)),
                LedgerOperation::OnchainLock {
                    deposit_id,
                    nonce,
                    expiry,
                    ..
                } => ("OnchainLock", Some(deposit_id), Some(*nonce), Some(*expiry)),
                LedgerOperation::TransferLock {
                    source_deposit_id,
                    nonce,
                    expiry,
                    ..
                } => (
                    "TransferLock",
                    Some(source_deposit_id),
                    Some(*nonce),
                    Some(*expiry),
                ),
                LedgerOperation::DepositKeyRotate {
                    deposit_id,
                    nonce,
                    expiry,
                    ..
                } => (
                    "DepositKeyRotate",
                    Some(deposit_id),
                    Some(*nonce),
                    Some(*expiry),
                ),
                LedgerOperation::ExitRequest {
                    deposit_id,
                    nonce,
                    expiry,
                    ..
                } => ("ExitRequest", Some(deposit_id), Some(*nonce), Some(*expiry)),
                LedgerOperation::ExitCancel {
                    deposit_id,
                    nonce,
                    expiry,
                    ..
                } => ("ExitCancel", Some(deposit_id), Some(*nonce), Some(*expiry)),
                _ => ("", None, None, None),
            };
            if let (Some(deposit_id), Some(op_nonce), Some(op_expiry)) =
                (deposit_id, op_nonce, op_expiry)
            {
                // (a) Expiry check: the signature has already fallen out of its
                // validity window.
                if op_expiry < current_height {
                    violations.push(ConformanceViolation::ExpiryPassed {
                        operation: op_name,
                        expiry: op_expiry,
                        current_height,
                    });
                }
                // (b) Replay check: a keyed range lookup, O(log n) in the deposit's set.
                if let Some(prev_deposit) = pre.deposits.get(deposit_id) {
                    let nonce_replayed = prev_deposit.seen_nonces.is_live(op_nonce, current_height);
                    if nonce_replayed {
                        violations.push(ConformanceViolation::NonceReplay {
                            operation: op_name,
                            actual: op_nonce,
                        });
                    }
                }
            }
        }

        // DEP-16 §Descriptor validity: a descriptor entering the ledger
        // (DepositOpen, DepositKeyRotate) must be valid and fit within the
        // smallest size cap a member of the quorum declared. Members refuse
        // to cosign otherwise; neither is a fraud ground
        // (`proves_non_conformance`).
        let entering = match operation {
            LedgerOperation::DepositOpen { descriptor, .. } => Some(("DepositOpen", descriptor)),
            LedgerOperation::DepositKeyRotate { new_descriptor, .. } => {
                Some(("DepositKeyRotate", new_descriptor))
            }
            _ => None,
        };
        if let Some((op_name, descriptor)) = entering {
            if let Some(detail) = authorizer.validate_descriptor(descriptor) {
                violations.push(ConformanceViolation::UnparseableDescriptor {
                    operation: op_name,
                    detail,
                });
            }
            if let Some(max) = self
                .quorum_members
                .iter()
                .filter_map(|m| m.max_descriptor_bytes)
                .min()
            {
                if descriptor.len() as u32 > max {
                    violations.push(ConformanceViolation::DescriptorTooLarge {
                        actual: descriptor.len(),
                        max,
                    });
                }
            }
        }

        // FeeCollect: refuse if the operator is firing before the
        // depositor's `frequency_blocks` cadence has elapsed. The
        // op carries its own observed block_height, so no extra
        // signature plumbing is needed.
        if let LedgerOperation::FeeCollect {
            deposit_id,
            amount,
            block_height,
            ..
        } = operation
        {
            if let Some(pre) = pre_state {
                if let Some(deposit) = pre.deposits.get(deposit_id) {
                    let next_allowed = deposit
                        .last_fee_assessment
                        .saturating_add(deposit.fees.frequency_blocks);
                    if *block_height < next_allowed {
                        violations.push(ConformanceViolation::FeeWindowNotElapsed {
                            current_block: *block_height,
                            next_allowed_block: next_allowed,
                        });
                    }
                    // Bound the amount: at most one assessment period is due
                    // (calculate_fees_due caps to a single frequency_blocks
                    // period). The operator may collect less, never more — this
                    // is what stops a years-of-backlog sweep or any over-bill
                    // beyond the depositor's accepted schedule. Version-gated
                    // (DEP-18): only ledgers upgraded to `fee-cap-v3` enforce it,
                    // so an upgraded node never retroactively faults a FeeCollect
                    // cosigned under an older ruleset.
                    // A rule of every ruleset (DEP-07; FINDINGS L6): ungated.
                    let max_due = deposit.calculate_fees_due(*block_height);
                    if *amount > max_due {
                        violations.push(ConformanceViolation::FeeExceedsAssessment {
                            collected: *amount,
                            max_due,
                        });
                    }
                }
            }
        }

        // QuorumUpgrade (DEP-18): an off-chain version bump may only move the
        // ledger to a known ruleset in the SAME reserves-cascade family — that
        // keeps the on-chain reserves UTXO valid without a rotation. A target in
        // a different family, or an unknown one, MUST use QuorumBegin instead.
        if let LedgerOperation::QuorumUpgrade {
            new_protocol_version,
        } = operation
        {
            if let Some(pre) = pre_state {
                if !ruleset_known(new_protocol_version) {
                    violations.push(ConformanceViolation::UnknownRuleset {
                        name: new_protocol_version.clone(),
                    });
                } else if reserves_family(new_protocol_version)
                    != reserves_family(&pre.active_ruleset_name)
                {
                    violations.push(ConformanceViolation::RulesetFamilyMismatch {
                        from: pre.active_ruleset_name.clone(),
                        to: new_protocol_version.clone(),
                    });
                } else {
                    // DEP-18: every current member declared the target.
                    let declarations: Vec<Vec<String>> = pre
                        .quorum_members
                        .iter()
                        .map(|m| m.supported_rulesets.clone())
                        .collect();
                    if upgrade_verdict(
                        &pre.active_ruleset_name,
                        new_protocol_version,
                        &declarations,
                    ) == RulesetVerdict::Unsupported
                    {
                        violations.push(ConformanceViolation::RulesetUnsupportedByMember {
                            ruleset: new_protocol_version.clone(),
                        });
                    }
                }
            }
        }

        // The form the ledger takes is that of the ruleset in force before the operation. One signed
        // in the other form is refused like any wrong signature, and told apart only so that the
        // wallet knows to sign again (DEP-17 "across the switch").
        let before = pre_state.unwrap_or(self);
        let refused = |descriptor: &str, detail: &str| {
            crate::signing_form::refusal(
                &before.active_ruleset_name,
                &before.ledger_id,
                detail,
                |form| authorizer.authorize(descriptor, operation, form),
            )
        };

        // Witness verification for operations that carry authorization proofs. Phase 5:
        // all three lock-side variants route through the dep-16 Authorizer. The signing
        // message is the dep-17 operation preimage (built from op_type + args + nonce +
        // expiry + deposit_id, and the ledger under confirmed-vault-v10), not a per-op
        // signing-helper digest — replay protection binds to the full op shape.
        match operation {
            LedgerOperation::InvoiceLock { deposit_id, .. } => {
                if let Some(deposit) = self.deposits.get(deposit_id) {
                    if let Some(detail) = refused(
                        &deposit.descriptor,
                        "witness does not satisfy deposit descriptor",
                    ) {
                        violations.push(ConformanceViolation::InvalidWitness {
                            operation: "InvoiceLock",
                            detail,
                        });
                    }
                }
            }
            LedgerOperation::InvoiceFulfill {
                payment_id,
                preimage,
                ..
            } => {
                // Phase 5: descriptor evaluation dropped (the lock was already
                // authorized at InvoiceLock time; re-evaluating at fulfill time would be
                // unsound — see the two carve-outs). Only the
                // preimage→payment_id binding stays: the preimage IS the release
                // condition, and it must match the hash the original lock committed to.
                let hash = sha256::Hash::hash(preimage).to_byte_array();
                if hash != *payment_id {
                    violations.push(ConformanceViolation::InvalidWitness {
                        operation: "InvoiceFulfill",
                        detail: "preimage does not match payment hash".to_string(),
                    });
                }
            }
            LedgerOperation::OnchainLock { deposit_id, .. } => {
                if let Some(deposit) = self.deposits.get(deposit_id) {
                    if let Some(detail) = refused(
                        &deposit.descriptor,
                        "witness does not satisfy deposit descriptor",
                    ) {
                        violations.push(ConformanceViolation::InvalidWitness {
                            operation: "OnchainLock",
                            detail,
                        });
                    }
                }
            }
            LedgerOperation::TransferLock {
                source_deposit_id, ..
            } => {
                // Look up descriptor from the state BEFORE this operation was applied.
                // Since apply() already consumed the balance, we check against current state
                // where the deposit still exists.
                if let Some(deposit) = self.deposits.get(source_deposit_id) {
                    if let Some(detail) = refused(
                        &deposit.descriptor,
                        "witness does not satisfy source deposit descriptor",
                    ) {
                        violations.push(ConformanceViolation::InvalidWitness {
                            operation: "TransferLock",
                            detail,
                        });
                    }
                }
            }
            LedgerOperation::TransferComplete { transfer_id, .. } => {
                // Phase 5: TransferComplete's script_witness is authorized against the
                // lock's completion_script — the release descriptor specified at
                // TransferLock time. apply() has already removed the pending_transfer
                // entry from `next.pending_transfers` and unwound the lock; we look up
                // the entry in pre_state to find the completion_script.
                //
                // Without this check, the script_witness on TransferComplete was data
                // the protocol carried but never enforced — any caller could trigger
                // a transfer completion regardless of what the lock's release script
                // required.
                if let Some(pre) = pre_state {
                    if let Some(pending) = pre.pending_transfers.get(transfer_id) {
                        if let Some(detail) = refused(
                            &pending.completion_script,
                            "script_witness does not satisfy lock's completion_script",
                        ) {
                            violations.push(ConformanceViolation::InvalidWitness {
                                operation: "TransferComplete",
                                detail,
                            });
                        }
                    }
                }
            }
            LedgerOperation::ExitRequest { deposit_id, .. }
            | LedgerOperation::ExitCancel { deposit_id, .. } => {
                // DEP-20 §3: depositor-signed like any spend (DEP-17 op `spend`, kind exit/exit_cancel).
                if let Some(deposit) = self.deposits.get(deposit_id) {
                    if let Some(detail) = refused(
                        &deposit.descriptor,
                        "witness does not satisfy deposit descriptor",
                    ) {
                        violations.push(ConformanceViolation::InvalidWitness {
                            operation: if matches!(operation, LedgerOperation::ExitRequest { .. }) {
                                "ExitRequest"
                            } else {
                                "ExitCancel"
                            },
                            detail,
                        });
                    }
                }
            }
            LedgerOperation::DepositKeyRotate { deposit_id, .. } => {
                // The witness must satisfy the OLD descriptor (proving authorization to
                // rotate). apply() already updated the descriptor, so we use pre_state to get
                // the old one.
                //
                // Phase 4: routed through the dep-16 Authorizer. The signing message is the
                // dep-17 operation preimage sighash (built from nonce/expiry/op_type/args/
                // deposit_id), not SHA256(new_descriptor) — replay protection now binds to
                // the full op shape, not just the candidate descriptor bytes.
                if let Some(pre) = pre_state {
                    if let Some(old_deposit) = pre.deposits.get(deposit_id) {
                        if let Some(detail) = refused(
                            &old_deposit.descriptor,
                            "witness does not satisfy old deposit descriptor",
                        ) {
                            violations.push(ConformanceViolation::InvalidWitness {
                                operation: "DepositKeyRotate",
                                detail,
                            });
                        }
                    }
                }
            }
            _ => {}
        }

        // ── Balance commitments (DEP-02 §Balance Commitments) ──────────────
        // Every balance-touching op may declare the post-op `(balance,
        // locked_balance)` of the deposit(s) it moves. `self` is the POST-apply
        // state, so the declared pair must equal `self.deposits[id]`'s pair
        // (or (0,0) when the op removed the deposit, i.e. DepositClose).
        //
        //   - verify-when-present: intrinsic to EVERY ruleset — a declared
        //     commitment that doesn't match the replay is always a violation.
        //   - require-presence: only under `balance-commit-v4`, every
        //     balance-touching op MUST carry its commitment(s).
        //
        // TransferComplete/TransferFail resolve their deposit_id(s) from the
        // pending-transfer entry in `pre_state` (apply() has already removed it
        // from post-state).
        {
            use crate::messages::{BalanceCommitment, LedgerOperation as Op};

            // (deposit_id, declared, op_label) triples this op is responsible for.
            let mut obligations: Vec<(DepositId, &Option<BalanceCommitment>, &'static str)> =
                Vec::new();
            match operation {
                Op::DepositOpen {
                    deposit_id,
                    commitment,
                    ..
                } => obligations.push((*deposit_id, commitment, "DepositOpen")),
                Op::DepositClose {
                    deposit_id,
                    commitment,
                    ..
                } => obligations.push((*deposit_id, commitment, "DepositClose")),
                Op::FeeCollect {
                    deposit_id,
                    commitment,
                    ..
                } => obligations.push((*deposit_id, commitment, "FeeCollect")),
                Op::InvoiceCredit {
                    deposit_id,
                    commitment,
                    ..
                } => obligations.push((*deposit_id, commitment, "InvoiceCredit")),
                Op::InvoiceLock {
                    deposit_id,
                    commitment,
                    ..
                } => obligations.push((*deposit_id, commitment, "InvoiceLock")),
                Op::InvoiceFail {
                    deposit_id,
                    commitment,
                    ..
                } => obligations.push((*deposit_id, commitment, "InvoiceFail")),
                Op::InvoiceFulfill {
                    deposit_id,
                    commitment,
                    ..
                } => obligations.push((*deposit_id, commitment, "InvoiceFulfill")),
                Op::OnchainCredit {
                    deposit_id,
                    commitment,
                    ..
                } => obligations.push((*deposit_id, commitment, "OnchainCredit")),
                Op::OnchainLock {
                    deposit_id,
                    commitment,
                    ..
                } => obligations.push((*deposit_id, commitment, "OnchainLock")),
                Op::OnchainFail {
                    deposit_id,
                    commitment,
                    ..
                } => obligations.push((*deposit_id, commitment, "OnchainFail")),
                Op::OnchainFulfill {
                    deposit_id,
                    commitment,
                    ..
                } => obligations.push((*deposit_id, commitment, "OnchainFulfill")),
                Op::TransferLock {
                    source_deposit_id,
                    commitment,
                    ..
                } => obligations.push((*source_deposit_id, commitment, "TransferLock")),
                Op::TransferFail {
                    transfer_id,
                    commitment,
                    ..
                } => {
                    if let Some(pt) = pre_state.and_then(|p| p.pending_transfers.get(transfer_id)) {
                        obligations.push((pt.source_deposit_id, commitment, "TransferFail"));
                    }
                }
                Op::TransferComplete {
                    transfer_id,
                    commitment,
                    dest_commitment,
                    ..
                } => {
                    if let Some(pt) = pre_state.and_then(|p| p.pending_transfers.get(transfer_id)) {
                        obligations.push((pt.source_deposit_id, commitment, "TransferComplete"));
                        obligations.push((
                            pt.destination_deposit_id,
                            dest_commitment,
                            "TransferComplete",
                        ));
                    }
                }
                _ => {}
            }

            let requires = ruleset_requires_balance_commitments(&self.active_ruleset_name);
            for (deposit_id, declared, label) in obligations {
                // Post-op pair; absent (removed by DepositClose) reads as (0, 0).
                let (actual_balance, actual_locked) = self
                    .deposits
                    .get(&deposit_id)
                    .map(|d| (d.balance, d.locked_balance))
                    .unwrap_or((0, 0));
                match declared {
                    Some(c) => {
                        if c.balance_after != actual_balance || c.locked_after != actual_locked {
                            violations.push(ConformanceViolation::BalanceCommitmentMismatch {
                                operation: label,
                                deposit_id: hex::encode(deposit_id),
                                declared_balance: c.balance_after,
                                declared_locked: c.locked_after,
                                actual_balance,
                                actual_locked,
                            });
                        }
                    }
                    None => {
                        if requires {
                            violations.push(ConformanceViolation::MissingBalanceCommitment {
                                operation: label,
                                deposit_id: hex::encode(deposit_id),
                            });
                        }
                    }
                }
            }
        }

        // DEP-09 §Transfer ID: one lock for an id (until v10 a matter of policy alone). A Batch's
        // operations are judged one by one above. Last: a wallet that signed in the form of another
        // ruleset is told that first.
        if let Some(pre) = pre_state.filter(|p| ruleset_one_pending_id(&p.active_ruleset_name)) {
            let leaf = !matches!(operation, LedgerOperation::Batch(_));
            let why = || {
                super::pending_ids::lock_id_refusal(&pre.ledger_id, operation)
                    .or_else(|| pre.pending_id_refusal(operation, |_| None))
            };
            if let Some(detail) = leaf.then(why).flatten() {
                violations.push(ConformanceViolation::ProtocolRule {
                    rule: "one-pending-id",
                    detail,
                });
            }
        }

        violations
    }

    /// Each operation of a `Batch` applied to this state (the state before the batch), judged
    /// by every rule it is judged by alone against the state the ones before it left.
    fn check_batch(
        &self,
        ops: &[crate::messages::LedgerOperation],
        authorizer: &impl crate::types::Authorizer,
        height: u32,
    ) -> Vec<ConformanceViolation> {
        // The update's own context when the caller judges inside one; otherwise its height.
        let mut ctx = apply_ctx();
        if ctx.height == 0 {
            ctx.height = height;
        }
        let mut violations = Vec::new();
        if let Some(why) = crate::messages::batch_refusal(ops) {
            violations.push(ConformanceViolation::StateMachineRejected { detail: why });
            return violations;
        }
        let mut pre = self.clone();
        for op in ops {
            match with_apply_ctx(ctx, || pre.apply(op)) {
                Ok(next) => {
                    violations.extend(next.check_conformance(op, Some(&pre), authorizer, height));
                    pre = next;
                }
                Err(e) => {
                    violations.push(ConformanceViolation::StateMachineRejected {
                        detail: format!("{:?}", e),
                    });
                    break;
                }
            }
        }
        violations
    }

    /// Get total balance across all deposits (millisatoshis).
    ///
    /// This is the operator's total obligation. Per the design, `balance`
    /// already represents the total claim for each deposit (including any
    /// portion currently locked for in-flight ops). Per-deposit spendable
    /// funds are computed by `available_balance()` = `balance - locked_balance`.
    pub fn total_deposit_balance(&self) -> u64 {
        self.total_deposit_balance
    }

    /// Ground-truth O(#deposits) fold over every deposit's balance. This is what
    /// the cached `total_deposit_balance` must always equal; used by
    /// `rebuild_balance_cache` and the debug-build drift assertion in
    /// `apply_in_place`. Not for hot paths — use `total_deposit_balance()`.
    pub fn fold_deposit_balance(&self) -> u64 {
        self.deposits
            .values()
            .fold(0u64, |acc, d| acc.saturating_add(d.balance))
    }

    /// Recompute the cached `total_deposit_balance` from the deposits map.
    /// Production never needs this (every balance mutation goes through
    /// `apply_in_place`, which keeps the cache in step), but code that builds a
    /// `LedgerState` by inserting deposits directly — tests, ad-hoc fixtures —
    /// must call it so the cache matches the map.
    pub fn rebuild_balance_cache(&mut self) {
        self.total_deposit_balance = self.fold_deposit_balance();
    }

    /// Adjust the cached total by the signed delta between a deposit's balance
    /// before and after a mutation. Centralizes the saturating-i128 arithmetic so
    /// every `apply_in_place` arm that touches a balance stays consistent.
    #[inline]
    fn add_balance_delta(&mut self, before: u64, after: u64) {
        let next = self.total_deposit_balance as i128 + after as i128 - before as i128;
        // Clamp to [0, u64::MAX] rather than truncating the downcast. Real msat
        // totals (≤ 21M BTC ≈ 2.1e18) never approach u64::MAX (1.8e19), so this
        // ceiling is unreachable in production — but clamping matches the
        // saturating semantics of `fold_deposit_balance` and avoids a silent
        // wrap-to-tiny-value if a pathological caller ever did overflow.
        self.total_deposit_balance = next.clamp(0, u64::MAX as i128) as u64;
    }

    /// Get the declared collateral amount for this ledger (msats).
    pub fn total_collateral(&self) -> u64 {
        self.collateral_amount
    }

    /// Get total locked balance across all deposits.
    pub fn total_locked_balance(&self) -> u64 {
        self.deposits.values().map(|d| d.locked_balance).sum()
    }

    /// DEP-20 §8.3: "an accepted total counts against the receiver's capacity". A credit of
    /// `amount` at `height`, whichever way the value came in, must leave an outstanding
    /// `DormancyAccept` its total.
    fn check_reservation(&self, amount: u64, height: u32) -> crate::DepositsResult<()> {
        let room = self
            .reserves_amount
            .saturating_sub(self.total_deposit_balance());
        if let Some(a) = self
            .dormancy_accept
            .as_ref()
            .filter(|a| a.outstanding(height))
        {
            if amount.saturating_add(a.total) > room {
                return Err(crate::DepositsError::ProtocolViolation {
                    violation_type: "over_obligation".to_string(),
                    details: "the credit would eat a migration's reservation".to_string(),
                });
            }
        }
        Ok(())
    }

    /// Check if reserves are sufficient.
    pub fn has_sufficient_reserves(&self) -> bool {
        self.reserves_amount >= self.total_deposit_balance()
    }

    /// Get active quorum memberships (not expired).
    ///
    /// Returns references to memberships where `membership_expires > current_block`.
    pub fn active_quorum_memberships(&self, current_block: u32) -> Vec<&QuorumMembership> {
        self.joined_quorums
            .iter()
            .filter(|m| m.membership_expires > current_block)
            .collect()
    }
}

#[cfg(test)]
mod replay_protection_tests {
    //! Replay protection (phase 5c): the per-deposit `seen_nonces` set captures every
    //! (nonce, expiry) pair the deposit has accepted within an unexpired window.
    //!   * `NonceReplay` fires when a new op's nonce matches a not-yet-GC'd entry.
    //!   * `ExpiryPassed` fires when a new op's expiry is already below current_height.
    //!   * Entries with `expiry < current_height` are GC'd lazily on each check —
    //!     the corresponding signature can't be applied anyway (ExpiryPassed catches
    //!     it), so the nonce becomes safe to reuse.

    use super::*;
    use crate::messages::LedgerOperation;
    use crate::types::{Authorizer, DescriptorWitness};
    use crate::Deposit;

    /// A no-op authorizer used so the nonce/expiry tests aren't entangled with
    /// descriptor authorization — those have their own coverage. (AllowAll is in
    /// `crate::types::AllowAll` but we re-declare for clarity here.)
    struct AllowAuthorizer;
    impl Authorizer for AllowAuthorizer {
        fn authorize(
            &self,
            _: &str,
            _: &LedgerOperation,
            _: crate::signing_form::BoundLedger,
        ) -> bool {
            true
        }
    }

    fn state_with_one_deposit() -> (LedgerState, [u8; 16]) {
        let operator_key = bitcoin::secp256k1::PublicKey::from_slice(&[
            0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce,
            0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81,
            0x5b, 0x16, 0xf8, 0x17, 0x98,
        ])
        .unwrap();
        let mut state = LedgerState::new(operator_key, "test_reserves".to_string(), 0);
        let descriptor = "pk(02000000000000000000000000000000000000000000000000000000000000\
                          000000)"
            .to_string();
        let mut deposit = Deposit::new(descriptor, None);
        deposit.balance = 1000;
        let did = deposit.deposit_id;
        state.deposits.insert(did, deposit);
        state.rebuild_balance_cache(); // direct insert bypasses apply_in_place
        (state, did)
    }

    fn invoice_lock(
        did: [u8; 16],
        amount: u64,
        payment_id: [u8; 32],
        nonce: u64,
        expiry: u32,
    ) -> LedgerOperation {
        LedgerOperation::InvoiceLock {
            deposit_id: did,
            amount,
            payment_id,
            sequence_number: nonce,
            nonce,
            expiry,
            timeout_height: None,
            fee: None,
            witness: DescriptorWitness::new(),
            commitment: None,
        }
    }

    fn apply(
        state: &LedgerState,
        op: &LedgerOperation,
        current_height: u32,
    ) -> (LedgerState, Vec<ConformanceViolation>) {
        state
            .apply_with_verifier(op, &AllowAuthorizer, current_height)
            .expect("apply")
    }

    fn invoice_lock_with_fee(
        did: [u8; 16],
        amount: u64,
        fee: Option<u64>,
        payment_id: [u8; 32],
    ) -> LedgerOperation {
        LedgerOperation::InvoiceLock {
            deposit_id: did,
            amount,
            payment_id,
            sequence_number: 1,
            nonce: 1,
            expiry: u32::MAX,
            timeout_height: None,
            fee,
            witness: DescriptorWitness::new(),
            commitment: None,
        }
    }

    /// Keep-the-spread: a successful invoice pay consumes amount+fee from the
    /// deposit and the fee lands in `fees_accumulated` (operator revenue; it
    /// paid the actual routing off-ledger and keeps the difference).
    #[test]
    fn invoice_fee_kept_on_fulfill() {
        let (state, did) = state_with_one_deposit(); // balance 1000
        let pid = [0x11u8; 32];

        let (s1, _) = apply(
            &state,
            &invoice_lock_with_fee(did, 800, Some(100), pid),
            100,
        );
        let d = &s1.deposits[&did];
        assert_eq!(d.balance, 1000, "lock doesn't move balance, only locks it");
        assert_eq!(d.available_balance(), 100, "800+100 locked out of 1000");

        let fulfill = LedgerOperation::InvoiceFulfill {
            deposit_id: did,
            amount: 800,
            payment_id: pid,
            sequence_number: 2,
            witness: DescriptorWitness::new(),
            preimage: [0u8; 32],
            commitment: None,
        };
        let (s2, _) = apply(&s1, &fulfill, 101);
        let d2 = &s2.deposits[&did];
        assert_eq!(d2.balance, 100, "1000 − amount(800) − fee(100)");
        assert_eq!(s2.fees_accumulated, 100, "operator keeps the fee budget");
    }

    /// On failure the full budget (amount+fee) is released; only the fixed dust
    /// fee is charged (no payment went out, so no routing was incurred).
    #[test]
    fn invoice_fee_released_on_fail() {
        let (state, did) = state_with_one_deposit(); // balance 1000, default fixed fee 2
        let pid = [0x22u8; 32];

        let (s1, _) = apply(
            &state,
            &invoice_lock_with_fee(did, 800, Some(100), pid),
            100,
        );
        let fail = LedgerOperation::InvoiceFail {
            deposit_id: did,
            payment_id: pid,
            sequence_number: 2,
            commitment: None,
        };
        let (s2, _) = apply(&s1, &fail, 101);
        let d = &s2.deposits[&did];
        assert_eq!(d.balance, 998, "only the fixed dust fee (2) is kept");
        assert_eq!(d.available_balance(), 998, "amount+fee fully released");
        assert_eq!(
            s2.fees_accumulated, 2,
            "fixed dust fee only; fee budget refunded"
        );
    }

    /// A first op against a fresh deposit (seen_nonces empty) is accepted; the
    /// (nonce, expiry) pair lands in seen_nonces for future replay checks.
    #[test]
    fn first_op_is_accepted_and_recorded() {
        let (state, did) = state_with_one_deposit();
        let op = invoice_lock(did, 50, [0xab; 32], 42, 1000);
        let (next, violations) = apply(&state, &op, 500);
        assert!(
            !violations.iter().any(|v| matches!(
                v,
                ConformanceViolation::NonceReplay { .. }
                    | ConformanceViolation::ExpiryPassed { .. }
            )),
            "first op must not raise replay/expiry: {:?}",
            violations,
        );
        assert!(next.deposits[&did].seen_nonces.contains(&(42, 1000)));
    }

    /// A second op with the same nonce as the first (and both within their windows)
    /// is rejected as a replay.
    #[test]
    fn replayed_nonce_is_flagged() {
        let (state, did) = state_with_one_deposit();
        let op1 = invoice_lock(did, 50, [0xab; 32], 42, 1000);
        let (state, _) = apply(&state, &op1, 500);
        let op2 = invoice_lock(did, 50, [0xcd; 32], 42, 1000); // same nonce
        let (_, violations) = apply(&state, &op2, 500);
        assert!(
            violations
                .iter()
                .any(|v| matches!(v, ConformanceViolation::NonceReplay { actual: 42, .. })),
            "replayed nonce must raise NonceReplay: got {:?}",
            violations,
        );
    }

    /// An op whose expiry is already below current_height is rejected as expired,
    /// even if the nonce is fresh.
    #[test]
    fn expired_op_is_flagged() {
        let (state, did) = state_with_one_deposit();
        // current_height = 2000, op.expiry = 1000 → already passed
        let op = invoice_lock(did, 50, [0xab; 32], 99, 1000);
        let (_, violations) = apply(&state, &op, 2000);
        assert!(
            violations.iter().any(|v| matches!(
                v,
                ConformanceViolation::ExpiryPassed {
                    expiry: 1000,
                    current_height: 2000,
                    ..
                }
            )),
            "expired op must raise ExpiryPassed: got {:?}",
            violations,
        );
    }

    /// Once current_height passes the original op's expiry, the nonce can be reused.
    /// The GC drops the (nonce, old-expiry) entry before the uniqueness check.
    #[test]
    fn nonce_becomes_reusable_after_window_passes() {
        let (state, did) = state_with_one_deposit();
        // Apply op1 with expiry=1000 at height 500.
        let op1 = invoice_lock(did, 50, [0xab; 32], 42, 1000);
        let (state, _) = apply(&state, &op1, 500);
        // Time passes — current_height advances past op1's expiry. Reuse nonce=42.
        let op2 = invoice_lock(did, 50, [0xcd; 32], 42, 5000);
        let (_, violations) = apply(&state, &op2, 2000);
        assert!(
            !violations
                .iter()
                .any(|v| matches!(v, ConformanceViolation::NonceReplay { .. })),
            "nonce reuse after expiry must not be a replay: got {:?}",
            violations,
        );
    }

    /// Random (non-monotonic) nonces are accepted across a sequence — what the
    /// wallet actually picks. The protocol does not require monotonic ordering.
    #[test]
    fn random_nonces_chain_cleanly_within_window() {
        let (mut state, did) = state_with_one_deposit();
        for (idx, nonce) in [12345u64, 999, 1_000_000, 7].iter().enumerate() {
            let op = invoice_lock(did, 10, [idx as u8; 32], *nonce, 10_000);
            let (next, violations) = apply(&state, &op, 500);
            assert!(
                !violations
                    .iter()
                    .any(|v| matches!(v, ConformanceViolation::NonceReplay { .. })),
                "non-monotonic op {} (nonce={}) raised NonceReplay: {:?}",
                idx,
                nonce,
                violations,
            );
            assert!(next.deposits[&did].seen_nonces.contains(&(*nonce, 10_000)));
            state = next;
        }
    }

    /// Fulfill variants don't carry a `nonce` field — they shouldn't trigger
    /// the replay check at all.
    #[test]
    fn invoice_fulfill_is_not_subject_to_replay_check() {
        let (state, did) = state_with_one_deposit();
        let (state, _) = apply(&state, &invoice_lock(did, 50, [0xab; 32], 1, 1000), 500);
        let fulfill = LedgerOperation::InvoiceFulfill {
            deposit_id: did,
            amount: 50,
            payment_id: [0xab; 32],
            sequence_number: 2,
            preimage: [0xee; 32],
            witness: DescriptorWitness::new(),
            commitment: None,
        };
        let (_, violations) = apply(&state, &fulfill, 500);
        assert!(
            !violations.iter().any(|v| matches!(
                v,
                ConformanceViolation::NonceReplay { .. }
                    | ConformanceViolation::ExpiryPassed { .. }
            )),
            "fulfill ops must not run the replay/expiry checks: {:?}",
            violations,
        );
    }
}

#[cfg(test)]
mod balance_cache_tests {
    //! `total_deposit_balance` is a cache maintained incrementally by
    //! `apply_in_place`. The debug_assert at the end of `apply_in_place` already
    //! checks cache == fold on every apply across the whole suite; these tests
    //! additionally pin the *value* (the accessor returns the right number) and
    //! that it tracks across credit / transfer / close.
    use super::*;
    use crate::messages::LedgerOperation;

    fn pk() -> bitcoin::secp256k1::PublicKey {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[9u8; 32]).unwrap();
        bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk)
    }

    fn open(state: &mut LedgerState, did: [u8; 16]) {
        state
            .apply_in_place(&LedgerOperation::DepositOpen {
                deposit_id: did,
                descriptor: format!("d{}", did[0]),
                fees: None,
                transfer_fees: None,
                payment_hash: None,
                invoice: None,
                cosigner_guarantee_signature: None,
                receive_requires_sig: false,
                fee_change_after_blocks: None,
                fee_change_notice_blocks: None,
                fee_change_limit_bps: None,
                commitment: None,
            })
            .unwrap();
    }

    fn credit(state: &mut LedgerState, did: [u8; 16], hash: u8, amount: u64) {
        state
            .apply_in_place(&LedgerOperation::InvoiceCredit {
                payment_hash: [hash; 32],
                deposit_id: did,
                amount,
                invoice_id: format!("i{}", hash),
                sequence_number: 0,
                wallet_authorization: None,
                commitment: None,
            })
            .unwrap();
    }

    #[test]
    fn cache_tracks_credits_and_close_and_equals_fold() {
        let mut state = LedgerState::new(pk(), "r".to_string(), 0);
        assert_eq!(state.total_deposit_balance(), 0);

        let a = [1u8; 16];
        let b = [2u8; 16];
        open(&mut state, a);
        open(&mut state, b);
        assert_eq!(state.total_deposit_balance(), 0);

        credit(&mut state, a, 0xa1, 500);
        credit(&mut state, b, 0xb1, 300);
        credit(&mut state, a, 0xa2, 200);
        // 500 + 200 on a, 300 on b
        assert_eq!(state.total_deposit_balance(), 1000);
        assert_eq!(state.total_deposit_balance(), state.fold_deposit_balance());

        // A zero-balance deposit can be closed; total is unchanged.
        let c = [3u8; 16];
        open(&mut state, c);
        state
            .apply_in_place(&LedgerOperation::DepositClose {
                deposit_id: c,
                commitment: None,
            })
            .unwrap();
        assert_eq!(state.total_deposit_balance(), 1000);
        assert_eq!(state.total_deposit_balance(), state.fold_deposit_balance());
    }

    #[test]
    fn rebuild_matches_fold_after_direct_insert() {
        let mut state = LedgerState::new(pk(), "r".to_string(), 0);
        let mut d = Deposit::new("x".to_string(), None);
        d.balance = 777;
        let did = d.deposit_id;
        state.deposits.insert(did, d); // bypasses apply_in_place
        assert_eq!(
            state.total_deposit_balance(),
            0,
            "cache stale before rebuild"
        );
        state.rebuild_balance_cache();
        assert_eq!(state.total_deposit_balance(), 777);
        assert_eq!(state.total_deposit_balance(), state.fold_deposit_balance());
    }

    #[test]
    fn quorum_begin_ref_defaults_none_then_stamps() {
        let mut state = LedgerState::new(pk(), "rid".into(), 100);
        assert_eq!(state.quorum_begin_block, None);
        assert_eq!(state.quorum_begin_sequence, None);
        assert_eq!(state.quorum_begin_hash, None);
        state.note_quorum_begin(120, 5, [9u8; 32]);
        assert_eq!(state.quorum_begin_block, Some(120));
        assert_eq!(state.quorum_begin_sequence, Some(5));
        assert_eq!(state.quorum_begin_hash, Some([9u8; 32]));
        // With expiry set, this is what the hub renders as duration.
        state.quorum_expiry = Some(1020);
        let duration = state.quorum_expiry.unwrap() - state.quorum_begin_block.unwrap();
        assert_eq!(duration, 900);
    }
}
