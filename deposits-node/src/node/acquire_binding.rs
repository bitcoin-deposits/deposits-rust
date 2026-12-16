//! DEP-06 "An acquire binds once its claim confirms" (strict-lottery-v8): a `DisputeAcquire`
//! binds iff its `claim_txid` is confirmed AND its input 0 spends the dispute's current
//! lottery outpoint. Confirmation alone is not enough: in regtest rearm-rust 1120-090836
//! a606a4ca's acquire named 21910507, a confirmed claim of 70b0abb3's round-2 output
//! (46a66b12:0, the same script and value), and every node read a606a4ca's custody as moved
//! while its own lottery output 1d89bd45:0 stayed unspent. Any armer could likewise name any
//! confirmed transaction. Judged from the chain alone, from the claim back; vector
//! `tests/vectors/acquire_binding.json`, shared with cl-deposits.
//!
//! And only for the participant whose claim it is: the winner's claim, named by a loser's acquire,
//! confirms and spends the lottery as well. Who claimed is read from the claim's own witness
//! ([`claim_claimant`]), never from a target or a collateral an arm declared: those are public, and
//! a later arm can declare the winner's. Vector `deposits-core/tests/vectors/acquire_author.json`.

use bitcoin::secp256k1::PublicKey;
use bitcoin::{OutPoint, Transaction, Txid};
use deposits_core::tapscript_reserves::claim_claimant;

/// The recovery tiers' CSVs: a re-arm spend's one input carries one of them (DEP-06 Phase 4
/// step 4); a claim's input 0 carries `0xfffffffd` or `LOTTERY_REVEAL_CSV` (DEP-03).
pub(crate) const REARM_TIER_CSVS: [u32; 4] = [144, 1008, 4032, 8064];
/// Rounds followed back from a claim (an armer's arms span at most this many rounds).
pub(crate) const MAX_ROUNDS: usize = 8;

/// Whether an acquire binds, and if not, why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AcquireVerdict {
    Binds,
    /// The claim is unknown or unconfirmed (or a transaction on its way back is unknown):
    /// asked again later.
    Unconfirmed,
    /// The named transaction is a re-arm spend: it moved an older round's lottery output on.
    NotAClaim,
    /// The claim spends something other than this dispute's lottery.
    NotThisLottery,
    /// Another participant's claim, or one that makes someone else custodian.
    OthersClaim,
}

/// A claim as a `DisputeAcquire` names it: what its verdict is remembered by (with the vault). Two
/// participants can name one claim, and it is only one's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct NamedClaim {
    pub txid: [u8; 32],
    /// Who signed the acquire.
    pub author: PublicKey,
    /// Its `new_custodian`.
    pub custodian: PublicKey,
}

impl AcquireVerdict {
    /// The vector's spelling.
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            AcquireVerdict::Binds => "binds",
            AcquireVerdict::Unconfirmed => "unconfirmed",
            AcquireVerdict::NotAClaim => "not-a-claim",
            AcquireVerdict::NotThisLottery => "not-this-lottery",
            AcquireVerdict::OthersClaim => "others-claim",
        }
    }
    /// A verdict that cannot change: worth remembering.
    pub(crate) fn is_final(&self) -> bool {
        !matches!(self, AcquireVerdict::Unconfirmed)
    }
}

/// One input, one output, the input's nSequence a recovery tier's CSV.
pub(crate) fn rearm_shaped(tx: &Transaction) -> bool {
    tx.input.len() == 1
        && tx.output.len() == 1
        && REARM_TIER_CSVS.contains(&tx.input[0].sequence.to_consensus_u32())
}

/// Judge `claim` for the dispute that confiscated the vault `vaults` names (the vault
/// outpoint of every rung of its QuorumBegin's fee ladder, DEP-03: any may have confirmed).
/// `tx` answers a transaction and whether it is confirmed, or `None` when the judge does not
/// know it.
pub(crate) fn judge_acquire(
    tx: impl Fn(&Txid) -> Option<(Transaction, bool)>,
    vaults: &[OutPoint],
    claim: &Txid,
) -> AcquireVerdict {
    judge_acquire_round(tx, vaults, claim).0
}

/// [`judge_acquire`], with the round the claim closes when it binds: 1 when it spends the
/// confiscation's lottery output, one more for each re-arm spend followed back (0 when it
/// does not bind).
pub(crate) fn judge_acquire_round(
    tx: impl Fn(&Txid) -> Option<(Transaction, bool)>,
    vaults: &[OutPoint],
    claim: &Txid,
) -> (AcquireVerdict, u32) {
    let Some((claim_tx, true)) = tx(claim) else {
        return (AcquireVerdict::Unconfirmed, 0);
    };
    if rearm_shaped(&claim_tx) {
        return (AcquireVerdict::NotAClaim, 0);
    }
    let Some(mut spent) = claim_tx.input.first().map(|i| i.previous_output) else {
        return (AcquireVerdict::NotThisLottery, 0);
    };
    for hops in 0..=MAX_ROUNDS {
        if spent.vout != 0 {
            return (AcquireVerdict::NotThisLottery, 0);
        }
        let Some((t, confirmed)) = tx(&spent.txid) else {
            return (AcquireVerdict::Unconfirmed, 0);
        };
        if t.input.iter().any(|i| vaults.contains(&i.previous_output)) {
            return (AcquireVerdict::Binds, hops as u32 + 1);
        }
        if !(confirmed && rearm_shaped(&t)) {
            return (AcquireVerdict::NotThisLottery, 0);
        }
        spent = t.input[0].previous_output;
    }
    (AcquireVerdict::NotThisLottery, 0)
}

/// [`judge_acquire_round`] for the `DisputeAcquire` that names `claim`: it binds only when the claim
/// is its author's own and makes the author custodian. `NotAClaim` when the lottery was spent through
/// no claim leaf; a transaction given without its witness gives no verdict.
pub(crate) fn judge_own_acquire(
    tx: impl Fn(&Txid) -> Option<(Transaction, bool)>,
    vaults: &[OutPoint],
    claim: &NamedClaim,
) -> (AcquireVerdict, u32) {
    use bitcoin::hashes::Hash;
    let txid = Txid::from_byte_array(claim.txid);
    let (v, round) = judge_acquire_round(&tx, vaults, &txid);
    if v != AcquireVerdict::Binds {
        return (v, 0);
    }
    let claimed = tx(&txid).and_then(|(t, _)| Some(t.input.first()?.witness.clone()));
    let Some(witness) = claimed.filter(|w| !w.is_empty()) else {
        return (AcquireVerdict::Unconfirmed, 0);
    };
    match claim_claimant(&witness) {
        None => (AcquireVerdict::NotAClaim, 0),
        Some(k) if k == claim.author.x_only_public_key().0 && claim.author == claim.custodian => {
            (AcquireVerdict::Binds, round)
        }
        Some(_) => (AcquireVerdict::OthersClaim, 0),
    }
}

/// DEP-06 "What a yield must say" (`yield-evidence-v9`, ruled 2026-11-23): the verdict on a
/// `DisputeYield`'s reason. Shared with cl's `judge-yield`; vector `yield_evidence.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum YieldVerdict {
    Valid,
    Invalid,
    /// No verdict yet: something named is unknown or unconfirmed; asked again later.
    Pending,
}

impl YieldVerdict {
    /// The vector's spelling.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            YieldVerdict::Valid => "valid",
            YieldVerdict::Invalid => "invalid",
            YieldVerdict::Pending => "pending",
        }
    }
}

/// What a judge knows when it judges a yield (see [`judge_yield`]).
pub(crate) struct YieldContext<'a> {
    /// The fork's ruleset (the fork point's).
    pub ruleset: &'a str,
    /// The yield's signed `block_height`.
    pub yield_height: u32,
    /// The round of the yielder's latest arm before the yield.
    pub arm_round: u32,
    /// The yielder's x-only key.
    pub yielder: [u8; 32],
    /// The scriptPubKeys of every `target_reserves` the yielder declared in the dispute. Neither
    /// these nor `pledges` are read under `confirmed-vault-v10` ([`yield_claim_verdict`]).
    pub targets: &'a [bitcoin::ScriptBuf],
    /// Every replacement collateral outpoint the yielder declared in the dispute.
    pub pledges: &'a [OutPoint],
    /// The dispute's vault outpoints ([`judge_acquire`]).
    pub vaults: &'a [OutPoint],
    /// The fork's latest `DisputeEnter`: its reason and `last_valid_sequence`.
    pub dispute_reason: &'a str,
    pub last_valid_sequence: u64,
    /// The operator chain's `QuorumBegin`s: (`content_hash`, sequence, rotation spend confirmed).
    pub quorum_begins: &'a [([u8; 32], u64, bool)],
    /// The x-only keys of the lottery an `excluded_by` names, as the judge rebuilt it.
    pub participants: &'a [[u8; 32]],
    /// The ledger this fork is of (its id).
    pub ledger: [u8; 32],
    /// The sequence of the yielded fork's own `DisputeEnter`.
    pub fork_enter_seq: u64,
    /// The `DisputeEnter`s the judge holds, for a `superseded_by`.
    pub enters: &'a [EnterRef],
}

/// A `DisputeEnter` as a `superseded_by` judgment reads it.
#[derive(Clone, Debug)]
pub(crate) struct EnterRef {
    /// Its `content_hash`.
    pub hash: [u8; 32],
    /// Its signer's x-only key.
    pub by: [u8; 32],
    /// The ledger it is of.
    pub ledger: [u8; 32],
    pub seq: u64,
    /// Its reason is not `quorum_expired`.
    pub punitive: bool,
    /// It is on the ledger (its signer's chain of that ledger holds it).
    pub on_ledger: bool,
}

/// The round of the lottery `txid` created for the dispute of `vaults`: 1 when it spends a
/// vault, one more for each confirmed re-arm spend walked back (each spending output 0 of the
/// previous). `tx` answers a transaction and whether it is confirmed.
pub(crate) fn lottery_tx_round(
    tx: impl Fn(&Txid) -> Option<(Transaction, bool)>,
    vaults: &[OutPoint],
    txid: &Txid,
) -> (AcquireVerdict, u32) {
    let mut cur = *txid;
    for round in 1..=(MAX_ROUNDS as u32 + 1) {
        let Some((t, confirmed)) = tx(&cur) else {
            return (AcquireVerdict::Unconfirmed, 0);
        };
        if t.input.iter().any(|i| vaults.contains(&i.previous_output)) {
            return (AcquireVerdict::Binds, round);
        }
        if !(confirmed && rearm_shaped(&t)) || t.input[0].previous_output.vout != 0 {
            return (AcquireVerdict::NotThisLottery, 0);
        }
        cur = t.input[0].previous_output.txid;
    }
    (AcquireVerdict::NotThisLottery, 0)
}

/// DEP-06 "What a yield must say", reason 1 under `confirmed-vault-v10`: whether the binding claim a
/// `lost_to` names is another participant's than `yielder` (x-only), read from the claim's witness
/// ([`claim_claimant`]) as an acquire's author is ([`judge_own_acquire`]), never from a declared
/// address. Unknown, or given without its witness: no verdict yet. Mirrors cl's YIELD-CLAIM-VERDICT.
pub(crate) fn yield_claim_verdict(
    claim: Option<&Transaction>,
    yielder: &[u8; 32],
) -> (YieldVerdict, &'static str) {
    let witness = claim.and_then(|t| t.input.first()).map(|i| &i.witness);
    let Some(witness) = witness.filter(|w| !w.is_empty()) else {
        return (YieldVerdict::Pending, "unconfirmed");
    };
    match claim_claimant(witness) {
        None => (YieldVerdict::Invalid, "not-a-claim"),
        Some(k) if k.serialize() == *yielder => (YieldVerdict::Invalid, "own-claim"),
        Some(_) => (YieldVerdict::Valid, "valid"),
    }
}

/// The verdict on a `DisputeYield` carrying `lost_to` / `reestablished` / `excluded_by` /
/// `superseded_by`, and why (the vector's `why`). `tx` answers a transaction and its block height (None:
/// unconfirmed), or None when the judge does not know it. Checked in the vector's order.
pub(crate) fn judge_yield(
    tx: impl Fn(&Txid) -> Option<(Transaction, Option<u32>)>,
    ctx: &YieldContext<'_>,
    lost_to: Option<[u8; 32]>,
    reestablished: Option<[u8; 32]>,
    excluded_by: Option<[u8; 32]>,
    superseded_by: Option<[u8; 32]>,
) -> (YieldVerdict, &'static str) {
    use bitcoin::hashes::Hash;
    use YieldVerdict::*;
    if !deposits_core::types::ruleset_yield_evidence(ctx.ruleset) {
        return (Valid, "legacy");
    }
    let named = [lost_to, reestablished, excluded_by, superseded_by]
        .iter()
        .filter(|r| r.is_some())
        .count();
    if named != 1 {
        return (Invalid, "no-reason");
    }
    let confirmed = |t: &Txid| tx(t).map(|(t, h)| (t, h.is_some()));
    // The named transaction: confirmed, and at or below the yield's height.
    let seen = |t: &Txid| -> Result<Transaction, (YieldVerdict, &'static str)> {
        match tx(t) {
            Some((t, Some(h))) if h <= ctx.yield_height => Ok(t),
            Some((_, Some(_))) => Err((Invalid, "early")),
            _ => Err((Pending, "unconfirmed")),
        }
    };
    if let Some(l) = lost_to {
        let t = Txid::from_byte_array(l);
        let claim = match seen(&t) {
            Ok(c) => c,
            Err(v) => return v,
        };
        let (v, round) = judge_acquire_round(confirmed, ctx.vaults, &t);
        return match v {
            AcquireVerdict::Unconfirmed => (Pending, "unconfirmed"),
            AcquireVerdict::NotAClaim
            | AcquireVerdict::NotThisLottery
            | AcquireVerdict::OthersClaim => (Invalid, v.reason()),
            AcquireVerdict::Binds if round < ctx.arm_round => (Invalid, "earlier-round"),
            AcquireVerdict::Binds
                if deposits_core::types::ruleset_yield_claim_witness(ctx.ruleset) =>
            {
                yield_claim_verdict(Some(&claim), &ctx.yielder)
            }
            AcquireVerdict::Binds => {
                let own_target = claim
                    .output
                    .first()
                    .is_some_and(|o| ctx.targets.contains(&o.script_pubkey));
                let own_pledge = claim
                    .input
                    .get(1)
                    .is_some_and(|i| ctx.pledges.contains(&i.previous_output));
                if own_target || own_pledge {
                    (Invalid, "own-claim")
                } else {
                    (Valid, "valid")
                }
            }
        };
    }
    if let Some(h) = reestablished {
        if !crate::node::expiry_watch::is_expiry_reason(ctx.dispute_reason) {
            return (Invalid, "not-expiry");
        }
        let Some((_, seq, spent)) = ctx.quorum_begins.iter().find(|(q, _, _)| *q == h) else {
            return (Pending, "unknown-quorum-begin");
        };
        if *seq <= ctx.last_valid_sequence {
            return (Invalid, "not-after-fork-point");
        }
        if !spent {
            return (Pending, "rotation-unconfirmed");
        }
        return (Valid, "valid");
    }
    if let Some(h) = superseded_by {
        // DEP-06, reason 4 (ruled 2026-11-24): only a fork that never armed, superseded by its
        // disputant's own later DisputeEnter of the same ledger that is on the ledger.
        if ctx.arm_round > 0 {
            return (Invalid, "armed");
        }
        let Some(e) = superseded_judge_find(ctx.enters, &h) else {
            return (Pending, "unknown-dispute-enter");
        };
        if e.by != ctx.yielder {
            return (Invalid, "other-disputant");
        }
        if e.ledger != ctx.ledger {
            return (Invalid, "other-ledger");
        }
        let later = if e.punitive {
            e.seq >= ctx.fork_enter_seq
        } else {
            e.seq > ctx.fork_enter_seq
        };
        if !later {
            return (Invalid, "not-later");
        }
        if !e.on_ledger {
            return (Invalid, "not-on-ledger");
        }
        return (Valid, "valid");
    }
    let t = Txid::from_byte_array(excluded_by.expect("one reason is named"));
    if let Err(v) = seen(&t) {
        return v;
    }
    match lottery_tx_round(confirmed, ctx.vaults, &t) {
        (AcquireVerdict::Unconfirmed, _) => (Pending, "unconfirmed"),
        (AcquireVerdict::Binds, round) if round < ctx.arm_round => (Invalid, "earlier-round"),
        (AcquireVerdict::Binds, _) if ctx.participants.contains(&ctx.yielder) => {
            (Invalid, "in-lottery")
        }
        (AcquireVerdict::Binds, _) => (Valid, "valid"),
        _ => (Invalid, "not-this-lottery"),
    }
}

fn superseded_judge_find<'a>(enters: &'a [EnterRef], h: &[u8; 32]) -> Option<&'a EnterRef> {
    enters.iter().find(|e| e.hash == *h)
}

/// [`judge_own_acquire`] against a chain backend.
pub(crate) fn judge_own_acquire_on(
    backend: &dyn crate::chain_backend::ChainBackend,
    vaults: &[OutPoint],
    claim: &NamedClaim,
) -> (AcquireVerdict, u32) {
    judge_own_acquire(
        |t| {
            let tx = backend.get_tx(t).ok().flatten()?;
            let confirmed = matches!(backend.get_tx_block_height(t), Ok(Some(_)));
            Some((tx, confirmed))
        },
        vaults,
        claim,
    )
}

/// One `DisputeAcquire` and the vault it is judged against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AcquireRef {
    /// The vault of the latest `QuorumBegin` before the acquire not authored by the acquirer
    /// (an acquirer rotates only after it acquired), or `fallback` when the history holds none.
    pub vault: Option<Vault>,
    pub claim: NamedClaim,
    /// DEP-06 "A claim after the claimant's own yield" (the advantage rule): when the acquirer
    /// yielded after its latest arm, the round its claim must bind (that arm's or a later one);
    /// 0 when there is no bound ([`min_round`]).
    pub min_round: u32,
}

impl AcquireRef {
    /// Whether this acquire is known to bind against `vault`, with its round bound.
    pub(crate) fn binds_on(&self, vault: &[OutPoint]) -> bool {
        binds(vault, &self.claim)
            && (self.min_round == 0
                || binds_round(vault, &self.claim).is_some_and(|r| r >= self.min_round))
    }
}

/// One of an acquirer's own dispute operations before its acquire, oldest first, as
/// [`min_round`] reads them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnOp {
    Arm(u32),
    Yield,
    Acquire,
}

/// DEP-06 "A claim after the claimant's own yield": when a yield follows the acquirer's latest
/// arm, its acquire must bind that arm's round or a later one, and that round is the bound;
/// otherwise 0 (no bound). Shared with cl's `acquire-min-round`; vector claim_after_yield.json.
pub(crate) fn min_round(ops: &[OwnOp]) -> u32 {
    let (mut arm, mut yielded) = (0, false);
    for o in ops {
        match o {
            OwnOp::Arm(r) => (arm, yielded) = (*r, false),
            OwnOp::Yield => yielded = true,
            OwnOp::Acquire => yielded = false,
        }
    }
    if yielded {
        arm
    } else {
        0
    }
}

/// [`min_round`] of the acquire at `sorted[i]`, from its author's updates before it.
fn min_round_at(sorted: &[&deposits_core::SignedLedgerUpdate], i: usize) -> u32 {
    min_round_for(&sorted[..i], sorted[i])
}

/// [`min_round`] of `acquire`, from its author's updates in `history` below its sequence (any
/// order: a relay fetch mixes forks, and only the author's own updates are read).
pub(crate) fn min_round_for<'a>(
    history: impl IntoIterator<Item = &'a &'a deposits_core::SignedLedgerUpdate>,
    acquire: &deposits_core::SignedLedgerUpdate,
) -> u32 {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::TlvDecode;
    let me = acquire.operator_id;
    let mut mine: Vec<&deposits_core::SignedLedgerUpdate> = history
        .into_iter()
        .copied()
        .filter(|u| u.operator_id == me && u.sequence_number < acquire.sequence_number)
        .collect();
    mine.sort_by_key(|u| u.sequence_number);
    let ops: Vec<OwnOp> = mine
        .iter()
        .filter_map(|u| match LedgerOperation::tlv_decode(&u.message).ok()? {
            LedgerOperation::DisputeArmed { rearm_round, .. } => {
                Some(OwnOp::Arm(rearm_round.unwrap_or(1)))
            }
            LedgerOperation::DisputeYield { .. } => Some(OwnOp::Yield),
            LedgerOperation::DisputeAcquire { .. } => Some(OwnOp::Acquire),
            _ => None,
        })
        .collect();
    min_round(&ops)
}

/// A `QuorumBegin`'s vault: the vault outpoint of every rung of its fee ladder (DEP-03), rung
/// 0 first. Rung 0 names it.
pub(crate) type Vault = Vec<OutPoint>;

fn qb_vault(op: &deposits_core::messages::LedgerOperation) -> Option<Vault> {
    use bitcoin::hashes::Hash;
    match op {
        deposits_core::messages::LedgerOperation::QuorumBegin {
            new_outpoint_vout, ..
        } => Some(
            deposits_core::vault_spend::quorum_begin_rungs(op)
                .into_iter()
                .map(|t| OutPoint::new(Txid::from_byte_array(t), *new_outpoint_vout))
                .collect(),
        ),
        _ => None,
    }
}

/// What `u` stands on in `sorted` (by sequence, anyone's updates), newest first: its chain by hash
/// links, then, from the first missing link, everything below. Another fork's `QuorumBegin` says
/// nothing about the vault `u` is judged against.
fn ancestry<'s, 'a>(
    sorted: &'s [&'a deposits_core::SignedLedgerUpdate],
    u: &deposits_core::SignedLedgerUpdate,
) -> impl Iterator<Item = &'a deposits_core::SignedLedgerUpdate> + 's {
    let (mut seq, mut prev) = (u.sequence_number, u.previous_hash);
    let mut unlinked: Option<usize> = None;
    std::iter::from_fn(move || {
        if unlinked.is_none() {
            let below = sorted.partition_point(|p| p.sequence_number < seq);
            let parent = sorted[..below]
                .iter()
                .rev()
                .take_while(|p| p.sequence_number + 1 == seq)
                .find(|p| p.chain_hash() == prev);
            if let Some(p) = parent {
                (seq, prev) = (p.sequence_number, p.previous_hash);
                return Some(*p);
            }
            unlinked = Some(below);
        }
        let left = unlinked.as_mut()?;
        *left = left.checked_sub(1)?;
        Some(sorted[*left])
    })
}

/// The vaults a dispute forked after `latest`, the newest `QuorumBegin` there, may confiscate:
/// `latest`'s, or, while it is a rotation still pending, that of the one in effect and of every
/// rotation pending above it (`deposits_core::custody::spendable_vaults`). `below` is the chain under
/// `latest`.
fn vaults_under<'a>(
    latest: &'a deposits_core::SignedLedgerUpdate,
    below: impl Iterator<Item = &'a deposits_core::SignedLedgerUpdate>,
) -> Option<Vault> {
    let at = latest.sequence_number;
    let mut chain = vec![latest];
    chain.extend(below);
    let effective = deposits_core::fraud::effective_quorum(chain.iter().copied(), at).0?;
    let effective = chain
        .iter()
        .copied()
        .find(|u| u.sequence_number == effective)?;
    deposits_core::custody::spendable_vaults(chain, effective, at)
}

/// Whether any of `history` names a ruleset under which a rotation waits for its `RotationConfirm`:
/// with none, the latest `QuorumBegin` is the one in effect and no chain needs walking.
fn names_confirmed_rotation<'a>(
    history: impl IntoIterator<Item = &'a deposits_core::SignedLedgerUpdate>,
) -> bool {
    use deposits_core::messages::LedgerOperation as Op;
    use deposits_core::TlvDecode;
    history.into_iter().any(|u| {
        // LedgerOpen 1, QuorumBegin 12, QuorumUpgrade 45
        matches!(u.message.get(..3), Some([0, 1, 1 | 12 | 45]))
            && match Op::tlv_decode(&u.message) {
                Ok(Op::LedgerOpen {
                    protocol_version, ..
                })
                | Ok(Op::QuorumBegin {
                    protocol_version, ..
                }) => protocol_version
                    .is_some_and(|v| deposits_core::types::ruleset_confirmed_rotation(&v)),
                Ok(Op::QuorumUpgrade {
                    new_protocol_version,
                }) => deposits_core::types::ruleset_confirmed_rotation(&new_protocol_version),
                _ => false,
            }
    })
}

/// Every `DisputeAcquire` among the newest `tail` updates of `history` (any order), each
/// with its vault: searched back from the acquire, else `fallback`.
pub(crate) fn acquires_in(
    history: &[deposits_core::SignedLedgerUpdate],
    tail: usize,
    fallback: Option<Vault>,
) -> Vec<AcquireRef> {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::vault_spend::{op_is, QUORUM_BEGIN};
    use deposits_core::TlvDecode;
    let mut sorted: Vec<&deposits_core::SignedLedgerUpdate> = history.iter().collect();
    sorted.sort_by_key(|u| u.sequence_number);
    let start = sorted.len().saturating_sub(tail);
    // Everyone's forks, as a relay holds them, not one chain.
    let mixed = sorted
        .windows(2)
        .any(|w| w[0].sequence_number == w[1].sequence_number);
    let mut confirmed_rotation = None;
    let mut out = Vec::new();
    for i in start..sorted.len() {
        let u = sorted[i];
        // discriminants before a full decode: this and `vault_at` run over a fork's whole
        // history once it holds an acquire (`cosign_policy::refusal_for`, per cosign)
        let Some((claim_txid, new_custodian)) = acquire_of(u) else {
            continue;
        };
        let mut before: Box<dyn Iterator<Item = &deposits_core::SignedLedgerUpdate>> = if mixed {
            Box::new(ancestry(&sorted, u))
        } else {
            Box::new(sorted[..i].iter().rev().copied())
        };
        let vault = before
            .find(|q| {
                q.operator_id != u.operator_id
                    && op_is(&q.message, QUORUM_BEGIN)
                    && LedgerOperation::tlv_decode(&q.message).is_ok()
            })
            .and_then(|q| {
                if *confirmed_rotation
                    .get_or_insert_with(|| names_confirmed_rotation(sorted.iter().copied()))
                {
                    vaults_under(q, before)
                } else {
                    qb_vault(&LedgerOperation::tlv_decode(&q.message).ok()?)
                }
            })
            .or_else(|| fallback.clone());
        out.push(AcquireRef {
            vault,
            claim: NamedClaim {
                txid: claim_txid,
                author: u.operator_id,
                custodian: new_custodian,
            },
            min_round: min_round_at(&sorted, i),
        });
    }
    out
}

/// The vault of the latest `QuorumBegin` in `history` at or below `seq` ([`vaults_under`] while it is
/// a rotation still pending), never one from before the
/// latest `DisputeAcquire` at or below it: the confiscation spent that vault, and until the
/// custodian's first `QuorumBegin` there is none (DEP-06 §Phase 4 "The acquirer's rotation").
pub(crate) fn vault_at(history: &[deposits_core::SignedLedgerUpdate], seq: u64) -> Option<Vault> {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::vault_spend::{op_is, DISPUTE_ACQUIRE, QUORUM_BEGIN};
    use deposits_core::TlvDecode;
    let acquired = history
        .iter()
        .filter(|u| u.sequence_number <= seq && op_is(&u.message, DISPUTE_ACQUIRE))
        .map(|u| u.sequence_number)
        .max();
    let (latest, vault) = history
        .iter()
        .filter(|u| {
            u.sequence_number <= seq
                && acquired.is_none_or(|a| u.sequence_number > a)
                && op_is(&u.message, QUORUM_BEGIN)
        })
        .filter_map(|u| Some((u, qb_vault(&LedgerOperation::tlv_decode(&u.message).ok()?)?)))
        .max_by_key(|(u, _)| u.sequence_number)?;
    if !names_confirmed_rotation(history) {
        return Some(vault);
    }
    vaults_under(
        latest,
        history
            .iter()
            .filter(|u| u.sequence_number < latest.sequence_number),
    )
}

/// (the vault's rung 0, the claim as its acquire names it).
type VerdictKey = (OutPoint, NamedClaim);

fn key(vault: &[OutPoint], claim: &NamedClaim) -> Option<VerdictKey> {
    vault.first().map(|v| (*v, *claim))
}

/// Final verdicts, keyed by (vault, claim). Filled off the co-sign path by
/// [`note_verdicts`], so a co-sign or adoption decision never waits on the chain.
fn verdicts() -> &'static std::sync::Mutex<std::collections::HashMap<VerdictKey, AcquireVerdict>> {
    static M: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<VerdictKey, AcquireVerdict>>,
    > = std::sync::OnceLock::new();
    M.get_or_init(Default::default)
}

/// The round each binding (vault, claim) closes ([`judge_own_acquire`]).
fn rounds() -> &'static std::sync::Mutex<std::collections::HashMap<VerdictKey, u32>> {
    static M: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<VerdictKey, u32>>> =
        std::sync::OnceLock::new();
    M.get_or_init(Default::default)
}

/// The round the acquire naming `claim` closes, when it is known to bind against `vault`.
pub(crate) fn binds_round(vault: &[OutPoint], claim: &NamedClaim) -> Option<u32> {
    let k = key(vault, claim)?;
    rounds().lock().ok()?.get(&k).copied()
}

/// (vault, claim) -> when it was last judged not final: asked again after a minute, not on
/// every pass (a phantom acquire's claim never confirms; asking every claim on every pass
/// flooded the regtest bitcoind's RPC, 2026-11-10).
fn retry_after(
) -> &'static std::sync::Mutex<std::collections::HashMap<VerdictKey, std::time::Instant>> {
    static M: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<VerdictKey, std::time::Instant>>,
    > = std::sync::OnceLock::new();
    M.get_or_init(Default::default)
}

/// Remember a final verdict.
fn remember(vault: &[OutPoint], claim: &NamedClaim, v: AcquireVerdict, round: u32) {
    let Some(k) = key(vault, claim).filter(|_| v.is_final()) else {
        return;
    };
    // the round first: whoever reads that it binds may ask which it closes
    if v == AcquireVerdict::Binds {
        rounds().lock().unwrap().insert(k, round);
    }
    verdicts().lock().unwrap().insert(k, v);
}

/// At most this many acquires judged per pass; the rest wait for the next.
const JUDGED_PER_PASS: usize = 16;

/// Whether the acquire naming `claim`, judged against `vault`, is known to bind.
pub(crate) fn binds(vault: &[OutPoint], claim: &NamedClaim) -> bool {
    let Some(k) = key(vault, claim) else {
        return false;
    };
    verdicts()
        .lock()
        .map(|m| m.get(&k) == Some(&AcquireVerdict::Binds))
        .unwrap_or(false)
}

/// Whether `(vault, claim)` still needs judging.
pub(crate) fn pending(vault: &[OutPoint], claim: &NamedClaim) -> bool {
    let Some(k) = key(vault, claim) else {
        return false;
    };
    verdicts()
        .lock()
        .map(|m| !m.contains_key(&k))
        .unwrap_or(true)
}

/// Judge `acquires` (from [`acquires_in`]) against the chain and remember the final verdicts.
pub(crate) fn note_verdicts(
    backend: &dyn crate::chain_backend::ChainBackend,
    acquires: &[(Vault, NamedClaim)],
) {
    use bitcoin::hashes::Hash;
    let now = std::time::Instant::now();
    let due: Vec<(Vault, NamedClaim, VerdictKey)> = {
        let seen = retry_after().lock().unwrap();
        acquires
            .iter()
            .filter(|(v, c)| pending(v, c))
            .filter_map(|(v, c)| Some((v.clone(), *c, key(v, c)?)))
            .filter(|(_, _, k)| {
                seen.get(k)
                    .map(|t| now.duration_since(*t).as_secs() >= 60)
                    .unwrap_or(true)
            })
            .take(JUDGED_PER_PASS)
            .collect()
    };
    for (vault, claim, k) in due {
        let (v, round) = judge_own_acquire_on(backend, &vault, &claim);
        if v.is_final() {
            if v != AcquireVerdict::Binds {
                tracing::warn!(
                    "DisputeAcquire by {} naming claim {} does not bind for vault {}: {}",
                    claim.author,
                    Txid::from_byte_array(claim.txid),
                    k.0,
                    v.reason()
                );
            }
            remember(&vault, &claim, v, round);
            retry_after().lock().unwrap().remove(&k);
        } else {
            retry_after().lock().unwrap().insert(k, now);
        }
    }
}

/// The claim `a` names.
fn named(a: &deposits_core::custody::Acquisition<'_>) -> NamedClaim {
    NamedClaim {
        txid: a.claim_txid,
        author: a.acquire.operator_id,
        // `Acquisition` is only made of an acquire that makes its author custodian
        custodian: a.acquire.operator_id,
    }
}

/// Whether `a` moved custody, as [`deposits_core::custody::settled`] asks ([`judge_own_acquire`]).
pub(crate) fn acquired(
    tx: impl Fn(&Txid) -> Option<(Transaction, bool)>,
    a: &deposits_core::custody::Acquisition<'_>,
) -> bool {
    judge_own_acquire(&tx, &a.vault, &named(a)).0 == AcquireVerdict::Binds
}

/// The chain hashes of the `DisputeAcquire`s in `updates` (a whole ledger, everyone's forks) that a
/// replica must not follow: not known to bind where the ruleset they stand on asks it (DEP-06: "a
/// non-binding acquire is treated as absent: it is not adopted as the ledger's chain").
/// `trusted` (chain hashes) are the ones our replica already followed: kept while no verdict says
/// otherwise, so that a chain we cannot read for a moment does not take the ledger back to its
/// deposed operator.
pub(crate) fn unbound_acquires(
    updates: &[deposits_core::SignedLedgerUpdate],
    trusted: &std::collections::HashSet<[u8; 32]>,
    binds_on: impl Fn(&AcquireRef) -> bool,
    undecided: impl Fn(&AcquireRef) -> bool,
) -> std::collections::HashSet<[u8; 32]> {
    let mut sorted: Vec<&deposits_core::SignedLedgerUpdate> = updates.iter().collect();
    sorted.sort_by_key(|u| u.sequence_number);
    // in the same order `acquires_in` gives them
    let acquires: Vec<_> = sorted
        .iter()
        .filter(|u| acquire_of(u).is_some())
        .copied()
        .collect();
    let refs = acquires_in(updates, usize::MAX, None);
    debug_assert_eq!(refs.len(), acquires.len());
    acquires
        .into_iter()
        .zip(refs)
        .filter(|(u, a)| {
            let judged = a.min_round > 0
                || deposits_core::types::ruleset_acquire_on_confirm(&ruleset_below(&sorted, u));
            let held = trusted.contains(&u.chain_hash()) && undecided(a);
            judged && !binds_on(a) && !held
        })
        .map(|(u, _)| u.chain_hash())
        .collect()
}

/// [`unbound_acquires`], each not judged yet judged on the chain now.
pub(crate) fn unbound_acquires_on(
    backend: &dyn crate::chain_backend::ChainBackend,
    updates: &[deposits_core::SignedLedgerUpdate],
    trusted: &std::collections::HashSet<[u8; 32]>,
) -> std::collections::HashSet<[u8; 32]> {
    let due: Vec<(Vault, NamedClaim)> = acquires_in(updates, usize::MAX, None)
        .into_iter()
        .filter_map(|a| Some((a.vault?, a.claim)))
        .collect();
    if due.is_empty() {
        return Default::default();
    }
    note_verdicts(backend, &due);
    unbound_acquires(
        updates,
        trusted,
        |a| a.vault.as_ref().is_some_and(|v| a.binds_on(v)),
        |a| a.vault.as_ref().is_none_or(|v| pending(v, &a.claim)),
    )
}

/// The claim and custodian of a `DisputeAcquire`.
fn acquire_of(u: &deposits_core::SignedLedgerUpdate) -> Option<([u8; 32], PublicKey)> {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::vault_spend::{op_is, DISPUTE_ACQUIRE};
    use deposits_core::TlvDecode;
    if !op_is(&u.message, DISPUTE_ACQUIRE) {
        return None;
    }
    match LedgerOperation::tlv_decode(&u.message).ok()? {
        LedgerOperation::DisputeAcquire {
            claim_txid,
            new_custodian,
            ..
        } => Some((claim_txid, new_custodian)),
        _ => None,
    }
}

/// The ruleset in force on the chain `u` stands on; "" when nothing below it names one.
fn ruleset_below(
    sorted: &[&deposits_core::SignedLedgerUpdate],
    u: &deposits_core::SignedLedgerUpdate,
) -> String {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::TlvDecode;
    ancestry(sorted, u)
        .find_map(|u| match LedgerOperation::tlv_decode(&u.message).ok()? {
            LedgerOperation::LedgerOpen {
                protocol_version, ..
            }
            | LedgerOperation::QuorumBegin {
                protocol_version, ..
            } => protocol_version,
            LedgerOperation::QuorumUpgrade {
                new_protocol_version,
                ..
            } => Some(new_protocol_version),
            _ => None,
        })
        .unwrap_or_default()
}

/// DEP-05 "Disputes" (`confirmed-vault-v10`): `updates` read as if the rotation pending at their
/// dispute's fork point one of whose rungs `chain` holds in a block had taken effect there
/// ([`deposits_core::followed::follow`]); as they are when none did.
pub(crate) fn following(
    chain: &dyn crate::chain_backend::ChainBackend,
    updates: Vec<deposits_core::SignedLedgerUpdate>,
) -> Vec<deposits_core::SignedLedgerUpdate> {
    use bitcoin::hashes::Hash as _;
    let rung = deposits_core::followed::pending_at_dispute(&updates)
        .into_iter()
        .flat_map(|(_, rungs)| rungs)
        .find(|t| {
            matches!(
                chain.get_tx_block_height(&Txid::from_byte_array(*t)),
                Ok(Some(_))
            )
        });
    match rung {
        Some(t) => deposits_core::followed::follow(updates, &t),
        None => deposits_core::followed::unfollowed(&updates).into_owned(),
    }
}

impl crate::node::Node {
    /// Every update the relays hold of `ledger_id`, as a dispute reads them: without what follows a
    /// `DisputeAcquire` that moved no custody ([`Self::settled_updates`]).
    pub(crate) async fn fetch_settled_updates(
        &self,
        ledger_id: &str,
    ) -> Vec<deposits_core::SignedLedgerUpdate> {
        let updates = self.fetch_all_ledger_updates_paginated(ledger_id).await;
        self.settled_updates(ledger_id, updates).await
    }

    /// [`Self::fetch_settled_updates`] as the current dispute's builders and voters read them: under
    /// `confirmed-vault-v10` with the pending rotation whose rung our chain shows confirmed
    /// ([`following`]).
    pub(crate) async fn fetch_dispute_updates(
        &self,
        ledger_id: &str,
    ) -> Vec<deposits_core::SignedLedgerUpdate> {
        let updates = self.fetch_settled_updates(ledger_id).await;
        self.following(updates).await
    }

    /// [`following`] on our own chain.
    pub(crate) async fn following(
        &self,
        updates: Vec<deposits_core::SignedLedgerUpdate>,
    ) -> Vec<deposits_core::SignedLedgerUpdate> {
        if !names_confirmed_rotation(&updates) {
            return updates;
        }
        let chain = self.wallet.chain_backend();
        tokio::task::spawn_blocking(move || following(&*chain, updates))
            .await
            .unwrap_or_default()
    }

    /// [`deposits_core::custody::settled`] on what we know: each acquire is judged on the chain
    /// ([`judge_own_acquire`], final verdicts remembered); one the chain says nothing of yet moved
    /// custody only if our own replica follows it. Asks nothing of the chain for a ledger that has
    /// never changed hands.
    pub(crate) async fn settled_updates(
        &self,
        ledger_id: &str,
        updates: Vec<deposits_core::SignedLedgerUpdate>,
    ) -> Vec<deposits_core::SignedLedgerUpdate> {
        use deposits_core::vault_spend::{op_is, DISPUTE_ACQUIRE};
        let updates = self.with_siblings(ledger_id, updates);
        if !updates.iter().any(|u| op_is(&u.message, DISPUTE_ACQUIRE)) {
            return updates;
        }
        let followed: std::collections::HashSet<[u8; 32]> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .get(ledger_id)
                .map(|l| {
                    l.read()
                        .unwrap()
                        .history
                        .iter()
                        .filter(|u| op_is(&u.message, DISPUTE_ACQUIRE))
                        .map(|u| u.content_hash)
                        .collect()
                })
                .unwrap_or_default()
        };
        let chain = self.wallet.chain_backend();
        tokio::task::spawn_blocking(move || {
            let tx = |t: &Txid| {
                let tx = chain.get_tx(t).ok().flatten()?;
                let confirmed = matches!(chain.get_tx_block_height(t), Ok(Some(_)));
                Some((tx, confirmed))
            };
            let kept = match deposits_core::custody::settled(&updates, |a| {
                let claim = named(a);
                if binds(&a.vault, &claim) {
                    return true;
                }
                if !pending(&a.vault, &claim) {
                    return false;
                }
                match judge_own_acquire(tx, &a.vault, &claim) {
                    (AcquireVerdict::Unconfirmed, _) => {
                        followed.contains(&a.acquire.content_hash)
                    }
                    (v, round) => {
                        remember(&a.vault, &claim, v, round);
                        v == AcquireVerdict::Binds
                    }
                }
            }) {
                std::borrow::Cow::Borrowed(_) => None,
                std::borrow::Cow::Owned(v) => Some(v),
            };
            kept.unwrap_or(updates)
        })
        .await
        .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{
        absolute::LockTime, transaction::Version, Amount, ScriptBuf, Sequence, TxIn, TxOut,
    };
    use std::collections::HashMap;
    use std::str::FromStr;

    fn view(v: &serde_json::Value) -> HashMap<Txid, (Transaction, bool)> {
        v["txs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                let input = t["inputs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| TxIn {
                        previous_output: OutPoint::new(
                            Txid::from_str(i["txid"].as_str().unwrap()).unwrap(),
                            i["vout"].as_u64().unwrap() as u32,
                        ),
                        script_sig: ScriptBuf::new(),
                        sequence: Sequence(i["sequence"].as_u64().unwrap() as u32),
                        witness: Default::default(),
                    })
                    .collect();
                let output = (0..t["outputs"].as_u64().unwrap())
                    .map(|_| TxOut {
                        value: Amount::from_sat(1000),
                        script_pubkey: ScriptBuf::new(),
                    })
                    .collect();
                (
                    Txid::from_str(t["txid"].as_str().unwrap()).unwrap(),
                    (
                        Transaction {
                            version: Version::TWO,
                            lock_time: LockTime::ZERO,
                            input,
                            output,
                        },
                        t["confirmed"].as_bool().unwrap(),
                    ),
                )
            })
            .collect()
    }

    fn vector() -> serde_json::Value {
        serde_json::from_str(include_str!("../../tests/vectors/acquire_binding.json")).unwrap()
    }

    fn judge_case(c: &serde_json::Value) -> AcquireVerdict {
        let txs = view(c);
        let vaults: Vec<OutPoint> = c["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                OutPoint::new(
                    Txid::from_str(v["txid"].as_str().unwrap()).unwrap(),
                    v["vout"].as_u64().unwrap() as u32,
                )
            })
            .collect();
        let claim = Txid::from_str(c["claim_txid"].as_str().unwrap()).unwrap();
        judge_acquire(|t| txs.get(t).cloned(), &vaults, &claim)
    }

    /// The round a binding claim closes (0 when it does not bind): DEP-03 "When a pledge is
    /// live" frees our arms of that round when another participant's acquire binds.
    #[test]
    fn the_round_a_claim_closes_matches_the_shared_vector() {
        let v = vector();
        for c in v["cases"].as_array().unwrap() {
            let txs = view(c);
            let vaults: Vec<OutPoint> = c["vaults"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| {
                    OutPoint::new(
                        Txid::from_str(v["txid"].as_str().unwrap()).unwrap(),
                        v["vout"].as_u64().unwrap() as u32,
                    )
                })
                .collect();
            let claim = Txid::from_str(c["claim_txid"].as_str().unwrap()).unwrap();
            let (_, round) = judge_acquire_round(|t| txs.get(t).cloned(), &vaults, &claim);
            assert_eq!(round as u64, c["round"].as_u64().unwrap(), "{}", c["name"]);
        }
    }

    #[test]
    fn acquire_binding_matches_shared_vector() {
        let v = vector();
        assert_eq!(v["tier_csvs"], serde_json::json!(REARM_TIER_CSVS));
        assert_eq!(v["max_rounds"].as_u64().unwrap() as usize, MAX_ROUNDS);
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() >= 13);
        for c in cases {
            let got = judge_case(c);
            assert_eq!(got.reason(), c["reason"].as_str().unwrap(), "{}", c["name"]);
            assert_eq!(
                got == AcquireVerdict::Binds,
                c["binds"].as_bool().unwrap(),
                "{}",
                c["name"]
            );
        }
    }

    /// The exact incident: a606a4ca's acquire names 21910507, confirmed, which spent
    /// 70b0abb3's round-2 output. Confirmation alone (the old rule) bound it.
    #[test]
    fn a606a4ca_acquire_naming_21910507_does_not_bind() {
        let v = vector();
        let c = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"].as_str().unwrap().contains("1120-090836"))
            .unwrap();
        let claim =
            Txid::from_str("21910507ef3364bc74d898f339b19c293d49abcd478b99168c907d02de3b3711")
                .unwrap();
        assert_eq!(c["claim_txid"].as_str().unwrap(), claim.to_string());
        let txs = view(c);
        assert!(
            txs[&claim].1,
            "the claim is confirmed: the old rule bound it"
        );
        assert_eq!(
            txs[&claim].0.input[0].previous_output.to_string(),
            "46a66b127e0e3afd04f2e4399681128399caab6d6133320c7d02d3569f5c3c79:0"
        );
        assert_eq!(judge_case(c), AcquireVerdict::NotThisLottery);
    }

    use bitcoin::hashes::Hash as _;

    fn cay_vector() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../../deposits-core/tests/vectors/claim_after_yield.json"
        ))
        .unwrap()
    }

    fn key_of(b: u8) -> bitcoin::secp256k1::PublicKey {
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
    }

    /// DEP-06 "A claim after the claimant's own yield" (ruled 2026-11-23, the advantage rule),
    /// against the vector shared with cl-deposits and the spec: for every acquire the fold takes,
    /// the round bound, the claim's binding judgment, whether custody moves (and `binds_on`
    /// agrees), and what the claimant's fork still holds.
    #[test]
    fn claim_after_yield_matches_the_shared_vector() {
        let v = cay_vector();
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() >= 8);
        for c in cases {
            let name = c["name"].as_str().unwrap();
            // The fold half (taken or refused, and the custodian of record) is deposits-core's
            // `claim_after_yield_fold_vector`; a refused acquire has nothing to judge.
            if c["fold"] == "reject" {
                continue;
            }
            let claim: [u8; 32] = c["claim_txid"]
                .as_str()
                .map(|t| Txid::from_str(t).unwrap().to_byte_array())
                .unwrap_or([4; 32]);
            // The round bound from the acquirer's own ops (production reads the same off the
            // fork's history: `min_round_at`, exercised on ref7's real fork in dispute_tip).
            let ops: Vec<OwnOp> = c["ops"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|o| match o["op"].as_str().unwrap() {
                    "arm" => Some(OwnOp::Arm(1)),
                    "arm_round_2" => Some(OwnOp::Arm(2)),
                    "yield" => Some(OwnOp::Yield),
                    _ => None,
                })
                .collect();
            let a = AcquireRef {
                vault: None,
                claim: NamedClaim {
                    txid: claim,
                    author: key_of(1),
                    custodian: key_of(1),
                },
                min_round: min_round(&ops),
            };
            assert_eq!(a.min_round as u64, c["min_round"].as_u64().unwrap(), "{name}: min_round");
            let txs = view(c);
            let vaults: Vec<OutPoint> = c["vaults"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| {
                    OutPoint::new(
                        Txid::from_str(v["txid"].as_str().unwrap()).unwrap(),
                        v["vout"].as_u64().unwrap() as u32,
                    )
                })
                .collect();
            let (verdict, round) =
                judge_acquire_round(|t| txs.get(t).cloned(), &vaults, &Txid::from_byte_array(claim));
            assert_eq!(verdict.reason(), c["binding"].as_str().unwrap(), "{name}: binding");
            assert_eq!(round as u64, c["round"].as_u64().unwrap(), "{name}: round");
            let moves = verdict == AcquireVerdict::Binds && round >= a.min_round;
            assert_eq!(
                if moves { "self" } else { "none" },
                c["custodian"].as_str().unwrap(),
                "{name}: custodian"
            );
            // The production predicate agrees, once the verdict is cached as `note_verdicts` would.
            if verdict.is_final() {
                if let Some(k) = key(&vaults, &a.claim) {
                    verdicts().lock().unwrap().insert(k, verdict);
                    if verdict == AcquireVerdict::Binds {
                        rounds().lock().unwrap().insert(k, round);
                    }
                }
                assert_eq!(a.binds_on(&vaults), moves, "{name}: binds_on");
            }
            // What the claimant's fork still holds: the pledge_pick fork fold.
            let events: Vec<crate::node::dispute::ForkEvent> = c["ops"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| match o["op"].as_str().unwrap() {
                    "enter" => crate::node::dispute::ForkEvent::Enter,
                    "arm" => crate::node::dispute::ForkEvent::Arm {
                        pledge: Some(OutPoint::from_str(&format!("{}:0", "d4".repeat(32))).unwrap()),
                        round: 1,
                    },
                    "arm_round_2" => crate::node::dispute::ForkEvent::Arm {
                        pledge: Some(OutPoint::from_str(&format!("{}:0", "d5".repeat(32))).unwrap()),
                        round: 2,
                    },
                    "yield" => crate::node::dispute::ForkEvent::Yield,
                    other => panic!("{other}"),
                })
                .chain(std::iter::once(crate::node::dispute::ForkEvent::Acquire {
                    claim: OutPoint::new(Txid::from_byte_array(claim), 0),
                    binds: moves,
                }))
                .collect();
            let (pledges, custody) = crate::node::dispute::fork_holds(&events, false, &[]);
            let held = &c["held"];
            assert_eq!(
                pledges.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
                held["pledges"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| p.as_str().unwrap().to_string())
                    .collect::<Vec<_>>(),
                "{name}: held pledges"
            );
            assert_eq!(
                custody.map(|p| p.to_string()),
                held["custody"].as_str().map(str::to_string),
                "{name}: held custody"
            );
        }
    }

    fn ye_vector() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../../deposits-core/tests/vectors/yield_evidence.json"
        ))
        .unwrap()
    }

    /// A vector `reasons` object: txids (display hex) as wire bytes, the reestablished hash as
    /// written.
    #[allow(clippy::type_complexity)]
    fn ye_reasons(
        r: &serde_json::Value,
    ) -> (Option<[u8; 32]>, Option<[u8; 32]>, Option<[u8; 32]>, Option<[u8; 32]>) {
        let txid = |k: &str| r[k].as_str().map(|t| Txid::from_str(t).unwrap().to_byte_array());
        let hash = |k: &str| {
            r[k].as_str()
                .map(|h| hex::decode(h).unwrap().try_into().unwrap())
        };
        (txid("lost_to"), hash("reestablished"), txid("excluded_by"), hash("superseded_by"))
    }

    /// DEP-06 "What a yield must say" (`yield-evidence-v9`), against the vector shared with
    /// cl-deposits and the spec: the reasons on the wire, and the judge.
    #[test]
    fn yield_evidence_matches_the_shared_vector() {
        use deposits_core::messages::LedgerOperation;
        use deposits_core::{TlvDecode, TlvEncode};
        let v = ye_vector();
        for w in v["wire"].as_array().unwrap() {
            let (lost_to, reestablished, excluded_by, superseded_by) = ye_reasons(&w["reasons"]);
            let op = LedgerOperation::DisputeYield {
                lost_to,
                reestablished,
                excluded_by,
                superseded_by,
            };
            assert_eq!(hex::encode(op.tlv_encode()), w["hex"].as_str().unwrap(), "{}", w["name"]);
            assert_eq!(
                LedgerOperation::tlv_decode(&hex::decode(w["hex"].as_str().unwrap()).unwrap())
                    .unwrap(),
                op,
                "{}",
                w["name"]
            );
        }
        let cases = v["cases"].as_array().unwrap();
        let claim_witness = v["claim_witness"].as_array().unwrap();
        assert!(cases.len() >= 35 && claim_witness.len() >= 34);
        for c in cases.iter().chain(claim_witness) {
            let name = c["name"].as_str().unwrap();
            let (lost_to, reestablished, excluded_by, superseded_by) = ye_reasons(&c["reasons"]);
            // (The fold half is deposits-core's `yield_evidence_fold_vector`.)
            // The judge.
            let txs: HashMap<Txid, (Transaction, Option<u32>)> = c["txs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| {
                    let input = t["inputs"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|i| TxIn {
                            previous_output: OutPoint::new(
                                Txid::from_str(i["txid"].as_str().unwrap()).unwrap(),
                                i["vout"].as_u64().unwrap() as u32,
                            ),
                            script_sig: ScriptBuf::new(),
                            sequence: Sequence(i["sequence"].as_u64().unwrap() as u32),
                            // the claim_witness cases give each input's stack
                            witness: bitcoin::Witness::from_slice(
                                &i["witness"]
                                    .as_array()
                                    .into_iter()
                                    .flatten()
                                    .map(|e| hex::decode(e.as_str().unwrap()).unwrap())
                                    .collect::<Vec<_>>(),
                            ),
                        })
                        .collect();
                    let output = t["outputs"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|o| TxOut {
                            value: Amount::from_sat(1000),
                            script_pubkey: ScriptBuf::from_hex(o.as_str().unwrap()).unwrap(),
                        })
                        .collect();
                    (
                        Txid::from_str(t["txid"].as_str().unwrap()).unwrap(),
                        (
                            Transaction {
                                version: Version::TWO,
                                lock_time: LockTime::ZERO,
                                input,
                                output,
                            },
                            t["height"].as_u64().map(|h| h as u32),
                        ),
                    )
                })
                .collect();
            let outpoints = |a: &serde_json::Value| -> Vec<OutPoint> {
                a.as_array()
                    .unwrap()
                    .iter()
                    .map(|p| {
                        OutPoint::new(
                            Txid::from_str(p["txid"].as_str().unwrap()).unwrap(),
                            p["vout"].as_u64().unwrap() as u32,
                        )
                    })
                    .collect()
            };
            let x32 = |s: &serde_json::Value| -> [u8; 32] {
                hex::decode(s.as_str().unwrap()).unwrap().try_into().unwrap()
            };
            let y = &c["yielder"];
            let targets: Vec<ScriptBuf> = y["targets"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| ScriptBuf::from_hex(t.as_str().unwrap()).unwrap())
                .collect();
            let pledges = outpoints(&y["pledges"]);
            let vaults = outpoints(&c["vaults"]);
            let qbs: Vec<([u8; 32], u64, bool)> = c["quorum_begins"]
                .as_array()
                .unwrap()
                .iter()
                .map(|q| {
                    (
                        x32(&q["hash"]),
                        q["seq"].as_u64().unwrap(),
                        q["spend_confirmed"].as_bool().unwrap(),
                    )
                })
                .collect();
            let enters: Vec<EnterRef> = c["enters"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| EnterRef {
                    hash: x32(&e["hash"]),
                    by: x32(&e["by"]),
                    ledger: x32(&e["ledger"]),
                    seq: e["seq"].as_u64().unwrap(),
                    punitive: !crate::node::expiry_watch::is_expiry_reason(e["reason"].as_str().unwrap()),
                    on_ledger: e["on_ledger"].as_bool().unwrap(),
                })
                .collect();
            let participants: Vec<[u8; 32]> =
                c["participants"].as_array().unwrap().iter().map(x32).collect();
            let ctx = YieldContext {
                ruleset: c["ruleset"].as_str().unwrap(),
                yield_height: c["yield_height"].as_u64().unwrap() as u32,
                arm_round: c["arm_round"].as_u64().unwrap() as u32,
                yielder: x32(&y["xonly"]),
                targets: &targets,
                pledges: &pledges,
                vaults: &vaults,
                dispute_reason: c["dispute"]["reason"].as_str().unwrap(),
                last_valid_sequence: c["dispute"]["last_valid_sequence"].as_u64().unwrap(),
                quorum_begins: &qbs,
                participants: &participants,
                ledger: x32(&c["ledger"]),
                fork_enter_seq: c["fork_enter_seq"].as_u64().unwrap(),
                enters: &enters,
            };
            let (verdict, why) =
                judge_yield(
                    |t| txs.get(t).cloned(),
                    &ctx,
                    lost_to,
                    reestablished,
                    excluded_by,
                    superseded_by,
                );
            assert_eq!(verdict.name(), c["verdict"].as_str().unwrap(), "{name}: verdict");
            assert_eq!(why, c["why"].as_str().unwrap(), "{name}: why");
        }
    }
}
