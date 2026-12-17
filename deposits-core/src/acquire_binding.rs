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

use crate::tapscript_reserves::claim_claimant;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{OutPoint, Transaction, Txid};

/// The recovery tiers' CSVs: a re-arm spend's one input carries one of them (DEP-06 Phase 4
/// step 4); a claim's input 0 carries `0xfffffffd` or `LOTTERY_REVEAL_CSV` (DEP-03).
pub const REARM_TIER_CSVS: [u32; 4] = [144, 1008, 4032, 8064];
/// Rounds followed back from a claim (an armer's arms span at most this many rounds).
pub const MAX_ROUNDS: usize = 8;

/// Whether an acquire binds, and if not, why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcquireVerdict {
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
pub struct NamedClaim {
    pub txid: [u8; 32],
    /// Who signed the acquire.
    pub author: PublicKey,
    /// Its `new_custodian`.
    pub custodian: PublicKey,
}

impl AcquireVerdict {
    /// The vector's spelling.
    pub fn reason(&self) -> &'static str {
        match self {
            AcquireVerdict::Binds => "binds",
            AcquireVerdict::Unconfirmed => "unconfirmed",
            AcquireVerdict::NotAClaim => "not-a-claim",
            AcquireVerdict::NotThisLottery => "not-this-lottery",
            AcquireVerdict::OthersClaim => "others-claim",
        }
    }
    /// A verdict that cannot change: worth remembering.
    pub fn is_final(&self) -> bool {
        !matches!(self, AcquireVerdict::Unconfirmed)
    }
}

/// One input, one output, the input's nSequence a recovery tier's CSV.
pub fn rearm_shaped(tx: &Transaction) -> bool {
    tx.input.len() == 1
        && tx.output.len() == 1
        && REARM_TIER_CSVS.contains(&tx.input[0].sequence.to_consensus_u32())
}

/// Judge `claim` for the dispute that confiscated the vault `vaults` names (the vault
/// outpoint of every rung of its QuorumBegin's fee ladder, DEP-03: any may have confirmed).
/// `tx` answers a transaction and whether it is confirmed, or `None` when the judge does not
/// know it.
pub fn judge_acquire(
    tx: impl Fn(&Txid) -> Option<(Transaction, bool)>,
    vaults: &[OutPoint],
    claim: &Txid,
) -> AcquireVerdict {
    judge_acquire_round(tx, vaults, claim).0
}

/// [`judge_acquire`], with the round the claim closes when it binds: 1 when it spends the
/// confiscation's lottery output, one more for each re-arm spend followed back (0 when it
/// does not bind).
pub fn judge_acquire_round(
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
pub fn judge_own_acquire(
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

/// One of an acquirer's own dispute operations before its acquire, oldest first, as
/// [`min_round`] reads them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnOp {
    Arm(u32),
    Yield,
    Acquire,
}

/// DEP-06 "A claim after the claimant's own yield": when a yield follows the acquirer's latest
/// arm, its acquire must bind that arm's round or a later one, and that round is the bound;
/// otherwise 0 (no bound). Shared with cl's `acquire-min-round`; vector claim_after_yield.json.
pub fn min_round(ops: &[OwnOp]) -> u32 {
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

/// [`min_round`] of `acquire`, from its author's updates in `history` below its sequence (any
/// order: a relay fetch mixes forks, and only the author's own updates are read).
pub fn min_round_for<'a>(
    history: impl IntoIterator<Item = &'a &'a crate::SignedLedgerUpdate>,
    acquire: &crate::SignedLedgerUpdate,
) -> u32 {
    use crate::messages::LedgerOperation;
    use crate::TlvDecode;
    let me = acquire.operator_id;
    let mut mine: Vec<&crate::SignedLedgerUpdate> = history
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

