//! DEP-06 §Phase 4 "The acquirer's rotation": who operates a ledger, and which of a mixed list of
//! its updates are its own chain, across custody changes.
//!
//! A ledger's chain starts with the updates of the operator its `LedgerOpen` names. A lottery
//! winner's `DisputeAcquire` moves custody: the chain goes on along the winner's fork, from the
//! `DisputeEnter` at its fork point. From the winner's first `QuorumBegin` every rule that names
//! the ledger's operator (the vault's script, the accused of a later dispute, the voters of its
//! confiscation) reads the custodian in force when the vault's quorum began. So the dispute code
//! asks [`Custody`], never "the author of sequence 0"; with no custody change the two are the same
//! and [`Custody::on_chain`] is exactly "signed by the author of sequence 0".
//!
//! The relay mixes everyone's updates, and an armer that did not win can append a `DisputeAcquire`
//! and a `QuorumBegin` to its own fork. Only the chain says which acquire binds (DEP-06 "An acquire
//! binds once its claim confirms"), so a caller holding a relay's copies drops the others first
//! ([`settled`]); this module reads what is left by its structure alone. Mirrors cl-deposits'
//! `src/custody.lisp`; vector `tests/vectors/second_dispute.json`.

use std::borrow::Cow;
use std::collections::HashSet;

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{OutPoint, Txid};
use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::tlv::TlvDecode;
use deposits_protocol::types::SignedLedgerUpdate;

use crate::vault_spend::{op_is, quorum_begin_rungs, DISPUTE_ACQUIRE, DISPUTE_ENTER, QUORUM_BEGIN};

/// One custodian's part of the chain.
#[derive(Clone, Debug)]
struct Span {
    custodian: PublicKey,
    /// The sequence of the `DisputeAcquire` that gave custody; `None` for the first operator.
    acquired: Option<u64>,
    /// The `content_hash`es of the winner's fork from its `DisputeEnter` to that acquire.
    fork: HashSet<[u8; 32]>,
    /// The last sequence of this span once custody moved on: the next winner's fork point.
    end: Option<u64>,
}

impl Span {
    fn start(&self) -> u64 {
        self.acquired.unwrap_or(0)
    }

    fn holds(&self, u: &SignedLedgerUpdate) -> bool {
        u.operator_id == self.custodian
            && self.end.is_none_or(|e| u.sequence_number <= e)
            && match self.acquired {
                None => true,
                Some(a) if u.sequence_number > a => true,
                Some(_) => self.fork.contains(&u.content_hash),
            }
    }
}

/// A `DisputeAcquire` that would move custody, as [`settled`]'s judge sees it.
pub struct Acquisition<'a> {
    pub acquire: &'a SignedLedgerUpdate,
    /// The vault it disputed: output `vout` of every rung of the `QuorumBegin` in force at its fork
    /// point (DEP-03 §Fee ladder), rung 0 first.
    pub vault: Vec<OutPoint>,
    pub claim_txid: [u8; 32],
}

/// The custodians of a ledger and the chain they signed, read from a list of its updates.
#[derive(Clone, Debug)]
pub struct Custody {
    spans: Vec<Span>,
}

fn decode(u: &SignedLedgerUpdate) -> Option<LedgerOperation> {
    LedgerOperation::tlv_decode(&u.message).ok()
}

fn enter_lvs(u: &SignedLedgerUpdate) -> Option<u64> {
    if !op_is(&u.message, DISPUTE_ENTER) {
        return None;
    }
    match decode(u) {
        Some(LedgerOperation::DisputeEnter {
            last_valid_sequence,
            ..
        }) => Some(last_valid_sequence),
        _ => None,
    }
}

/// The first operator of the ledger `updates` belong to: the signer of the `LedgerOpen` the
/// ledger id derives from, and of nothing else. Anyone can sign an update at sequence 0 under
/// any ledger's id and publish it; taking the first operator from whichever came first judged
/// the ledger by a stranger's chain (found by review 2026-12-16; cl-deposits `ledger-open-in`,
/// vector `reader_poison.json`). The signature is not asked for here: a copy of that
/// `LedgerOpen` with a forged one names the same operator.
fn origin_of(updates: &[SignedLedgerUpdate]) -> Option<PublicKey> {
    genuine_origin(updates).or_else(|| {
        if SYNTHETIC_ORIGIN.load(std::sync::atomic::Ordering::Relaxed) {
            updates
                .iter()
                .find(|u| u.sequence_number == 0)
                .map(|u| u.operator_id)
        } else {
            None
        }
    })
}

/// For tests only, and never set outside them: fixtures written before 2026-12-16 (shared
/// vectors re-signed with test keys, chains built with arbitrary ledger ids) open with an update
/// that does not derive the id it carries. With this set, a list that holds NO `LedgerOpen`
/// deriving its id is read as it used to be, from its first update at sequence 0. A list that
/// holds one is always read from that one. To be removed with those fixtures.
#[doc(hidden)]
pub static SYNTHETIC_ORIGIN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn genuine_origin(updates: &[SignedLedgerUpdate]) -> Option<PublicKey> {
    updates
        .iter()
        .filter(|u| u.sequence_number == 0)
        .find_map(|u| match decode(u) {
            Some(LedgerOperation::LedgerOpen {
                operator_id,
                reserves_id,
                genesis_block,
                ..
            }) if operator_id == u.operator_id
                && crate::types::LedgerState::compute_ledger_id(
                    &operator_id,
                    &reserves_id,
                    genesis_block,
                ) == u.ledger_id =>
            {
                Some(operator_id)
            }
            _ => None,
        })
}

impl Custody {
    /// The custody of the ledger `updates` (any order, every signer's) belong to; `None` without
    /// its `LedgerOpen` ([`origin_of`]). A custody change counts once it is complete: the winner's `DisputeAcquire`
    /// is followed on its fork by a `QuorumBegin`, or by another's `DisputeEnter` forking off that
    /// fork at or past the acquire (a dispute of a custodian that has seated no quorum). Before
    /// that the dispute the acquire ends is still the current one.
    pub fn of(updates: &[SignedLedgerUpdate]) -> Option<Self> {
        Self::judged(updates, |_| true)
    }

    /// [`Self::of`] over the acquires `binds` accepts.
    fn judged<'a>(
        updates: &'a [SignedLedgerUpdate],
        mut binds: impl FnMut(&Acquisition<'a>) -> bool,
    ) -> Option<Self> {
        let origin = origin_of(updates)?;
        let mut custody = Custody {
            spans: vec![Span {
                custodian: origin,
                acquired: None,
                fork: HashSet::new(),
                end: None,
            }],
        };
        let mut acquires: Vec<&SignedLedgerUpdate> = updates
            .iter()
            .filter(|u| op_is(&u.message, DISPUTE_ACQUIRE))
            .collect();
        acquires.sort_by_key(|u| (u.sequence_number, u.content_hash));
        acquires.dedup_by_key(|u| (u.sequence_number, u.content_hash));
        while !acquires.is_empty() {
            let cur = custody.spans.last().expect("the first operator's");
            let mut next = None;
            for a in &acquires {
                if a.sequence_number <= cur.start() || a.operator_id == cur.custodian {
                    continue;
                }
                let Some((fork, lvs)) = fork_to_acquire(updates, a) else {
                    continue;
                };
                if lvs < cur.start() || !custody.forks_off_chain(updates, &fork, lvs) {
                    continue;
                }
                // No vault, no confiscation, no lottery to win: nothing custody could come from.
                let Some(vault) = custody.vault_at(updates, lvs) else {
                    continue;
                };
                let Some(LedgerOperation::DisputeAcquire {
                    claim_txid,
                    new_custodian,
                    ..
                }) = decode(a)
                else {
                    continue;
                };
                if new_custodian != a.operator_id || !completed(updates, a) {
                    continue;
                }
                let judged = Acquisition {
                    acquire: *a,
                    vault,
                    claim_txid,
                };
                if !binds(&judged) {
                    continue;
                }
                next = Some((*a, fork, lvs));
                break;
            }
            let Some((a, fork, lvs)) = next else { break };
            custody.spans.last_mut().expect("the first operator's").end = Some(lvs);
            custody.spans.push(Span {
                custodian: a.operator_id,
                acquired: Some(a.sequence_number),
                fork: fork.iter().map(|u| u.content_hash).collect(),
                end: None,
            });
            acquires.retain(|x| x.sequence_number > a.sequence_number);
        }
        Some(custody)
    }

    /// Whether the fork (its first update is a `DisputeEnter` at `lvs`) opens off this chain:
    /// its `previous_hash` is the chain's update at `lvs`, or the list does not hold that one.
    fn forks_off_chain(
        &self,
        updates: &[SignedLedgerUpdate],
        fork: &[&SignedLedgerUpdate],
        lvs: u64,
    ) -> bool {
        let Some(enter) = fork.first() else {
            return false;
        };
        let mut at = updates
            .iter()
            .filter(|u| u.sequence_number == lvs && self.on_chain(u))
            .peekable();
        at.peek().is_none() || at.any(|u| u.chain_hash() == enter.previous_hash)
    }

    fn vault_at(&self, updates: &[SignedLedgerUpdate], seq: u64) -> Option<Vec<OutPoint>> {
        let qb = self.quorum_begin_at(updates, seq)?;
        vault_outpoints(&decode(qb)?)
    }

    /// The `QuorumBegin` governing at `seq`: the chain's latest at or below it, never one from
    /// before the custodian of `seq` acquired the ledger (the confiscation spent that vault).
    /// `None` between a `DisputeAcquire` and the custodian's first `QuorumBegin`: there is no
    /// quorum-gated vault, so nothing to confiscate and no one to vote on it.
    pub fn quorum_begin_at<'a>(
        &self,
        updates: &'a [SignedLedgerUpdate],
        seq: u64,
    ) -> Option<&'a SignedLedgerUpdate> {
        let span = self.span_at(seq);
        updates
            .iter()
            .filter(|u| {
                u.sequence_number <= seq
                    && span.acquired.is_none_or(|a| u.sequence_number > a)
                    && span.holds(u)
                    && op_is(&u.message, QUORUM_BEGIN)
                    && decode(u).is_some()
            })
            // the last of equals, as a scan that keeps the latest reads it
            .max_by_key(|u| u.sequence_number)
    }

    fn span_at(&self, seq: u64) -> &Span {
        self.spans
            .iter()
            .rev()
            .find(|s| s.start() <= seq)
            .unwrap_or(&self.spans[0])
    }

    /// The operator in force: the latest custodian, else the one `LedgerOpen` names.
    pub fn operator(&self) -> PublicKey {
        self.spans.last().expect("the first operator's").custodian
    }

    /// The operator `LedgerOpen` names: whose state a replay from sequence 0 starts with.
    pub fn first_operator(&self) -> PublicKey {
        self.spans[0].custodian
    }

    /// Who operated the ledger just before `seq`: the custodian of the latest acquire below it.
    /// For a `QuorumBegin`'s own sequence, whose key its vault's script holds. Mirrors cl's
    /// `chain-operator-at`.
    pub fn operator_before(&self, seq: u64) -> PublicKey {
        self.spans
            .iter()
            .rev()
            .find(|s| s.acquired.is_none_or(|a| a < seq))
            .unwrap_or(&self.spans[0])
            .custodian
    }

    /// The operator of the part of the chain that holds `seq`.
    pub fn operator_at(&self, seq: u64) -> PublicKey {
        self.span_at(seq).custodian
    }

    /// The sequence of the latest acquire that moved custody; 0 with none. A dispute forking
    /// below it is one the ledger has left behind.
    pub fn start(&self) -> u64 {
        self.spans.last().expect("the first operator's").start()
    }

    /// Whether custody has ever moved.
    pub fn changed(&self) -> bool {
        self.spans.len() > 1
    }

    /// Whether `u` is on the ledger's own chain (any custodian's part of it). With no custody
    /// change: signed by the author of sequence 0.
    pub fn on_chain(&self, u: &SignedLedgerUpdate) -> bool {
        self.spans.iter().any(|s| s.holds(u))
    }

    /// Whether `u` was signed by a disputant of the latest custodian: not on the chain, and not
    /// another fork of the custodian's own (the losing disputes it entered before it won).
    pub fn disputant(&self, u: &SignedLedgerUpdate) -> bool {
        u.operator_id != self.operator() && !self.on_chain(u)
    }

    /// The last_valid_sequence of `u` when it is a `DisputeEnter` that may name the current
    /// dispute's fork point: after a custody change, one of a [`Self::disputant`]'s at or past the
    /// acquire (one on the chain is how a custodian came to hold it). Before any, every one.
    pub fn dispute_enter(&self, u: &SignedLedgerUpdate) -> Option<u64> {
        enter_lvs(u).filter(|lvs| !self.changed() || (*lvs >= self.start() && self.disputant(u)))
    }

    /// The updates a fault of the operator in force can be found in: without what it signed as a
    /// disputant before it acquired the ledger. All of them, with no custody change.
    pub fn operators_record(&self, updates: &[SignedLedgerUpdate]) -> Vec<SignedLedgerUpdate> {
        updates
            .iter()
            .filter(|u| {
                !self.changed()
                    || u.operator_id != self.operator()
                    || u.sequence_number > self.start()
                    || self.on_chain(u)
            })
            .cloned()
            .collect()
    }

    /// The dispute's fork point in a reading of it ([`crate::fork_support::dispute_readings`]):
    /// where its chain ends, or, where `updates` hold more of the chain than a reading does, the
    /// highest sequence an entry names. A seated member's entry names it; others' only when no
    /// member has entered.
    pub fn fork_point(&self, updates: &[SignedLedgerUpdate]) -> Option<u64> {
        let tip = updates
            .iter()
            .filter(|u| self.on_chain(u))
            .map(|u| u.sequence_number)
            .max()?;
        let named = |seated: bool| {
            updates
                .iter()
                .filter_map(|u| {
                    self.dispute_enter(u)
                        .filter(|lvs| !seated || self.seated(updates, u, *lvs))
                })
                .max()
        };
        Some(named(true).or_else(|| named(false))?.min(tip))
    }

    /// The lowest sequence a seated member's entry names (others' only when no member has
    /// entered): the fork point before 2026-12-16, kept so that a confiscation built under that
    /// reading stays excused.
    pub fn lowest_named(&self, updates: &[SignedLedgerUpdate]) -> Option<u64> {
        // A seated member's entry names it. Anyone can sign a DisputeEnter (an outsider may
        // enter, and acquire): one naming a lower sequence moved the fork point, and an honest
        // confiscation no longer rebuilt (review 2026-12-16). Others' name it only when no
        // member has entered.
        updates
            .iter()
            .filter_map(|u| self.dispute_enter(u).filter(|lvs| self.seated(updates, u, *lvs)))
            .min()
            .or_else(|| updates.iter().filter_map(|u| self.dispute_enter(u)).min())
    }

    /// Whether `u`'s signer is a member of the `QuorumBegin` governing sequence `at`.
    pub fn seated(&self, updates: &[SignedLedgerUpdate], u: &SignedLedgerUpdate, at: u64) -> bool {
        self.quorum_begin_at(updates, at)
            .and_then(|q| LedgerOperation::tlv_decode(&q.message).ok())
            .is_some_and(|op| match op {
                LedgerOperation::QuorumBegin { quorum_members, .. } => {
                    quorum_members.iter().any(|m| m.pubkey == u.operator_id)
                }
                _ => false,
            })
    }
}

/// The vault outpoint of every rung of a `QuorumBegin` (DEP-03 §Fee ladder), rung 0 first.
pub fn vault_outpoints(op: &LedgerOperation) -> Option<Vec<OutPoint>> {
    let LedgerOperation::QuorumBegin {
        new_outpoint_vout, ..
    } = op
    else {
        return None;
    };
    Some(
        quorum_begin_rungs(op)
            .into_iter()
            .map(|t| OutPoint::new(Txid::from_byte_array(t), *new_outpoint_vout))
            .collect(),
    )
}

/// The winner's fork up to its acquire `a`, oldest first, and its fork point: back by
/// `previous_hash` through the author's updates to its first, a `DisputeEnter`. Where the list
/// lacks an update between (a fetch by operation type), the author's latest `DisputeEnter` below
/// the acquire and everything of the author's from it.
fn fork_to_acquire<'a>(
    updates: &'a [SignedLedgerUpdate],
    a: &'a SignedLedgerUpdate,
) -> Option<(Vec<&'a SignedLedgerUpdate>, u64)> {
    let mut mine: Vec<&SignedLedgerUpdate> = updates
        .iter()
        .filter(|u| u.operator_id == a.operator_id && u.sequence_number < a.sequence_number)
        .collect();
    mine.sort_by_key(|u| std::cmp::Reverse(u.sequence_number));
    let mut fork = vec![a];
    for u in &mine {
        let head = fork.last().expect("holds the acquire");
        if u.sequence_number < head.sequence_number && u.chain_hash() == head.previous_hash {
            fork.push(u);
        }
    }
    fork.reverse();
    if let Some(lvs) = enter_lvs(fork[0]) {
        if fork[0].sequence_number == lvs + 1 {
            return Some((fork, lvs));
        }
    }
    let (enter, lvs) = mine.iter().find_map(|u| Some((*u, enter_lvs(u)?)))?;
    let mut fork: Vec<&SignedLedgerUpdate> = mine
        .iter()
        .copied()
        .filter(|u| u.sequence_number >= enter.sequence_number)
        .chain(std::iter::once(a))
        .collect();
    fork.sort_by_key(|u| u.sequence_number);
    Some((fork, lvs))
}

/// What completes a custody change after the acquire `a`: its author's `QuorumBegin`, or another's
/// `DisputeEnter` forking off the author's chain at or past `a`.
fn completed(updates: &[SignedLedgerUpdate], a: &SignedLedgerUpdate) -> bool {
    updates.iter().any(|u| completes(updates, a, u))
}

fn completes(
    updates: &[SignedLedgerUpdate],
    a: &SignedLedgerUpdate,
    u: &SignedLedgerUpdate,
) -> bool {
    if u.sequence_number <= a.sequence_number {
        return false;
    }
    if u.operator_id == a.operator_id {
        return op_is(&u.message, QUORUM_BEGIN);
    }
    let Some(lvs) = enter_lvs(u).filter(|l| *l >= a.sequence_number) else {
        return false;
    };
    updates.iter().any(|p| {
        p.sequence_number == lvs
            && p.operator_id == a.operator_id
            && p.chain_hash() == u.previous_hash
    })
}

/// `updates` without what follows a `DisputeAcquire` that moved no custody (`binds` refused it, or
/// another ended that dispute): the change it claims, its author's `QuorumBegin`s past it and the
/// disputes forking off them, never happened. The acquire itself stays, for the rules that read it.
/// Everything, untouched, when there is none. What a judge that fetched a ledger from relays passes
/// through before it asks [`Custody`].
pub fn settled<'a>(
    updates: &'a [SignedLedgerUpdate],
    binds: impl FnMut(&Acquisition<'a>) -> bool,
) -> Cow<'a, [SignedLedgerUpdate]> {
    let Some(custody) = Custody::judged(updates, binds) else {
        return updates.into();
    };
    let void: Vec<&SignedLedgerUpdate> = updates
        .iter()
        .filter(|u| op_is(&u.message, DISPUTE_ACQUIRE) && !custody.on_chain(u))
        .collect();
    let gone = |u: &SignedLedgerUpdate| {
        !custody.on_chain(u) && void.iter().any(|a| completes(updates, a, u))
    };
    if !updates.iter().any(gone) {
        return updates.into();
    }
    updates
        .iter()
        .filter(|u| !gone(u))
        .cloned()
        .collect::<Vec<_>>()
        .into()
}

/// `updates` as they stood before custody left the custodian whose `QuorumBegin` created
/// `outpoint`: evidence about an earlier operator is judged against that operator, whatever the
/// ledger has become since. Everything, untouched, when `outpoint` is the latest custodian's
/// vault (so always, with no custody change) or no vault of the chain.
pub fn as_of_vault<'a>(
    updates: &'a [SignedLedgerUpdate],
    outpoint: &OutPoint,
) -> Cow<'a, [SignedLedgerUpdate]> {
    let Some(custody) = Custody::of(updates).filter(Custody::changed) else {
        return updates.into();
    };
    let span = updates
        .iter()
        .filter(|u| op_is(&u.message, QUORUM_BEGIN) && custody.on_chain(u))
        .find(|u| {
            decode(u)
                .and_then(|op| vault_outpoints(&op))
                .is_some_and(|v| v.contains(outpoint))
        })
        .and_then(|u| custody.spans.iter().position(|s| s.holds(u)));
    match span {
        Some(k) => custody.as_of(updates, k),
        None => updates.into(),
    }
}

/// [`as_of_vault`] for the dispute `enter` (a `DisputeEnter`) opened: the updates as they stood
/// before custody left the custodian it disputes.
pub fn as_of_enter<'a>(
    updates: &'a [SignedLedgerUpdate],
    enter: &SignedLedgerUpdate,
) -> Cow<'a, [SignedLedgerUpdate]> {
    let (Some(custody), Some(lvs)) = (
        Custody::of(updates).filter(Custody::changed),
        enter_lvs(enter),
    ) else {
        return updates.into();
    };
    // The custodian whose update at the fork point it chains to; with none of them held, the one
    // in force there.
    let at: Vec<&SignedLedgerUpdate> = updates
        .iter()
        .filter(|u| u.sequence_number == lvs)
        .collect();
    let k = custody
        .spans
        .iter()
        .rposition(|s| {
            at.iter()
                .any(|u| s.holds(u) && u.chain_hash() == enter.previous_hash)
        })
        .or_else(|| custody.spans.iter().rposition(|s| s.start() <= lvs));
    match k {
        Some(k) => custody.as_of(updates, k),
        None => updates.into(),
    }
}

impl Custody {
    fn as_of<'a>(
        &self,
        updates: &'a [SignedLedgerUpdate],
        k: usize,
    ) -> Cow<'a, [SignedLedgerUpdate]> {
        let Some(next) = self.spans.get(k + 1) else {
            return updates.into();
        };
        let acquired = next.start();
        let later = |u: &SignedLedgerUpdate| {
            (u.sequence_number > acquired && u.operator_id == next.custodian)
                || self.spans[k + 2..].iter().any(|s| s.holds(u))
        };
        // The disputes of a later custodian: a DisputeEnter off its part of the chain, and what its
        // author signed on from it.
        let tips: HashSet<[u8; 32]> = updates
            .iter()
            .filter(|u| {
                later(u) || (u.sequence_number == acquired && next.fork.contains(&u.content_hash))
            })
            .map(|u| u.chain_hash())
            .collect();
        let mut order: Vec<&SignedLedgerUpdate> = updates
            .iter()
            .filter(|u| u.sequence_number > acquired)
            .collect();
        order.sort_by_key(|u| u.sequence_number);
        let known: HashSet<[u8; 32]> = updates
            .iter()
            .filter(|u| u.sequence_number >= acquired)
            .map(|u| u.chain_hash())
            .collect();
        let mut gone: HashSet<[u8; 32]> = HashSet::new();
        for u in order {
            let opens = enter_lvs(u).is_some_and(|l| {
                l >= acquired
                    && (tips.contains(&u.previous_hash) || !known.contains(&u.previous_hash))
            });
            if opens || gone.contains(&u.previous_hash) {
                gone.insert(u.chain_hash());
            }
        }
        updates
            .iter()
            .filter(|u| {
                u.sequence_number <= acquired || !(later(u) || gone.contains(&u.chain_hash()))
            })
            .cloned()
            .collect::<Vec<_>>()
            .into()
    }
}
