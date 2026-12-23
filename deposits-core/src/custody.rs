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
use std::collections::{HashMap, HashSet};

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{PublicKey, Secp256k1, XOnlyPublicKey};
use bitcoin::taproot::ControlBlock;
use bitcoin::{OutPoint, Transaction, Txid};
use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::tlv::TlvDecode;
use deposits_protocol::types::SignedLedgerUpdate;

use crate::vault_spend::{
    op_is, quorum_begin_rungs, quorum_begin_vault_script, DISPUTE_ACQUIRE, DISPUTE_ENTER,
    QUORUM_BEGIN,
};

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
pub(crate) fn origin_of(updates: &[SignedLedgerUpdate]) -> Option<PublicKey> {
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
    /// quorum-gated vault, so nothing to confiscate and no one to vote on it. `updates` may be any
    /// list: every signer's, a fetch by type, one branch walked back from an entry.
    pub fn quorum_begin_at<'a>(
        &self,
        updates: &'a [SignedLedgerUpdate],
        seq: u64,
    ) -> Option<&'a SignedLedgerUpdate> {
        let (begins, _) = quorum_begins(self.span_at(seq), updates, None);
        begins.into_iter().rfind(|u| u.sequence_number <= seq)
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

    /// Everyone who has operated the ledger, the first operator first.
    pub fn custodians(&self) -> impl Iterator<Item = PublicKey> + '_ {
        self.spans.iter().map(|s| s.custodian)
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
        if lvs.checked_add(1) == Some(fork[0].sequence_number) {
            return Some((fork, lvs));
        }
    }
    let (enter, lvs) = mine.iter().find_map(|u| Some((*u, enter_lvs(u)?)))?;
    // The entry first, then what its author signed above it: another update of its at the entry's
    // sequence is another branch's, and which came first in `updates` decides nothing (regtest
    // 0f8ead80, as cl-deposits reads it).
    let mut above: Vec<&SignedLedgerUpdate> = mine
        .iter()
        .copied()
        .filter(|u| u.sequence_number > enter.sequence_number)
        .chain(std::iter::once(a))
        .collect();
    above.sort_by_key(|u| u.sequence_number);
    let mut fork = vec![enter];
    fork.extend(above);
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

// Which QuorumBegin governs. It was the operator's latest by signer and sequence, so one the accused
// signed afterwards, cosigned by nobody and seating keys of its own, governed the dispute: a key of its
// own entered on it, the honest confiscation no longer rebuilt, and a lapsed challenge convicted its
// signers (found 2026-12-16; cl-deposits inspect/reader-poison-test.lisp). Past a QuorumBegin an update
// of the operator's is on the ledger's chain if the quorum in force cosigned it, as every replica asks;
// the first of a custodian's, if the members it seats did. As cl-deposits' custody.lisp; vector
// `confiscation_strange_quorum.txt`.

fn x_only(k: &PublicKey) -> XOnlyPublicKey {
    k.x_only_public_key().0
}

/// The x-only keys `qb` seats: the parity byte of a key on an update is under no signature, so a copy
/// of one with it flipped verifies, and has its hashes.
fn members(qb: &SignedLedgerUpdate) -> Vec<XOnlyPublicKey> {
    match decode(qb) {
        Some(LedgerOperation::QuorumBegin { quorum_members, .. }) => {
            quorum_members.iter().map(|m| x_only(&m.pubkey)).collect()
        }
        _ => Vec::new(),
    }
}

fn majority(n: usize) -> usize {
    n / 2 + 1
}

/// The updates found authentic, by the hash of their whole encoding. Emptied when full, so a
/// stranger's updates cannot grow it without end; but never smaller than twice the longest history
/// read through it: one that forgot as it went would verify a ledger longer than itself again
/// on every reading, and a judge of signet's 795,268 updates read it for many minutes per verdict.
struct Remembered {
    seen: HashSet<[u8; 32]>,
    room: usize,
}

impl Remembered {
    const AT_LEAST: usize = 200_000;

    fn new() -> Self {
        Remembered { seen: HashSet::new(), room: Self::AT_LEAST }
    }

    fn holds(&self, key: &[u8; 32]) -> bool {
        self.seen.contains(key)
    }

    fn keep(&mut self, key: [u8; 32]) {
        if self.seen.len() >= self.room {
            self.seen.clear();
        }
        self.seen.insert(key);
    }

    /// Room for a history of `n` updates, read again and again.
    fn reading(&mut self, n: usize) {
        self.room = self.room.max(n.saturating_mul(2));
    }

    /// `keys` all at once: emptied first if they would not fit beside what it holds.
    fn keep_all(&mut self, keys: &[[u8; 32]]) {
        self.reading(keys.len());
        if self.seen.len() + keys.len() > self.room {
            self.seen.clear();
        }
        self.seen.extend(keys.iter().copied());
    }
}

/// What [`authentic`] remembers `u` by: the hash of its whole encoding.
pub fn key_of(u: &SignedLedgerUpdate) -> [u8; 32] {
    use deposits_protocol::tlv::TlvEncode;
    bitcoin::hashes::sha256::Hash::hash(&u.tlv_encode()).to_byte_array()
}

/// `u` was verified by whoever took it in ([`SignedLedgerUpdate::verify_authentic`]), as the
/// update at sequence `u.sequence_number` of a chain: remember it, so a judge does not verify it
/// again.
pub fn verified(u: &SignedLedgerUpdate) {
    let mut r = remembered();
    r.reading(u.sequence_number.saturating_add(1).min(usize::MAX as u64) as usize);
    r.keep(key_of(u));
}

/// Remember the updates of `keys` as authentic: a replica's, vouched for by its own mark.
pub fn vouched(keys: &[[u8; 32]]) {
    remembered().keep_all(keys);
}

/// Whether the update of `key` is remembered as authentic.
pub fn is_remembered(key: &[u8; 32]) -> bool {
    remembered().holds(key)
}

/// Verify `u` (of key `key`), counted where counting is on ([`count_verifications`]).
pub fn verify(u: &SignedLedgerUpdate, key: &[u8; 32]) -> bool {
    if COUNTING.load(std::sync::atomic::Ordering::Relaxed) {
        *counts().entry(*key).or_default() += 1;
    }
    u.verify_authentic().is_ok()
}

static COUNTING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn counts() -> std::sync::MutexGuard<'static, HashMap<[u8; 32], usize>> {
    static IT: std::sync::OnceLock<std::sync::Mutex<HashMap<[u8; 32], usize>>> =
        std::sync::OnceLock::new();
    IT.get_or_init(Default::default).lock().unwrap()
}

/// For tests: count each update's verifications from now on.
pub fn count_verifications() {
    COUNTING.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// For tests: how often the update of `key` was verified since counting began.
pub fn times_verified(key: &[u8; 32]) -> usize {
    counts().get(key).copied().unwrap_or(0)
}

/// For tests: what a restart forgets, of these updates.
pub fn forget(keys: &[[u8; 32]]) {
    let mut r = remembered();
    for k in keys {
        r.seen.remove(k);
    }
}

fn remembered() -> std::sync::MutexGuard<'static, Remembered> {
    static IT: std::sync::OnceLock<std::sync::Mutex<Remembered>> = std::sync::OnceLock::new();
    IT.get_or_init(|| std::sync::Mutex::new(Remembered::new())).lock().unwrap()
}

/// Whether `u` is authentic, remembered: a ledger's history is read more than once. By its whole
/// encoding, since a copy altered in a cosignature keeps its content hash.
fn authentic(u: &SignedLedgerUpdate) -> bool {
    let key = key_of(u);
    if remembered().holds(&key) {
        return true;
    }
    let ok = verify(u, &key);
    if ok {
        remembered().keep(key);
    }
    ok
}

/// How many of `members` cosigned `u`.
fn cosigned_by(u: &SignedLedgerUpdate, members: &[XOnlyPublicKey]) -> usize {
    let by: HashSet<XOnlyPublicKey> = u
        .cosignatures
        .iter()
        .map(|c| x_only(&c.cosigner_pubkey))
        .filter(|k| members.contains(k))
        .collect();
    if by.is_empty() || !authentic(u) {
        0
    } else {
        by.len()
    }
}

/// No one but a member of `members` cosigned `u`: a replica refuses one that a stranger cosigned as
/// well, so a judge that took it would put every honest member on a chain it cannot enter on.
/// However many are asked for, none too (DEP-05 §"Only the quorum's").
fn by_members_only(u: &SignedLedgerUpdate, members: &[XOnlyPublicKey]) -> bool {
    u.cosignatures
        .iter()
        .all(|c| members.contains(&x_only(&c.cosigner_pubkey)))
}

/// The quorum of the `QuorumBegin` `qb` cosigned `u`, an update past it: as many of its members as
/// DEP-05 asks for that operation at its height ([`cosignatures_asked`]), which is no later than
/// `tip` whatever `u` says of itself: the count falls as it rises, to none, and it is `u`'s
/// signer's own word.
///
/// [`cosignatures_asked`]: deposits_protocol::cosign_threshold::cosignatures_asked
fn follows(u: &SignedLedgerUpdate, qb: &SignedLedgerUpdate, tip: Option<u32>) -> bool {
    let Some(LedgerOperation::QuorumBegin {
        quorum_expiry,
        protocol_version,
        ..
    }) = decode(qb)
    else {
        return false;
    };
    let Some(op) = decode(u) else { return false };
    let members = members(qb);
    let asked = deposits_protocol::cosign_threshold::cosignatures_asked(
        &op,
        members.len(),
        Some(quorum_expiry),
        protocol_version.as_deref().unwrap_or_default(),
        u.block_height.min(tip.unwrap_or(u32::MAX)),
    );
    asked.is_some_and(|n| {
        by_members_only(u, &members) && (n == 0 || cosigned_by(u, &members) >= n)
    })
}

/// `u` is the chain's, cosigned: by the quorum of `qb`, the `QuorumBegin` in force before it; with
/// none, a `QuorumBegin` by a majority of the members it seats, and nothing else by anyone.
pub fn cosigned_on(
    u: &SignedLedgerUpdate,
    qb: Option<&SignedLedgerUpdate>,
    tip: Option<u32>,
) -> bool {
    match qb {
        Some(qb) => follows(u, qb, tip),
        None if op_is(&u.message, QUORUM_BEGIN) => {
            let own = members(u);
            by_members_only(u, &own) && cosigned_by(u, &own) >= majority(own.len())
        }
        None => u.cosignatures.is_empty(),
    }
}

fn by_chain_hash(updates: &[SignedLedgerUpdate]) -> HashMap<[u8; 32], &SignedLedgerUpdate> {
    updates.iter().map(|u| (u.chain_hash(), u)).collect()
}

/// Where a `DisputeEnter` stands: the operator's updates its links pass at the sequences of its
/// `QuorumBegin`s.
struct EntryPath<'a> {
    by: XOnlyPublicKey,
    at: HashMap<u64, ([u8; 32], &'a SignedLedgerUpdate)>,
}

impl EntryPath<'_> {
    fn passes(&self, u: &SignedLedgerUpdate, hash: &[u8; 32]) -> bool {
        self.at
            .get(&u.sequence_number)
            .is_some_and(|(h, _)| h == hash)
    }
}

/// Only an entry that chains to the update it names says where it stands: its parent is the
/// operator's, at exactly the sequence the entry gives. One appended to its signer's own fork (as
/// both implementations did until 2026-12-16), or whose parent is not held, says nothing: read as
/// beside, it dropped the very `QuorumBegin` it named, for a judge that held no more entries on it
/// (vector `entry_chains.txt`).
fn entry_paths<'a>(
    updates: &'a [SignedLedgerUpdate],
    by: &HashMap<[u8; 32], &'a SignedLedgerUpdate>,
    begins: &[&SignedLedgerUpdate],
) -> Vec<EntryPath<'a>> {
    let seqs: HashSet<u64> = begins.iter().map(|u| u.sequence_number).collect();
    let low = seqs.iter().copied().min().unwrap_or(0);
    let operators: HashSet<XOnlyPublicKey> =
        begins.iter().map(|u| x_only(&u.operator_id)).collect();
    updates
        .iter()
        .filter_map(|e| {
            let lvs = enter_lvs(e)?;
            let parent = by.get(&e.previous_hash)?;
            if parent.sequence_number != lvs || !operators.contains(&x_only(&parent.operator_id)) {
                return None;
            }
            let mut path = EntryPath {
                by: x_only(&e.operator_id),
                at: HashMap::new(),
            };
            let (mut prev, mut floor) = (e.previous_hash, lvs + 1);
            while let Some(at) = by
                .get(&prev)
                .filter(|at| at.sequence_number < floor && at.sequence_number >= low)
            {
                floor = at.sequence_number;
                if seqs.contains(&floor) {
                    path.at.insert(floor, (prev, *at));
                }
                prev = at.previous_hash;
            }
            Some(path)
        })
        .collect()
}

fn members_in(
    qb: &SignedLedgerUpdate,
    paths: &[EntryPath<'_>],
    on: impl Fn(&EntryPath<'_>) -> bool,
) -> usize {
    let members = members(qb);
    paths
        .iter()
        .filter(|p| members.contains(&p.by) && on(p))
        .map(|p| p.by)
        .collect::<HashSet<_>>()
        .len()
}

/// How many members of `qb`'s quorum entered on a chain that holds `qb`.
fn entered_onto(qb: &SignedLedgerUpdate, paths: &[EntryPath<'_>]) -> usize {
    let h = qb.chain_hash();
    members_in(qb, paths, |p| p.passes(qb, &h))
}

/// More of `quorum`'s members entered on a chain that holds another update at `u`'s sequence, cosigned
/// by `quorum` as `u` was, than on one that holds `u`. One nobody cosigned is no chain to stand on:
/// the accused signs as many as it likes, and the few members it has could drop an honest
/// `QuorumBegin` by them.
fn beside(
    u: &SignedLedgerUpdate,
    quorum: &SignedLedgerUpdate,
    paths: &[EntryPath<'_>],
    tip: Option<u32>,
) -> bool {
    let h = u.chain_hash();
    let off = |p: &EntryPath<'_>| {
        p.at.get(&u.sequence_number)
            .is_some_and(|(hash, at)| *hash != h && follows(at, quorum, tip))
    };
    members_in(quorum, paths, off) > members_in(quorum, paths, |p| p.passes(u, &h))
}

/// `updates` without those whose chain hashes `gone` holds, nor the disputes entered on them.
fn without<'a>(
    updates: &'a [SignedLedgerUpdate],
    mut gone: HashSet<[u8; 32]>,
    custody: Option<&Custody>,
) -> Cow<'a, [SignedLedgerUpdate]> {
    if gone.is_empty() {
        return updates.into();
    }
    let mut ordered: Vec<&SignedLedgerUpdate> = updates.iter().collect();
    ordered.sort_by_key(|u| u.sequence_number);
    for u in ordered {
        if gone.contains(&u.previous_hash) && !custody.is_some_and(|c| c.on_chain(u)) {
            gone.insert(u.chain_hash());
        }
    }
    let kept = updates.iter().filter(|u| !gone.contains(&u.chain_hash()));
    kept.cloned().collect::<Vec<_>>().into()
}

/// The `QuorumBegin`s of `span`'s chain among `updates`, oldest first, and `true`. With none that its
/// quorum cosigned (a list made by hand), every one its custodian signed, and `false`. One that more
/// members of the quorum in force entered beside than on is not of the chain in dispute, whoever
/// cosigned it. An operator can
/// sign two whole chains before its first quorum: the one most of its own members entered on, then the
/// one whose first is the later, then the lower chain hash; a spend or a replica settles it before
/// ([`of_spent_vault`], [`of_held_vault`]).
fn quorum_begins<'a>(
    span: &Span,
    updates: &'a [SignedLedgerUpdate],
    tip: Option<u32>,
) -> (Vec<&'a SignedLedgerUpdate>, bool) {
    let mut seen = HashSet::new();
    let mut all: Vec<&SignedLedgerUpdate> = updates
        .iter()
        .filter(|u| {
            op_is(&u.message, QUORUM_BEGIN)
                && span.acquired.is_none_or(|a| u.sequence_number > a)
                && span.holds(u)
                && decode(u).is_some()
                // once each, copies with a parity byte flipped too (a list made by hand has no hashes)
                && seen.insert((u.sequence_number, u.chain_hash(), &u.message))
        })
        .collect();
    all.sort_by_key(|u| u.sequence_number);
    let by = if all.len() > 1 {
        by_chain_hash(updates)
    } else {
        HashMap::new()
    };
    let paths = if all.len() > 1 {
        entry_paths(updates, &by, &all)
    } else {
        Vec::new()
    };
    let index: HashMap<[u8; 32], usize> = all
        .iter()
        .enumerate()
        .map(|(i, u)| (u.chain_hash(), i))
        .collect();
    // The QuorumBegin a link comes to: `Some(None)` when it passes the span's start, `None` when one
    // is missing.
    let before = |u: &SignedLedgerUpdate| -> Option<Option<usize>> {
        let (mut prev, mut seq) = (u.previous_hash, u.sequence_number);
        loop {
            let at = by.get(&prev).filter(|at| at.sequence_number < seq)?;
            if let Some(i) = index.get(&prev) {
                return Some(Some(*i));
            }
            if at.sequence_number <= span.start() {
                return Some(None);
            }
            (prev, seq) = (at.previous_hash, at.sequence_number);
        }
    };
    // the first QuorumBegin of the chain each one is on
    let mut onto: Vec<Option<usize>> = vec![None; all.len()];
    let mut firsts: Vec<usize> = Vec::new();
    for (i, u) in all.iter().enumerate() {
        let prior: Vec<usize> = match before(u) {
            Some(None) => Vec::new(),
            Some(Some(b)) => vec![b],
            None => (0..i)
                .filter(|v| onto[*v].is_some() && all[*v].sequence_number < u.sequence_number)
                .collect(),
        };
        if prior.is_empty() {
            if cosigned_on(u, None, tip) {
                onto[i] = Some(i);
                firsts.push(i);
            }
        } else if let Some(v) = prior
            .iter()
            .rev()
            .find(|v| {
                onto[**v].is_some() && follows(u, all[**v], tip) && !beside(u, all[**v], &paths, tip)
            })
        {
            onto[i] = onto[*v];
        }
    }
    let Some(first) = firsts.into_iter().max_by_key(|i| {
        (
            entered_onto(all[*i], &paths),
            all[*i].sequence_number,
            std::cmp::Reverse(all[*i].chain_hash()),
        )
    }) else {
        return (all, false);
    };
    let on = all
        .iter()
        .enumerate()
        .filter(|(i, _)| onto[*i] == Some(first))
        .map(|(_, u)| *u)
        .collect();
    (on, true)
}

/// `updates` without what a custodian signed beside the ledger's chain (its `QuorumBegin`s that are
/// not of it, and past one that is, what that quorum did not cosign), nor the disputes entered on
/// that. Untouched when there is none.
pub fn cosigned(updates: &[SignedLedgerUpdate], tip: Option<u32>) -> Cow<'_, [SignedLedgerUpdate]> {
    let Some(custody) = Custody::of(updates) else {
        return updates.into();
    };
    remembered().reading(updates.len());
    let mut gone: HashSet<[u8; 32]> = HashSet::new();
    for span in &custody.spans {
        let (begins, true) = quorum_begins(span, updates, tip) else {
            continue;
        };
        for u in updates
            .iter()
            .filter(|u| span.holds(u) && u.sequence_number > span.start())
        {
            let h = u.chain_hash();
            if begins.iter().any(|b| b.chain_hash() == h) {
                continue;
            }
            let quorum = begins
                .iter()
                .rfind(|b| b.sequence_number < u.sequence_number);
            if op_is(&u.message, QUORUM_BEGIN) || quorum.is_some_and(|b| !follows(u, b, tip)) {
                gone.insert(h);
            }
        }
    }
    without(updates, gone, Some(&custody))
}

/// Whether the witness of `spend`'s first input opens the vault the `QuorumBegin` `u` declares. Of a
/// spend not signed yet, the outpoint is all there is to go by.
fn opens(spend: &Transaction, u: &SignedLedgerUpdate) -> bool {
    let opened = || {
        let input = spend.input.first()?;
        let vaults = decode(u).and_then(|op| vault_outpoints(&op))?;
        if !vaults.contains(&input.previous_output) {
            return None;
        }
        if input.witness.is_empty() {
            return Some(true);
        }
        let leaf = input.witness.taproot_leaf_script()?.script;
        let control = ControlBlock::decode(input.witness.taproot_control_block()?).ok()?;
        let script = quorum_begin_vault_script(u)?;
        let key = XOnlyPublicKey::from_slice(script.as_bytes().get(2..34)?).ok()?;
        let secp = Secp256k1::verification_only();
        Some(control.verify_taproot_commitment(&secp, key, leaf))
    };
    opened().unwrap_or(false)
}

/// `updates` without the `QuorumBegin`s its signer signed beside `qb`: at its sequence or past it, any
/// the quorum in force did not cosign; with `replica`, the ledger's chain as we hold it, any other in
/// its span.
fn under_vault<'a>(
    updates: &'a [SignedLedgerUpdate],
    qb: &SignedLedgerUpdate,
    replica: &[SignedLedgerUpdate],
    tip: Option<u32>,
) -> Cow<'a, [SignedLedgerUpdate]> {
    let known: HashSet<[u8; 32]> = replica.iter().map(|u| u.chain_hash()).collect();
    let from = replica.iter().map(|u| u.sequence_number).min();
    let mut begins: Vec<&SignedLedgerUpdate> = updates
        .iter()
        .filter(|u| op_is(&u.message, QUORUM_BEGIN) && u.operator_id == qb.operator_id)
        .collect();
    begins.sort_by_key(|u| u.sequence_number);
    let mut governing = qb;
    let mut gone: HashSet<[u8; 32]> = HashSet::new();
    for u in begins {
        let (h, seq) = (u.chain_hash(), u.sequence_number);
        let on = if h == qb.chain_hash() || known.contains(&h) {
            true
        } else if seq < qb.sequence_number {
            from.is_none_or(|f| seq < f)
        } else {
            seq > governing.sequence_number && follows(u, governing, tip)
        };
        if !on {
            gone.insert(h);
        } else if seq > governing.sequence_number {
            governing = u;
        }
    }
    without(updates, gone, Custody::of(updates).as_ref())
}

/// What a judge of `spend` reads, `tip` the height it confirmed at: `updates` as they stood before
/// custody left the vault it spends ([`as_of_vault`]), on the chain that vault is on. Its signer can
/// sign another `QuorumBegin` that declares the same vault: the one most of the vault's own members
/// cosigned, then entered on.
pub fn of_spent_vault<'a>(
    updates: &'a [SignedLedgerUpdate],
    spend: &Transaction,
    tip: Option<u32>,
) -> Cow<'a, [SignedLedgerUpdate]> {
    let then = match spend.input.first() {
        Some(i) => as_of_vault(updates, &i.previous_output),
        None => updates.into(),
    };
    let mut begins: Vec<&SignedLedgerUpdate> = then
        .iter()
        .filter(|u| op_is(&u.message, QUORUM_BEGIN) && opens(spend, u))
        .collect();
    if begins.len() > 1 {
        let paths = entry_paths(&then, &by_chain_hash(&then), &begins);
        begins.sort_by_key(|u| {
            let own = cosigned_by(u, &members(u));
            (std::cmp::Reverse((own, entered_onto(u, &paths))), u.chain_hash())
        });
    }
    let under = match begins.first() {
        Some(qb) => match under_vault(&then, qb, &[], tip) {
            Cow::Borrowed(_) => None,
            Cow::Owned(v) => Some(v),
        },
        None => None,
    };
    on_chain_of(under.map_or(then, Cow::Owned), tip)
}

/// What a node that holds the ledger as `replica` (its own chain) reads: `updates` on that chain, and
/// past it what its quorum cosigned.
pub fn of_held_vault<'a>(
    updates: &'a [SignedLedgerUpdate],
    replica: &[SignedLedgerUpdate],
    tip: Option<u32>,
) -> Cow<'a, [SignedLedgerUpdate]> {
    let newest = replica
        .iter()
        .filter(|u| op_is(&u.message, QUORUM_BEGIN))
        .max_by_key(|u| u.sequence_number);
    let under = match newest {
        Some(qb) => under_vault(updates, qb, replica, tip),
        None => updates.into(),
    };
    on_chain_of(under, tip)
}

fn on_chain_of(updates: Cow<'_, [SignedLedgerUpdate]>, tip: Option<u32>) -> Cow<'_, [SignedLedgerUpdate]> {
    let kept = match cosigned(&updates, tip) {
        Cow::Borrowed(_) => None,
        Cow::Owned(v) => Some(v),
    };
    kept.map_or(updates, Cow::Owned)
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

#[cfg(test)]
mod remembered_tests {
    use super::Remembered;

    /// A history longer than the least that is remembered is verified once, not on every reading:
    /// forgetting at 200,000 had each verdict on signet's 795,268 updates check every signature again.
    #[test]
    fn a_history_longer_than_the_least_remembered_is_verified_once() {
        let n = Remembered::AT_LEAST + Remembered::AT_LEAST / 2;
        let key = |i: usize| {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&(i as u64).to_be_bytes());
            k
        };
        let mut it = Remembered::new();
        it.reading(n);
        for i in 0..n {
            it.keep(key(i));
        }
        assert!((0..n).all(|i| it.holds(&key(i))), "it forgot some of one reading");
        // and what nobody reads does not grow it without end
        let mut it = Remembered::new();
        for i in 0..n {
            it.keep(key(i));
        }
        assert!(it.seen.len() <= Remembered::AT_LEAST);
    }
}
