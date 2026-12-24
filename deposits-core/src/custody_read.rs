//! Whose a ledger is, read off the updates that decide it and no others (DEP-04 §"Reading a long
//! ledger", PROPOSED). Of signet's 795,000-update ledger D they are 107; the rest are payments.
//!
//! [`crate::chain::verified_ledger`] proves every update from the ledger's start. This proves less:
//! that each update which seats a quorum, opens a dispute or ends one was written by whoever might,
//! and cosigned by the quorum in force before it. Two that are neighbours must link by hash. Between
//! two that are not, the payments are the quorum's word: it cosigned the later one on top of them.
//! A custody update nobody shows goes unseen, unless the ledger's newest updates carry the signatures
//! of a quorum this reading does not know, or a member begins a quorum of its own and how it won is
//! not shown; then there is no reading at all. A change of custody that stands on an update nobody
//! shows is left out, as the whole-chain reading leaves it out.
//!
//! A dispute that ends in no acquire is left out too. The whole-chain reading follows one when it is
//! longer than the operator's own branch, and then shows the quorum from before the fork.

use crate::acceptance::may_follow;
use crate::ledger::{Ledger, LedgerRole};
use crate::messages::LedgerOperation;
use crate::tlv::TlvDecode;
use crate::types::{DisputeState, LedgerState, PendingTransfer};
use crate::SignedLedgerUpdate;
use bitcoin::secp256k1::PublicKey;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The operations a custody reading asks a relay for, by their discriminants (DEP-04, tag `t`).
/// `QuorumJoin` is among them because a custodian that has seated no quorum yet may write one, and
/// up to its `QuorumBegin` every update must link.
pub const CUSTODY_OPS: [u8; 12] = [1, 12, 43, 44, 45, 46, 54, 55, 56, 57, 60, 106];

/// How many of a ledger's newest updates are read with them.
pub const NEWEST: usize = 100;

fn kind(u: &SignedLedgerUpdate) -> Option<u8> {
    match u.message[..] {
        [0, 1, op, ..] => Some(op),
        _ => None,
    }
}

/// A custody reading of a ledger.
#[derive(Debug, Clone)]
pub struct CustodyRead {
    /// Its operator, quorum, expiry and ruleset now. No deposit is in it, nor any balance.
    pub state: LedgerState,
    /// The custody updates on its chain, oldest first.
    pub rows: Vec<SignedLedgerUpdate>,
    /// Its newest updates that link to each other, oldest first, the last of them its tip as read.
    pub newest: Vec<SignedLedgerUpdate>,
    /// The sequences asked for and not shown that some member's change of custody claims to stand on.
    pub unplaced: BTreeSet<u64>,
    /// The state from each sequence on at which the operator or the quorum changed.
    eras: Vec<(u64, LedgerState)>,
}

/// Why there is no custody reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unread {
    /// These sequences, which custody changes stand on, must be read too: ask for them (tag `n`).
    Wants(BTreeSet<u64>),
    Not(String),
}

impl std::fmt::Display for Unread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unread::Wants(seqs) => write!(
                f,
                "a change of custody stands on an update the relays do not show (seq {})",
                seqs.iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Unread::Not(why) => f.write_str(why),
        }
    }
}

impl CustodyRead {
    pub fn operator(&self) -> PublicKey {
        self.state.parent_pubkey
    }

    /// The state the update at `seq` was written on, as far as a custody reading knows it.
    pub fn state_before(&self, seq: u64) -> Option<&LedgerState> {
        self.eras
            .iter()
            .rev()
            .find(|(from, _)| *from < seq)
            .map(|(_, s)| s)
    }

    /// Whether `u`, an authentic update, was written by the ledger's operator at its sequence and
    /// cosigned by the quorum in force there.
    pub fn vouched(&self, u: &SignedLedgerUpdate) -> Result<(), String> {
        let state = self
            .state_before(u.sequence_number)
            .ok_or("before the ledger's start")?;
        may_follow(state, Some(state.parent_pubkey), u)
    }
}

struct Row<'a> {
    u: &'a SignedLedgerUpdate,
    op: LedgerOperation,
    hash: [u8; 32],
}

/// One way a ledger may have gone on from a row: how it ranks beside another, and where it ends.
struct Branch {
    acquires: bool,
    top: u64,
    end: Result<CustodyRead, Unread>,
}

struct Reader<'a> {
    rows: Vec<Row<'a>>,
    /// Each author's rows but its `DisputeEnter`s, by sequence.
    by_author: HashMap<PublicKey, BTreeMap<u64, Vec<usize>>>,
    by_prev: HashMap<[u8; 32], Vec<usize>>,
    /// Every update given, custody or not.
    known: HashMap<[u8; 32], &'a SignedLedgerUpdate>,
    /// The `DisputeEnter`s a `DisputeAcquire` of the same author follows, by the sequence below.
    forks: BTreeMap<u64, Vec<usize>>,
    /// The rows on the way to a `DisputeAcquire`.
    to_acquire: std::collections::HashSet<usize>,
    /// Every update given of an author, newest first.
    of_author: HashMap<PublicKey, Vec<&'a SignedLedgerUpdate>>,
    /// The sequences already asked for.
    asked: &'a BTreeSet<u64>,
}

/// The custody reading of `ledger_id` that `authentic` gives: its custody updates
/// ([`CUSTODY_OPS`]), its newest, and those [`Unread::Wants`] asked for, in any order, among whatever
/// else was published. The caller has checked each ([`SignedLedgerUpdate::verify_authentic`]).
/// `asked`: the sequences it has asked for already; what they did not show is absent.
///
/// Every key is read in its party's one form first ([`crate::acceptance::one_per_update`]): a copy
/// with a key's parity byte flipped is the update it copies, here as to every reader, also where a
/// relay holds only the copy.
pub fn custody_of(
    authentic: &[SignedLedgerUpdate],
    ledger_id: &str,
    asked: &BTreeSet<u64>,
) -> Result<CustodyRead, Unread> {
    let no = |why: &str| Unread::Not(why.to_string());
    let mut id = [0u8; 32];
    hex::decode_to_slice(ledger_id, &mut id).map_err(|_| no("not a ledger id"))?;
    let of_it: Vec<SignedLedgerUpdate> = authentic
        .iter()
        .filter(|u| u.ledger_id == id)
        .cloned()
        .collect();
    let of_it = crate::acceptance::one_per_update(of_it);
    let (operator, reserves, genesis_block) = crate::chain::ledger_open_of(&of_it, ledger_id)
        .ok_or_else(|| no("no LedgerOpen that derives this ledger's id was read"))?;
    let reader = Reader::new(&of_it, asked);
    let genesis = Ledger::new(
        operator,
        reserves,
        LedgerRole::Partner,
        Vec::new(),
        genesis_block,
    );
    let mut best: Option<Branch> = None;
    for i in reader.by_prev.get(&[0; 32]).into_iter().flatten() {
        let row = &reader.rows[*i];
        let opens = row.u.operator_id == operator
            && crate::chain::ledger_open_of(std::slice::from_ref(row.u), ledger_id).is_some();
        let mut ledger = genesis.clone();
        if opens && reader.take(&mut ledger, None, row).is_ok() {
            keep_best(&mut best, reader.follow(ledger, vec![*i], Vec::new()));
        }
    }
    let read = best.ok_or_else(|| no("its LedgerOpen does not apply"))?.end?;
    if let Some(u) = reader.begun_without_acquire(&read, &operator) {
        return Err(Unread::Not(format!(
            "{} of its quorum began a quorum of its own at seq {}, and the relays do not show the \
             whole of the dispute that let it",
            &u.operator_id.to_string()[..16],
            u.sequence_number
        )));
    }
    Ok(read)
}

fn keep_best(best: &mut Option<Branch>, b: Branch) {
    if best
        .as_ref()
        .is_none_or(|a| (b.acquires, b.top) > (a.acquires, a.top))
    {
        *best = Some(b);
    }
}

impl<'a> Reader<'a> {
    fn new(updates: &'a [SignedLedgerUpdate], asked: &'a BTreeSet<u64>) -> Self {
        let mut r = Reader {
            rows: Vec::new(),
            by_author: HashMap::new(),
            by_prev: HashMap::new(),
            known: HashMap::new(),
            forks: BTreeMap::new(),
            to_acquire: Default::default(),
            asked,
            of_author: HashMap::new(),
        };
        let mut seen: std::collections::HashSet<[u8; 32]> = Default::default();
        for u in updates {
            // by the whole encoding: a copy with a key's parity byte flipped shares every hash
            use crate::tlv::TlvEncode;
            use bitcoin::hashes::{sha256, Hash};
            if !seen.insert(sha256::Hash::hash(&u.tlv_encode()).to_byte_array()) {
                continue;
            }
            let hash = u.chain_hash();
            r.known.entry(hash).or_insert(u);
            r.of_author.entry(u.operator_id).or_default().push(u);
            if !kind(u).is_some_and(|k| CUSTODY_OPS.contains(&k)) {
                continue;
            }
            let Ok(op) = LedgerOperation::tlv_decode(&u.message) else {
                continue;
            };
            let i = r.rows.len();
            if !matches!(op, LedgerOperation::DisputeEnter { .. }) {
                let of = r.by_author.entry(u.operator_id).or_default();
                of.entry(u.sequence_number).or_default().push(i);
            }
            r.by_prev.entry(u.previous_hash).or_default().push(i);
            r.rows.push(Row { u, op, hash });
        }
        for of in r.of_author.values_mut() {
            of.sort_by_key(|u| std::cmp::Reverse(u.sequence_number));
        }
        // a fork that ends in no acquire moves nothing
        let enters = |row: &Row| matches!(row.op, LedgerOperation::DisputeEnter { .. });
        let by_hash: HashMap<[u8; 32], Vec<usize>> =
            r.rows.iter().enumerate().fold(HashMap::new(), |mut m, (i, row)| {
                m.entry(row.hash).or_insert_with(Vec::new).push(i);
                m
            });
        for (i, row) in r.rows.iter().enumerate() {
            if !matches!(row.op, LedgerOperation::DisputeAcquire { .. }) {
                continue;
            }
            let mut todo = vec![i];
            while let Some(i) = todo.pop() {
                let row = &r.rows[i];
                if !r.to_acquire.insert(i) {
                    continue;
                }
                if enters(row) {
                    if let Some(below) = row.u.sequence_number.checked_sub(1) {
                        r.forks.entry(below).or_default().push(i);
                    }
                    continue;
                }
                let below = by_hash.get(&row.u.previous_hash).into_iter().flatten();
                todo.extend(below.filter(|j| {
                    let b = r.rows[**j].u;
                    b.operator_id == row.u.operator_id
                        && b.sequence_number + 1 == row.u.sequence_number
                }));
            }
        }
        r
    }

    /// A `QuorumBegin` by someone `read`'s ledger seated, neither its opener nor shown to have
    /// acquired it before, or whose dispute stands on an update that is not shown: the winner's,
    /// where the relays hide how it won.
    fn begun_without_acquire(
        &self,
        read: &CustodyRead,
        opener: &PublicKey,
    ) -> Option<&SignedLedgerUpdate> {
        let seated: std::collections::HashSet<PublicKey> = (read.eras.iter())
            .flat_map(|(_, s)| s.quorum_members.iter().map(|m| m.pubkey))
            .collect();
        let begins = self.rows.iter().filter(|r| {
            matches!(r.op, LedgerOperation::QuorumBegin { .. })
                && r.u.operator_id != *opener
                && seated.contains(&r.u.operator_id)
        });
        begins.map(|r| r.u).find(|u| {
            let unplaced = (self.forks.iter())
                .filter(|(below, _)| read.unplaced.contains(below) && **below < u.sequence_number)
                .flat_map(|(_, f)| f)
                .any(|i| self.rows[*i].u.operator_id == u.operator_id);
            unplaced || !self.rows.iter().any(|r| {
                matches!(r.op, LedgerOperation::DisputeAcquire { .. })
                    && r.u.operator_id == u.operator_id
                    && r.u.sequence_number < u.sequence_number
            })
        })
    }

    /// Fold `row` onto `ledger`, if it may be written there.
    fn take(
        &self,
        ledger: &mut Ledger,
        after: Option<PublicKey>,
        row: &Row,
    ) -> Result<(), String> {
        may_follow(&ledger.state, after, row.u)?;
        if !ledger.dispute_state_allows(&row.op) {
            return Err("its dispute state does not take it".into());
        }
        let mut next = ledger.clone();
        crate::chain::take_step_of(&mut next, row.u, &without_balances(&row.op))?;
        *ledger = next;
        Ok(())
    }

    /// Where the ledger goes from the last of `path`, whose state is `ledger`.
    fn follow(
        &self,
        mut ledger: Ledger,
        mut path: Vec<usize>,
        mut eras: Vec<(u64, LedgerState)>,
    ) -> Branch {
        let mut best: Option<Branch> = None;
        let mut wants: BTreeSet<u64> = BTreeSet::new();
        let mut acquires = false;
        let fault = loop {
            let at = &self.rows[*path.last().unwrap()];
            let (author, seq) = (at.u.operator_id, at.u.sequence_number);
            if matches!(
                at.op,
                LedgerOperation::LedgerOpen { .. }
                    | LedgerOperation::QuorumBegin { .. }
                    | LedgerOperation::DisputeAcquire { .. }
                    | LedgerOperation::QuorumUpgrade { .. }
            ) {
                eras.push((seq, ledger.state.clone()));
            }
            acquires |= matches!(at.op, LedgerOperation::DisputeAcquire { .. });
            // A fork, and a custodian until it has seated a quorum, writes alone: each update links.
            let alone = ledger.state.dispute_state != DisputeState::Normal
                || ledger.state.awaits_custodian_begin();
            let (mut next, fault) = self.next(&ledger, at, alone);
            // Nobody but its author signed these: what else it wrote here is another branch.
            while next.len() > 1 {
                let (i, after) = next.pop().unwrap();
                let mut path = path.clone();
                path.push(i);
                let b = self.follow(after, path, eras.clone());
                keep_best(&mut best, b);
            }
            let next = next.pop();
            let until = next.as_ref().map_or(u64::MAX, |(i, _)| {
                self.rows[*i].u.sequence_number
            });
            if ledger.state.dispute_state == DisputeState::Normal {
                for i in self.forks.range(seq..until).flat_map(|(_, f)| f) {
                    let enter = &self.rows[*i];
                    match self.stands_on(&ledger, at, enter) {
                        Stands::Here => {
                            let mut fork = ledger.clone();
                            if self.take(&mut fork, Some(author), enter).is_ok() {
                                let mut path = path.clone();
                                path.push(*i);
                                let b = self.follow(fork, path, eras.clone());
                                if b.acquires {
                                    keep_best(&mut best, b);
                                }
                            }
                        }
                        Stands::Unknown => {
                            wants.insert(enter.u.sequence_number - 1);
                        }
                        Stands::Elsewhere => {}
                    }
                }
            }
            match next {
                Some((i, after)) => {
                    path.push(i);
                    ledger = after;
                }
                None => break fault,
            }
        };
        let (top, end) = self.end(ledger, &path, eras);
        let end = match fault {
            Some(why) => Err(Unread::Not(why)),
            None => end,
        };
        keep_best(&mut best, Branch { acquires, top, end });
        let mut best = best.unwrap();
        let unplaced: BTreeSet<u64> = wants.intersection(self.asked).copied().collect();
        wants.retain(|seq| !self.asked.contains(seq));
        if let Ok(read) = &mut best.end {
            read.unplaced.extend(unplaced);
        }
        if !wants.is_empty() {
            if let Err(Unread::Wants(w)) = &best.end {
                wants.extend(w);
            }
            best.end = Err(Unread::Wants(wants));
        }
        best
    }

    /// The custody update the author of `at` wrote next, and the state after it; or why that cannot
    /// be said. One that may not be written there is absent. Several only where the author writes
    /// `alone`, those on the way to an acquire before any others.
    fn next(
        &self,
        ledger: &Ledger,
        at: &Row,
        alone: bool,
    ) -> (Vec<(usize, Ledger)>, Option<String>) {
        let author = at.u.operator_id;
        let Some(of) = self.by_author.get(&author) else {
            return (Vec::new(), None);
        };
        let first = at.u.sequence_number + 1;
        for (seq, here) in of.range(first..) {
            if alone && *seq > first {
                break;
            }
            let mut took: Vec<(usize, Ledger)> = Vec::new();
            for i in here {
                let row = &self.rows[*i];
                if *seq == first && row.u.previous_hash != at.hash {
                    continue;
                }
                let mut after = ledger.clone();
                if self.take(&mut after, Some(author), row).is_ok() {
                    took.push((*i, after));
                }
            }
            // One update signed by several majorities has as many hashes: it is the one another
            // stands on, if any is shown.
            if alone && took.len() > 1 {
                if took.iter().any(|(i, _)| self.to_acquire.contains(i)) {
                    took.retain(|(i, _)| self.to_acquire.contains(i));
                }
                return (took, None);
            }
            if took.len() > 1 {
                let stood_on = |(i, _): &(usize, Ledger)| {
                    let hash = self.rows[*i].hash;
                    self.known.values().any(|u| u.previous_hash == hash)
                };
                let one = self.rows[took[0].0].u.content_hash;
                let same = took.iter().all(|(i, _)| self.rows[*i].u.content_hash == one);
                let on: Vec<bool> = took.iter().map(stood_on).collect();
                match on.iter().filter(|b| **b).count() {
                    1 => {
                        let i = on.iter().position(|b| *b).unwrap();
                        return (vec![took.swap_remove(i)], None);
                    }
                    _ if same => {}
                    _ => {
                        return (
                            Vec::new(),
                            Some(format!("two custody updates at seq {seq}, both cosigned")),
                        )
                    }
                }
            }
            if !took.is_empty() {
                took.truncate(1);
                return (took, None);
            }
        }
        (Vec::new(), None)
    }

    /// Whether the fork `enter` opens stands on the ledger as it went on from `at`.
    fn stands_on(&self, ledger: &Ledger, at: &Row, enter: &Row) -> Stands {
        let below = enter.u.sequence_number - 1;
        let seated = ledger.state.disputing_quorum();
        if !seated.iter().any(|m| m.pubkey == enter.u.operator_id) {
            return Stands::Elsewhere;
        }
        if enter.u.previous_hash == at.hash {
            return Stands::Here;
        }
        let Some(parent) = self.known.get(&enter.u.previous_hash) else {
            return Stands::Unknown;
        };
        let same = parent.sequence_number == at.u.sequence_number
            && parent.content_hash == at.u.content_hash;
        let later = parent.sequence_number > at.u.sequence_number
            && parent.operator_id == at.u.operator_id
            && may_follow(&ledger.state, Some(at.u.operator_id), parent).is_ok();
        if parent.sequence_number == below && (same || later) {
            Stands::Here
        } else {
            Stands::Elsewhere
        }
    }

    /// The reading that ends with `path`, and the highest sequence its author is seen to reach. Its
    /// newest updates must be what the quorum it ends with would have signed.
    fn end(
        &self,
        ledger: Ledger,
        path: &[usize],
        eras: Vec<(u64, LedgerState)>,
    ) -> (u64, Result<CustodyRead, Unread>) {
        let at = &self.rows[*path.last().unwrap()];
        let last = at.u.sequence_number;
        let mut newest: Vec<SignedLedgerUpdate> = Vec::new();
        let mut unknown = None;
        for u in self.of_author.get(&at.u.operator_id).into_iter().flatten() {
            if u.sequence_number <= last {
                break;
            }
            let links = newest.last().is_none_or(|above: &SignedLedgerUpdate| {
                above.previous_hash == u.chain_hash()
                    && above.sequence_number == u.sequence_number + 1
            });
            if !links {
                continue;
            }
            match may_follow(&ledger.state, Some(at.u.operator_id), u) {
                Ok(()) => newest.push((*u).clone()),
                // a copy of a seated key's update with its parity byte flipped is no stranger's: absent
                Err(why)
                    if newest.is_empty()
                        && strangers_signed(&ledger.state, u)
                        && !crate::acceptance::parity_copy(&ledger.state, u) =>
                {
                    unknown.get_or_insert(why);
                }
                // not committed, or not shown to be: absent
                Err(_) => {}
            }
        }
        newest.reverse();
        let top = newest.last().map_or(last, |u| u.sequence_number);
        if let Some(why) = unknown {
            return (
                top,
                Err(Unread::Not(format!(
                    "its newest updates are not signed by the quorum read for it; a change of \
                     custody is missing from what the relays show ({why})"
                ))),
            );
        }
        let rows = path.iter().map(|i| self.rows[*i].u.clone()).collect();
        let mut state = ledger.state;
        if let Some(tip) = newest.last() {
            state.sequence = tip.sequence_number;
            state.chain_tip_hash = tip.chain_hash();
        }
        (
            top,
            Ok(CustodyRead {
                state,
                rows,
                newest,
                unplaced: BTreeSet::new(),
                eras,
            }),
        )
    }
}

enum Stands {
    Here,
    /// On an update that is not among those given.
    Unknown,
    Elsewhere,
}

/// Whether `u`, refused on `state`, carries the cosignatures of a quorum that is not `state`'s: a
/// key not seated, or a majority of the seated after their term (a renewal is missing).
fn strangers_signed(state: &LedgerState, u: &SignedLedgerUpdate) -> bool {
    let seated = |k: &PublicKey| state.quorum_members.iter().any(|m| m.pubkey == *k);
    let mut keys: Vec<PublicKey> = u.cosignatures.iter().map(|c| c.cosigner_pubkey).collect();
    keys.sort();
    keys.dedup();
    !keys.is_empty()
        && (keys.iter().any(|k| !seated(k))
            || state.quorum_expiry.is_some_and(|e| u.block_height >= e)
                && keys.len() > state.quorum_members.len() / 2)
}

/// `op` less what only a state with balances can judge: what a `QuorumBegin` pays out of deposits.
fn without_balances(op: &LedgerOperation) -> LedgerOperation {
    let mut op = op.clone();
    if let LedgerOperation::QuorumBegin {
        exit_cutoff_height,
        exit_outputs,
        dormancy_outputs,
        migration_manifest,
        migration_receiver,
        migration_vout,
        splice_in_outpoint,
        consumed_notice,
        ..
    } = &mut op
    {
        *exit_cutoff_height = None;
        exit_outputs.clear();
        dormancy_outputs.clear();
        migration_manifest.clear();
        *migration_receiver = None;
        *migration_vout = None;
        *splice_in_outpoint = None;
        *consumed_notice = None;
    }
    op
}

/// What became of a transfer, as far as `read` and `updates` show.
#[derive(Debug, Clone)]
pub enum LockRead {
    Pending(PendingTransfer),
    /// The witness its `TransferComplete` carries.
    Completed(crate::types::DescriptorWitness),
    Failed,
    /// No lock by this id among `updates`. That is not "never made".
    NotShown,
}

/// The transfer `transfer_id` on `read`'s ledger: its `TransferLock` and what settled it, among
/// `updates` (authentic ones), each written by the operator and cosigned by the quorum in force at
/// its sequence. Whether the lock was good (its source had the funds, its witness was the
/// depositor's) is what those members vouched for; it is not checked again. To say PENDING is to
/// say that no settlement was shown.
pub fn lock_of(
    read: &CustodyRead,
    updates: &[SignedLedgerUpdate],
    transfer_id: &[u8; 32],
) -> LockRead {
    let mut found = LockRead::NotShown;
    for u in updates {
        if !matches!(kind(u), Some(70..=72)) || read.vouched(u).is_err() {
            continue;
        }
        match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::TransferComplete {
                transfer_id: id,
                script_witness,
                ..
            }) if id == *transfer_id => return LockRead::Completed(script_witness),
            Ok(LedgerOperation::TransferFail {
                transfer_id: id, ..
            }) if id == *transfer_id => found = LockRead::Failed,
            Ok(LedgerOperation::TransferLock {
                transfer_nonce,
                source_deposit_id,
                destination_deposit_id,
                amount,
                fee,
                completion_script,
                timeout_height,
                transfer_id: id,
                ..
            }) if id == *transfer_id && matches!(found, LockRead::NotShown) => {
                found = LockRead::Pending(PendingTransfer {
                    transfer_id: id,
                    nonce: transfer_nonce,
                    source_deposit_id,
                    destination_deposit_id,
                    amount,
                    fee,
                    completion_script,
                    timeout_height,
                });
            }
            _ => {}
        }
    }
    found
}

/// Whether `u` is the `LedgerOpen` that derives `ledger_id`.
pub fn opens(u: &SignedLedgerUpdate, ledger_id: &str) -> bool {
    u.sequence_number == 0
        && crate::chain::ledger_open_of(std::slice::from_ref(u), ledger_id).is_some()
}

/// `key` as [`seated_by`] names it: a party is its x (DEP-02 "Keys are compared by x").
pub fn party(key: &PublicKey) -> PublicKey {
    key.x_only_public_key().0.public_key(bitcoin::secp256k1::Parity::Even)
}

/// The keys that may have written custody updates of the ledger, each as [`party`] gives it, as
/// `read` (authentic updates) names them: its opener and everyone any of them seated.
pub fn seated_by<'a>(
    read: impl Iterator<Item = &'a SignedLedgerUpdate>,
    ledger_id: &str,
) -> std::collections::HashSet<PublicKey> {
    let mut keys = std::collections::HashSet::new();
    for u in read {
        if opens(u, ledger_id) {
            keys.insert(party(&u.operator_id));
        }
        match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::QuorumAddMember { quorum_member, .. }) => {
                keys.insert(party(&quorum_member));
            }
            Ok(LedgerOperation::QuorumBegin {
                quorum_members, ..
            }) => {
                keys.extend(quorum_members.iter().map(|m| party(&m.pubkey)));
            }
            _ => {}
        }
    }
    keys
}

/// What a case of `custody_read.json` expects of these functions.
#[doc(hidden)]
pub fn vector_result(case: &serde_json::Value) -> serde_json::Value {
    let list = |k: &str| case[k].as_array().cloned().unwrap_or_default();
    let updates: Vec<SignedLedgerUpdate> = list("updates")
        .iter()
        .map(|h| SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap())
        .filter(|u| u.verify_authentic().is_ok())
        .collect();
    let asked = list("asked").iter().map(|n| n.as_u64().unwrap()).collect();
    match custody_of(&updates, case["ledger_id"].as_str().unwrap(), &asked) {
        Ok(read) => {
            let keys = read.state.quorum_members.iter().map(|m| m.pubkey.to_string());
            let keys: BTreeSet<String> = keys.collect();
            let mut v = serde_json::json!({
                "operator": read.operator().to_string(),
                "members": keys,
                "expiry": read.state.quorum_expiry,
                "sequence": read.state.sequence,
            });
            let locks = list("locks");
            if !locks.is_empty() {
                let is = |h: &serde_json::Value| {
                    let id = hex::decode(h.as_str().unwrap()).unwrap().try_into().unwrap();
                    match lock_of(&read, &updates, &id) {
                        LockRead::Pending(_) => "pending",
                        LockRead::Completed(_) => "completed",
                        LockRead::Failed => "failed",
                        LockRead::NotShown => "not shown",
                    }
                };
                v["locks"] = locks.iter().map(is).collect();
            }
            v
        }
        Err(Unread::Wants(seqs)) => serde_json::json!({ "wants": seqs }),
        Err(Unread::Not(_)) => serde_json::json!({ "unread": true }),
    }
}
