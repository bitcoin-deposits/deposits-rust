//! What a judge reads of a ledger it may hold no replica of.
//!
//! A confiscation is rebuilt from the dispute's own updates and from every update of the ledger up to
//! the fork point (what it owes its depositors is replayed from them). With one of those missing the
//! rebuild fails, and "no confiscation" then accuses honest signers: on regtest's record, read 500
//! events at a time, six honest confiscations of ten (2026-12-17). So the dispute is read first, each
//! party's by name, then the ledger's chain by sequence, from its start, and what each disputant signed
//! between its entry and its arm; and whatever is not read is said to be missing. A long ledger takes
//! several calls: each goes on from where the last one stopped.

use super::missed::{Read, Walk};
use super::*;
use deposits_core::custody::Custody;
use deposits_core::vault_spend::{op_is, DISPUTE_ENTER};
use deposits_core::SignedLedgerUpdate;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

/// Sequences asked for at once.
pub(super) const WINDOW: usize = 200;
/// A relay whose windows come this fast is asked for whole pages from the start.
const QUICK: Duration = Duration::from_secs(2);
/// How long one call reads. The chain of 32,000 events takes some 160 requests.
const BUDGET: Duration = Duration::from_secs(30);
/// Ledgers whose chain is kept between calls, the last judged, and how many updates of them together.
/// With a chain go its reading's places (a stranger's copies paged once): a judge serving many
/// flooded ledgers in rotation loses neither while it judges no more than this many (a flood adds no
/// updates to a chain, only copies of them). Four were kept, and six flooded ledgers in rotation each
/// began from the newest again on every reading, and none came whole (2026-12-23).
const KEPT: usize = 64;
/// Signet's longest ledger (217f620a) is 794,553 updates: at 400,000 a judge held it only while it
/// judged nothing else, and lost it, and where its reading got to, to the next ledger it judged.
const KEPT_UPDATES: usize = 1_200_000;
/// How long a gap in a fork is not asked for again once the relays have given what they have there.
const GAP_READ: Duration = Duration::from_secs(600);

type Gaps = HashMap<([u8; 32], u64), Instant>;

/// What is read of a ledger so far.
#[derive(Clone)]
pub(crate) struct ChainRead {
    asked: Instant,
    updates: Vec<SignedLedgerUpdate>,
    /// The gaps in forks where the relays gave what they have: the update above, the first lacking.
    gaps: Gaps,
    /// Where this reading's walks got to, relay by relay ([`super::missed::Places`]): kept with what
    /// they read, never without it, so the next reading goes on from there.
    places: HashMap<String, super::missed::Place>,
    /// Whether its reading came whole: one that did not is let go only once no complete one can be.
    whole: bool,
}
#[cfg(test)]
impl ChainRead {
    pub(super) fn read_so_far(&self) -> usize {
        self.updates.len()
    }
}

/// What is read of the ledgers a judge judged, the last ones, and how many updates of them it keeps
/// together (0: [`KEPT_UPDATES`]; a test keeps fewer).
#[derive(Default)]
pub(crate) struct ChainReads {
    chains: Mutex<HashMap<String, ChainRead>>,
    pub(super) most: std::sync::atomic::AtomicUsize,
}

impl ChainReads {
    pub(super) fn lock(
        &self,
    ) -> std::sync::LockResult<std::sync::MutexGuard<'_, HashMap<String, ChainRead>>> {
        self.chains.lock()
    }

    fn most(&self) -> usize {
        match self.most.load(std::sync::atomic::Ordering::Relaxed) {
            0 => KEPT_UPDATES,
            n => n,
        }
    }
}

/// Ledgers whose unfinished reading was let go for room, or kept alone past what is kept: how many
/// updates of it were read. Its next reading starts again, and a judge says so.
pub(crate) fn let_go() -> &'static Mutex<HashMap<String, usize>> {
    static M: std::sync::OnceLock<Mutex<HashMap<String, usize>>> = std::sync::OnceLock::new();
    M.get_or_init(Default::default)
}

/// What `updates` lack of the ledger's chain, from its start up to the fork point of its dispute.
pub(super) struct Lack {
    /// The sequences, lowest first; of what is past the last we have, no more than a part at a time.
    pub(super) seqs: Vec<u64>,
    /// Up to here the chain is there to be had: custody moved at it, or a seated member entered on it.
    pub(super) needed: u64,
    /// The last we have.
    pub(super) last: u64,
    /// The sequences of the updates members entered on that are not here: which chain they are of.
    pub(super) bases: Vec<u64>,
    /// The members that entered: whose forks those may be on.
    entrants: HashSet<bitcoin::secp256k1::PublicKey>,
    custodians: HashSet<bitcoin::secp256k1::PublicKey>,
}

pub(super) fn lacking(updates: &[SignedLedgerUpdate]) -> Lack {
    let Some(custody) = Custody::of(updates) else {
        return Lack {
            seqs: vec![0],
            needed: 0,
            last: 0,
            bases: vec![],
            entrants: HashSet::new(),
            custodians: HashSet::new(),
        };
    };
    let have: HashSet<u64> = (updates.iter())
        .filter(|u| custody.on_chain(u))
        .map(|u| u.sequence_number)
        .collect();
    let last = have.iter().copied().max().unwrap_or(0);
    let on: HashMap<[u8; 32], bool> = (updates.iter())
        .map(|u| (u.chain_hash(), custody.on_chain(u)))
        .collect();
    let (mut needed, mut others, mut bases) = (custody.start(), 0, vec![]);
    let mut entrants = HashSet::new();
    for u in updates {
        if let Some(lvs) = custody.dispute_enter(u) {
            if custody.seated(updates, u, lvs) {
                entrants.insert(u.operator_id);
                match on.get(&u.previous_hash) {
                    // it entered on a fork that the ledger did not follow (regtest 2fea4c6b)
                    Some(false) => continue,
                    Some(true) => {}
                    None => bases.push(lvs),
                }
                needed = needed.max(lvs);
            } else {
                others = others.max(lvs);
            }
        }
    }
    // Anyone may enter and name any number, and nobody is made to wait for one that is not there.
    let end = needed.max(others.min(last + WINDOW as u64));
    // a member may name any number too: the part asked for grows with what there is
    let end = end.min(last + WINDOW as u64 + 4 * have.len() as u64);
    Lack {
        seqs: (0..=end).filter(|s| !have.contains(s)).collect(),
        needed,
        last,
        bases,
        entrants,
        custodians: custody.custodians().collect(),
    }
}

/// Where a read lacks an update its signer made below one we have: the sequences, and
/// the update whose parent is not here. A fork holds whatever its disputant did meanwhile (it seats a
/// quorum of its own before it arms), and an arm chains back through all of it. It is the parent that is
/// lacking, not a number: a disputant that yielded and entered again has two branches, two updates at
/// the same sequences (regtest 023f5078: a DisputeYield and a QuorumAddMember at 23, the arm at 28 on the
/// second), so the sequences asked for start at the highest of its own below that we have, which may hold
/// another update too.
pub(super) fn fork_gaps(updates: &[SignedLedgerUpdate]) -> Vec<(Vec<u64>, &SignedLedgerUpdate)> {
    let Some(custody) = Custody::of(updates) else {
        return vec![];
    };
    let last = (updates.iter().filter(|u| custody.on_chain(u)))
        .map(|u| u.sequence_number)
        .max()
        .unwrap_or(0);
    let held: HashSet<[u8; 32]> = updates.iter().map(|u| u.chain_hash()).collect();
    // The chain's too, where another update stands at the number below: which of a signer's updates are
    // the chain's is told by what is here, and an acquire whose chain back to its entry is broken takes
    // every update of its author's from that entry up (regtest 0f8ead80: the arm at 16 and the yield at 17
    // of the first branch stood for the chain's QuorumAddMembers there, and nobody asked for those). A
    // number the chain has nothing at, `lacking` asks for.
    let numbers: HashSet<u64> = updates.iter().map(|u| u.sequence_number).collect();
    let mut by: HashMap<[u8; 33], Vec<&SignedLedgerUpdate>> = HashMap::new();
    for u in updates {
        if !custody.on_chain(u) || (u.sequence_number > 0 && numbers.contains(&(u.sequence_number - 1))) {
            by.entry(u.operator_id.serialize()).or_default().push(u);
        }
    }
    let mut out = Vec::new();
    for mut us in by.into_values() {
        us.sort_by_key(|u| u.sequence_number);
        for (i, u) in us.iter().enumerate() {
            let s = u.sequence_number;
            // an entry starts a fork; one whose parent we have lacks nothing below
            if s == 0 || op_is(&u.message, DISPUTE_ENTER) || held.contains(&u.previous_hash) {
                continue;
            }
            let below = (us[..i].iter().rev()).map(|x| x.sequence_number).find(|x| *x < s);
            let from = below.unwrap_or(0).max(s.saturating_sub(WINDOW as u64));
            // no fork goes far past the chain
            if from <= last + 1000 {
                out.push(((from..s).collect(), *u));
            }
        }
    }
    out.sort_by_key(|(s, u): &(Vec<u64>, &SignedLedgerUpdate)| (s[0], u.sequence_number));
    out
}

/// The `DisputeArmed` updates, off the chain, of the members that entered (`Lack::entrants`) that do not
/// chain back through `updates` to a `DisputeEnter` of their own author's, lowest first. A read that is
/// whole has none (DEP-06): a branch the relays withheld leaves no verdict, never a rebuild without that arm.
pub(super) fn arms_unreached(updates: &[SignedLedgerUpdate]) -> Vec<&SignedLedgerUpdate> {
    let Some(custody) = Custody::of(updates) else {
        return vec![];
    };
    let entrants = lacking(updates).entrants;
    let by: HashMap<[u8; 32], &SignedLedgerUpdate> = updates.iter().map(|u| (u.chain_hash(), u)).collect();
    let reaches = |u: &SignedLedgerUpdate| {
        let mut at = u;
        for _ in 0..=updates.len() {
            match by.get(&at.previous_hash) {
                Some(p) if p.operator_id == u.operator_id => {
                    // any entry of its author's: an arm of an earlier dispute reaches that one's
                    // (regtest 2fea4c6b: an arm at 217 on an entry at 216, before a later acquire)
                    if op_is(&p.message, DISPUTE_ENTER) {
                        return true;
                    }
                    at = p;
                }
                _ => return false,
            }
        }
        false
    };
    let mut out: Vec<&SignedLedgerUpdate> = (updates.iter())
        .filter(|u| op_is(&u.message, 57) && !custody.on_chain(u))
        .filter(|u| entrants.contains(&u.operator_id) && !reaches(u))
        .collect();
    out.sort_by_key(|u| u.sequence_number);
    out
}

/// One call's reading of a ledger.
struct Reading<'a> {
    node: &'a Node,
    ledger_id: &'a str,
    relay: Vec<SignedLedgerUpdate>,
    gaps: Gaps,
    whole: bool,
}

impl Reading<'_> {
    fn keep(&mut self) -> Vec<SignedLedgerUpdate> {
        let relay = std::mem::take(&mut self.relay);
        let gaps = std::mem::take(&mut self.gaps);
        self.node.keep_judge_chain(self.ledger_id, &relay, gaps, self.whole);
        relay
    }
}

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        if !self.relay.is_empty() {
            self.keep();
        }
    }
}

impl Node {
    /// What the relays have of the dispute on `ledger_id` and of its chain below, and whether that is
    /// all a judge needs: `false` is no verdict (a match still excuses), and the next call reads on.
    pub(crate) async fn relay_for_judge(&self, ledger_id: &str) -> (Vec<SignedLedgerUpdate>, bool) {
        self.relay_for_judge_within(ledger_id, BUDGET).await
    }

    pub(super) async fn relay_for_judge_within(
        &self,
        ledger_id: &str,
        budget: Duration,
    ) -> (Vec<SignedLedgerUpdate>, bool) {
        let at = (self.judge_chains.lock().unwrap().get(ledger_id)).map(|c| c.places.clone()).unwrap_or_default();
        let places = super::missed::Places {
            at,
            until: Some(Instant::now() + budget),
            resumed: HashSet::new(),
        };
        // boxed: the reading's future inside the scope's is deep enough that the node's main loop,
        // holding it, passed the compiler's query depth on a build from nothing
        Box::pin(super::missed::PLACES.scope(
            std::cell::RefCell::new(places),
            self.relay_for_judge_reading(ledger_id, budget),
        ))
        .await
    }

    async fn relay_for_judge_reading(
        &self,
        ledger_id: &str,
        budget: Duration,
    ) -> (Vec<SignedLedgerUpdate>, bool) {
        let first = Instant::now();
        let (relay, dispute) = match self.walk_dispute_ops(ledger_id).await {
            Ok(all) => (all, true),
            Err((part, _)) => (part, false),
        };
        // kept however this ends: whoever waits for it may give up (the main loop gives a proof 5 s)
        let mut so_far = Reading {
            node: self,
            ledger_id,
            relay,
            gaps: HashMap::new(),
            whole: false,
        };
        let mut seen: HashSet<[u8; 32]> = so_far.relay.iter().map(|u| u.chain_hash()).collect();
        let kept = (self.judge_chains.lock().unwrap().get(ledger_id))
            .cloned()
            .unwrap_or(ChainRead {
                asked: Instant::now(),
                updates: vec![],
                gaps: HashMap::new(),
                places: HashMap::new(),
                whole: false,
            });
        so_far.gaps = kept.gaps;
        so_far.gaps.retain(|_, at| at.elapsed() < GAP_READ);
        so_far
            .relay
            .extend((kept.updates.into_iter()).filter(|u| seen.insert(u.chain_hash())));
        let held = {
            let l = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned();
            l.map(|l| l.read().unwrap().history.clone())
        };
        let replica = held.is_some();
        let mut all: Vec<SignedLedgerUpdate> = held.unwrap_or_default();
        if replica
            && !lacking(&[&so_far.relay[..], &all[..]].concat())
                .seqs
                .is_empty()
        {
            all = self.whole_replica(ledger_id).await; // memory keeps the newest only
        }
        all.retain(|u| !seen.contains(&u.chain_hash()));
        all.extend(so_far.relay.iter().cloned());

        let began = Instant::now();
        let late = || began.elapsed() > budget;
        // asked for, and what the relays have of them has come
        let mut read: BTreeSet<u64> = BTreeSet::new();
        let mut based: BTreeSet<u64> = BTreeSet::new();
        // nothing of the chain's signers from here on
        let mut nothing_from = u64::MAX;
        let (ops, mut windows, mut asking) = (first.elapsed(), 0, Duration::ZERO);
        let whole = 'read: loop {
            let lack = lacking(&all);
            let bases: BTreeSet<u64> = (lack.bases.iter().copied())
                .filter(|s| !based.contains(s))
                .collect();
            if !bases.is_empty() {
                let some: Vec<u64> = bases.into_iter().take(WINDOW).collect();
                let who = lack.custodians.union(&lack.entrants).copied().collect();
                let (got, all_read) = self.read_window(ledger_id, &some, &who, false, late).await;
                based.extend(some);
                for u in got {
                    if seen.insert(u.chain_hash()) {
                        all.push(u.clone());
                        so_far.relay.push(u);
                    }
                }
                if !all_read || late() {
                    break false;
                }
                continue;
            }
            let ask: Vec<u64> = (lack.seqs.iter().copied())
                .filter(|s| *s < nothing_from && !read.contains(s))
                .collect();
            for some in ask.chunks(WINDOW) {
                if some[0] >= nothing_from {
                    break;
                }
                let asked = Instant::now();
                let quick = windows > 0 && asking / windows < QUICK;
                let (got, all_read) = self
                    .read_window(ledger_id, some, &lack.custodians, quick, late)
                    .await;
                (windows, asking) = (windows + 1, asking + asked.elapsed());
                if some[0] > lack.last && !got.iter().any(|u| lack.custodians.contains(&u.operator_id)) {
                    nothing_from = some[0];
                }
                read.extend(some);
                for u in got {
                    if seen.insert(u.chain_hash()) {
                        all.push(u.clone());
                        so_far.relay.push(u);
                    }
                }
                // after one window at the least, or a slow relay would have us start over for good; and
                // not on one that found the end: a stranger's entry naming a far number had every reading
                // with no time to spare ask that window again, and none came whole as a fresh one did
                if !all_read || (late() && nothing_from != some[0]) {
                    break 'read false;
                }
            }
            if !ask.is_empty() {
                continue;
            }
            let open: Vec<(Vec<u64>, bitcoin::secp256k1::PublicKey, ([u8; 32], u64))> =
                (fork_gaps(&all).into_iter())
                    .map(|(s, u)| {
                        let k = (u.chain_hash(), s[0]);
                        (s, u.operator_id, k)
                    })
                    .filter(|(_, _, k)| !so_far.gaps.contains_key(k))
                    .collect();
            if open.is_empty() {
                // The relays finished, and do not have these. One below what we have is lost. So is one
                // below what a member entered on: but a judge with a replica takes the chain to end
                // there, or any member could hold its verdict off for good by naming a number.
                let lost = |s: &&u64| **s < lack.last || (!replica && **s <= lack.needed);
                let mut gone = lack.seqs.iter().filter(lost);
                let Some(first) = gone.next() else {
                    // DEP-06: whole means every arm of a member that entered chains back to its entry
                    if let Some(a) = arms_unreached(&all).first() {
                        tracing::warn!(
                            "no verdict on {}: the arm at {} of {} reaches no entry of its author's in what the relays have",
                            &ledger_id[..16.min(ledger_id.len())],
                            a.sequence_number,
                            &hex::encode(a.operator_id.serialize())[..16]
                        );
                        break false;
                    }
                    break true;
                };
                tracing::warn!(
                    "no verdict on {}: no relay has its update {} ({} more missing)",
                    &ledger_id[..16.min(ledger_id.len())],
                    first,
                    gone.count()
                );
                break false;
            }
            let seqs: BTreeSet<u64> = open.iter().flat_map(|(s, ..)| s.clone()).collect();
            let seqs: Vec<u64> = seqs.into_iter().collect();
            for some in seqs.chunks(WINDOW) {
                let (from, to) = (some[0], some[some.len() - 1]);
                let here = |s: &Vec<u64>| s[0] <= to && s[s.len() - 1] >= from;
                let who = (open.iter()).filter(|(s, ..)| here(s)).map(|o| o.1).collect();
                let mut need: HashMap<u64, HashSet<bitcoin::secp256k1::PublicKey>> = HashMap::new();
                for (s, k, _) in open.iter().filter(|(s, ..)| here(s)) {
                    for n in s.iter().filter(|n| **n >= from && **n <= to) {
                        need.entry(*n).or_default().insert(*k);
                    }
                }
                let (got, all_read) =
                    self.read_window_of(ledger_id, some, &who, false, Some(&need), late).await;
                for u in got {
                    if seen.insert(u.chain_hash()) {
                        all.push(u.clone());
                        so_far.relay.push(u);
                    }
                }
                if !all_read {
                    break 'read false;
                }
                // a gap is read when its last sequence is, in order
                for (_, _, k) in open.iter().filter(|(s, ..)| s[s.len() - 1] <= to) {
                    so_far.gaps.insert(*k, Instant::now());
                }
                if late() {
                    break 'read false;
                }
            }
        };
        so_far.whole = dispute && whole;
        let relay = so_far.keep();
        tracing::debug!(
            "read {} for a judge: {} updates, whole {}; its dispute in {:?}, {} windows in {:?}, {:?} in all",
            &ledger_id[..16.min(ledger_id.len())],
            relay.len(),
            dispute && whole,
            ops,
            windows,
            asking,
            first.elapsed()
        );
        if !(dispute && whole) {
            let small = super::missed::small_pages().lock().unwrap().clone();
            for (url, most) in small {
                tracing::warn!(
                    "no verdict on {}: relay {url} gives {most} events a page at most, fewer than any relay is taken to: past a stranger's copies it is not read whole",
                    &ledger_id[..16.min(ledger_id.len())]
                );
            }
        }
        // not all of the dispute, and the rest is read all the same: it can still excuse
        (relay, dispute && whole)
    }

    /// The updates of `ledger_id` at the sequences `some`, and whether that is all the relays have there:
    /// what `who` published, whom no stranger can crowd out, then what anyone did at all of them (a
    /// ledger's operator need not publish under its own key, nor a disputant). Where strangers crowd those, for fewer
    /// sequences at once: they hide only the ones they fill.
    pub(super) async fn read_window(
        &self,
        ledger_id: &str,
        some: &[u64],
        who: &HashSet<bitcoin::secp256k1::PublicKey>,
        quick: bool,
        late: impl Fn() -> bool + Sync,
    ) -> (Vec<SignedLedgerUpdate>, bool) {
        self.read_window_of(ledger_id, some, who, quick, None, late).await
    }

    /// [`Self::read_window`] where `each` names, for a sequence, the signers that each have an update
    /// there (the signers of forks' gaps over it: two disputants' branches stand at the same
    /// sequences): such a sequence is read of anyone until every one of them has one there; any
    /// other, until one of `who` has.
    pub(super) async fn read_window_of(
        &self,
        ledger_id: &str,
        some: &[u64],
        who: &HashSet<bitcoin::secp256k1::PublicKey>,
        quick: bool,
        each: Option<&HashMap<u64, HashSet<bitcoin::secp256k1::PublicKey>>>,
        late: impl Fn() -> bool + Sync,
    ) -> (Vec<SignedLedgerUpdate>, bool) {
        let at = |f: nostr_sdk::Filter, seqs: &[u64]| {
            f.custom_tag(deposits_nostr::TAG_SEQUENCE, seqs.iter().map(|s| s.to_string()))
        };
        let names: Vec<_> = who.iter().filter_map(super::missed::nostr_key).collect();
        let mut read = Read::default();
        if !names.is_empty() {
            let by = |f| at(f, some).authors(names.clone());
            let most = super::missed::MOST_OF_ONE;
            let most = if quick { most.at_once() } else { most };
            if self.walk_updates(ledger_id, by, most, &mut read).await == Walk::Cut {
                return (read.updates, false);
            }
        }
        // Then what anyone did where none of `who` has an update yet, or not every one `each` names: one
        // of them having one at a sequence says nothing of another's there, whoever published either
        // (regtest 1445c7f2: neither disputant publishes under its own key, and the pages of the read by
        // number were all copies of one's; the other's QuorumAddMembers at 14..22 were never asked for,
        // and its arm at 23 reached no entry).
        // by party, whatever the parity a key is written in (regtest 2fea4c6b's opener signs as 03)
        let x = |k: &bitcoin::secp256k1::PublicKey| k.x_only_public_key().0;
        let lacking = |read: &Read, part: Vec<u64>| -> Vec<u64> {
            let mut by: HashMap<u64, HashSet<bitcoin::secp256k1::XOnlyPublicKey>> = HashMap::new();
            for u in read.updates.iter().filter(|u| who.iter().any(|k| x(k) == x(&u.operator_id))) {
                by.entry(u.sequence_number).or_default().insert(x(&u.operator_id));
            }
            (part.into_iter())
                .filter(|s| {
                    let have = by.get(s);
                    match each.and_then(|e| e.get(s)) {
                        Some(need) => !need.iter().all(|k| have.is_some_and(|h| h.contains(&x(k)))),
                        None => have.is_none_or(|h| h.is_empty()),
                    }
                })
                .collect()
        };
        let mut parts = vec![some.to_vec()];
        while let Some(part) = parts.pop() {
            let rest = lacking(&read, part);
            if rest.is_empty() {
                continue;
            }
            let pages = if rest.len() > 1 { 4 } else { Self::RELAY_FETCH_MAX_PAGES };
            let resumed_before = super::missed::PLACES.try_with(|p| p.borrow().resumed.len()).unwrap_or(0);
            let mut walked = self.walk_updates(ledger_id, |f| at(f, &rest), pages, &mut read).await;
            // one sequence, its walk out of pages and the reading not of time: on from where it got to
            while rest.len() == 1 && walked == Walk::More && !late() && !lacking(&read, rest.clone()).is_empty() {
                walked = self.walk_updates(ledger_id, |f| at(f, &rest), pages, &mut read).await;
            }
            let resumed = super::missed::PLACES.try_with(|p| p.borrow().resumed.len()).unwrap_or(0) > resumed_before;
            // One sequence read from a kept place, and what came before it not here (the reading kept
            // only its own): still lacking, it is no read of all the relays have.
            if resumed && rest.len() == 1 && !lacking(&read, rest.clone()).is_empty() {
                return (read.updates, false);
            }
            match walked {
                Walk::Cut => return (read.updates, false),
                Walk::More | Walk::Crowded if rest.len() > 1 => {
                    let (a, b) = rest.split_at(rest.len() / 2);
                    parts.extend([b.to_vec(), a.to_vec()]);
                }
                // One sequence, not read to the end, and still lacking: not all the relays have there.
                // Said so, no gap is marked read and the next question asks again (a stranger's copies
                // there cost each reading its pages, and never stand for what they hide).
                Walk::More | Walk::Crowded if !lacking(&read, rest.clone()).is_empty() => {
                    return (read.updates, false)
                }
                _ => {}
            }
            if late() && !parts.is_empty() {
                return (read.updates, false);
            }
        }
        (read.updates, true)
    }

    pub(super) fn keep_judge_chain(
        &self,
        ledger_id: &str,
        relay: &[SignedLedgerUpdate],
        gaps: Gaps,
        whole: bool,
    ) {
        // All of it: where its walks got to is kept, and never without what they read. Kept only of
        // the chain and of who disputes it, the next reading, going on from the places, never read the
        // rest again, and judged without it (recorded regtest: 111 confiscations no longer excused,
        // the confiscation's key rebuilt from less than the relays have, 2026-12-23).
        let updates = relay.to_vec();
        let places = super::missed::PLACES.try_with(|p| p.borrow().at.clone());
        let mut kept = self.judge_chains.lock().unwrap();
        let places = places.unwrap_or_else(|_| kept.get(ledger_id).map(|c| c.places.clone()).unwrap_or_default());
        let most = self.judge_chains.most();
        let short = |k: &str| k[..16.min(k.len())].to_string();
        if !whole && updates.len() > most {
            tracing::warn!(
                "no verdict on {} yet: {} of its updates read, more than a judge keeps of all ledgers together ({most}): what is read of it is let go once another ledger is judged, and its next reading starts again",
                short(ledger_id),
                updates.len()
            );
            let_go().lock().unwrap().insert(ledger_id.to_string(), updates.len());
        }
        let read = ChainRead {
            asked: Instant::now(),
            updates,
            gaps,
            places,
            whole,
        };
        kept.insert(ledger_id.to_string(), read);
        // Let others go while too many are kept: never this one (the reading that would start again
        // without it), a complete one before an unfinished one, and of those the one asked for longest ago.
        while kept.len() > 1
            && (kept.len() > KEPT || kept.values().map(|c| c.updates.len()).sum::<usize>() > most)
        {
            let go = (kept.iter())
                .filter(|(k, _)| k.as_str() != ledger_id)
                .min_by_key(|(_, c)| (!c.whole, c.asked))
                .map(|(k, c)| (k.clone(), c.whole, c.updates.len()))
                .expect("more than one is kept");
            if !go.1 {
                tracing::warn!(
                    "no verdict on {} yet: its reading, {} updates so far, is let go for room (a judge keeps {most} updates of all ledgers together): the next starts again",
                    short(&go.0),
                    go.2
                );
                let_go().lock().unwrap().insert(go.0.clone(), go.2);
            }
            kept.remove(&go.0);
        }
    }
}
