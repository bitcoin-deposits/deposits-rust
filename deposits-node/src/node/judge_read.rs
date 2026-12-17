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
use deposits_core::vault_spend::op_is;
use deposits_core::SignedLedgerUpdate;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

/// Sequences asked for at once.
const WINDOW: usize = 200;
/// How long one call reads. The chain of 32,000 events takes some 160 requests.
const BUDGET: Duration = Duration::from_secs(30);
/// Ledgers whose chain is kept between calls, the last judged, and how many updates of them together.
const KEPT: usize = 4;
const KEPT_UPDATES: usize = 400_000;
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
}
pub(crate) type ChainReads = Mutex<HashMap<String, ChainRead>>;

/// The sequences of the ledger's chain up to the fork point of its dispute that `updates` lack, and
/// the last they have. Only a seated member's entry names a fork point, and only one that is there.
fn lacking(updates: &[SignedLedgerUpdate]) -> (Vec<u64>, u64) {
    let Some(custody) = Custody::of(updates) else {
        return (vec![0], 0);
    };
    let have: HashSet<u64> = (updates.iter())
        .filter(|u| custody.on_chain(u))
        .map(|u| u.sequence_number)
        .collect();
    let last = have.iter().copied().max().unwrap_or(0);
    let named = (updates.iter())
        .filter_map(|u| custody.dispute_enter(u).filter(|l| custody.seated(updates, u, *l)))
        .max()
        .unwrap_or(0);
    // what is past the last we have is asked for a window at a time: a member may name any number
    let end = named.min(last + WINDOW as u64);
    ((0..=end).filter(|s| !have.contains(s)).collect(), last)
}

/// Where a fork read by operation lacks an update its signer made between two we have: the sequences,
/// and the later of the two. A fork holds whatever its disputant did meanwhile (it seats a quorum of
/// its own before it arms), and an arm chains back through all of it.
fn fork_gaps(updates: &[SignedLedgerUpdate]) -> Vec<(Vec<u64>, &SignedLedgerUpdate)> {
    let Some(custody) = Custody::of(updates) else {
        return vec![];
    };
    let last = (updates.iter().filter(|u| custody.on_chain(u)))
        .map(|u| u.sequence_number)
        .max()
        .unwrap_or(0);
    let mut by: HashMap<[u8; 33], Vec<&SignedLedgerUpdate>> = HashMap::new();
    for u in updates.iter().filter(|u| !custody.on_chain(u)) {
        by.entry(u.operator_id.serialize()).or_default().push(u);
    }
    let mut out = Vec::new();
    for mut us in by.into_values() {
        us.sort_by_key(|u| u.sequence_number);
        for w in us.windows(2) {
            let (a, b) = (w[0].sequence_number, w[1].sequence_number);
            // an entry starts a fork; and no fork goes far past the chain
            if b > a + 1 && a <= last + 1000 && custody.dispute_enter(w[1]).is_none() {
                let lack: Vec<u64> = (a + 1..b.min(a + 1 + WINDOW as u64)).collect();
                out.push((lack, w[1]));
            }
        }
    }
    out.sort_by_key(|(s, _)| s[0]);
    out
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
        let (mut relay, whole) = match self.walk_dispute_ops(ledger_id).await {
            Ok(all) => (all, true),
            Err((part, _)) => (part, false),
        };
        let mut seen: HashSet<[u8; 32]> = relay.iter().map(|u| u.chain_hash()).collect();
        let kept = (self.judge_chains.lock().unwrap().get(ledger_id))
            .cloned()
            .unwrap_or(ChainRead {
                asked: Instant::now(),
                updates: vec![],
                gaps: HashMap::new(),
            });
        let mut gaps = kept.gaps;
        gaps.retain(|_, at| at.elapsed() < GAP_READ);
        relay.extend((kept.updates.into_iter()).filter(|u| seen.insert(u.chain_hash())));
        if !whole {
            return (relay, false);
        }
        let held = {
            let l = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned();
            l.map(|l| l.read().unwrap().history.clone())
        };
        let replica = held.is_some();
        let mut all: Vec<SignedLedgerUpdate> = held.unwrap_or_default();
        if replica && !lacking(&[&relay[..], &all[..]].concat()).0.is_empty() {
            all = self.whole_replica(ledger_id).await; // memory keeps the newest only
        }
        all.retain(|u| !seen.contains(&u.chain_hash()));
        all.extend(relay.iter().cloned());

        let began = Instant::now();
        let mut absent: BTreeSet<u64> = BTreeSet::new();
        let mut asked = 0;
        let whole = 'read: loop {
            let (lack, last) = lacking(&all);
            let ask: Vec<u64> = lack.iter().copied().filter(|s| !absent.contains(s)).collect();
            if ask.is_empty() {
                let open: Vec<(Vec<u64>, ([u8; 32], u64))> = (fork_gaps(&all).into_iter())
                    .map(|(s, u)| {
                        let k = (u.chain_hash(), s[0]);
                        (s, k)
                    })
                    .filter(|(_, u)| !gaps.contains_key(u))
                    .collect();
                if !open.is_empty() {
                    let seqs: BTreeSet<u64> = open.iter().flat_map(|(s, _)| s.clone()).collect();
                    let seqs: Vec<u64> = seqs.into_iter().collect();
                    for some in seqs.chunks(WINDOW) {
                        if asked > 0 && began.elapsed() > budget {
                            break 'read false;
                        }
                        asked += 1;
                        let mut read = Read::default();
                        let end = self.read_chain_window(ledger_id, some, &all, &mut read).await;
                        for u in read.updates {
                            if seen.insert(u.chain_hash()) {
                                all.push(u.clone());
                                relay.push(u);
                            }
                        }
                        if end > Walk::Crowded {
                            break 'read false;
                        }
                        // a gap is read when its last sequence is, in order
                        let to = *some.last().expect("a chunk is not empty");
                        for (_, u) in open.iter().filter(|(s, _)| s[s.len() - 1] <= to) {
                            gaps.insert(*u, Instant::now());
                        }
                    }
                    continue;
                }
                // The relays finished and do not have these. Past the last there is, the ledger ends.
                // Below it one is lost: a judge with a replica has what there is, another cannot say.
                break replica || lack.iter().all(|s| *s > last);
            }
            for some in ask.chunks(WINDOW) {
                // at least one a call, or a slow relay would have us start over for good
                if asked > 0 && began.elapsed() > budget {
                    break 'read false;
                }
                asked += 1;
                let mut read = Read::default();
                let end = self.read_chain_window(ledger_id, some, &all, &mut read).await;
                let mut came = false;
                for u in read.updates {
                    if seen.insert(u.chain_hash()) {
                        came = true;
                        all.push(u.clone());
                        relay.push(u);
                    }
                }
                if end > Walk::Crowded {
                    break 'read false;
                }
                let there: HashSet<u64> = all.iter().map(|u| u.sequence_number).collect();
                absent.extend(some.iter().filter(|s| !came || !there.contains(s)));
            }
        };
        self.keep_judge_chain(ledger_id, &relay, gaps);
        (relay, whole)
    }

    /// The updates of `ledger_id` at the sequences `some`: everyone's, or where that is too many those
    /// of its custodians and of who has a fork there, by name, as `known` has them.
    async fn read_chain_window(
        &self,
        ledger_id: &str,
        some: &[u64],
        known: &[SignedLedgerUpdate],
        read: &mut Read,
    ) -> Walk {
        let at = |f: nostr_sdk::Filter| {
            f.custom_tag(deposits_nostr::TAG_SEQUENCE, some.iter().map(|s| s.to_string()))
        };
        let end = self.walk_updates(ledger_id, at, 4, read).await;
        if matches!(end, Walk::Done | Walk::Cut) {
            return end;
        }
        // whoever may have operated it: the signers of its LedgerOpen and of its QuorumBegins
        let custodians = known.iter().filter(|u| {
            u.sequence_number == 0 || op_is(&u.message, deposits_core::vault_spend::QUORUM_BEGIN)
        });
        let forks = (fork_gaps(known).into_iter())
            .filter(|(s, _)| s.iter().any(|s| some.contains(s)))
            .map(|(_, u)| u);
        let mut names: Vec<nostr_sdk::PublicKey> = Vec::new();
        for u in custodians.chain(forks) {
            if let Some(k) = super::missed::nostr_key(&u.operator_id) {
                if !names.contains(&k) && names.len() < super::missed::MOST_LEARNED {
                    names.push(k);
                }
            }
        }
        if names.is_empty() {
            return Walk::Cut; // nobody to ask for: we cannot say
        }
        let mut end = Walk::Done;
        for k in names {
            let one = self
                .walk_updates(ledger_id, |f| at(f).author(k), super::missed::MOST_OF_ONE, read)
                .await;
            end = end.max(one);
        }
        end
    }

    fn keep_judge_chain(
        &self,
        ledger_id: &str,
        relay: &[SignedLedgerUpdate],
        gaps: Gaps,
    ) {
        let Some(custody) = Custody::of(relay) else {
            return;
        };
        // what is off the chain is kept only of who disputes it
        let disputes: HashSet<_> = (relay.iter())
            .filter(|u| custody.dispute_enter(u).is_some())
            .map(|u| u.operator_id)
            .collect();
        let updates = (relay.iter())
            .filter(|u| custody.on_chain(u) || disputes.contains(&u.operator_id))
            .cloned()
            .collect();
        let mut kept = self.judge_chains.lock().unwrap();
        let read = ChainRead {
            asked: Instant::now(),
            updates,
            gaps,
        };
        kept.insert(ledger_id.to_string(), read);
        while kept.len() > 1
            && (kept.len() > KEPT
                || kept.values().map(|c| c.updates.len()).sum::<usize>() > KEPT_UPDATES)
        {
            let oldest = kept.iter().min_by_key(|(_, c)| c.asked).map(|(k, _)| k.clone());
            kept.remove(&oldest.expect("more than one is kept"));
        }
    }
}
