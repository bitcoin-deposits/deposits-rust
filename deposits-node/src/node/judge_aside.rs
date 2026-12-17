//! What judging fraud proofs may take of the main loop. Anyone can send any number of them, under
//! as many keys as it likes, and some take long: one that rests on a ledger we do not hold reads
//! that ledger on the relays and folds it, seconds for every thousand updates.
//!
//! So judging takes a quarter of the loop's time at most ([`Node::rest_from_judging`]), and a proof
//! that is not done in [`IN_LOOP`] is verified beside the loop, one at a time, a seated member's
//! first, and then acted on in the loop. It used to be dropped there, and a true one whose
//! evidence is long with it, each time it came.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::inbound::RecentVerified;
use super::Node;
use crate::nostr::FraudProofEvent;

/// What one proof may hold the loop.
const IN_LOOP: Duration = Duration::from_secs(5);
/// What it may take beside it.
const ASIDE: Duration = Duration::from_secs(600);
/// How many wait to be verified there. What finds no room is read on the relays again.
const ASIDE_WAITING: usize = 32;
/// How long a verdict from there stands.
const ASIDE_STANDS: Duration = Duration::from_secs(60);
/// After judging for a time, so many times that long without.
const REST: u32 = 3;

type Key = [u8; 32];

#[derive(Default)]
pub(crate) struct Aside {
    waiting: VecDeque<(Key, FraudProofEvent)>,
    /// The one being verified.
    now: Option<Key>,
    verdicts: HashMap<Key, (Instant, Result<(), String>)>,
    /// To be judged in the loop, before any other.
    next: VecDeque<FraudProofEvent>,
    rest_until: Option<Instant>,
    /// Instead of [`IN_LOOP`], for tests.
    pub(crate) in_loop: Option<Duration>,
}

impl Aside {
    /// False if there is no room. `first`: before all that are not.
    fn wait(&mut self, key: Key, fp: FraudProofEvent, first: bool) -> bool {
        if self.now == Some(key) || self.waiting.iter().any(|w| w.0 == key) {
            return true;
        }
        if first {
            self.waiting.push_front((key, fp));
            self.waiting.truncate(ASIDE_WAITING);
        } else if self.waiting.len() < ASIDE_WAITING {
            self.waiting.push_back((key, fp));
        } else {
            return false;
        }
        true
    }
}

impl Node {
    /// Judge `fp`, or leave it to [`Self::drive_aside`] if that takes long.
    pub(crate) async fn judge_in_time(&self, fp: FraudProofEvent) {
        let copy = fp.clone();
        if tokio::time::timeout(self.in_loop(), self.handle_fraud_proof(fp)).await.is_err() {
            self.judge_aside(copy);
        }
    }

    pub(crate) fn judge_aside(&self, fp: FraudProofEvent) {
        let Some(key) = RecentVerified::key(&fp.broadcast) else {
            return;
        };
        let ledger = fp.broadcast.proof.ledger_id.clone();
        let of_a_member = {
            let held = self.handler.ledgers.lock().unwrap().get(&ledger).cloned();
            held.is_some_and(|l| {
                let l = l.read().unwrap();
                let mut seats = l.state.quorum_members.iter();
                seats.any(|m| hex::encode(m.pubkey.x_only_public_key().0.serialize()) == fp.sender)
            })
        };
        tracing::warn!(
            "a fraud proof on {}... takes longer than {IN_LOOP:?}: verified beside the main loop",
            &ledger[..16.min(ledger.len())]
        );
        if !self.aside.lock().unwrap().wait(key, fp, of_a_member) {
            let mut parked = self.parked_fraud_proofs.lock().unwrap();
            parked.read_later(ledger, Instant::now());
        }
    }

    /// Verify what waits beside the loop, unless that is being done.
    pub(crate) fn drive_aside(self: &Arc<Self>) {
        {
            let mut aside = self.aside.lock().unwrap();
            if aside.now.is_some() || aside.waiting.is_empty() {
                return;
            }
            aside.now = aside.waiting.front().map(|w| w.0);
        }
        let node = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let (key, fp) = {
                    let mut aside = node.aside.lock().unwrap();
                    let Some(next) = aside.waiting.pop_front() else {
                        aside.now = None;
                        return;
                    };
                    aside.now = Some(next.0);
                    next
                };
                let verify = node.verify_fraud_broadcast_locally(&fp.broadcast);
                let verdict = tokio::time::timeout(ASIDE, verify).await.unwrap_or_else(|_| {
                    let no = deposits_core::fraud::NO_VERDICT;
                    Err(format!("{no}not verified within {ASIDE:?}"))
                });
                let mut aside = node.aside.lock().unwrap();
                let now = Instant::now();
                aside.verdicts.retain(|_, v| now.duration_since(v.0) < ASIDE_STANDS);
                aside.verdicts.insert(key, (now, verdict));
                aside.next.push_back(fp);
            }
        });
    }

    /// What was found of `broadcast` beside the loop, if it was lately.
    pub(crate) fn verdict_from_aside(
        &self,
        broadcast: &deposits_core::fraud::FraudBroadcast,
    ) -> Option<Result<(), String>> {
        let aside = self.aside.lock().unwrap();
        if aside.verdicts.is_empty() {
            return None;
        }
        let (at, verdict) = aside.verdicts.get(&RecentVerified::key(broadcast)?)?;
        (at.elapsed() < ASIDE_STANDS).then(|| verdict.clone())
    }

    /// Whether `broadcast` is being verified beside the loop, or waits for it.
    pub(crate) fn is_aside(&self, broadcast: &deposits_core::fraud::FraudBroadcast) -> bool {
        let Some(key) = RecentVerified::key(broadcast) else {
            return false;
        };
        let aside = self.aside.lock().unwrap();
        let waits = aside.waiting.iter().any(|w| w.0 == key);
        waits || aside.now == Some(key)
    }

    /// Whether `broadcast` was left to be judged beside the loop and the loop has not acted on it yet.
    pub(crate) fn awaits_judgement(
        &self,
        broadcast: &deposits_core::fraud::FraudBroadcast,
    ) -> bool {
        let is = |fp: &FraudProofEvent| {
            RecentVerified::key(&fp.broadcast) == RecentVerified::key(broadcast)
        };
        self.is_aside(broadcast) || self.aside.lock().unwrap().next.iter().any(is)
    }

    /// What one proof may hold the loop.
    pub(crate) fn in_loop(&self) -> Duration {
        self.aside.lock().unwrap().in_loop.unwrap_or(IN_LOOP)
    }

    #[cfg(test)]
    pub(crate) fn beside_the_loop(&self) -> usize {
        let aside = self.aside.lock().unwrap();
        aside.waiting.len() + aside.next.len() + usize::from(aside.now.is_some())
    }

    /// The next proof to judge.
    pub(crate) fn next_fraud_proof(&self) -> Option<FraudProofEvent> {
        let verified = self.aside.lock().unwrap().next.pop_front();
        verified.or_else(|| self.nostr.try_recv_fraud_proof())
    }

    /// Judge `fps` before what came after them.
    pub(crate) fn judge_next(&self, fps: impl IntoIterator<Item = FraudProofEvent>) {
        self.aside.lock().unwrap().next.extend(fps);
    }

    pub(crate) fn rests_from_judging(&self) -> bool {
        let until = self.aside.lock().unwrap().rest_until;
        until.is_some_and(|t| Instant::now() < t)
    }

    /// Proofs were judged for `took`: no more until the loop has had three times that for the rest.
    pub(crate) fn rest_from_judging(&self, took: Duration) {
        self.aside.lock().unwrap().rest_until = Some(Instant::now() + took * REST);
    }
}
