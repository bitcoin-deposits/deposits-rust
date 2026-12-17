//! Whether our chain view may be judged by, and what has no verdict yet.
//!
//! A bitcoind that is syncing, or stuck hours behind, answers every question without an error, from a
//! chain that is not today's; one that is down answers none. Nothing noticed either (found 2026-12-16).
//! Mirrors cl-deposits' `chain-fault` and `await-verdict`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::chain_backend::ChainState;

/// How long the chain may leave every question of its state unanswered.
const SILENT: Duration = Duration::from_secs(120);
/// How old the newest block may be. Blocks come every ten minutes: one in e^18 waits is this long.
const OLD_SECS: u64 = 3 * 3600;
const FUTURE_SECS: u64 = 2 * 3600;

/// Why the chain view is not to be judged by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChainFault {
    pub why: String,
    /// Nor to cosign by.
    pub cosign_too: bool,
}

/// The fault of a chain in `state` at `now` (unix seconds) that last answered `silent` ago. On regtest
/// blocks come when someone mines them, so neither their age nor bitcoind's own idea of syncing says
/// anything.
pub(crate) fn chain_fault_of(
    state: Option<&ChainState>,
    now: u64,
    silent: Duration,
    regtest: bool,
) -> Option<ChainFault> {
    let fault = |why: String, cosign_too| Some(ChainFault { why, cosign_too });
    if silent > SILENT {
        let s = silent.as_secs();
        return fault(format!("the chain has not answered for {s} s"), true);
    }
    let s = state?;
    if s.headers > s.blocks + 1 {
        let (b, h) = (s.blocks, s.headers);
        return fault(format!("bitcoind is syncing: block {b} of {h}"), true);
    }
    if regtest {
        return None;
    }
    if s.first_sync {
        // It says so after a restart too, while its newest block is a day old; and a height far from a
        // draft's refuses the draft by itself (DEP-02). So it does not stop cosigning.
        let b = s.blocks;
        return fault(
            format!("bitcoind says it is in its first sync, at block {b}"),
            false,
        );
    }
    let (b, at) = (s.blocks, s.tip_time?);
    let hours = now.abs_diff(at) as f64 / 3600.0;
    let why = match at > now {
        // bitcoind takes no block more than two hours ahead of its clock
        true if at - now > FUTURE_SECS => format!(
            "bitcoind's newest block, {b}, is {hours:.1} hours in the future by this host's clock, \
             which is wrong: whether the chain is old cannot be told"
        ),
        false if now - at > OLD_SECS => format!(
            "bitcoind's newest block, {b}, is {hours:.1} hours old by this host's clock (no block was \
             found since, bitcoind is stuck, or the clock is wrong)"
        ),
        _ => return None,
    };
    fault(why, false)
}

struct Asked {
    at: Option<Instant>,
    /// The first question left unanswered since the last answer.
    silent_since: Option<Instant>,
    state: Option<ChainState>,
    said: Option<Instant>,
}

struct Awaited {
    since: Instant,
    why: String,
    said: Instant,
}

pub(crate) struct ChainHealth {
    asked: Mutex<Asked>,
    awaited: Mutex<HashMap<String, Awaited>>,
}

impl Default for ChainHealth {
    fn default() -> Self {
        Self {
            asked: Mutex::new(Asked {
                at: None,
                silent_since: None,
                state: None,
                said: None,
            }),
            awaited: Mutex::default(),
        }
    }
}

impl ChainHealth {
    /// `what` has no verdict yet, because of `why`: true when that is to be said, which is when it is
    /// new, when its reason changes, and every hour after.
    fn wait(&self, what: &str, why: &str, now: Instant) -> Option<Duration> {
        let mut awaited = self.awaited.lock().unwrap();
        let since = awaited.get(what).map_or(now, |a| a.since);
        let say = awaited
            .get(what)
            .is_none_or(|a| a.why != why || now - a.said > Duration::from_secs(3600));
        if !say {
            return None;
        }
        let why = why.to_string();
        let entry = Awaited {
            since,
            why,
            said: now,
        };
        awaited.insert(what.to_string(), entry);
        Some(now - since)
    }
}

impl super::Node {
    /// The fault of our chain view, if any, asked of at most every 20 s. Said at once, every ten minutes
    /// while it lasts, and when it is over.
    pub(crate) fn chain_fault(&self) -> Option<ChainFault> {
        self.ask_chain_state();
        self.chain_fault_known()
    }

    fn ask_chain_state(&self) {
        let now = Instant::now();
        let due = {
            let a = self.chain_health.asked.lock().unwrap();
            a.at.is_none_or(|t| now - t >= Duration::from_secs(20))
        };
        if due {
            let state = self.wallet.chain_backend().chain_state();
            let mut a = self.chain_health.asked.lock().unwrap();
            a.at = Some(now);
            match state {
                Ok(state) => (a.silent_since, a.state) = (None, state),
                Err(_) => {
                    a.silent_since.get_or_insert(now);
                }
            }
        }
    }

    /// [`Self::chain_fault`] as it was last asked: for a cosigner, who does not wait for the chain.
    pub(crate) fn chain_fault_known(&self) -> Option<ChainFault> {
        let now = Instant::now();
        let mut a = self.chain_health.asked.lock().unwrap();
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let silent = a.silent_since.map_or(Duration::ZERO, |s| now - s);
        let regtest = self.wallet.network() == bitcoin::Network::Regtest;
        let fault = chain_fault_of(a.state.as_ref(), unix.as_secs(), silent, regtest);
        match &fault {
            Some(f) => {
                if a.said.is_none_or(|t| now - t > Duration::from_secs(600)) {
                    a.said = Some(now);
                    tracing::error!(
                        "OUR CHAIN VIEW IS NOT TO BE TRUSTED: {}. Not judging, entering, arming or \
                         confiscating{} until it is",
                        f.why,
                        if f.cosign_too { ", nor cosigning" } else { "" }
                    );
                }
            }
            None => {
                if a.said.take().is_some() {
                    tracing::warn!("our chain view is in order again");
                }
            }
        }
        fault
    }

    #[cfg(test)]
    pub(crate) fn ask_chain_again(&self) {
        self.chain_health.asked.lock().unwrap().at = None;
    }

    /// Keep `what` among what waits for a verdict, and say so: nothing waits unnoticed.
    pub(crate) fn await_verdict(&self, what: &str, why: &str) {
        if let Some(waited) = self.chain_health.wait(what, why, Instant::now()) {
            let m = waited.as_secs() / 60;
            tracing::warn!("no verdict yet on {what}: {why} (waiting for {m} minutes)");
        }
    }

    pub(crate) fn verdict_reached(&self, what: &str) {
        self.chain_health.awaited.lock().unwrap().remove(what);
    }

    /// What has no verdict yet: what, for how many seconds, and why; the longest waiting first.
    pub(crate) fn awaited(&self) -> Vec<(String, u64, String)> {
        let awaited = self.chain_health.awaited.lock().unwrap();
        let mut all: Vec<_> = (awaited.iter())
            .map(|(k, a)| (k.clone(), a.since.elapsed().as_secs(), a.why.clone()))
            .collect();
        all.sort_by_key(|a| std::cmp::Reverse(a.1));
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cases of cl-deposits' gate `chain-unread`.
    #[test]
    fn an_old_or_syncing_chain_view_is_noticed() {
        let now = 1_800_000_000u64;
        let st = |headers, first_sync, age: i64| ChainState {
            blocks: 900,
            headers,
            first_sync,
            tip_time: Some(now.checked_add_signed(-age).unwrap()),
        };
        for (what, silent, regtest, state, want) in [
            ("at the tip", 0, false, st(900, false, 1200), None),
            ("one header ahead", 0, false, st(901, false, 30), None),
            (
                "two headers ahead",
                0,
                false,
                st(902, false, 30),
                Some(true),
            ),
            (
                "in its first sync",
                0,
                false,
                st(900, true, 30),
                Some(false),
            ),
            ("stuck two hours", 0, false, st(900, false, 7200), None),
            ("stuck four", 0, false, st(900, false, 14400), Some(false)),
            ("one hour ahead", 0, false, st(900, false, -3600), None),
            ("a day ahead", 0, false, st(900, false, -86400), Some(false)),
            ("an idle regtest", 0, true, st(900, true, 999_999), None),
            ("a regtest behind", 0, true, st(1400, false, 0), Some(true)),
            ("silent a minute", 60, false, st(900, false, 0), None),
            ("silent three", 180, false, st(900, false, 0), Some(true)),
        ] {
            let got = chain_fault_of(Some(&state), now, Duration::from_secs(silent), regtest);
            assert_eq!(got.map(|f| f.cosign_too), want, "{what}");
        }
    }

    #[test]
    fn what_waits_is_said_once_for_a_reason_and_again_each_hour() {
        let h = ChainHealth::default();
        let t = Instant::now();
        assert!(h.wait("it", "a", t).is_some());
        assert!(h.wait("it", "a", t).is_none());
        assert!(h.wait("it", "b", t).is_some());
        let later = t + Duration::from_secs(4000);
        assert_eq!(h.wait("it", "b", later), Some(later - t));
    }
}
