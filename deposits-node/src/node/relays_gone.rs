//! Nobody is convicted of silence while a relay that may hold its answer is gone (DEP-06 §Spend
//! challenge, "A relay that is gone").
//!
//! What the other relays give is read and acted on as always. But that nobody answered, or that a
//! member did not enter, is known only where every relay has been asked. Such a verdict waits for a
//! relay that has been gone for a short time, and not for good, or one dead relay would protect every
//! thief: for half the blocks we have to enter a dispute ourselves, so that the other half is left.
//! Mirrors cl-deposits' `relays-gone.lisp`.

use std::collections::{BTreeMap, BTreeSet};

/// DEP-11's `dispute_response_blocks` of a member that declared none.
const DISPUTE_RESPONSE_BLOCKS: u32 = 144;
/// For how many blocks it is remembered since when a verdict waited.
const REMEMBERED: u32 = 2016;

#[derive(Default, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct RelaysGone {
    /// Since which height of ours each relay that is not there has been gone.
    gone: BTreeMap<String, u32>,
    /// Since when a verdict has waited for one: it waits once, whatever relays come and go.
    waiting: BTreeMap<String, u32>,
    /// When it was last said that one is gone for longer than anybody waits.
    #[serde(skip)]
    said: BTreeMap<String, u32>,
}

/// Half of the fewest blocks we have said we enter a dispute within, the other half being left to do
/// it: whatever we declared, a wait is over before our own time is.
pub(crate) fn patience(declared: impl Iterator<Item = Option<u32>>) -> u32 {
    declared.flatten().fold(DISPUTE_RESPONSE_BLOCKS, u32::min) / 2
}

impl RelaysGone {
    /// The relays not there at `tip`.
    pub(crate) fn note(&mut self, gone: &BTreeSet<String>, tip: u32) {
        self.gone.retain(|r, _| gone.contains(r));
        for r in gone {
            self.gone.entry(r.clone()).or_insert(tip);
        }
        self.waiting.retain(|_, since| tip < since.saturating_add(REMEMBERED));
    }

    /// Whether the verdict on `what` waits at `tip`: for which relay, gone for how many blocks, and
    /// how many more at most.
    pub(crate) fn waits(&mut self, what: &str, tip: u32, limit: u32) -> Option<(String, u32, u32)> {
        let (relay, since) = self.gone.iter().max_by_key(|(_, since)| **since)?;
        let gone = tip.saturating_sub(*since);
        if gone >= limit {
            return None;
        }
        let first = *self.waiting.entry(what.into()).or_insert(tip);
        let left = (limit - gone).min(limit.saturating_sub(tip.saturating_sub(first)));
        (left > 0).then(|| (relay.clone(), gone, left))
    }

    /// Those gone for longer than anybody waits, and since when: each once a day.
    fn overdue(&mut self, tip: u32, limit: u32) -> Vec<(String, u32)> {
        let late = self.gone.iter().filter(|(_, since)| tip.saturating_sub(**since) >= limit.max(1));
        let late: BTreeMap<String, u32> = late.map(|(r, s)| (r.clone(), *s)).collect();
        self.said.retain(|r, _| late.contains_key(r));
        let news = |r: &String| self.said.get(r).is_none_or(|at| tip >= at + DISPUTE_RESPONSE_BLOCKS);
        let news: Vec<_> = late.into_iter().filter(|(r, _)| news(r)).collect();
        self.said.extend(news.iter().map(|(r, _)| (r.clone(), tip)));
        news
    }

    /// Whether any verdict may still be waiting.
    fn any_waits(&self, tip: u32, limit: u32) -> bool {
        let young = |since: &u32| tip.saturating_sub(*since) < limit;
        self.gone.values().any(young) && self.waiting.values().any(young)
    }
}

fn file(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join("relays_gone.json")
}

pub(crate) fn load(dir: &std::path::Path) -> RelaysGone {
    let held = std::fs::read(file(dir)).ok();
    held.and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

impl super::Node {
    fn relay_patience(&self) -> u32 {
        let ledgers = self.handler.ledgers.lock().unwrap();
        patience(ledgers.values().filter_map(|l| {
            let l = l.read().unwrap();
            let m = l.state.quorum_members.iter().find(|m| m.pubkey == self.node_id)?;
            Some(m.dispute_response_blocks)
        }))
    }

    fn with_relays_gone<T>(&self, f: impl FnOnce(&mut RelaysGone) -> T) -> T {
        let mut held = self.relays_gone.lock().unwrap();
        let before = held.clone();
        let out = f(&mut held);
        if *held != before {
            let tmp = file(&self.data_dir).with_extension("tmp");
            let written = serde_json::to_vec(&*held)
                .map_err(std::io::Error::other)
                .and_then(|b| std::fs::write(&tmp, b))
                .and_then(|()| std::fs::rename(&tmp, file(&self.data_dir)));
            if let Err(e) = written {
                tracing::error!("since when relays are gone is not on disk: {e}");
            }
        }
        out
    }

    /// Which relays are gone, each pass: one that is asked about only when somebody is judged would
    /// count as gone since then.
    pub(crate) async fn note_relays_gone(&self) {
        let gone = self.nostr.relays_gone().await;
        if let Ok(tip) = self.wallet.get_block_height() {
            let limit = self.relay_patience();
            let overdue = self.with_relays_gone(|g| {
                g.note(&gone, tip);
                g.overdue(tip, limit)
            });
            for (relay, since) in overdue {
                tracing::warn!(
                    "{relay} has been gone since block {since}: no verdict waits for it any more. If it \
                     does not come back, take it out of our relays"
                );
            }
        }
    }

    /// Why nobody is convicted in `what` yet of having said nothing, if a relay is gone.
    pub(crate) async fn unheard(&self, what: &str) -> Option<String> {
        let gone = self.nostr.relays_gone().await;
        if gone.is_empty() && self.relays_gone.lock().unwrap().gone.is_empty() {
            return None;
        }
        let tip = match self.wallet.get_block_height() {
            Ok(tip) => tip,
            Err(e) => return Some(format!("a relay is gone, and no height was read ({e})")),
        };
        let limit = self.relay_patience();
        let waits = self.with_relays_gone(|g| {
            g.note(&gone, tip);
            g.waits(what, tip, limit)
        });
        waits.map(|(relay, gone, left)| {
            format!(
                "{relay} has been gone for {gone} blocks, and may hold what nobody else does; \
                 judged without it in {left} blocks at most"
            )
        })
    }

    /// Whether something parked may be waiting for a relay.
    pub(crate) fn awaits_a_relay(&self) -> bool {
        let Ok(tip) = self.wallet.get_block_height() else { return false };
        let limit = self.relay_patience();
        self.relays_gone.lock().unwrap().any_waits(tip, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vector `relays_gone.json`, shared with cl-deposits.
    #[test]
    fn a_verdict_waits_for_a_relay_and_not_for_good() {
        let text = include_str!("../../../deposits-core/tests/vectors/relays_gone.json");
        let v: serde_json::Value = serde_json::from_str(text).unwrap();
        for p in v["patience"].as_array().unwrap() {
            let declared: Vec<Option<u32>> = serde_json::from_value(p["declared"].clone()).unwrap();
            assert_eq!(patience(declared.into_iter()), p["limit"], "{p}");
        }
        for case in v["cases"].as_array().unwrap() {
            let limit = case["limit"].as_u64().unwrap() as u32;
            let mut g = RelaysGone::default();
            for step in case["steps"].as_array().unwrap() {
                let tip = step["tip"].as_u64().unwrap() as u32;
                if let Some(what) = step["ask"].as_str() {
                    let waits = serde_json::to_value(g.waits(what, tip, limit)).unwrap();
                    assert_eq!(waits, step["waits"], "{}: {step}", case["name"]);
                } else {
                    g.note(&serde_json::from_value(step["gone"].clone()).unwrap(), tip);
                }
            }
        }
    }

    #[test]
    fn a_relay_gone_for_good_is_named_once_a_day() {
        let mut g = RelaysGone::default();
        let gone = BTreeSet::from(["a".to_string()]);
        g.note(&gone, 100);
        let said: Vec<u32> = (100..500).filter(|t| !g.overdue(*t, 72).is_empty()).collect();
        assert_eq!(said, [172, 316, 460]);
    }
}
