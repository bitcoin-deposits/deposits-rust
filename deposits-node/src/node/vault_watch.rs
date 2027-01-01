//! DEP-23 §5, §8: when a vault key's duties are due. A removal is a key's to record when it holds
//! grounds and its turn has come; a seat is its to take when the round's deciding block draws it.
//! Both arrive with an event: a proof (grounds), a block (a turn, a deciding block, a window that
//! ends) or a ledger's tip (the update a removal extends, a removal that opens a succession). The
//! periodic pass alone left a key up to a period late, and a key whose turn was first recorded
//! after the key behind it (two blocks later by the chain, sooner by the clock).
//!
//! So a pass is asked for ([`DepositsHandler::want_vault_duties`]) where grounds are noted and
//! where a replica takes a vault's record, and by the watch here, which the main loop runs every
//! [`WATCH_EVERY`]: it compares what the duties rest on (the grounds held, the tips of the
//! ledgers whose vault we hold a key of, the chain's height) with what it last saw. The chain's
//! height is read only while something is pending, off the loop. The periodic pass stays, as
//! the fallback.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::one_vault;

/// How often the main loop looks at what a vault key's duties rest on.
pub(crate) const WATCH_EVERY: std::time::Duration = std::time::Duration::from_secs(2);

/// What a vault key's duties were last seen to rest on.
#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct Watched {
    /// The ledgers we hold grounds on, with how many proofs and which causes.
    grounds: Vec<(String, usize, bool, bool)>,
    /// The one-vault ledgers whose vault we hold a key of and do not operate: sequence, tip,
    /// and whether its seat is vacant or held by a key yet to rotate.
    tips: Vec<(String, u64, [u8; 32], bool)>,
    /// The chain's height, as last read while something was pending.
    height: Option<u32>,
    /// How many times in a row a removal that was ours to record was not recorded, by ledger.
    failed: std::collections::HashMap<String, u32>,
    /// The ledgers whose next try ([`Self::next_try`]) has yet to come.
    retrying: std::collections::HashSet<String>,
}

/// How long after its `n`th failure in a row a removal is tried again: 5 s, doubling, to the
/// periodic pass's minute. What failed may be a key that had yet to hear the proof.
fn retry_after(n: u32) -> std::time::Duration {
    std::time::Duration::from_secs((5u64 << n.saturating_sub(1).min(4)).min(60))
}

impl Watched {
    /// Whether a block can make a duty due: grounds wait for a turn, a succession for a block.
    fn pending(&self) -> bool {
        !self.grounds.is_empty() || self.tips.iter().any(|t| t.3)
    }

    /// The removal on `ledger_id` failed: how long until it is tried again, or `None` when a
    /// try is on its way. Every block brings a pass of its own, and a pass that fails asks
    /// for a try: one each would never end, and their number would grow with the chain.
    fn next_try(&mut self, ledger_id: &str) -> Option<std::time::Duration> {
        if !self.retrying.insert(ledger_id.to_string()) {
            return None;
        }
        let n = self.failed.entry(ledger_id.to_string()).or_insert(0);
        *n += 1;
        Some(retry_after(*n))
    }
}

impl super::Node {
    /// What our duties rest on now, but for the chain's height.
    fn vault_duties_rest_on(&self) -> Watched {
        let mut grounds: Vec<(String, usize, bool, bool)> = one_vault::grounds_held(&self.data_dir)
            .into_iter()
            .filter_map(|id| {
                let g = one_vault::removal_grounds(&self.data_dir, &id)?;
                Some((id, g.proofs.len(), g.expired, g.inactive))
            })
            .collect();
        grounds.sort();
        let mut tips: Vec<(String, u64, [u8; 32], bool)> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter(|(id, _)| id.len() == 64)
                .filter_map(|(id, arc)| {
                    let l = arc.read().unwrap();
                    let s = &l.state;
                    (s.is_one_vault() && self.vault_key_in(s).is_some()).then(|| {
                        (
                            id.clone(),
                            s.sequence,
                            s.chain_tip_hash,
                            s.vacant.is_some() || s.seated.is_some(),
                        )
                    })
                })
                .collect()
        };
        tips.sort();
        Watched {
            grounds,
            tips,
            ..Default::default()
        }
    }

    /// The watch's step: ask for a pass when the grounds we hold or a watched ledger's tip
    /// changed, and, while something is pending, read the chain's height off the loop and ask
    /// for one when it moved.
    pub(crate) fn watch_vault_duties(self: &Arc<Self>) {
        let now = self.vault_duties_rest_on();
        let pending = now.pending();
        {
            let mut seen = self.vault_watch.lock().unwrap();
            if seen.grounds != now.grounds || seen.tips != now.tips {
                seen.grounds = now.grounds;
                seen.tips = now.tips;
                self.handler.want_vault_duties();
            }
            if !pending {
                seen.height = None;
            }
        }
        if pending && !self.tip_watch_running.swap(true, Ordering::AcqRel) {
            let node = Arc::clone(self);
            tokio::task::spawn_blocking(move || {
                if let Ok(height) = node.chain().height() {
                    let mut seen = node.vault_watch.lock().unwrap();
                    if seen.height != Some(height) {
                        seen.height = Some(height);
                        node.handler.want_vault_duties();
                    }
                }
                node.tip_watch_running.store(false, Ordering::Release);
            });
        }
    }

    /// A removal on `ledger_id` that was ours to record now was not recorded: look again soon,
    /// each time later ([`retry_after`]), not at the next periodic turn.
    pub(crate) fn retry_removal_soon(self: &Arc<Self>, ledger_id: &str) {
        let Some(wait) = self.vault_watch.lock().unwrap().next_try(ledger_id) else {
            return;
        };
        let (node, id) = (Arc::clone(self), ledger_id.to_string());
        tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            node.vault_watch.lock().unwrap().retrying.remove(&id);
            node.handler.want_vault_duties();
        });
    }

    /// The removal on `ledger_id` was recorded, or is ours to record no more.
    pub(crate) fn removal_settled(&self, ledger_id: &str) {
        self.vault_watch.lock().unwrap().failed.remove(ledger_id);
    }

    /// Start a pass of what a vault key does on its own, unless one runs: its rounds wait on
    /// other keys' answers, so it runs beside the loop that routes them, one pass at a time. A
    /// pass asked for while one runs follows it.
    pub(crate) fn start_vault_duties(self: &Arc<Self>) {
        if self.vault_duties_running.swap(true, Ordering::AcqRel) {
            return;
        }
        let node = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                node.handler.vault_duties_wanted.store(false, Ordering::Release);
                node.drive_vault_duties().await;
                if !node.handler.vault_duties_wanted.load(Ordering::Acquire) {
                    break;
                }
            }
            // one asked for from here on is seen at the main loop's next turn
            node.vault_duties_running.store(false, Ordering::Release);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::Watched;

    #[test]
    fn a_removal_that_failed_is_tried_again_soon_and_then_later() {
        let secs: Vec<u64> = (1..=7).map(|n| super::retry_after(n).as_secs()).collect();
        assert_eq!(secs, [5, 10, 20, 40, 60, 60, 60]);
    }

    #[test]
    fn one_try_at_a_time_is_on_its_way_for_a_ledger() {
        let mut w = Watched::default();
        assert_eq!(w.next_try("a").map(|d| d.as_secs()), Some(5));
        assert_eq!(w.next_try("a"), None, "a block's pass failed before that try came");
        assert_eq!(w.next_try("b").map(|d| d.as_secs()), Some(5), "another ledger has its own");
        w.retrying.remove("a");
        assert_eq!(w.next_try("a").map(|d| d.as_secs()), Some(10), "and the next comes later");
    }

    #[test]
    fn a_block_matters_only_while_something_waits_for_one() {
        let mut w = Watched::default();
        assert!(!w.pending());
        w.tips.push(("a".into(), 7, [1; 32], false));
        assert!(!w.pending(), "a ledger whose operator sits, and no grounds");
        w.tips.push(("b".into(), 9, [2; 32], true));
        assert!(w.pending(), "a vacant ledger waits for its deciding block");
        w.tips.clear();
        w.grounds.push(("c".into(), 1, false, false));
        assert!(w.pending(), "grounds wait for our turn");
    }
}
