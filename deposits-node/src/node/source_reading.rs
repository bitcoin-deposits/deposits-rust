//! Ledgers we hold no replica of, read for whoever asks and kept. To read one on the relays and
//! fold it takes about a second for every thousand updates, and a cosign request gets ten: a member
//! asked to cosign the credit of a migration from a long ledger began to read it, was cut off, and
//! began again at the next request. The receiver never got its credit cosigned, and is convicted of
//! not crediting the migration when its window closes (DEP-20 §8.3). The watches, the residue and
//! an arm ask here too: the answers to spend challenges waited for the first, and an operator about
//! to be disputed picks the ledger its accept names, however long.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use deposits_core::SignedLedgerUpdate;

use super::Node;

/// What whoever asks waits, from when the reading began: however many ask, one after the other, a
/// ledger costs them this once. A reading not done by then goes on, and who asks later has it.
const WAIT: Duration = Duration::from_secs(5);
/// After reading for a time, the answer stands so many times that long. A short ledger is read
/// again at once, and a long one takes a quarter of the time at most.
const REST: u32 = 3;
/// Past that it is read again. One that is not done in [`WAIT`] leaves what was read before, if
/// that is no older than this: longer than from one block to the next, when a receiver asks again.
const STANDS: Duration = Duration::from_secs(7200);
const AT_ONCE: usize = 4;
const KEPT: usize = 16;

type Chains = Vec<Vec<SignedLedgerUpdate>>;

#[derive(Default)]
struct Reading {
    under_way: Option<Instant>,
    done: Option<(Instant, Duration, Chains)>,
}

#[derive(Default)]
pub(crate) struct Readings(HashMap<String, Reading>);

impl Readings {
    fn read(&self, source: &str, stands: impl Fn(Duration) -> Duration) -> Option<Chains> {
        let (at, took, chains) = self.0.get(source)?.done.as_ref()?;
        (at.elapsed() < stands(*took)).then(|| chains.clone())
    }

    /// Whether `source` is to be read now.
    fn begin(&mut self, source: &str) -> bool {
        let under_way = self.0.values().filter(|r| r.under_way.is_some()).count();
        if under_way >= AT_ONCE || self.0.get(source).is_some_and(|r| r.under_way.is_some()) {
            return false;
        }
        if self.0.len() >= KEPT && !self.0.contains_key(source) {
            let done = self.0.iter().filter(|(_, r)| r.under_way.is_none());
            let oldest = done.min_by_key(|(_, r)| r.done.as_ref().map(|d| d.0));
            if let Some(id) = oldest.map(|(id, _)| id.clone()) {
                self.0.remove(&id);
            }
        }
        self.0.entry(source.to_string()).or_default().under_way = Some(Instant::now());
        true
    }
}

/// Ends a reading, also one that panicked.
struct UnderWay(std::sync::Weak<Node>, String);

impl Drop for UnderWay {
    fn drop(&mut self) {
        if let Some(node) = self.0.upgrade() {
            if let Some(r) = node.readings.lock().unwrap().0.get_mut(&self.1) {
                r.under_way = None;
            }
        }
    }
}

impl Node {
    /// [`Node::source_chains`] of `source`, or why they are not read yet.
    pub(crate) async fn source_chains_soon(&self, source: &str) -> Result<Chains, String> {
        let Some(me) = self.me.get().cloned() else {
            return Ok(self.source_chains(source, Vec::new()).await);
        };
        let asked = Instant::now();
        loop {
            {
                let mut readings = self.readings.lock().unwrap();
                if let Some(chains) = readings.read(source, |took| took * REST) {
                    return Ok(chains);
                }
                if readings.begin(source) {
                    tokio::spawn(read(me.clone(), source.to_string()));
                }
                // none under way: all that may be are
                let since = readings.0.get(source).and_then(|r| r.under_way);
                if since.unwrap_or(asked).elapsed() >= WAIT {
                    return readings.read(source, |_| STANDS).ok_or_else(|| {
                        format!("not yet: the ledger {source} is being read; ask again")
                    });
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[cfg(test)]
    pub(crate) fn is_reading(&self, source: &str) -> bool {
        let readings = self.readings.lock().unwrap();
        readings.0.get(source).is_some_and(|r| r.under_way.is_some())
    }

    /// The history of `ledger_id`, ascending: our replica's if we hold one, else what the relays
    /// prove of it; or why it is not read yet.
    pub(crate) async fn history_soon(
        &self,
        ledger_id: &str,
    ) -> Result<Vec<SignedLedgerUpdate>, String> {
        if self.handler.ledgers.lock().unwrap().contains_key(ledger_id) {
            return Ok(self.receiver_history(ledger_id).await);
        }
        let chains = self.source_chains_soon(ledger_id).await?;
        Ok(chains.into_iter().next().unwrap_or_default())
    }
}

async fn read(me: std::sync::Weak<Node>, source: String) {
    let _under_way = UnderWay(me.clone(), source.clone());
    let Some(node) = me.upgrade() else { return };
    let began = Instant::now();
    let chains = node.source_chains(&source, Vec::new()).await;
    let mut readings = node.readings.lock().unwrap();
    if let Some(r) = readings.0.get_mut(&source) {
        r.done = Some((Instant::now(), began.elapsed(), chains));
    }
}
