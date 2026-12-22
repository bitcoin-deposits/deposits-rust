//! Our own arm manifests, kept as long as the spends they explain (DEP-03 §Arm manifests).
//!
//! Where a later arm hides which arms a confiscation was built from, only its manifest shows that
//! it was honest, and its signers stand accused without it (regtest c57e78a0). A relay may drop it,
//! or never have had it. So whoever signed keeps the very event on disk, sends it again when a relay
//! no longer has it, and with the answer to a challenge of the spend. The same event each time: a
//! relay that still holds it stores nothing new.

use super::missed::{walk_relay, Walk};
use super::Node;
use nostr_sdk::{Event, EventId, Filter, JsonUtil, Kind};
use std::collections::{HashMap, HashSet};

/// How long between reads of what the relays still hold of them.
const MEND_EVERY: std::time::Duration = std::time::Duration::from_secs(3600);

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct KeptManifest {
    pub ledger_id: String,
    /// In internal byte order, as challenges name it.
    pub txid: String,
    pub event: String,
}

fn file(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join("arm_manifests.jsonl")
}

/// What an earlier run kept. A line a crash cut short costs only itself.
pub(crate) fn load(dir: &std::path::Path) -> Vec<KeptManifest> {
    std::fs::read_to_string(file(dir))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

impl Node {
    pub(crate) fn kept_manifest(&self, ledger_id: &str, txid: &str) -> Option<Event> {
        self.kept_manifests
            .lock()
            .unwrap()
            .iter()
            .find(|k| k.ledger_id == ledger_id && k.txid == txid)
            .and_then(|k| Event::from_json(&k.event).ok())
    }

    /// Keep `event`, and write it down before anyone can hold the spend it explains.
    pub(crate) fn keep_manifest(&self, ledger_id: &str, txid: &str, event: &Event) {
        use std::io::Write;
        let k = KeptManifest {
            ledger_id: ledger_id.into(),
            txid: txid.into(),
            event: event.as_json(),
        };
        let mut kept = self.kept_manifests.lock().unwrap();
        let written = serde_json::to_string(&k)
            .map_err(std::io::Error::other)
            .and_then(|line| {
                std::fs::create_dir_all(&self.data_dir)?;
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(file(&self.data_dir))?;
                // on a line of its own, whatever a crash left before it
                writeln!(f, "\n{line}")?;
                f.sync_data()
            });
        if let Err(e) = written {
            tracing::error!("arm manifest of {}: not on disk: {}", ledger_id, e);
        }
        kept.push(k);
    }

    /// Once an hour: what each relay holds of our own manifests, and again what it has
    /// not. A read a relay did not finish says nothing about what it lacks. Returns how many
    /// were sent.
    pub(crate) async fn mend_manifests(&self, force: bool) -> usize {
        {
            let mut last = self.manifests_mended.lock().unwrap();
            if !force && last.is_some_and(|t| t.elapsed() < MEND_EVERY) {
                return 0;
            }
            *last = Some(std::time::Instant::now());
        }
        let kept: Vec<(String, Event)> = self
            .kept_manifests
            .lock()
            .unwrap()
            .iter()
            .filter_map(|k| Some((k.ledger_id.clone(), Event::from_json(&k.event).ok()?)))
            .collect();
        let Some(author) = kept.first().map(|(_, e)| e.pubkey) else {
            return 0;
        };
        let base = Filter::new()
            .kind(Kind::Custom(deposits_nostr::KIND_CHALLENGE_ANSWER))
            .author(author);
        let mut lacking: HashMap<EventId, HashSet<String>> = HashMap::new();
        for (url, relay) in self.nostr.fetch_client().relays().await {
            if !relay.is_connected() {
                continue;
            }
            let mut has: HashSet<EventId> = HashSet::new();
            let end = walk_relay(
                &relay,
                &base,
                Self::RELAY_FETCH_MAX_PAGES,
                Self::WHOLE_PAGE_TIMEOUT,
                |e| {
                    has.insert(e.id);
                },
            )
            .await;
            if end == Walk::Done {
                for id in kept.iter().map(|(_, e)| e.id).filter(|id| !has.contains(id)) {
                    lacking.entry(id).or_default().insert(url.to_string());
                }
            }
        }
        let mut sent = 0;
        for (ledger_id, e) in kept {
            let Some(to) = lacking.get(&e.id) else { continue };
            // (one still on its way there is not sent twice)
            if self.nostr.send_kept_event(&ledger_id, e, Some(to)).await.is_ok_and(|n| n > 0) {
                sent += 1;
            }
        }
        if sent > 0 {
            tracing::info!("{sent} of our arm manifests were missing from a relay: sent again");
        }
        sent
    }
}
