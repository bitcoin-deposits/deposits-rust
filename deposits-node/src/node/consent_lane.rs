//! Consent requests name a ledger, whoever sends them, and it is read to see who holds its custody. On the worker
//! of our own ledger, which does everything else asked of it, each took up to the 30 s a request has, and then
//! what was read was lost. They run beside it, two such readings at once, and a reading ends when it is done.

use super::*;
use std::time::Duration;

/// Requests at once; beyond them they queue at the worker as all others do.
const AT_ONCE: usize = 64;
const READ_AT_ONCE: usize = 2;
const WAITING: usize = 32;
/// Less than the 30 s of a request, so that the asker hears "not yet".
const WAIT: Duration = Duration::from_secs(25);

pub(crate) struct Consents {
    running: Arc<tokio::sync::Semaphore>,
    places: tokio::sync::Semaphore,
    /// Being read, or waiting for it.
    reading: Mutex<std::collections::HashSet<String>>,
    /// One at a time from here to the join on our ledger: what it writes is bounded by what is there.
    pub(crate) one: tokio::sync::Mutex<()>,
}

impl Default for Consents {
    fn default() -> Self {
        Consents {
            running: Arc::new(tokio::sync::Semaphore::new(AT_ONCE)),
            places: tokio::sync::Semaphore::new(READ_AT_ONCE),
            reading: Default::default(),
            one: Default::default(),
        }
    }
}

/// Ends a reading, also one that panicked.
struct Reading(Arc<Node>, String);

impl Drop for Reading {
    fn drop(&mut self) {
        self.0.consents.reading.lock().unwrap().remove(&self.1);
    }
}

impl Node {
    /// Runs a consent request beside the workers; any other request comes back.
    pub(crate) fn consent_beside(
        self: &Arc<Self>,
        request: crate::nostr::LedgerRequest,
    ) -> Option<crate::nostr::LedgerRequest> {
        if request.action != "consent_request" {
            return Some(request);
        }
        let Ok(running) = Arc::clone(&self.consents.running).try_acquire_owned() else {
            return Some(request);
        };
        let node = Arc::clone(self);
        tokio::spawn(async move {
            let _running = running;
            let _ = tokio::time::timeout(Duration::from_secs(30), node.handle_ledger_request(request)).await;
        });
        None
    }

    /// Follows the custody of `ledger_id` on the relays for a consent request, or says why not yet.
    pub(crate) async fn follow_custody(&self, ledger_id: &str) -> Result<(), String> {
        let Some(node) = self.me.get().and_then(|me| me.upgrade()) else {
            return self.reimport_joined_ledger(ledger_id).await.map_err(|e| e.to_string());
        };
        let not_yet = || format!("not yet: the ledger {}... is being read; retry", &ledger_id[..16]);
        {
            let mut reading = self.consents.reading.lock().unwrap();
            if reading.len() >= WAITING || !reading.insert(ledger_id.to_string()) {
                return Err(not_yet());
            }
        }
        let reading = Reading(node, ledger_id.to_string());
        let read = tokio::spawn(async move {
            let Reading(node, id) = &reading;
            let _place = node.consents.places.acquire().await;
            node.reimport_joined_ledger(id).await.map_err(|e| e.to_string())
        });
        match tokio::time::timeout(WAIT, read).await {
            Ok(Ok(done)) => done,
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err(not_yet()),
        }
    }
}
