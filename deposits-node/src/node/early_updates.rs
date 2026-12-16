//! Updates that arrived before the ones they follow, kept until the gap closes.
//!
//! Regtest invalid-branch, 2026-12-16, ref7 on cf8070915574e70a: the committed seq 21 arrived
//! while the replica still wanted 20. 20 landed half a second later, by the cosign path's own
//! relay fetch, but 21 had been let go: a ledger actor takes only the next sequence, and the relay
//! delivers an event once. The replica stayed one update behind for over ten minutes, its repair
//! waiting in a queue of 784 startup refreshes at one fetch a cycle.
//!
//! So an early update is held here, and once its gap has closed, by whatever route, it goes
//! through [`super::Node::handle_ledger_update`] as if it had just arrived. While it waits it is
//! also the evidence that the ledger is really behind ([`super::Node::live_gaps`]), which the
//! background fill puts ahead of routine refreshes.
//!
//! Anyone can publish under a ledger's tag, so only an update the ledger's operator signed is
//! held, with every cosignature in it valid: the operator's signature does not cover a
//! cosignature's `member_ledger_hash`, and copies altered there would otherwise pass for distinct
//! updates. At most [`EARLY_CAP_PER_LEDGER`] a ledger, nearest the tip first.

use super::Node;
use crate::nostr::InboundLedgerUpdate;
use deposits_core::types::DisputeState;
use deposits_core::{IncomingUpdate, SignedLedgerUpdate};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Early updates held per ledger.
pub(crate) const EARLY_CAP_PER_LEDGER: usize = 16;

#[derive(Default)]
pub(crate) struct EarlyUpdates {
    by_ledger: HashMap<String, Vec<InboundLedgerUpdate>>,
}

impl EarlyUpdates {
    /// Hold `update`. A full ledger gives up the one furthest ahead, this one included.
    fn hold(&mut self, update: InboundLedgerUpdate) {
        let held = self.by_ledger.entry(update.ledger_id.clone()).or_default();
        let hash = update.update.content_hash;
        if held.iter().any(|u| u.update.content_hash == hash) {
            return;
        }
        held.push(update);
        held.sort_by_key(|u| u.update.sequence_number);
        held.truncate(EARLY_CAP_PER_LEDGER);
    }

    /// Take out every update that no longer `waits`, lowest sequence first within a ledger.
    fn take_ready(
        &mut self,
        waits: impl Fn(&str, &SignedLedgerUpdate) -> bool,
    ) -> Vec<InboundLedgerUpdate> {
        let mut ready = Vec::new();
        self.by_ledger.retain(|id, held| {
            let (keep, go) = std::mem::take(held)
                .into_iter()
                .partition(|u| waits(id, &u.update));
            *held = keep;
            ready.extend::<Vec<_>>(go);
            !held.is_empty()
        });
        ready
    }
}

/// Signed by its `operator_id`, hashed right, and every cosignature in it valid.
fn well_signed(u: &SignedLedgerUpdate) -> bool {
    let cosigners: Vec<_> = u.cosignatures.iter().map(|c| c.cosigner_pubkey).collect();
    u.verify_operator_signature().is_ok()
        && u.verify_hash()
        && (cosigners.is_empty()
            || u.verify_cosign_signatures(&cosigners, cosigners.len())
                .is_ok())
}

impl Node {
    /// Whether our replica of `ledger_id` lacks updates before `update`, its operator's;
    /// `None` if we hold no replica.
    pub(crate) fn gap_before(&self, ledger_id: &str, update: &SignedLedgerUpdate) -> Option<bool> {
        let ledger = self
            .handler
            .ledgers
            .lock()
            .unwrap()
            .get(ledger_id)
            .cloned()?;
        let l = ledger.read().unwrap();
        Some(
            update.operator_id == l.state.parent_pubkey
                && l.state.dispute_state == DisputeState::Normal
                && l.classify_incoming_update(update) == IncomingUpdate::Gap,
        )
    }

    /// Hold an update its ledger's operator published ahead of our replica. False if it is no
    /// such thing (a stranger's, or a ledger we do not follow), and so no evidence of a gap.
    pub(crate) fn hold_early_update(&self, inbound: &InboundLedgerUpdate) -> bool {
        if !self.is_quorum_member_of_ledger(&inbound.ledger_id) || !well_signed(&inbound.update) {
            return false;
        }
        // A disputed ledger takes nothing more from its operator: there is nothing to wait for.
        let ledger = self
            .handler
            .ledgers
            .lock()
            .unwrap()
            .get(&inbound.ledger_id)
            .cloned();
        let disputed =
            ledger.is_some_and(|l| l.read().unwrap().state.dispute_state != DisputeState::Normal);
        if !disputed {
            self.early_updates.lock().unwrap().hold(inbound.clone());
        }
        true
    }

    /// Ledgers whose operator has published past what our replica can reach.
    pub(crate) fn live_gaps(&self) -> HashSet<String> {
        let early = self.early_updates.lock().unwrap();
        early
            .by_ledger
            .iter()
            .filter(|(id, held)| {
                held.iter()
                    .any(|u| self.gap_before(id, &u.update) == Some(true))
            })
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Handle, as if just arrived, every held update whose gap has closed. Called from the run
    /// loop after each batch of updates, so whatever closed the gap need not know of it.
    pub(crate) async fn replay_early_updates(self: &Arc<Self>) {
        // A replica missing from the map is being rebuilt: wait for it.
        let ready = self
            .early_updates
            .lock()
            .unwrap()
            .take_ready(|id, u| self.gap_before(id, u).unwrap_or(true));
        for u in ready {
            tracing::info!(
                "Ledger {}...: the gap before seq {} has closed; handling the update held for it",
                &u.ledger_id[..16.min(u.ledger_id.len())],
                u.update.sequence_number,
            );
            self.handle_ledger_update(u).await;
        }
    }
}

/// The order the background fill tries ledgers in: those with a live gap (least recently fetched
/// first, so none of them can hold up another), then routine refreshes (fewest failures first).
pub(crate) fn fill_order(
    ids: &mut [String],
    live: &HashSet<String>,
    failures: &HashMap<String, u32>,
    fetched: &HashMap<String, std::time::Instant>,
) {
    ids.sort_by_key(|id| {
        let is_live = live.contains(id);
        let failed = failures.get(id).copied().unwrap_or(0);
        (
            !is_live,
            if is_live { 0 } else { failed },
            fetched.get(id).copied(),
        )
    });
}

#[cfg(test)]
#[path = "early_updates_tests.rs"]
mod tests;
