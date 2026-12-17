//! Which of a ledger's disputes a fork of ours, a marker or a cache entry belongs to.
//!
//! A ledger that has changed hands can be disputed again (DEP-06 §Phase 4 "The acquirer's
//! rotation"), and what we hold of the first dispute (an Armed fork not yet yielded, "lottery
//! completed", "we revealed") says nothing of the second. A dispute is named by the sequence of
//! the `DisputeAcquire` its accused holds the ledger by, 0 while custody has never moved: every
//! fork of it opens at or past that sequence, and every fork of an earlier one below it. Names of
//! files and keys are unchanged for 0, so a ledger with no custody change reads as it always did.

use deposits_core::messages::LedgerOperation;
use deposits_core::vault_spend::{op_is, DISPUTE_ACQUIRE};
use deposits_core::{SignedLedgerUpdate, TlvDecode};

/// Whether the fork `key` opens below `custody_start`: its dispute ended with that acquire.
pub(crate) fn left_behind(key: &str, custody_start: u64) -> bool {
    custody_start > 0
        && super::fork_publish::fork_key_last_valid_seq(key).is_some_and(|lvs| lvs < custody_start)
}

/// Whether a later entry of `me`'s stands for the fork `key` of its own: another fork of the same
/// ledger, from a higher sequence, live and entered (DEP-03 §"The dispute": a disputant's latest
/// `DisputeEnter` counts). An expiry dispute never stands for a punitive one.
pub(crate) fn superseded(
    ledgers: &std::collections::HashMap<
        String,
        std::sync::Arc<std::sync::RwLock<deposits_core::ledger::Ledger>>,
    >,
    key: &str,
    me: &bitcoin::secp256k1::PublicKey,
) -> bool {
    use deposits_core::types::DisputeState;
    let pk16 = deposits_core::short(&hex::encode(me.serialize()), 16).to_string();
    let Some(lvs) = super::fork_publish::fork_key_last_valid_seq(key) else {
        return false;
    };
    if !key.ends_with(&pk16) {
        return false;
    }
    let expiry = |k: &str| {
        ledgers
            .get(k)
            .is_some_and(|l| crate::handler::fork_enters_on_expiry(&l.read().unwrap().history))
    };
    ledgers.iter().any(|(k, l)| {
        k.len() > 64
            && deposits_core::short(&k, 64) == deposits_core::short(&key, 64)
            && k.ends_with(&pk16)
            && super::fork_publish::fork_key_last_valid_seq(k).is_some_and(|s| s > lvs)
            && matches!(
                l.read().unwrap().state.dispute_state,
                DisputeState::Disputed | DisputeState::Armed
            )
            && (!expiry(k) || expiry(key))
    })
}

/// The dispute a fork at `lvs` belongs to, `base` being the ledger's own chain, whose latest
/// custodian acquired it at `custody_start`.
pub(crate) fn era_at(base: &[SignedLedgerUpdate], custody_start: u64, lvs: u64) -> u64 {
    if custody_start <= lvs {
        return custody_start;
    }
    base.iter()
        .filter(|u| u.sequence_number <= lvs && op_is(&u.message, DISPUTE_ACQUIRE))
        .map(|u| u.sequence_number)
        .max()
        .unwrap_or(0)
}

/// The prefix of `ledger_id` that names the dispute `era` in logs, files and per-dispute maps.
pub(crate) fn label(ledger_id: &str, era: u64) -> String {
    let prefix = deposits_core::short(&ledger_id, 16);
    match era {
        0 => prefix.to_string(),
        e => format!("{}_{}", prefix, e),
    }
}

/// [`label`] read back: the ledger's prefix and the dispute.
pub(crate) fn parse_label(label: &str) -> (&str, u64) {
    label
        .split_once('_')
        .and_then(|(p, e)| Some((p, e.parse().ok()?)))
        .unwrap_or((label, 0))
}

/// Whether `me` acquired the ledger in the dispute `era`: a `DisputeAcquire` of ours past it.
pub(crate) fn acquired_in(
    updates: &[SignedLedgerUpdate],
    me: &bitcoin::secp256k1::PublicKey,
    era: u64,
) -> bool {
    updates.iter().any(|u| {
        u.operator_id == *me
            && u.sequence_number > era
            && matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::DisputeAcquire { .. })
            )
    })
}

impl super::Node {
    /// The sequence of the latest acquire that moved custody of `ledger_id`, as our replica has
    /// it: the dispute that is, or would be, the current one.
    pub(crate) fn custody_start(&self, ledger_id: &str) -> u64 {
        crate::handler::custody_start(&self.handler.ledgers.lock().unwrap(), ledger_id)
    }

    /// The label of `ledger_id`'s current dispute.
    pub(crate) fn dispute_label(&self, ledger_id: &str) -> String {
        label(ledger_id, self.custody_start(ledger_id))
    }

    /// The label of the dispute our fork `fork_key` is in.
    pub(crate) fn fork_label(&self, fork_key: &str) -> String {
        let ledger_id = deposits_core::short(&fork_key, 64);
        let lvs = super::fork_publish::fork_key_last_valid_seq(fork_key).unwrap_or(u64::MAX);
        let ledgers = self.handler.ledgers.lock().unwrap();
        let era = ledgers.get(ledger_id).map_or(0, |b| {
            let b = b.read().unwrap();
            era_at(&b.history, b.state.custody_start(), lvs)
        });
        label(ledger_id, era)
    }

    /// Our Armed forks, by tracking key; `current` leaves out those of disputes the ledger has
    /// left behind.
    ///
    /// Ownership is `parent_pubkey == us`: a dispute fork inherits its accused's `operator_key`
    /// (never patched), and arming sets `parent_pubkey` to the disputer's key.
    pub(crate) fn our_armed_forks(&self, current: bool) -> Vec<String> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        ledgers
            .iter()
            .filter(|(key, _)| key.len() > 64)
            .filter(|(_, arc)| {
                let l = arc.read().unwrap();
                l.state.parent_pubkey == self.node_id
                    && l.state.dispute_state == deposits_core::types::DisputeState::Armed
            })
            .filter(|(key, _)| {
                !current || !left_behind(key, crate::handler::custody_start(&ledgers, deposits_core::short(&key, 64)))
            })
            .filter(|(key, _)| !superseded(&ledgers, key, &self.node_id))
            .map(|(key, _)| key.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "c8b9b7b179ff1a17f8d5a9262cf16b27924a23e43919218c0df992db92a37564";

    #[test]
    fn a_dispute_is_named_by_the_acquire_before_it() {
        let key = |lvs: u64| format!("{ID}_{lvs:06}_02c1e295f385acd7");
        // no custody change: nothing is left behind, and the names are the ones on disk today
        assert!(!left_behind(&key(0), 0) && !left_behind(&key(8), 0));
        assert_eq!(label(ID, 0), "c8b9b7b179ff1a17");
        assert_eq!(parse_label("c8b9b7b179ff1a17"), ("c8b9b7b179ff1a17", 0));
        // custody moved at 11: forks below it are over, one at or past it is the current dispute
        assert!(left_behind(&key(8), 11) && left_behind(&key(10), 11));
        assert!(!left_behind(&key(11), 11) && !left_behind(&key(14), 11));
        assert_eq!(parse_label(&label(ID, 11)), ("c8b9b7b179ff1a17", 11));
        assert_eq!((era_at(&[], 11, 14), era_at(&[], 11, 8)), (11, 0));
    }
}
