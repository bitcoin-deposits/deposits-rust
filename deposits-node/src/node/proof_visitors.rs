//! Ledgers we hold only because a fraud proof named them.
//!
//! A proof about a ledger we cosign may rest on another ledger: the one its accused cosigned a
//! fault on, a member's own, the one a vault was spent from. Judging it takes that ledger's
//! history, so it is fetched and held, in memory and on disk. Anybody can open ledgers and
//! publish proofs that name them, so only the [`MAX`] latest are held, and at most
//! [`MAX_BYTES`] of them; what was dropped is fetched again by the next proof that needs it.

use super::Node;
use deposits_core::TlvEncode;

pub(crate) const MAX: usize = 8;
pub(crate) const MAX_BYTES: usize = 64 * 1024 * 1024;

/// Which of the visitors (`held`: the size of each, oldest first) to drop. The latest stays
/// whatever its size: a proof is being judged by it.
fn excess(held: &[usize]) -> usize {
    let mut bytes: usize = held.iter().sum();
    let mut drop = 0;
    while held.len() - drop > 1 && (held.len() - drop > MAX || bytes > MAX_BYTES) {
        bytes -= held[drop];
        drop += 1;
    }
    drop
}

impl Node {
    fn visitors_path(&self) -> std::path::PathBuf {
        self.data_dir.join("proof_visitors.txt")
    }

    /// The visitors a run before this one left on disk.
    pub(crate) fn load_proof_visitors(&self) {
        if let Ok(s) = std::fs::read_to_string(self.visitors_path()) {
            *self.proof_visitors.lock().unwrap() = s.lines().map(String::from).collect();
        }
    }

    /// Whether we hold `ledger_id`, if at all, for no other reason than a proof.
    fn only_visits(&self, ledger_id: &str) -> bool {
        let ledgers = self.handler.ledgers.lock().unwrap();
        let fork = |k: &String| k.len() > ledger_id.len() && k.starts_with(ledger_id);
        if ledgers.keys().any(fork) {
            return false;
        }
        drop(ledgers);
        !self.is_quorum_member_of_ledger(ledger_id)
    }

    /// `ledger_id` was fetched for a proof, and is held if that went well: make room for it.
    pub(crate) fn note_proof_visitor(&self, ledger_id: &str) {
        let size = |id: &String| {
            let arc = self.handler.ledgers.lock().unwrap().get(id).cloned()?;
            let l = arc.read().unwrap();
            Some(l.history.iter().map(|u| u.tlv_encode().len()).sum::<usize>())
        };
        let gone = {
            let mut visitors = self.proof_visitors.lock().unwrap();
            visitors.retain(|v| v != ledger_id);
            visitors.push(ledger_id.to_string());
            visitors.retain(|v| self.only_visits(v));
            let sizes: Vec<usize> = visitors.iter().map(|v| size(v).unwrap_or(0)).collect();
            let gone: Vec<String> = visitors.drain(..excess(&sizes)).collect();
            if let Err(e) = std::fs::write(self.visitors_path(), visitors.join("\n")) {
                tracing::warn!("proof visitors not written: {e}");
            }
            gone
        };
        for id in gone {
            tracing::info!(
                "Dropping ledger {}..., held only to judge a fraud proof",
                &id[..16.min(id.len())]
            );
            self.dirty_ledgers.lock().unwrap().remove(&id);
            self.ledger_actors.lock().unwrap().remove(&id);
            self.cosign_member_cache.lock().unwrap().remove(&id);
            self.handler.forget_ledger(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_oldest_go_by_number_and_by_size() {
        assert_eq!(excess(&[1; MAX]), 0);
        assert_eq!(excess(&[1; MAX + 2]), 2);
        assert_eq!(excess(&[MAX_BYTES, 1, 1]), 1);
        assert_eq!(excess(&[1, 1, MAX_BYTES + 1]), 2);
        assert_eq!(excess(&[]), 0);
    }
}
