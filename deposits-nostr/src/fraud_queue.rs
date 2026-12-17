//! Fraud proofs that came and wait to be judged: anyone can publish them faster than that. One that
//! finds no room is not kept. The relays keep it, and are read again from the time it bears.

use crate::FraudProofEvent;
use std::collections::VecDeque;
use std::sync::Mutex;

/// How many wait, and how much: the bytes of their content.
pub const QUEUE: usize = 128;
pub const QUEUE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Default)]
pub(crate) struct FraudQueue(Mutex<Waiting>);

#[derive(Default)]
struct Waiting {
    proofs: VecDeque<(usize, FraudProofEvent)>,
    bytes: usize,
    /// The earliest `created_at` of those that found no room since the relays were last asked.
    missed: Option<u64>,
    /// Whether somebody is reading what was missed.
    reading: bool,
}

impl FraudQueue {
    /// Keep `proof`, or note that it was missed: true when somebody has to start reading again.
    pub(crate) fn push(&self, proof: FraudProofEvent, size: usize, created_at: u64) -> bool {
        let mut w = self.0.lock().unwrap();
        if w.proofs.is_empty() || w.proofs.len() < QUEUE && w.bytes + size <= QUEUE_BYTES {
            w.bytes += size;
            w.proofs.push_back((size, proof));
            return false;
        }
        w.missed = Some(w.missed.map_or(created_at, |at| at.min(created_at)));
        !std::mem::replace(&mut w.reading, true)
    }

    pub(crate) fn pop(&self) -> Option<FraudProofEvent> {
        let mut w = self.0.lock().unwrap();
        let (size, proof) = w.proofs.pop_front()?;
        w.bytes -= size;
        Some(proof)
    }

    /// From when on to read; `None` ends the reading.
    pub(crate) fn take_missed(&self) -> Option<u64> {
        let mut w = self.0.lock().unwrap();
        w.reading = w.missed.is_some();
        w.missed.take()
    }

    /// Reading from `since` on did not finish.
    pub(crate) fn still_missed(&self, since: u64) {
        let mut w = self.0.lock().unwrap();
        w.missed = Some(w.missed.map_or(since, |at| at.min(since)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deposits_protocol::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};

    fn proof(n: u64) -> FraudProofEvent {
        let proof = FraudProof {
            proof_type: FraudProofType::Equivocation,
            accused: String::new(),
            ledger_id: String::new(),
            evidence: FraudEvidence::Equivocation {
                sequence: n,
                update_a_hex: String::new(),
                update_b_hex: String::new(),
            },
        };
        let broadcast = FraudBroadcast {
            proof,
            embedding: None,
            causal_chain: vec![],
        };
        FraudProofEvent {
            broadcast,
            event_id: n.to_string(),
            sender: String::new(),
        }
    }

    #[test]
    fn it_has_bounded_room_and_tells_what_it_missed() {
        let q = FraudQueue::default();
        let started = (0..400).filter(|&n| q.push(proof(n), 10, 1000 + n));
        assert_eq!(started.count(), 1, "one reader");
        let kept: Vec<_> = std::iter::from_fn(|| q.pop()).map(|p| p.event_id).collect();
        assert_eq!(kept, (0..QUEUE).map(|n| n.to_string()).collect::<Vec<_>>());
        assert_eq!(q.take_missed(), Some(1000 + QUEUE as u64));
        // missed again while that is read: the same reader goes on, and then ends
        let large = QUEUE_BYTES / 3;
        for n in 0..5 {
            assert!(!q.push(proof(n), large, 2000 - n));
        }
        assert_eq!(q.take_missed(), Some(1996));
        q.still_missed(1990);
        assert_eq!(q.take_missed(), Some(1990));
        assert_eq!(q.take_missed(), None);
        assert_eq!(std::iter::from_fn(|| q.pop()).count(), 3);
        // one larger than the room is judged all the same
        assert!(!q.push(proof(1), 2 * QUEUE_BYTES, 1));
        assert!(q.push(proof(2), 1, 7), "a new reader");
    }
}
