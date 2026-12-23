//! The line of spends whose outcomes are tried (`confiscation_rebuild::OutcomeQueue`): someone running
//! throwaway ledgers of their own cannot keep a theft of a vault we are seated on without a verdict.

use super::confiscation_rebuild::{
    Judged, OutcomeQueue, Place, Waits, ONE_LEDGERS_WAITING, STRANGERS_WAITING,
};
use bitcoin::hashes::Hash;
use std::sync::atomic::{AtomicBool, Ordering};

const TRYING: Judged = Judged::Unknown(Waits::Outcomes);

/// A queue of its own: the node's one is shared by every node in this test binary.
fn queue() -> &'static OutcomeQueue {
    Box::leak(Box::default())
}

fn txid(n: u32) -> bitcoin::Txid {
    let mut b = [0u8; 32];
    b[..4].copy_from_slice(&n.to_be_bytes());
    bitcoin::Txid::from_byte_array(b)
}

fn ledger(n: u8) -> [u8; 32] {
    [n; 32]
}

fn stranger(n: u8) -> Place {
    Place {
        ledger: ledger(n),
        seated: false,
    }
}

const OURS: Place = Place {
    ledger: [0xee; 32],
    seated: true,
};

/// Outcomes that take until `gate` opens, then come to `v`.
fn held(gate: &'static AtomicBool, v: Judged) -> impl FnOnce() -> Judged + Send + 'static {
    move || {
        while !gate.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        v
    }
}

/// Until the worker has taken what waited.
fn taken(q: &OutcomeQueue) {
    for _ in 0..2000 {
        if q.waiting().is_empty() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    panic!("nothing taken");
}

fn wait_idle(q: &OutcomeQueue) {
    for _ in 0..2000 {
        if q.idle() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    panic!("still trying");
}

/// Strangers' spends that fill every place strangers have: as many ledgers as it takes.
fn fill(q: &'static OutcomeQueue, gate: &'static AtomicBool) {
    q.ask((txid(0), [1; 32]), stranger(0), true, held(gate, Judged::No));
    taken(q);
    let mut n = 0u32;
    'full: for l in 1..=u8::MAX {
        for _ in 0..ONE_LEDGERS_WAITING {
            n += 1;
            q.ask((txid(n), [1; 32]), stranger(l), true, held(gate, Judged::No));
            if q.waiting().len() >= STRANGERS_WAITING {
                break 'full;
            }
        }
    }
}

#[test]
fn a_theft_of_our_vault_is_tried_before_strangers_spends_that_fill_the_line() {
    let (q, gate) = (queue(), Box::leak(Box::new(AtomicBool::new(false))));
    fill(q, gate);
    assert_eq!(q.waiting().len(), STRANGERS_WAITING);
    // one more stranger's is refused, however many ledgers it has
    let late = (txid(9_999), [1; 32]);
    assert_eq!(q.ask(late, stranger(200), true, held(gate, Judged::No)), TRYING);
    assert!(!q.waiting().contains(&late.0));

    // the theft of a vault we are seated on: taken, and next in line
    let theft = (txid(7_777), [2; 32]);
    assert_eq!(q.ask(theft, OURS, true, || Judged::No), TRYING);
    assert_eq!(q.waiting().first(), Some(&theft.0));
    // asked again while the strangers' are still held, it is still waiting, not refused
    assert_eq!(q.ask(theft, OURS, true, || Judged::No), TRYING);
    assert_eq!(q.waiting().iter().filter(|t| **t == theft.0).count(), 1);

    gate.store(true, Ordering::SeqCst);
    wait_idle(q);
    assert_eq!(q.ask(theft, OURS, true, || Judged::Yes), Judged::No);
}

#[test]
fn one_spend_holds_one_place_whatever_it_is_judged_by() {
    let (q, gate) = (queue(), Box::leak(Box::new(AtomicBool::new(false))));
    // something running, so what follows waits
    q.ask((txid(1), [0; 32]), stranger(1), true, held(gate, Judged::No));
    taken(q);
    // every entry and every block makes a new digest of the same spend
    for d in 1..=40u8 {
        q.ask((txid(2), [d; 32]), stranger(2), true, held(gate, Judged::No));
    }
    assert_eq!(q.waiting(), vec![txid(2)]);
    gate.store(true, Ordering::SeqCst);
    wait_idle(q);
    // the newest question was the one tried
    assert_eq!(q.ask((txid(2), [40; 32]), stranger(2), false, || TRYING), Judged::No);
    assert_eq!(q.ask((txid(2), [39; 32]), stranger(2), false, || TRYING), TRYING);
}

#[test]
fn one_ledgers_spends_hold_at_most_their_share() {
    let (q, gate) = (queue(), Box::leak(Box::new(AtomicBool::new(false))));
    q.ask((txid(1), [0; 32]), stranger(9), true, held(gate, Judged::No));
    taken(q);
    for n in 2..=(ONE_LEDGERS_WAITING as u32 + 3) {
        q.ask((txid(n), [0; 32]), stranger(1), true, held(gate, Judged::No));
    }
    assert_eq!(q.waiting().len(), ONE_LEDGERS_WAITING);
    // another ledger's still has a place
    q.ask((txid(100), [0; 32]), stranger(2), true, held(gate, Judged::No));
    assert_eq!(q.waiting().len(), ONE_LEDGERS_WAITING + 1);
    gate.store(true, Ordering::SeqCst);
    wait_idle(q);
}
