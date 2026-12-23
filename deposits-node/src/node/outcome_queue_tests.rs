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

/// Our own question of a spend of a vault of ledger `n` we are not seated on.
fn stranger(n: u8) -> Place {
    Place {
        ledger: ledger(n),
        own: true,
        seated: false,
    }
}

/// Our own question of a spend of a vault we are seated on.
const OURS: Place = Place {
    ledger: [0xee; 32],
    own: true,
    seated: true,
};

/// A stranger's question (a proof it sent, built on what it chose) of that same spend.
const THEIRS: Place = Place {
    ledger: [0xee; 32],
    own: false,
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
    // the question that gave way once was tried, and nothing after it took its turn
    assert_eq!(q.ask((txid(2), [2; 32]), stranger(2), false, || TRYING), Judged::No);
    assert_eq!(q.ask((txid(2), [40; 32]), stranger(2), false, || TRYING), TRYING);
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

/// The reviewer's attack (cl, `vq-attack.lisp`): a stranger's evidence for the spend of our vault took
/// our question's place where it waited, ran as ours, and ours was never tried. A stranger's question
/// of the spend now waits in a stranger's place, and ours is tried first.
#[test]
fn a_strangers_question_of_our_spend_takes_neither_our_place_nor_our_turn() {
    let (q, gate) = (queue(), Box::leak(Box::new(AtomicBool::new(false))));
    q.ask((txid(1), [0; 32]), stranger(1), true, held(gate, Judged::No));
    taken(q);
    let ours = (txid(7_777), [1; 32]);
    q.ask(ours, OURS, true, || Judged::No);
    for d in 2..=5u8 {
        q.ask((txid(7_777), [d; 32]), THEIRS, true, || Judged::Yes);
    }
    let waiting = q.waiting_questions();
    assert_eq!(waiting.first(), Some(&(ours, OURS)), "{waiting:?}");
    assert_eq!(waiting.len(), 2, "theirs holds one stranger's place: {waiting:?}");
    assert!(!waiting[1].1.own);
    gate.store(true, Ordering::SeqCst);
    wait_idle(q);
    assert_eq!(q.ask(ours, OURS, false, || TRYING), Judged::No, "ours was tried");
}

/// A question that has given way once is tried before it gives way again: whoever can make a new
/// digest every turn (an entry, a block) cannot keep a spend from ever being tried.
#[test]
fn a_question_gives_way_once_before_it_is_tried() {
    let (q, gate) = (queue(), Box::leak(Box::new(AtomicBool::new(false))));
    q.ask((txid(1), [0; 32]), stranger(1), true, held(gate, Judged::No));
    taken(q);
    for d in 1..=3u8 {
        q.ask((txid(2), [d; 32]), OURS, true, || Judged::No);
    }
    let waiting: Vec<_> = q.waiting_questions().into_iter().map(|(e, _)| e).collect();
    assert_eq!(waiting, vec![(txid(2), [2; 32])]);
    gate.store(true, Ordering::SeqCst);
    wait_idle(q);
}

/// Seated is a member of the `QuorumBegin` whose vault the spend takes, not of the latest one: a
/// vault stolen before a rotation confirms is the old quorum's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seated_is_the_quorum_of_the_vault_spent_not_the_latest() {
    use super::acquisition_tests::{begin, with_vault};
    use super::acquisition_rules::VaultSpec;
    use super::test_net::TestNet;
    use deposits_core::messages::QuorumMemberRef;
    let net = TestNet::new(100).await;
    let (a, b, c, d) = (net.node(31).await, net.node(32).await, net.node(33).await, net.node(34).await);
    let lid = |n: &super::test_net::TestNode| hex::encode(super::test_net::Chain::open(&n.kp, "bcrt1qown", 0, 0).id);
    let op = super::acquisition_tests::kp(30);
    let first = [(a.kp, lid(&a)), (b.kp, lid(&b)), (c.kp, lid(&c))];
    let mut chain = with_vault(&net, &op, "bcrt1qrot", &first, 5_000, 10_000_000, 15_000_000);
    let (old, _) = super::vault_watch::current_vault(&chain.updates).unwrap();
    // the rotation: D in, A out
    let second = [(b.kp, lid(&b)), (c.kp, lid(&c)), (d.kp, lid(&d))];
    let spec = VaultSpec {
        members: second.iter().map(|(m, _)| m.public_key().to_string()).collect(),
        quorum_expiry: 6_000,
        ledger_hash: hex::encode(chain.tip()),
        protocol_version: deposits_core::ruleset::CURRENT.into(),
    };
    let out = spec.output(&op.public_key(), bitcoin::Network::Regtest).unwrap();
    let new = net.chain.fund(out.script_pubkey(), 25_000);
    let refs = second.iter().map(|(m, l)| QuorumMemberRef::new(m.public_key(), l.clone())).collect();
    let rotation = begin(out.address.to_string(), new, &spec, refs, 10_000_000, 15_000_000);
    let held = chain.clone();
    chain.push(&op, rotation, 30, &[&b.kp, &c.kp, &d.kp]);
    // the rotation's update as the replica has it (the fixture's vault is no real rotation, so it
    // is put in the history, where `seated_on_spent_vault` reads it, not replayed)
    let id = hex::encode(chain.id);
    for n in [&a, &d] {
        n.hold(&held);
        let l = n.node.handler.ledgers.lock().unwrap()[&id].clone();
        l.write().unwrap().history.push(chain.updates.last().unwrap().clone());
    }
    let spend = |v: bitcoin::OutPoint| bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn { previous_output: v, ..Default::default() }],
        output: vec![],
    };
    assert!(a.node.seated_on_spent_vault(&id, &spend(old)), "A guards the old vault");
    assert!(!d.node.seated_on_spent_vault(&id, &spend(old)), "D does not");
    assert!(d.node.seated_on_spent_vault(&id, &spend(new)), "D guards the new one");
    assert!(!a.node.seated_on_spent_vault(&id, &spend(new)), "A no longer");
}
