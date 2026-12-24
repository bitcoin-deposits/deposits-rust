//! What a relay refuses or loses once must convict nobody (DEP-04 §What is sent once).

use super::named_dispute_tests::{convicts, enter_lower_late, resigned, Spread};
use super::test_net::{balk, balked, lose, spawn_relay_ruled, Chain, Rule, TestNet};
use bitcoin::hashes::Hash;
use nostr_sdk::Event;
use deposits_core::messages::LedgerOperation;
use deposits_core::{SignedLedgerUpdate, TlvDecode};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn chain(mut updates: Vec<SignedLedgerUpdate>) -> Chain {
    let opener = updates.iter().find(|u| u.sequence_number == 0).unwrap().operator_id;
    updates.retain(|u| u.operator_id == opener);
    updates.sort_by_key(|u| u.sequence_number);
    updates.dedup_by_key(|u| u.sequence_number);
    Chain { id: updates[0].ledger_id, opener, reserves: String::new(), updates }
}

async fn transport(url: &str, seed: u8) -> crate::nostr::NostrTransport {
    let key = bitcoin::secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap();
    crate::nostr::NostrTransportBuilder::new(key).relay(url).build().await.unwrap()
}

const KINDS: [u16; 6] = [9101, 9103, 9106, 9107, 9111, 9112];
fn counts(stored: &Mutex<Vec<Event>>) -> Vec<usize> {
    let stored = stored.lock().unwrap();
    KINDS.iter().map(|k| stored.iter().filter(|e| e.kind.as_u16() == *k).count()).collect()
}
async fn until(seconds: u64, done: impl Fn() -> bool) -> bool {
    for _ in 0..seconds * 10 {
        if done() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// A port nobody listens on, and nobody else can take while `.0` is held: bound, not listening, so a
/// connection to it is refused. Dropping a listener to free a port let another test's relay take it
/// (a full run, 2026-12-22: the relay "not there at the start" was there).
fn dead_port() -> (tokio::net::TcpSocket, std::net::SocketAddr) {
    let s = tokio::net::TcpSocket::new_v4().unwrap();
    s.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let at = s.local_addr().unwrap();
    (s, at)
}

#[test]
fn a_dead_port_is_refused_and_nobody_else_takes_it() {
    let (_held, at) = dead_port();
    assert!(std::net::TcpStream::connect(at).is_err(), "refused");
    assert!(std::net::TcpListener::bind(at).is_err(), "nobody else can listen on it");
}

