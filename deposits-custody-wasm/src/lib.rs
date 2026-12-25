//! Whose a ledger is, for the web wallet: the reading `deposits-wallet` and cl-deposits make
//! (DEP-04 §"Reading a long ledger", PROPOSED), by the same code as the former. The page asks the
//! relays, page by page, and hands what they return to [`Custody::take`]; this says whom to ask for
//! next and what it comes to.

use base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::secp256k1::PublicKey;
use deposits_core::custody_read::{custody_of, opens, party, seated_by, Unread, CUSTODY_OPS, NEWEST};
use deposits_core::tlv::TlvDecode;
use deposits_core::SignedLedgerUpdate;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use wasm_bindgen::prelude::*;

/// How many bytes of updates by people no update read so far seated are kept, in case one does.
const ASIDE: usize = 16 << 20;
/// How many of the keys that send an operator's updates are asked for its newest.
const SENDERS: usize = 5;

/// A Nostr event as a relay returned it.
#[derive(serde::Deserialize)]
struct Event {
    pubkey: String,
    created_at: u64,
    kind: u32,
    tags: Vec<Vec<String>>,
    content: String,
    sig: String,
}

impl Event {
    /// Whether its sender signed it: a relay that names another could crowd out who really sends
    /// the operator's updates.
    fn signed(&self) -> bool {
        use bitcoin::hashes::{sha256, Hash};
        use bitcoin::secp256k1::{schnorr::Signature, Message, Secp256k1, XOnlyPublicKey};
        let text = serde_json::json!([0, self.pubkey, self.created_at, self.kind, self.tags, self.content]);
        let id = sha256::Hash::hash(text.to_string().as_bytes()).to_byte_array();
        match (self.sig.parse::<Signature>(), self.pubkey.parse::<XOnlyPublicKey>()) {
            (Ok(sig), Ok(key)) => Secp256k1::verification_only()
                .verify_schnorr(&sig, &Message::from_digest(id), &key)
                .is_ok(),
            _ => false,
        }
    }
}

struct Sent {
    update: SignedLedgerUpdate,
    event: Event,
}

#[wasm_bindgen]
pub struct Custody {
    ledger_id: String,
    read: Vec<Sent>,
    known: HashSet<(String, String)>,
    aside: Vec<Sent>,
    size: usize,
    spilled: bool,
    asked: BTreeSet<u64>,
}

fn x_only(key: &PublicKey) -> String {
    key.x_only_public_key().0.to_string()
}

#[wasm_bindgen]
impl Custody {
    #[wasm_bindgen(constructor)]
    pub fn new(ledger_id: &str) -> Custody {
        Custody {
            ledger_id: ledger_id.to_string(),
            read: Vec::new(),
            known: HashSet::new(),
            aside: Vec::new(),
            size: 0,
            spilled: false,
            asked: BTreeSet::new(),
        }
    }

    /// Take `events` (a JSON array of Nostr events): the updates of this ledger by its opener,
    /// or by whoever it ever seated, that are authentic. Others are set aside until one seats
    /// their author. How many were new.
    pub fn take(&mut self, events: &str) -> usize {
        let events: Vec<Event> = serde_json::from_str(events).unwrap_or_default();
        let mut kept = Vec::new();
        for e in events {
            let update = (STANDARD.decode(&e.content).ok())
                .and_then(|b| SignedLedgerUpdate::tlv_decode(&b).ok())
                .filter(|u| hex_of(&u.ledger_id) == self.ledger_id);
            let Some(update) = update else { continue };
            kept.push(Sent { update, event: e });
        }
        let before = self.read.len();
        loop {
            let keys = self.seated();
            let mut took = false;
            for s in kept.drain(..) {
                if !keys.contains(&party(&s.update.operator_id)) && !opens(&s.update, &self.ledger_id) {
                    if self.size + s.event.content.len() <= ASIDE {
                        self.size += s.event.content.len();
                        self.aside.push(s);
                    } else {
                        self.spilled = true;
                    }
                } else if self.known.insert((s.event.content.clone(), s.event.pubkey.clone()))
                    && s.event.signed()
                    && s.update.verify_authentic().is_ok()
                {
                    self.read.push(s);
                    took = true;
                }
            }
            if !took {
                return self.read.len() - before;
            }
            let keys = self.seated();
            let of_it = |s: &Sent| keys.contains(&party(&s.update.operator_id));
            (kept, self.aside) = std::mem::take(&mut self.aside).into_iter().partition(of_it);
            self.size = self.aside.iter().map(|s| s.event.content.len()).sum();
        }
    }

    /// Whether more was set aside than is kept since this was last asked: the custody updates are
    /// to be read again, now that more of the seated are known. Forgets what was set aside.
    pub fn spilled(&mut self) -> bool {
        self.aside.clear();
        self.size = 0;
        std::mem::take(&mut self.spilled)
    }

    /// The operations to ask for (tag `t`), as JSON.
    pub fn ops() -> String {
        let ops: Vec<String> = CUSTODY_OPS.iter().map(|o| o.to_string()).collect();
        serde_json::json!(ops).to_string()
    }

    pub fn newest() -> usize {
        NEWEST
    }

    /// The keys known to send this ledger's updates (x-only, hex), as JSON: what to ask for apart
    /// where one second holds more than a relay hands out.
    pub fn senders(&self) -> String {
        let keys: BTreeSet<String> = (self.read.iter().map(|s| s.event.pubkey.clone()))
            .chain(self.seated().iter().map(x_only))
            .collect();
        serde_json::json!(keys).to_string()
    }

    /// The keys to ask for their newest updates, each apart, as JSON: those that send the updates
    /// of its opener and of each author of an `OperatorSeat` (DEP-23 §8.4).
    pub fn custodians(&self) -> String {
        let of = |s: &&Sent| opens(&s.update, &self.ledger_id) || s.update.message.get(2) == Some(&121);
        let authors: BTreeSet<PublicKey> =
            self.read.iter().filter(of).map(|s| party(&s.update.operator_id)).collect();
        let mut keys = BTreeSet::new();
        for author in authors {
            let mut sent: BTreeMap<&str, usize> = BTreeMap::new();
            for s in self.read.iter().filter(|s| party(&s.update.operator_id) == author) {
                *sent.entry(&s.event.pubkey).or_default() += 1;
            }
            let own = x_only(&author);
            sent.remove(own.as_str());
            let mut others: Vec<(&str, usize)> = sent.into_iter().collect();
            others.sort_by_key(|(key, n)| (std::cmp::Reverse(*n), *key));
            keys.extend(others.iter().take(SENDERS - 1).map(|(key, _)| key.to_string()));
            keys.insert(own);
        }
        serde_json::json!(keys).to_string()
    }

    /// What it comes to, as JSON: `{wants: [sequence]}`, to be asked for (tag `n`) and taken before
    /// this is asked again; `{unread: why}`; or `{operator, members, standbys, expiry, sequence, vacant,
    /// seated, height}`, `operator` null while the ledger is vacant.
    pub fn read(&mut self) -> String {
        let updates: Vec<SignedLedgerUpdate> = self.read.iter().map(|s| s.update.clone()).collect();
        let v = match custody_of(&updates, &self.ledger_id, &self.asked) {
            Ok(read) => {
                let keys = |ms: &[deposits_core::types::QuorumMember]| -> BTreeSet<String> {
                    ms.iter().map(|m| m.pubkey.to_string()).collect()
                };
                serde_json::json!({
                    "operator": read.operator().map(|o| o.to_string()),
                    "members": keys(&read.state.quorum_members),
                    "standbys": keys(&read.state.quorum_standbys),
                    "expiry": read.state.quorum_expiry,
                    "sequence": read.state.sequence,
                    "vacant": read.state.vacant.is_some(),
                    "seated": read.state.seated.is_some(),
                    "height": read.newest.last().or(read.rows.last()).map(|u| u.block_height),
                })
            }
            Err(Unread::Wants(seqs)) => {
                self.asked.extend(&seqs);
                serde_json::json!({ "wants": seqs })
            }
            Err(Unread::Not(why)) => serde_json::json!({ "unread": why }),
        };
        v.to_string()
    }

    fn seated(&self) -> HashSet<PublicKey> {
        seated_by(self.read.iter().map(|s| &s.update), &self.ledger_id)
    }
}

/// What a case of `custody_read.json` comes to.
#[wasm_bindgen]
pub fn custody_case(case: &str) -> String {
    let case = serde_json::from_str(case).expect("a case");
    deposits_core::custody_read::vector_result(&case).to_string()
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
