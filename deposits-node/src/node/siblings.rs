//! DEP-03 §"Siblings on a fork" (`confirmed-vault-v10`), the node's part: what it keeps of a member
//! that signed twice on one parent of its fork, what it publishes so that every member comes to hold
//! the same pair, and the `Equivocation` it brings against the ledgers that member operates
//! (DEP-06 §"A fork author's equivocation"). The rule itself is `deposits_core::siblings`. Mirrors cl's
//! `note-siblings`, `relay-siblings`, `relay-arms` and `prove-fork-equivocation`.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use bitcoin::secp256k1::PublicKey;
use deposits_core::siblings::{ledger_siblings, ForkSiblings};
use deposits_core::vault_spend::{op_is, DISPUTE_ENTER};
use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};

const FILE: &str = "siblings.json";

/// An unchanged set of arms is published again ([`crate::node::Node::publish_counted_arms`]) only after
/// this many blocks.
const ARMS_EVERY_BLOCKS: u32 = 6;

/// Updates kept per ledger as they arrived, and the most of one author's: more is a flood, and the
/// relay still has them.
const ARRIVED_MAX: usize = 4096;
const ARRIVED_PER_AUTHOR: usize = 512;

#[derive(Default)]
struct LedgerSiblings {
    /// One a fork (author, `last_valid_sequence`): the first pair found, replaced once by two
    /// conflicting arms.
    found: Vec<ForkSiblings>,
    /// Disputants' updates a subscription delivered: a relay may show an update once and not
    /// serve it again.
    arrived: HashMap<[u8; 32], SignedLedgerUpdate>,
}

/// What this node holds of siblings, by ledger.
#[derive(Default)]
pub struct SiblingStore {
    ledgers: HashMap<String, LedgerSiblings>,
    /// Pairs found and not yet published.
    to_publish: Vec<(String, ForkSiblings)>,
    /// Ledgers of a spend we refused, whose arms we owe the proposer.
    arms_asked: HashSet<String>,
    /// Per ledger, the arms last published and when.
    arms_sent: HashMap<String, (u32, Vec<[u8; 32]>)>,
}

impl SiblingStore {
    pub(crate) fn load(data_dir: &Path) -> Self {
        let mut s = Self::default();
        let kept: HashMap<String, Vec<String>> = std::fs::read(data_dir.join(FILE))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        for (ledger, updates) in kept {
            let updates: Vec<SignedLedgerUpdate> = updates
                .iter()
                .filter_map(|h| SignedLedgerUpdate::tlv_decode(&hex::decode(h).ok()?).ok())
                .collect();
            s.ledgers.entry(ledger).or_default().found = ledger_siblings(&updates, 0);
        }
        s
    }

    fn save(&self, data_dir: &Path) {
        let kept: HashMap<&String, Vec<String>> = self
            .ledgers
            .iter()
            .filter(|(_, l)| !l.found.is_empty())
            .map(|(id, l)| {
                let updates = l.found.iter().flat_map(|f| f.evidence());
                (id, updates.map(|u| hex::encode(u.tlv_encode())).collect())
            })
            .collect();
        let (path, tmp) = (data_dir.join(FILE), data_dir.join(format!("{FILE}.tmp")));
        let written = serde_json::to_vec(&kept)
            .map_err(std::io::Error::from)
            .and_then(|b| std::fs::write(&tmp, b))
            .and_then(|_| std::fs::rename(&tmp, &path));
        if let Err(e) = written {
            tracing::warn!("siblings not saved: {e}");
        }
    }

    /// The members two of whose arms conflict, on a fork of `ledger_id` entered at or above `q`,
    /// counted or superseded.
    pub(crate) fn conflicting(&self, ledger_id: &str, q: u64) -> Vec<PublicKey> {
        let found = self.ledgers.get(ledger_id).map(|l| &l.found[..]);
        found
            .unwrap_or_default()
            .iter()
            .filter(|f| f.excludes() && f.last_valid_sequence >= q)
            .map(|f| f.author)
            .collect()
    }

    fn held(&self, ledger_id: &str) -> Vec<SignedLedgerUpdate> {
        let Some(l) = self.ledgers.get(ledger_id) else {
            return Vec::new();
        };
        let evidence = l.found.iter().flat_map(|f| f.evidence());
        l.arrived.values().cloned().chain(evidence).collect()
    }
}

impl crate::node::Node {
    /// An update as a subscription delivered it, if it is a disputant's of a ledger under the rule.
    pub(crate) fn keep_fork_update(&self, ledger_id: &str, update: &SignedLedgerUpdate) {
        let Some(l) = self.get_ledger(ledger_id) else {
            return;
        };
        if l.state.operator_key == update.operator_id
            || !deposits_core::types::ruleset_canonical_arms(&l.state.active_ruleset_name)
            || update.verify_operator_signature().is_err()
        {
            return;
        }
        let mut store = self.handler.siblings.lock().unwrap();
        let arrived = &mut store
            .ledgers
            .entry(ledger_id.to_string())
            .or_default()
            .arrived;
        let by = arrived
            .values()
            .filter(|u| u.operator_id == update.operator_id)
            .count();
        if arrived.len() < ARRIVED_MAX && by < ARRIVED_PER_AUTHOR {
            arrived.insert(update.chain_hash(), update.clone());
        }
    }

    /// `updates` (a fetch of `ledger_id`) with what we hold and the relay did not return, and the
    /// siblings they prove noted. Every fetch a dispute is judged, built or voted from passes here
    /// ([`Self::settled_updates`]).
    pub(crate) fn with_siblings(
        &self,
        ledger_id: &str,
        mut updates: Vec<SignedLedgerUpdate>,
    ) -> Vec<SignedLedgerUpdate> {
        let held = self.handler.siblings.lock().unwrap().held(ledger_id);
        if !held.is_empty() && !updates.is_empty() {
            let mut seen: HashSet<[u8; 32]> = updates.iter().map(|u| u.chain_hash()).collect();
            updates.extend(held.into_iter().filter(|u| seen.insert(u.chain_hash())));
        }
        if !updates.iter().any(|u| op_is(&u.message, DISPUTE_ENTER)) {
            return updates;
        }
        for found in ledger_siblings(&updates, 0) {
            let ruleset = super::armers::ruleset_at(&updates, found.last_valid_sequence);
            if !deposits_core::types::ruleset_canonical_arms(&ruleset) {
                continue;
            }
            let mut store = self.handler.siblings.lock().unwrap();
            let have = &mut store
                .ledgers
                .entry(ledger_id.to_string())
                .or_default()
                .found;
            let old = have.iter().position(|f| {
                f.author == found.author && f.last_valid_sequence == found.last_valid_sequence
            });
            match old {
                Some(i) if have[i].excludes() || !found.excludes() => continue,
                Some(i) => have[i] = found.clone(),
                None => have.push(found.clone()),
            }
            tracing::warn!(
                "siblings on {}...'s fork of {}...: it signed two updates on one parent{}",
                &found.author.to_string()[..16],
                &ledger_id[..16.min(ledger_id.len())],
                if found.excludes() {
                    "; its arms conflict, so it is out of this dispute's lottery"
                } else {
                    ""
                }
            );
            store.to_publish.push((ledger_id.to_string(), found));
            store.save(&self.handler.data_dir);
        }
        updates
    }

    /// [`SiblingStore::conflicting`] of what we hold.
    pub(crate) fn conflicting_armers(&self, ledger_id: &str, q: u64) -> Vec<PublicKey> {
        let store = self.handler.siblings.lock().unwrap();
        store.conflicting(ledger_id, q)
    }

    /// Whether two of our own arms on a fork of `ledger_id` at `lvs` conflict (a restored backup):
    /// we sign no more of them.
    pub(crate) fn own_arms_conflict(&self, ledger_id: &str, lvs: u64) -> bool {
        self.conflicting_armers(ledger_id, lvs)
            .contains(&self.node_id)
    }

    /// We refused a spend of `ledger_id`: [`Self::publish_counted_arms`] on the next pass.
    pub(crate) fn owe_counted_arms(&self, ledger_id: &str) {
        let mut store = self.handler.siblings.lock().unwrap();
        store.arms_asked.insert(ledger_id.to_string());
    }

    /// Publish each pair found since the last pass (a member that holds one of the two needs the
    /// other) and its author's `Equivocation` against every ledger it operates; then the arms we
    /// owe for spends we refused.
    pub(crate) async fn publish_siblings(&self) {
        let (found, asked) = {
            let mut store = self.handler.siblings.lock().unwrap();
            (
                std::mem::take(&mut store.to_publish),
                std::mem::take(&mut store.arms_asked),
            )
        };
        for (ledger_id, f) in found {
            self.publish_updates(&ledger_id, &f.evidence()).await;
            if f.author != self.node_id {
                self.prove_fork_equivocation(&ledger_id, &f).await;
            }
        }
        for ledger_id in asked {
            self.publish_counted_arms(&ledger_id).await;
        }
    }

    async fn publish_updates(&self, ledger_id: &str, updates: &[SignedLedgerUpdate]) {
        for u in updates {
            if let Err(e) = self.nostr.broadcast_ledger_update(u).await {
                tracing::warn!(
                    "{}...: an update of {}... not relayed: {:?}",
                    &ledger_id[..16.min(ledger_id.len())],
                    &u.operator_id.to_string()[..16],
                    e
                );
            }
        }
    }

    /// DEP-06 §"A fork author's equivocation", against every other ledger the author operates, as
    /// contagion. Nothing to show when its arms part at copies of one statement.
    async fn prove_fork_equivocation(&self, ledger_id: &str, f: &ForkSiblings) {
        let Some((chain, low, high)) = &f.proof else {
            return;
        };
        for target in self.ledgers_operated_by(&f.author).await {
            if target == ledger_id {
                continue;
            }
            tracing::warn!(
                "equivocation: {}... signed twice on its fork of {}...; proof against its ledger {}...",
                &f.author.to_string()[..16],
                &ledger_id[..16.min(ledger_id.len())],
                &target[..16.min(target.len())]
            );
            let broadcast = deposits_core::fraud::FraudBroadcast {
                proof: deposits_core::fraud::FraudProof::fork_equivocation(
                    &f.author, target, chain, low, high,
                ),
                embedding: None,
                causal_chain: Vec::new(),
            };
            if let Err(e) = Box::pin(self.publish_fraud_proof(&broadcast)).await {
                tracing::error!("equivocation: fraud broadcast failed: {}", e);
            }
        }
    }

    /// A spend of `ledger_id` was refused, ours or by us: the other side may have counted another
    /// sibling of an armer's, or lack one of a pair we hold. Publish every armer's updates from its
    /// `DisputeEnter` through the arms we count, and every pair, so that whoever holds the other
    /// half sees both. Under `confirmed-vault-v10`; an unchanged set again only after
    /// [`ARMS_EVERY_BLOCKS`].
    pub(crate) async fn publish_counted_arms(&self, ledger_id: &str) {
        let updates = self.fetch_settled_updates(ledger_id).await;
        let updates = deposits_core::rotation_order::dispute_scope(&updates);
        let grounds = super::armers::GroundsVerdicts::pure(&updates);
        if !deposits_core::types::ruleset_canonical_arms(&grounds.ruleset) {
            return;
        }
        let mut out = super::armers::arms_and_behind(&updates);
        {
            let store = self.handler.siblings.lock().unwrap();
            if let Some(l) = store.ledgers.get(ledger_id) {
                out.extend(l.found.iter().flat_map(|f| f.evidence()));
            }
        }
        let mut seen = HashSet::new();
        out.retain(|u| seen.insert(u.chain_hash()));
        if out.is_empty() {
            return;
        }
        let mut now: Vec<[u8; 32]> = seen.into_iter().collect();
        now.sort();
        let height = self.fresh_height();
        {
            let mut store = self.handler.siblings.lock().unwrap();
            if let Some((at, was)) = store.arms_sent.get(ledger_id) {
                if *was == now && height < at + ARMS_EVERY_BLOCKS {
                    return;
                }
            }
            store.arms_sent.insert(ledger_id.to_string(), (height, now));
        }
        tracing::info!(
            "published the {} updates behind the arms we count on {}...",
            out.len(),
            &ledger_id[..16.min(ledger_id.len())]
        );
        self.publish_updates(ledger_id, &out).await;
    }
}
