//! An uncredited migration can still be answered (cl-deposits docs/RULINGS.md 16): by a
//! `MigrationCredit` at any time. A member that could judge such a proof waits the accused's own
//! `service_response_blocks` from then before it enters, and looks again. Without it a source that
//! paid a migration and kept its `QuorumBegin` to itself until the deadline had passed convicted a
//! receiver that could not have credited it.

use std::collections::HashMap;

use deposits_core::fraud::{answer_window, is_migration_proof, FraudBroadcast, FraudEvidence};
use deposits_core::{SignedLedgerUpdate, TlvDecode};
use serde::{Deserialize, Serialize};

use super::inbound::Judged;

/// A verified proof whose accused may still answer it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Accusation {
    /// The height from which it is acted on, if it still stands.
    pub until: u32,
    pub broadcast: FraudBroadcast,
    /// It accuses us: answer it.
    pub mine: bool,
    /// What it carries of the source's ledger is on the relays.
    #[serde(default)]
    published: bool,
    /// The tip we last tried to answer it at.
    #[serde(default)]
    tried: Option<u32>,
    /// The proof held was judged once its window had closed.
    #[serde(default)]
    judged: bool,
}

/// What an accusation is filed under: the migration it is about, so the accused's ledger, the
/// source's notice and its `QuorumBegin`. The proof's own hash covers `proof_update` as well, and the
/// accused signs a new one of those with each update: one unpaid migration had a window for each.
fn fault_key(b: &FraudBroadcast) -> String {
    use bitcoin::hashes::{sha256, Hash, HashEngine};
    let whole = || hex::encode(b.proof.same_fault());
    let FraudEvidence::UncreditedMigration {
        source_notice_update,
        source_qb_update,
        ..
    } = &b.proof.evidence
    else {
        return whole();
    };
    let mut e = sha256::Hash::engine();
    e.input(b.proof.ledger_id.to_ascii_lowercase().as_bytes());
    for h in [source_notice_update, source_qb_update] {
        let u = hex::decode(h).ok().and_then(|b| SignedLedgerUpdate::tlv_decode(&b).ok());
        let Some(u) = u else { return whole() };
        e.input(&u.chain_hash());
    }
    sha256::Hash::from_engine(e).to_string()
}

/// The accusations a file holds, each read by itself: one that is not read (a proof filed before
/// DEP-06 "Hex in a proof is lower-case" with a digit in upper case, say) is lost and said so, and
/// the others stand. Read as one map, one such entry emptied the file without a word.
fn read_filed(bytes: &[u8]) -> Vec<Accusation> {
    let all: HashMap<String, serde_json::Value> = match serde_json::from_slice(bytes) {
        Ok(all) => all,
        Err(e) => {
            tracing::error!("accusations.json is not read, and every accusation it held is lost: {e}");
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    for (key, v) in all {
        match serde_json::from_value::<Accusation>(v) {
            Ok(a) => out.push(a),
            Err(e) => tracing::error!("the accusation filed under {key} is not read, and is lost: {e}"),
        }
    }
    out
}

/// By [`fault_key`]. `None` until read from disk.
pub(crate) type Accusations = Option<HashMap<String, Accusation>>;

/// Blocks an accusation is kept once its window has closed, if it was judged since.
const KEPT: u32 = 144;

/// Accusations held against one key, as many as proofs are parked against one ledger.
const MOST_AGAINST_ONE: usize = 32;

impl crate::node::Node {
    fn accusations_path(&self) -> std::path::PathBuf {
        self.data_dir.join("accusations.json")
    }

    /// `f` over the accusations held, written back if it says it changed them.
    pub(crate) fn with_accusations<T>(
        &self,
        f: impl FnOnce(&mut HashMap<String, Accusation>) -> (T, bool),
    ) -> T {
        let mut held = self.accusations.lock().unwrap();
        let path = self.accusations_path();
        let map = held.get_or_insert_with(|| {
            let read = std::fs::read(&path).map(|b| read_filed(&b)).unwrap_or_default();
            // an older build filed them by proof: of several about one migration the first window counts
            let mut held = HashMap::<String, Accusation>::new();
            for a in read {
                let key = fault_key(&a.broadcast);
                if held.get(&key).is_none_or(|h| a.until < h.until) {
                    held.insert(key, a);
                }
            }
            held
        });
        let (out, changed) = f(map);
        if changed {
            let tmp = path.with_extension("json.tmp");
            if let Ok(json) = serde_json::to_vec(map) {
                if std::fs::write(&tmp, json).is_ok() {
                    let _ = std::fs::rename(&tmp, &path);
                }
            }
        }
        out
    }

    /// The height the accused has to answer `b`, verified here; its window runs from the first time.
    async fn note_accusation(&self, b: &FraudBroadcast, tip: u32, mine: bool) -> u32 {
        let key = fault_key(b);
        if let Some(until) = self.with_accusations(|held| (held.get(&key).map(|a| a.until), false)) {
            return until;
        }
        // the terms that governed the accept, which memory may hold no longer
        let history = self.whole_replica(&b.proof.ledger_id).await;
        self.with_accusations(|held| {
            if let Some(a) = held.get(&key) {
                return (a.until, false);
            }
            let until = tip.saturating_add(answer_window(&b.proof, &history));
            let a = Accusation {
                until,
                broadcast: b.clone(),
                mine,
                published: false,
                tried: None,
                judged: false,
            };
            held.insert(key, a);
            (until, true)
        })
    }

    pub(crate) fn forget_accusation(&self, b: &FraudBroadcast) {
        let key = fault_key(b);
        self.with_accusations(|held| ((), held.remove(&key).is_some()));
    }

    /// Whether `b`, verified here, still waits for the accused's answer.
    pub(crate) async fn awaits_answer(&self, b: &FraudBroadcast) -> bool {
        if !is_migration_proof(&b.proof) {
            return false;
        }
        // a height we cannot read closes no window
        let tip = self.wallet.get_block_height().unwrap_or(0);
        let until = match tip {
            0 => return true,
            tip => self.note_accusation(b, tip, false).await,
        };
        if tip < until {
            tracing::warn!(
                "Uncredited migration on {}..., verified: the accused has until {} to credit it",
                &b.proof.ledger_id[..16.min(b.proof.ledger_id.len())],
                until
            );
        }
        tip < until
    }

    /// We are accused by `b` of not crediting a migration: credit it, if we can. Our members look
    /// for a credit until their window closes. What the proof carries of the source's ledger is
    /// published first, for them and us to read: a source that kept it from the relays is how an
    /// honest receiver came to be accused.
    pub(crate) async fn answer_accusation(&self, b: &FraudBroadcast) {
        let FraudEvidence::UncreditedMigration {
            source_notice_update,
            source_qb_update,
            source_chain,
            ..
        } = &b.proof.evidence
        else {
            return;
        };
        let tip = self.wallet.get_block_height().unwrap_or(0);
        self.note_accusation(b, tip, true).await;
        let key = fault_key(b);
        let published = self.with_accusations(|held| {
            let Some(a) = held.get_mut(&key) else {
                return (true, false);
            };
            a.tried = Some(tip);
            (std::mem::replace(&mut a.published, true), true)
        });
        let dec = |h: &String| SignedLedgerUpdate::tlv_decode(&hex::decode(h).ok()?).ok();
        if !published {
            for u in source_chain
                .iter()
                .chain([source_notice_update, source_qb_update])
                .filter_map(dec)
            {
                let _ = self.nostr.broadcast_ledger_update_at(&u, None).await;
            }
        }
        let Some(source) = dec(source_qb_update).map(|u| hex::encode(u.ledger_id)) else {
            return;
        };
        let id = &b.proof.ledger_id;
        match self.credit_migration(id, &source).await {
            Ok(()) => {
                tracing::warn!("Credited the migration we were accused of not crediting on {id}");
                self.forget_accusation(b);
            }
            Err(e) => tracing::warn!(
                "Accused of not crediting a migration on {id}, and cannot credit it yet: {e}"
            ),
        }
    }

    /// Each proof whose window has closed is judged again, and acted on now if it still stands; one
    /// against us is answered, once a block. Nothing but this ends a wait (DEP-06 §The migration,
    /// *A late credit answers*): the proof held is judged false, or it was acted on. One not judged
    /// since (we were down, or cannot yet) is held until it is.
    pub(crate) async fn drive_accusations(&self) {
        if self.with_accusations(|held| (held.is_empty(), false)) {
            return;
        }
        let tip = self.wallet.get_block_height().unwrap_or(0);
        if tip == 0 {
            return;
        }
        let due: Vec<Accusation> = self.with_accusations(|held| {
            let before = held.len();
            held.retain(|_, a| {
                let done = if a.mine { a.tried.is_some() } else { a.judged };
                !done || tip <= a.until.saturating_add(KEPT)
            });
            let mut due = Vec::new();
            for a in held.values_mut() {
                if a.tried != Some(tip) && (a.mine || tip >= a.until) {
                    a.tried = Some(tip);
                    due.push(a.clone());
                }
            }
            let changed = held.len() != before || !due.is_empty();
            (due, changed)
        });
        for a in due {
            if a.mine {
                self.answer_accusation(&a.broadcast).await;
            } else {
                let key = fault_key(&a.broadcast);
                let held = crate::nostr::FraudProofEvent {
                    broadcast: a.broadcast,
                    event_id: key.clone(),
                    sender: String::new(),
                };
                let judged = self.judge_fraud_proof(held).await;
                self.with_accusations(|held| match judged {
                    Judged::Refused => ((), held.remove(&key).is_some()),
                    _ => {
                        let Some(a) = held.get_mut(&key) else {
                            return ((), false);
                        };
                        ((), std::mem::replace(&mut a.judged, judged == Judged::Done) != a.judged)
                    }
                });
            }
        }
    }
}
