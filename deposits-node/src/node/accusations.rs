//! An uncredited migration can still be answered (cl-deposits docs/RULINGS.md 16): by a
//! `MigrationCredit` at any time. A member that could judge such a proof waits the accused's own
//! `service_response_blocks` from then before it enters, and looks again. Without it a source that
//! paid a migration and kept its `QuorumBegin` to itself until the deadline had passed convicted a
//! receiver that could not have credited it.
//!
//! So can a vault spend whose challenge lapsed (DEP-06 §Spend challenge). That it was challenged only its
//! challenger says, and the challenge carries the date it was given: one signature by anybody, shown to
//! nobody, convicted the signers of an honest rotation. A judge counts the window from when the challenge
//! was published as far as it knows: its own, or the one a proof carries, which it publishes itself.
//!
//! And so can a dereliction (DEP-19 §6). That the accused was shown the fraud and the entry on it only its
//! accuser says: an operator and one member, who signed both in secret and dated the entry back, convicted
//! every other member of the quorum. A judge publishes both and leaves the accused its own window from then.

use std::collections::HashMap;

use deposits_core::fraud::{answer_window, is_migration_proof, FraudBroadcast, FraudEvidence};
use deposits_core::messages::LedgerOperation;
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
/// accused signs a new one of those with each update: one unpaid migration had a window for each. Of a
/// lapsed vault spend, the spend and the signer: anybody signs any number of challenges. Of a dereliction,
/// the member and the fraud it left alone.
fn fault_key(b: &FraudBroadcast) -> String {
    use bitcoin::hashes::{sha256, Hash, HashEngine};
    let whole = || hex::encode(b.proof.same_fault());
    let mut e = sha256::Hash::engine();
    e.input(b.proof.ledger_id.to_ascii_lowercase().as_bytes());
    if let Some(on) = rests_on_silence(&b.proof) {
        // the party, not the form of its key the proof names (DEP-06)
        e.input(party_hex(&b.proof.accused).as_bytes());
        e.input(on.as_bytes());
        return sha256::Hash::from_engine(e).to_string();
    }
    let FraudEvidence::UncreditedMigration {
        source_notice_update,
        source_qb_update,
        ..
    } = &b.proof.evidence
    else {
        return whole();
    };
    for h in [source_notice_update, source_qb_update] {
        let u = hex::decode(h).ok().and_then(|b| SignedLedgerUpdate::tlv_decode(&b).ok());
        let Some(u) = u else { return whole() };
        e.input(&u.chain_hash());
    }
    sha256::Hash::from_engine(e).to_string()
}

/// The spent ledger, the spend's txid and its anchor, of a vault spend's proof in its lapsed form.
pub(crate) fn lapsed_challenge(
    proof: &deposits_core::fraud::FraudProof,
) -> Option<(&str, [u8; 32], [u8; 32])> {
    use bitcoin::hashes::Hash;
    let FraudEvidence::UnauthorizedVaultSpend {
        spent_ledger_id,
        spend_tx_hex,
        challenge_update: Some(_),
        ..
    } = &proof.evidence
    else {
        return None;
    };
    let tx: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&hex::decode(spend_tx_hex).ok()?).ok()?;
    let anchor = deposits_core::tapscript_reserves::anchor_of(&tx)?;
    Some((spent_ledger_id, tx.compute_txid().to_byte_array(), anchor))
}

/// The x of a key given as hex, in lower case.
fn party_hex(key: &str) -> String {
    let key = key.to_ascii_lowercase();
    key.get(key.len().saturating_sub(64)..).unwrap_or(&key).to_string()
}

/// What `proof` says its accused left unanswered, when only its accuser says that they were asked: the
/// challenged spend, or the fraud a member did not dispute. One window for each, whoever sends copies.
pub(crate) fn rests_on_silence(proof: &deposits_core::fraud::FraudProof) -> Option<String> {
    if let FraudEvidence::DisputeDereliction { original_proof, .. } = &proof.evidence {
        // the party and the fault, whatever form their keys are named in
        return Some(format!("{}:{}", party_hex(&proof.accused), hex::encode(original_proof.same_fault())));
    }
    lapsed_challenge(proof).map(|(spent, txid, _)| answer_key(spent, &txid))
}

/// Until when the accused of each proof that [`rests_on_silence`] may answer it: set once, and kept.
/// `None` until read from disk. Only proofs that are otherwise valid have one.
pub(crate) type AnswerBy = Option<HashMap<String, u32>>;

fn answer_key(spent: &str, txid: &[u8; 32]) -> String {
    format!("{}:{}", spent.to_ascii_lowercase(), hex::encode(txid))
}

/// The height until which a judge at `tip` has no verdict on a lapsed proof that is otherwise valid, and
/// whether it waits: `kept` is what it keeps for the spend, `w` the signers' window. Vector `answer_by.json`.
fn answer_by(kept: Option<u32>, tip: u32, w: u32) -> (u32, bool) {
    let until = kept.unwrap_or(tip.saturating_add(w));
    (until, tip < until)
}

/// How the verdict on a lapsed proof starts whose signers may still answer.
pub(crate) const MAY_ANSWER: &str = "its accused may answer until block ";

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

    pub(crate) fn with_answer_by<T>(&self, f: impl FnOnce(&mut HashMap<String, u32>) -> (T, bool)) -> T {
        let mut held = self.answer_by.lock().unwrap();
        let path = self.data_dir.join("answer_by.json");
        let map = held.get_or_insert_with(|| {
            let read = std::fs::read(&path).ok();
            read.and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default()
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

    /// We challenged the spend `txid` of `spent` ourselves: its signers had until `until`.
    pub(crate) fn note_own_challenge(&self, spent: &str, txid: &[u8; 32], until: u32) {
        let key = answer_key(spent, txid);
        self.with_answer_by(|held| {
            let new = !held.contains_key(&key);
            held.entry(key).or_insert(until);
            ((), new)
        });
    }

    /// DEP-06 §Spend challenge (decision 48): a member that cosigns a `QuorumChallenge` publishes it
    /// (Kind 9111) tagged with the spent ledger, when it signs: its operator could keep the final update
    /// off the relays, and a challenge only its cosigners saw is no challenge the spend's signers could
    /// answer. Its `update` is the cosign_data we signed (DEP-04).
    pub(crate) async fn publish_cosigned_challenge(&self, cosign_data: &[u8]) {
        use base64::Engine;
        let Ok(fields) = deposits_core::types::CosignData::parse(cosign_data) else {
            return;
        };
        let Ok(LedgerOperation::QuorumChallenge {
            challenged_ledger_id,
            challenged_txid,
            challenged_anchor,
        }) = LedgerOperation::tlv_decode(fields.message)
        else {
            return;
        };
        let data = [base64::engine::general_purpose::STANDARD.encode(cosign_data)];
        let (id, txid) = (hex::encode(challenged_ledger_id), hex::encode(challenged_txid));
        let kind = deposits_nostr::KIND_SPEND_CHALLENGE;
        let anchor = hex::encode(challenged_anchor);
        let sent = self.nostr.publish_spend_challenge_event(kind, &id, &txid, &anchor, &data);
        if let Err(e) = sent.await {
            tracing::warn!("could not publish the challenge we cosigned: {e}");
        }
    }

    /// The ledger we operate whose quorum is active and not past its expiry, on which a challenge we
    /// record is cosigned (the first by id). Past its expiry a quorum cosigns nothing: a judge that
    /// went on asking it began no window and had no verdict, ever (review 2026-12-24); it is a judge
    /// without such a ledger.
    pub(crate) fn own_challenge_ledger(&self) -> Option<String> {
        let tip = self.wallet.get_block_height().unwrap_or(0);
        let ledgers = self.handler.ledgers.lock().unwrap();
        ledgers
            .iter()
            .filter(|(k, _)| k.len() == 64)
            .filter(|(_, arc)| {
                let l = arc.read().unwrap();
                l.state.operator_key.x_only_public_key().0 == self.node_id.x_only_public_key().0
                    && l.state.quorum_state == deposits_core::QuorumState::Active
                    && l.state.quorum_expiry.is_none_or(|e| tip < e)
            })
            .map(|(k, _)| k.clone())
            .min()
    }

    /// Record a `QuorumChallenge` of `txid` (anchored at `anchor`), a spend of `spent`'s vault, on
    /// [`Self::own_challenge_ledger`], cosigned, and publish it (Kind 9111). The recorded update, or
    /// `None` when we have no such ledger or the commit failed.
    pub(crate) async fn record_challenge(
        &self,
        spent: &str,
        txid: [u8; 32],
        anchor: [u8; 32],
    ) -> Option<SignedLedgerUpdate> {
        use base64::Engine;
        use deposits_core::TlvEncode;
        let own = self.own_challenge_ledger()?;
        let op = LedgerOperation::QuorumChallenge {
            challenged_ledger_id: hex::decode(spent).ok()?.try_into().ok()?,
            challenged_txid: txid,
            challenged_anchor: anchor,
        };
        if let Err(e) = self.commit_operation(&own, op).await {
            tracing::warn!("recording the challenge failed (retrying): {e}");
            return None;
        }
        let u = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers.get(&own).and_then(|l| l.read().unwrap().history.last().cloned())?
        };
        let b64 = [base64::engine::general_purpose::STANDARD.encode(u.tlv_encode())];
        let kind = deposits_nostr::KIND_SPEND_CHALLENGE;
        let (txid, anchor) = (hex::encode(txid), hex::encode(anchor));
        let sent = self.nostr.publish_spend_challenge_event(kind, spent, &txid, &anchor, &b64);
        let _ = sent.await;
        Some(u)
    }

    /// DEP-06 §Spend challenge, DEP-19 §6: the height until which the accused of `proof`, which
    /// [`rests_on_silence`] and is otherwise valid here, may still answer, `w` blocks their window; `None`
    /// once it has passed. It runs from our own challenge of the spend, else from when we published
    /// what they are to answer, which is now, the first time.
    pub(crate) async fn may_still_answer(
        &self,
        proof: &deposits_core::fraud::FraudProof,
        w: u32,
    ) -> Option<u32> {
        let key = rests_on_silence(proof)?;
        let tip = self.wallet.get_block_height().unwrap_or(0);
        let kept = self.with_answer_by(|held| (held.get(&key).copied(), false));
        let (until, waits) = answer_by(kept, tip, w);
        if kept.is_some() {
            return waits.then_some(until);
        }
        // decision 45: a lapsed challenge is challenged again, by us, on a ledger of ours and cosigned
        if let (Some((spent, txid, anchor)), Some(_)) = (lapsed_challenge(proof), self.own_challenge_ledger()) {
            let Some(u) = self.record_challenge(spent, txid, anchor).await else {
                // not recorded: no window has begun
                return Some(until);
            };
            let until = u.block_height.saturating_add(w);
            tracing::warn!(
                "recorded a challenge of {}'s spend {} on our ledger at seq {}: its signers may answer until {until}",
                &spent[..8.min(spent.len())],
                &hex::encode(txid)[..16],
                u.sequence_number
            );
            let until = self.with_answer_by(|held| (*held.entry(key).or_insert(until), true));
            return (tip < until).then_some(until);
        }
        match self.publish_what_is_to_be_answered(proof).await {
            // a height we cannot read starts no window
            Ok(()) if tip > 0 => {
                tracing::warn!(
                    "published what a {:?} proof against {} says it left unanswered: it may answer until {until}",
                    proof.proof_type,
                    &proof.accused[..16.min(proof.accused.len())]
                );
                // of two that judged it at once the first counts
                Some(self.with_answer_by(|held| (*held.entry(key).or_insert(until), true)))
            }
            Ok(()) => Some(until),
            Err(e) => {
                tracing::warn!("could not publish what a proof says was left unanswered: {e}");
                Some(until)
            }
        }
    }

    async fn publish_what_is_to_be_answered(
        &self,
        proof: &deposits_core::fraud::FraudProof,
    ) -> Result<(), String> {
        use base64::Engine;
        match &proof.evidence {
            FraudEvidence::UnauthorizedVaultSpend {
                challenge_update: Some(challenge),
                ..
            } => {
                let (spent, txid, anchor) = lapsed_challenge(proof).ok_or("no anchor")?;
                let update = hex::decode(challenge).map_err(|e| e.to_string())?;
                let update = [base64::engine::general_purpose::STANDARD.encode(update)];
                let (txid, anchor) = (hex::encode(txid), hex::encode(anchor));
                let kind = deposits_nostr::KIND_SPEND_CHALLENGE;
                let sent = self
                    .nostr
                    .publish_spend_challenge_event(kind, spent, &txid, &anchor, &update);
                sent.await.map(|_| ()).map_err(|e| e.to_string())
            }
            FraudEvidence::DisputeDereliction {
                original_proof,
                disclosure_update,
                ..
            } => {
                let fraud = FraudBroadcast {
                    embedding: None,
                    causal_chain: Vec::new(),
                    proof: (**original_proof).clone(),
                };
                let sent = self.nostr.publish_fraud_proof_confirmed(&fraud).await;
                if sent.map_err(|e| e.to_string())?.0.is_empty() {
                    return Err("no relay took it".into());
                }
                let entry = hex::decode(disclosure_update).map_err(|e| e.to_string())?;
                let entry = SignedLedgerUpdate::tlv_decode(&entry).map_err(|e| e.to_string())?;
                let sent = self.nostr.broadcast_ledger_update_at(&entry, None).await;
                sent.map(|_| ()).map_err(|e| e.to_string())
            }
            _ => Ok(()),
        }
    }

    /// `b` accuses us of a dispute we did not enter. What we signed in it goes out again, if we did:
    /// it was lost. If we did not, we judge the fraud now: our judges leave us the time.
    pub(crate) async fn answer_dereliction(&self, b: &FraudBroadcast) {
        use deposits_core::messages::LedgerOperation;
        let FraudEvidence::DisputeDereliction { original_proof, .. } = &b.proof.evidence else {
            return;
        };
        let id = original_proof.ledger_id.clone();
        {
            // anybody can send any number of these; an id somebody made up takes no place
            if !self.handler.ledgers.lock().unwrap().contains_key(&id) {
                return;
            }
            let mut asked = self.dereliction_answered.lock().unwrap();
            asked.retain(|_, t| t.elapsed() < std::time::Duration::from_secs(600));
            if asked.contains_key(&id) || asked.len() >= 256 {
                return;
            }
            asked.insert(id.clone(), std::time::Instant::now());
        }
        let acts: Vec<SignedLedgerUpdate> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let forks = ledgers
                .iter()
                .filter(|(k, _)| k.len() > id.len() && k.starts_with(&id));
            forks
                .flat_map(|(_, l)| l.read().unwrap().history.clone())
                .filter(|u| {
                    deposits_core::acceptance::same_party(&u.operator_id, &self.node_id)
                        && matches!(
                            LedgerOperation::tlv_decode(&u.message),
                            Ok(LedgerOperation::DisputeEnter { .. }
                                | LedgerOperation::DisputeArmed { .. })
                        )
                })
                .collect()
        };
        tracing::warn!(
            "accused of not disputing {}: {} of our updates in its disputes sent again",
            &id[..16.min(id.len())],
            acts.len()
        );
        for u in &acts {
            let _ = self.nostr.broadcast_ledger_update_at(u, None).await;
        }
        let fraud = crate::nostr::FraudProofEvent {
            broadcast: FraudBroadcast {
                embedding: None,
                causal_chain: Vec::new(),
                proof: (**original_proof).clone(),
            },
            event_id: hex::encode(original_proof.proof_hash()),
            sender: String::new(),
        };
        self.judge_fraud_proof(fraud).await;
    }

    /// Hold `b`, whose accused may answer until `until`: judged again then ([`Self::drive_accusations`]).
    pub(crate) fn hold_accusation(&self, b: &FraudBroadcast, until: u32) {
        let key = fault_key(b);
        self.with_accusations(|held| {
            // an operator can make any number of frauds its member did not dispute: one is enough
            let of_it = |a: &&Accusation| party_hex(&a.broadcast.proof.accused) == party_hex(&b.proof.accused);
            if held.values().filter(of_it).count() >= MOST_AGAINST_ONE {
                return ((), false);
            }
            let new = !held.contains_key(&key);
            held.entry(key).or_insert_with(|| Accusation {
                until,
                broadcast: b.clone(),
                mine: false,
                published: false,
                tried: None,
                judged: false,
            });
            ((), new)
        });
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

#[cfg(test)]
mod answer_by_tests {
    use super::answer_by;

    /// The shared vector (DEP-06 §Spend challenge, "The window is the judge's own").
    #[test]
    fn a_judge_waits_from_when_the_challenge_was_published() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/answer_by.json")).unwrap();
        for c in v["cases"].as_array().unwrap() {
            let mut kept: Option<u32> = None;
            for s in c["steps"].as_array().unwrap() {
                let n = |k: &str| s[k].as_u64().map(|x| x as u32);
                let mut waits = None;
                if let Some(end) = n("challenged") {
                    kept = kept.or(Some(end));
                } else {
                    let (until, w) = answer_by(kept, n("proof").unwrap(), n("w").unwrap());
                    waits = Some(w);
                    if s["unpublished"].as_bool() != Some(true) {
                        kept = kept.or(Some(until));
                    }
                }
                assert_eq!((kept, waits), (n("until"), s["waits"].as_bool()), "{}", c["name"]);
            }
        }
    }
}
