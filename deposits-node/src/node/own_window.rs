//! DEP-06 §Spend challenge, "The window is the judge's own". A proof that a spend challenge
//! lapsed says that nobody answered a challenge its accuser dated: the challenger's word, at a
//! date of its choosing. A judge that finds such a proof otherwise valid has no verdict on it
//! before the end of a window of its own: from its own challenge of the spend, recorded on a
//! ledger of its own and cosigned, or else from when it published the challenge the proof
//! carries. Until then the spend's signers may answer, and an answer rebuts the proof. Mirrors
//! cl-deposits' `may-still-answer`; vector `tests/vectors/answer_by.json`.

use std::collections::HashMap;

use deposits_core::fraud::{FraudEvidence, FraudProof};
use deposits_core::messages::LedgerOperation;
use deposits_core::{SignedLedgerUpdate, TlvEncode};

/// Until when the signers of each challenged spend may answer: set once, and kept. `None` until
/// read from disk. Only proofs that are otherwise valid have one.
pub(crate) type AnswerBy = Option<HashMap<String, u32>>;

/// How the verdict on a lapsed proof starts whose signers may still answer.
pub(crate) const MAY_ANSWER: &str = "the spend's signers may answer until block ";

fn answer_key(spent: &str, txid: &[u8; 32]) -> String {
    format!("{}:{}", spent.to_ascii_lowercase(), hex::encode(txid))
}

/// The height until which a judge at `tip` has no verdict on a lapsed proof that is otherwise
/// valid, and whether it waits: `kept` is what it keeps for the spend, `w` the signers' window.
/// Vector `answer_by.json`.
fn answer_by(kept: Option<u32>, tip: u32, w: u32) -> (u32, bool) {
    let until = kept.unwrap_or(tip.saturating_add(w));
    (until, tip < until)
}

/// The spend a vault-spend proof in its lapsed form says went unanswered: (the spent ledger,
/// the spend's txid, its anchor). `None` for any other proof.
pub(crate) fn lapsed_challenge(proof: &FraudProof) -> Option<(&str, [u8; 32], [u8; 32])> {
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
    let anchor = deposits_core::onevault::anchor_of(&tx)?;
    Some((spent_ledger_id, tx.compute_txid().to_byte_array(), anchor))
}

impl super::Node {
    fn with_answer_by<T>(&self, f: impl FnOnce(&mut HashMap<String, u32>) -> (T, bool)) -> T {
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

    /// The ledger we operate whose quorum is active and not past its expiry, on which a
    /// challenge we record is cosigned (the first by id). Past its expiry a quorum cosigns
    /// nothing: a judge that went on asking it began no window and had no verdict, ever; it is
    /// a judge without such a ledger.
    fn own_challenge_ledger(&self, tip: u32) -> Option<String> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        ledgers
            .iter()
            .filter(|(k, _)| k.len() == 64)
            .filter(|(_, arc)| {
                let l = arc.read().unwrap();
                l.role == deposits_core::ledger::LedgerRole::Operator
                    && self.is_me(&l.state.operator_key)
                    && l.state.vacant.is_none()
                    && l.state.seated.is_none()
                    && l.state.quorum_state == deposits_core::QuorumState::Active
                    && l.state.quorum_expiry.is_none_or(|e| tip < e)
            })
            .map(|(k, _)| k.clone())
            .min()
    }

    /// Record a `QuorumChallenge` of `txid` (anchored at `anchor`), a spend of `spent`'s vault,
    /// on `own`, a ledger we operate, cosigned as any update, and publish it (Kind 9111). The
    /// recorded update, or `None` when the commit failed.
    async fn record_challenge(
        &self,
        own: &str,
        spent: &str,
        txid: [u8; 32],
        anchor: [u8; 32],
    ) -> Option<SignedLedgerUpdate> {
        use base64::Engine;
        let op = LedgerOperation::QuorumChallenge {
            challenged_ledger_id: hex::decode(spent).ok()?.try_into().ok()?,
            challenged_txid: txid,
            challenged_anchor: anchor,
        };
        if let Err(e) = self.commit_operation(own, op.clone()).await {
            tracing::warn!("recording the challenge a proof carries failed: {e}");
            return None;
        }
        let u = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let l = ledgers.get(own)?.read().unwrap();
            let wanted = op.tlv_encode();
            l.history.iter().rev().find(|u| u.message == wanted).cloned()?
        };
        let b64 = [base64::engine::general_purpose::STANDARD.encode(u.tlv_encode())];
        let kind = deposits_nostr::KIND_SPEND_CHALLENGE;
        let (txid, anchor) = (hex::encode(txid), hex::encode(anchor));
        let sent = self.nostr.publish_spend_challenge_event(kind, spent, &txid, &anchor, &b64);
        if let Err(e) = sent.await {
            tracing::warn!("could not publish the challenge we recorded: {e}");
        }
        Some(u)
    }

    /// Publish the challenge the lapsed `proof` carries (Kind 9111).
    async fn publish_what_is_to_be_answered(&self, proof: &FraudProof) -> Result<(), String> {
        use base64::Engine;
        let FraudEvidence::UnauthorizedVaultSpend {
            challenge_update: Some(challenge),
            ..
        } = &proof.evidence
        else {
            return Ok(());
        };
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

    /// The height until which the signers of the spend the lapsed `proof` is about, a proof
    /// that is otherwise valid here, may still answer, `w` blocks their window; `None` once it
    /// has passed (or for a proof in any other form). It runs from our own challenge of the
    /// spend: the first time, one we record now on a ledger of our own, cosigned; a judge with
    /// no such ledger publishes the challenge the proof carries, and counts from then. A
    /// challenge we could neither record nor publish starts no window.
    pub(crate) async fn may_still_answer(&self, proof: &FraudProof, w: u32) -> Option<u32> {
        let (spent, txid, anchor) = lapsed_challenge(proof)?;
        let key = answer_key(spent, &txid);
        // the chain's own height: the wallet's last sync lags a burst of blocks
        let tip = (self.chain().height()).unwrap_or_else(|_| self.wallet.get_block_height().unwrap_or(0));
        let kept = self.with_answer_by(|held| (held.get(&key).copied(), false));
        let (until, waits) = answer_by(kept, tip, w);
        if kept.is_some() {
            return waits.then_some(until);
        }
        if let Some(own) = self.own_challenge_ledger(tip) {
            let Some(u) = self.record_challenge(&own, spent, txid, anchor).await else {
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
                    "published what a {:?} proof against {} says it left unanswered: its signers may answer until {until}",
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
}

#[cfg(test)]
mod tests {
    use super::answer_by;

    /// The shared vector (DEP-06 §Spend challenge, "The window is the judge's own"),
    /// cl-deposits' inspect/vectors/answer_by.json byte for byte.
    #[test]
    fn a_judge_waits_from_when_the_challenge_was_published() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/answer_by.json")).unwrap();
        let mut cases = 0;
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
            cases += 1;
        }
        assert_eq!(cases, 5);
    }
}
