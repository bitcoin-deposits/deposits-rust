//! DEP-06 §Spend challenge, decision 48 (c′), ruled 2026-12-22: answers are dated too.
//!
//! A member that answers a challenge of a spend it signed records the answer on its own ledger
//! (`QuorumChallengeAnswer`), cosigned by its own quorum, and its cosigners publish the answer when
//! they sign. A signer of a confiscation that rests on the challenge's lapse is excused, though an
//! answer came later, if its own ledger holds a cosigned `QuorumChallenge` of that spend dated `H`,
//! the confiscation confirmed at or after `H + w + 2t + 1`, and no answer record of the spend is
//! dated at or before `H + w + t` (`deposits_core::vault_spend::lapse_excused`). An honest judge
//! signs such a confiscation only at a tip of `H + w + 2t + 1` or later, having read no answer.

use std::collections::HashSet;

use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::XOnlyPublicKey;
use deposits_core::fraud::{FraudBroadcast, FraudEvidence};
use deposits_core::messages::LedgerOperation;
use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};

tokio::task_local! {
    /// The lapsed spends (by `answer_key`) whose late answers a verdict being judged now does not
    /// count: the accused it is judged for is excused on them.
    static EXCUSED: HashSet<String>;
}

fn answer_key(spent: &str, txid: &[u8; 32]) -> String {
    format!("{}:{}", spent.to_ascii_lowercase(), hex::encode(txid))
}

/// Whether the verdict being judged now counts no late answer to the spend `txid` of `spent`.
pub(crate) fn excused_here(spent: &str, txid: &[u8; 32]) -> bool {
    EXCUSED
        .try_with(|s| s.contains(&answer_key(spent, txid)))
        .unwrap_or(false)
}

/// Whether a verdict judged now is for an accused excused on some lapsed spend: what it finds is
/// that accused's, and is kept for nobody else.
pub(crate) fn excusing() -> bool {
    EXCUSED.try_with(|s| !s.is_empty()).unwrap_or(false)
}

/// `f`, judged with the late answers to `excused` not counted.
pub(crate) async fn with_excused<F: std::future::Future>(excused: HashSet<String>, f: F) -> F::Output {
    EXCUSED.scope(excused, f).await
}

/// How a voter's refusal names the height from which it signs a confiscation on a lapsed challenge.
pub(crate) const SIGNED_FROM: &str = "a confiscation on a lapsed challenge is signed from ";

/// A lapsed spend a dispute rests on: what its carried proof says.
#[derive(Clone, Debug)]
pub(crate) struct Lapsed {
    pub spent: String,
    pub txid: [u8; 32],
    pub anchor: [u8; 32],
    pub tx: bitcoin::Transaction,
    pub governing: u64,
    pub prevouts: Vec<String>,
}

impl Lapsed {
    pub(crate) fn of(b: &FraudBroadcast) -> Option<Lapsed> {
        let FraudEvidence::UnauthorizedVaultSpend {
            spent_ledger_id,
            governing_quorumbegin_seq,
            spend_tx_hex,
            prevouts,
            challenge_update: Some(_),
            ..
        } = &b.proof.evidence
        else {
            return None;
        };
        let tx: bitcoin::Transaction =
            bitcoin::consensus::deserialize(&hex::decode(spend_tx_hex).ok()?).ok()?;
        let anchor = deposits_core::tapscript_reserves::anchor_of(&tx)?;
        Some(Lapsed {
            spent: spent_ledger_id.to_ascii_lowercase(),
            txid: tx.compute_txid().to_byte_array(),
            anchor,
            tx,
            governing: *governing_quorumbegin_seq,
            prevouts: prevouts.clone(),
        })
    }

    pub(crate) fn key(&self) -> String {
        answer_key(&self.spent, &self.txid)
    }
}

/// The chain of `pool` that ends just before `u`, from its `LedgerOpen`, oldest first.
fn chain_before(pool: &[SignedLedgerUpdate], u: &SignedLedgerUpdate) -> Option<Vec<SignedLedgerUpdate>> {
    let by_hash: std::collections::HashMap<[u8; 32], &SignedLedgerUpdate> =
        pool.iter().map(|p| (p.chain_hash(), p)).collect();
    let mut out = Vec::new();
    let mut at = u.previous_hash;
    loop {
        let p = by_hash.get(&at)?;
        out.push((*p).clone());
        if p.sequence_number == 0 {
            break;
        }
        at = p.previous_hash;
        if out.len() > pool.len() {
            return None;
        }
    }
    out.reverse();
    Some(out)
}

/// Decision 48 (c′): the ledger on which each signer (x-only) of a spend of `spent`'s vault records
/// its answer: a member's, the ledger the governing `QuorumBegin` seats it by
/// (`member_ledger_id`); the operator's, the spent ledger itself.
pub(crate) fn seated_ledgers(
    history: &[SignedLedgerUpdate],
    governing: u64,
    spent: &str,
) -> std::collections::HashMap<XOnlyPublicKey, String> {
    let mut out = std::collections::HashMap::new();
    for u in history.iter().filter(|u| u.sequence_number == governing) {
        if let Ok(LedgerOperation::QuorumBegin { quorum_members, .. }) = LedgerOperation::tlv_decode(&u.message) {
            out.insert(u.operator_id.x_only_public_key().0, spent.to_ascii_lowercase());
            for m in quorum_members.iter().filter(|m| !m.member_ledger_id.is_empty()) {
                out.insert(m.pubkey.x_only_public_key().0, m.member_ledger_id.to_ascii_lowercase());
            }
        }
    }
    out
}

/// Where an answer record `r` may stand, beyond what [`deposits_core::vault_spend::answer_record_date`]
/// checks: on the ledger the spent ledger seated its signer by (`seated`), and no other: a ledger
/// opened afterwards, its every update dated back, would let a colluding quorum date an answer at
/// will; and with no other update of its operator's at its sequence among `pool` (that ledger's
/// updates as the judge holds them): an equivocation dates nothing, else a quorum whose ledger has moved on could still
/// write a record beside an update it had published.
pub(crate) fn on_its_seat(
    r: &SignedLedgerUpdate,
    seated: &std::collections::HashMap<XOnlyPublicKey, String>,
    pool: &[SignedLedgerUpdate],
) -> Result<(), String> {
    let by = r.operator_id.x_only_public_key().0;
    if seated.get(&by).map(|l| l.as_str()) != Some(r.ledger_id_hex().as_str()) {
        return Err("not on the ledger its signer is seated by".into());
    }
    // the operator's own: a disputant's fork of the ledger starts at a sequence of it too
    let own = |p: &&SignedLedgerUpdate| p.operator_id.x_only_public_key().0 == by;
    if (pool.iter().filter(own)).any(|p| p.sequence_number == r.sequence_number && p.chain_hash() != r.chain_hash()) {
        return Err(format!("another update at its sequence {}", r.sequence_number));
    }
    Ok(())
}

/// The spend's history, as the judge holds it, oldest first along one chain from its `LedgerOpen`.
fn linked(pool: &[SignedLedgerUpdate]) -> Vec<SignedLedgerUpdate> {
    let Some(tip) = pool.iter().max_by_key(|u| u.sequence_number) else {
        return Vec::new();
    };
    let mut chain = chain_before(pool, tip).unwrap_or_default();
    chain.push(tip.clone());
    chain
}

impl crate::node::Node {
    /// The spend's signers (x-only) and the tier their witness uses.
    fn lapsed_signers(&self, s: &Lapsed, history: &[SignedLedgerUpdate]) -> Option<(Vec<XOnlyPublicKey>, usize)> {
        let prevouts = deposits_core::vault_spend::parse_prevouts(&s.prevouts).ok()?;
        deposits_core::vault_spend::vault_spend_witness(history, s.governing, &s.tx, &prevouts).ok()
    }

    /// The dates of the answer records of `s` that count ([`deposits_core::vault_spend::answer_record_date`]):
    /// of each answerer, its first by sequence; any other it wrote of the spend is ignored. `Err`
    /// where the answers could not be read.
    pub(crate) async fn answer_record_dates(&self, s: &Lapsed) -> Result<Vec<u32>, String> {
        use base64::Engine;
        let history = linked(&self.judge_updates(&s.spent).await);
        let (signers, tier) = self
            .lapsed_signers(s, &history)
            .ok_or("no verified signers of the spend")?;
        let relay = self.fetch_ledger_updates_paginated_filtered(&s.spent, &[]).await;
        let parties = self.parties_known(&s.spent, &relay);
        let read = self
            .nostr
            .fetch_challenge_answers(&s.spent, &parties, Some(&hex::encode(s.txid)))
            .await
            .map_err(|e| format!("{}the answers: {e}", deposits_core::fraud::NO_VERDICT))?;
        let mut records: Vec<SignedLedgerUpdate> = Vec::new();
        for (_, a) in &read {
            let Some(r) = a.get("record").and_then(|r| r.as_str()) else {
                continue;
            };
            // undecodable, or of an operation this build does not know: skipped, never a throw
            let Some(u) = base64::engine::general_purpose::STANDARD
                .decode(r)
                .ok()
                .and_then(|b| SignedLedgerUpdate::tlv_decode(&b).ok())
            else {
                continue;
            };
            if !records.iter().any(|k| k.chain_hash() == u.chain_hash()) {
                records.push(u);
            }
        }
        // the earliest dated of each answerer counts, its others are ignored
        records.sort_by_key(|u| (u.block_height, u.sequence_number));
        let answers = |updates: &[SignedLedgerUpdate]| {
            deposits_core::vault_spend::rotation_answer(
                updates, &history, s.governing, &s.anchor, &s.txid, tier,
            )
            .is_some()
        };
        let spent: [u8; 32] = hex::decode(&s.spent)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("the spent ledger's id")?;
        let seated = seated_ledgers(&history, s.governing, &s.spent);
        let mut first_of: HashSet<XOnlyPublicKey> = HashSet::new();
        let mut dates = Vec::new();
        for r in records {
            let by = r.operator_id.x_only_public_key().0;
            if first_of.contains(&by) {
                continue;
            }
            if let Err(e) = on_its_seat(&r, &seated, &[]) {
                tracing::debug!("an answer record of {} skipped: {e}", &s.spent[..8]);
                continue;
            }
            let pool = self.judge_updates(&r.ledger_id_hex()).await;
            if let Err(e) = on_its_seat(&r, &seated, &pool) {
                tracing::debug!("an answer record of {} skipped: {e}", &s.spent[..8]);
                continue;
            }
            let Some(chain) = chain_before(&pool, &r) else {
                continue;
            };
            match deposits_core::vault_spend::answer_record_date(
                &r, &chain, &spent, &s.txid, &s.anchor, &signers, answers,
            ) {
                Ok(d) => {
                    first_of.insert(by);
                    dates.push(d);
                }
                Err(e) => tracing::debug!("an answer record of {} skipped: {e}", &s.spent[..8]),
            }
        }
        Ok(dates)
    }

    /// The date of `accused`'s own cosigned `QuorumChallenge` of `s`, on `ledger` (its own).
    pub(crate) async fn own_challenge_date(&self, accused: &XOnlyPublicKey, ledger: &str, s: &Lapsed) -> Option<u32> {
        let pool = self.judge_updates(ledger).await;
        let spent: [u8; 32] = hex::decode(&s.spent).ok()?.try_into().ok()?;
        let mut found: Vec<&SignedLedgerUpdate> = (pool.iter())
            .filter(|u| u.operator_id.x_only_public_key().0 == *accused)
            .filter(|u| {
                matches!(
                    LedgerOperation::tlv_decode(&u.message),
                    Ok(LedgerOperation::QuorumChallenge { challenged_ledger_id, challenged_txid, challenged_anchor })
                        if challenged_ledger_id == spent && challenged_txid == s.txid && challenged_anchor == s.anchor
                )
            })
            .collect();
        found.sort_by_key(|u| u.sequence_number);
        for u in found {
            let Some(chain) = chain_before(&pool, u) else { continue };
            if deposits_core::vault_spend::own_cosigned_update(u, &chain).is_ok() {
                return Some(u.block_height);
            }
        }
        None
    }

    /// The lapsed spends of the dispute in `updates` on which `accused` (its own ledger `ledger`) is
    /// excused, for a confiscation confirmed at `confirmed`. Each by its `answer_key`.
    pub(crate) async fn lapse_excuses(
        &self,
        updates: &[SignedLedgerUpdate],
        confirmed: u32,
        accused: &XOnlyPublicKey,
        ledger: &str,
    ) -> HashSet<String> {
        use crate::node::armers::{dispute_enter_grounds, GroundsClass};
        let mut out = HashSet::new();
        for (_, _, class) in dispute_enter_grounds(updates) {
            let GroundsClass::Verify(b, _) = class else { continue };
            let Some(s) = Lapsed::of(&b) else { continue };
            if out.contains(&s.key()) {
                continue;
            }
            let Some(h) = self.own_challenge_date(accused, ledger, &s).await else {
                continue;
            };
            let pool = self.judge_updates(&s.spent).await;
            let history = linked(&pool);
            let w = deposits_core::vault_spend::spend_window(&history, s.governing);
            // only where a rotation answers it: a confiscation's answer is public state, which no
            // record dates, and it convicts as it did before decision 48 (an open question)
            let Some((_, tier)) = self.lapsed_signers(&s, &history) else { continue };
            let mut answers = pool.clone();
            answers.extend(self.handler.spend_answers_for(&s.spent));
            let by_rotation = deposits_core::vault_spend::rotation_answer(
                &answers, &history, s.governing, &s.anchor, &s.txid, tier,
            )
            .is_some();
            if !by_rotation {
                tracing::info!(
                    "{}'s spend {}: no excuse: not answered by a rotation (decision 48 covers rotations)",
                    &s.spent[..8],
                    &hex::encode(s.txid)[..16]
                );
                continue;
            }
            let Ok(dates) = self.answer_record_dates(&s).await else {
                continue;
            };
            match deposits_core::vault_spend::lapse_excused(h, w, confirmed, &dates) {
                Ok(()) => {
                    tracing::info!(
                        "{}'s spend {}: excused for the signer it challenged at {h} (decision 48)",
                        &s.spent[..8],
                        &hex::encode(s.txid)[..16]
                    );
                    out.insert(s.key());
                }
                Err(e) => tracing::info!("{}'s spend {}: no excuse: {e}", &s.spent[..8], &hex::encode(s.txid)[..16]),
            }
        }
        out
    }

    /// Decision 48 (c′) point 4: why we may not sign yet a confiscation of `ledger_id` whose dispute
    /// we entered on a lapsed challenge, if we may not: before our own challenge's `H + w + 2t + 1`,
    /// without a challenge of our own recorded, or with its ground no longer standing (an answer).
    pub(crate) async fn lapse_sign_wait(&self, ledger_id: &str) -> Option<String> {
        let fork = self.handler.find_our_fork(ledger_id)?;
        let body = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let l = ledgers.get(&fork)?.read().unwrap();
            l.history.iter().rev().find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
                Ok(LedgerOperation::DisputeEnter { fraud_proof: Some(body), last_valid_sequence, .. }) => {
                    Some((body, last_valid_sequence))
                }
                _ => None,
            })
        };
        let (body, lvs) = body?;
        let b: FraudBroadcast = serde_json::from_str(&body).ok()?;
        let s = Lapsed::of(&b)?;
        let me = self.node_id.x_only_public_key().0;
        let mut h = None;
        let own: Vec<String> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            (ledgers.iter())
                .filter(|(k, arc)| k.len() == 64 && arc.read().unwrap().state.operator_key.x_only_public_key().0 == me)
                .map(|(k, _)| k.clone())
                .collect()
        };
        for l in own {
            if let Some(d) = self.own_challenge_date(&me, &l, &s).await {
                h = Some(h.map_or(d, |x: u32| x.min(d)));
            }
        }
        let Some(h) = h else {
            return Some("we recorded no challenge of the spend it rests on (decision 48)".into());
        };
        let history = linked(&self.judge_updates(&s.spent).await);
        let w = deposits_core::vault_spend::spend_window(&history, s.governing);
        let tip = self.wallet.get_block_height().unwrap_or(0);
        if !deposits_core::vault_spend::may_sign_on_lapse(h, w, tip) {
            return Some(format!(
                "{SIGNED_FROM}{} (decision 48)",
                h + w + 2 * deposits_core::vault_spend::DATE_TOLERANCE + 1
            ));
        }
        // and on what is published now: an answer read rebuts it
        if let Err(e) = self.verify_fraud_grounds(&b, lvs).await {
            return Some(format!("the lapsed challenge it rests on: {e}"));
        }
        None
    }

    /// Decision 48 (c′) point 1: record our answer to the challenge of `txid` (anchored at `anchor`),
    /// a spend of `spent`'s vault that we signed, on the ledger we operate whose quorum is active,
    /// once, and publish it with the record (Kind 9112). Whether it was recorded, now or before.
    pub(crate) async fn record_answer(
        &self,
        spent: &str,
        txid: [u8; 32],
        anchor: [u8; 32],
        answer: &[SignedLedgerUpdate],
    ) -> bool {
        use base64::Engine;
        // on the ledger the spent ledger seats us by (its operator: the spent ledger itself), as a
        // judge counts it ([`on_its_seat`]), and one whose quorum is active
        let me = self.node_id.x_only_public_key().0;
        let history = self.judge_updates(spent).await;
        let seats: Vec<String> = (history.iter())
            .filter(|u| deposits_core::vault_spend::op_is(&u.message, 12))
            .flat_map(|u| seated_ledgers(&history, u.sequence_number, spent).get(&me).cloned())
            .collect();
        let own = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            seats.into_iter().rev().find(|id| {
                ledgers.get(id).is_some_and(|l| {
                    let l = l.read().unwrap();
                    l.state.operator_key.x_only_public_key().0 == me
                        && l.state.quorum_state == deposits_core::QuorumState::Active
                })
            })
        };
        let Some(own) = own else {
            tracing::info!("no answer record of {}'s spend: we hold no ledger it seats us by with an active quorum", &spent[..8]);
            return false;
        };
        let Some(spent_id) = hex::decode(spent).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
            return false;
        };
        let recorded = |history: &[SignedLedgerUpdate]| {
            history.iter().rev().find(|u| {
                matches!(
                    LedgerOperation::tlv_decode(&u.message),
                    Ok(LedgerOperation::QuorumChallengeAnswer { challenged_ledger_id, challenged_txid, .. })
                        if challenged_ledger_id == spent_id && challenged_txid == txid
                )
            })
            .cloned()
        };
        let held = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers.get(&own).map(|l| l.read().unwrap().history.clone()).unwrap_or_default()
        };
        // one answer record of a spend, ever
        let record = match recorded(&held) {
            Some(r) => r,
            None => {
                let op = LedgerOperation::QuorumChallengeAnswer {
                    challenged_ledger_id: spent_id,
                    challenged_txid: txid,
                    challenged_anchor: anchor,
                    challenge_answer: answer.iter().map(|u| u.tlv_encode()).collect(),
                };
                if let Err(e) = self.commit_operation(&own, op).await {
                    tracing::warn!("recording our answer failed (retrying): {e}");
                    return false;
                }
                let ledgers = self.handler.ledgers.lock().unwrap();
                let Some(r) = ledgers.get(&own).and_then(|l| recorded(&l.read().unwrap().history)) else {
                    return false;
                };
                r
            }
        };
        let enc = |u: &SignedLedgerUpdate| base64::engine::general_purpose::STANDARD.encode(u.tlv_encode());
        let updates: Vec<String> = answer.iter().map(enc).collect();
        let sent = self
            .nostr
            .publish_challenge_answer_record(spent, &hex::encode(txid), &hex::encode(anchor), &updates, &enc(&record))
            .await;
        if let Err(e) = sent {
            tracing::warn!("could not publish our answer record: {e}");
        }
        true
    }

    /// Decision 48 (c′) point 2: a member that cosigns a `QuorumChallengeAnswer` publishes the answer
    /// in it (Kind 9112) when it signs: the answerer could keep its record back, and spring it on the
    /// judges once they have signed.
    pub(crate) async fn publish_cosigned_answer(&self, cosign_data: &[u8]) {
        use base64::Engine;
        let Ok(fields) = deposits_core::types::CosignData::parse(cosign_data) else {
            return;
        };
        let Ok(LedgerOperation::QuorumChallengeAnswer {
            challenged_ledger_id,
            challenged_txid,
            challenged_anchor,
            challenge_answer,
        }) = LedgerOperation::tlv_decode(fields.message)
        else {
            return;
        };
        let updates: Vec<String> = (challenge_answer.iter())
            .map(|b| base64::engine::general_purpose::STANDARD.encode(b))
            .collect();
        let (id, txid) = (hex::encode(challenged_ledger_id), hex::encode(challenged_txid));
        let anchor = hex::encode(challenged_anchor);
        let kind = deposits_nostr::KIND_CHALLENGE_ANSWER;
        let sent = self.nostr.publish_spend_challenge_event(kind, &id, &txid, &anchor, &updates);
        if let Err(e) = sent.await {
            tracing::warn!("could not publish the answer we cosigned: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::{TlvDecode, TlvEncode};

    fn vector() -> serde_json::Value {
        serde_json::from_str(include_str!("../../tests/vectors/answer_excuse.json")).unwrap()
    }

    /// The shared vector's dates at each edge (H + w + t, + 1, H + w + 2t, + 1).
    #[test]
    fn a_signer_is_excused_only_with_no_answer_dated_in_time() {
        let v = vector();
        assert_eq!(v["t"].as_u64(), Some(deposits_core::vault_spend::DATE_TOLERANCE as u64));
        let n = |c: &serde_json::Value, k: &str| c[k].as_u64().unwrap() as u32;
        for c in v["excuse"].as_array().unwrap() {
            let answers: Vec<u32> = (c["answers"].as_array().unwrap().iter())
                .map(|a| a.as_u64().unwrap() as u32)
                .collect();
            let got = deposits_core::vault_spend::lapse_excused(n(c, "h"), n(c, "w"), n(c, "confirmed"), &answers);
            assert_eq!(got.is_ok(), c["excused"].as_bool().unwrap(), "{}: {got:?}", c["name"]);
        }
        for c in v["sign"].as_array().unwrap() {
            let may = deposits_core::vault_spend::may_sign_on_lapse(n(c, "h"), n(c, "w"), n(c, "tip"));
            assert_eq!(may, c["may"].as_bool().unwrap(), "{c}");
        }
    }

    /// The shared vector's records: the encoding, and the bounds at decode.
    #[test]
    fn an_answer_record_decodes_within_its_bounds() {
        for c in vector()["records"].as_array().unwrap() {
            let bytes = match c["message_hex"].as_str() {
                Some(h) => hex::decode(h).unwrap(),
                None => {
                    let (entries, each) = (c["entries"].as_u64().unwrap(), c["each"].as_u64().unwrap() as usize);
                    let mut blob = Vec::new();
                    for _ in 0..entries {
                        blob.extend_from_slice(&(each as u32).to_be_bytes());
                        blob.extend(std::iter::repeat_n(0xab, each));
                    }
                    if c["truncate"].as_bool() == Some(true) {
                        blob.pop();
                    }
                    // the op with that answer field, as the encoder writes the rest
                    let op = LedgerOperation::QuorumChallengeAnswer {
                        challenged_ledger_id: [1; 32],
                        challenged_txid: [2; 32],
                        challenged_anchor: [3; 32],
                        challenge_answer: vec![vec![0]],
                    };
                    let head = op.tlv_encode();
                    // replace the 376 field (the last) with ours
                    let at = head.windows(3).rposition(|w| w == [0xfd, 0x01, 0x78]).unwrap();
                    let mut m = head[..at].to_vec();
                    m.extend_from_slice(&[0xfd, 0x01, 0x78]);
                    let len = blob.len();
                    match len {
                        0..=0xfc => m.push(len as u8),
                        0xfd..=0xffff => {
                            m.push(0xfd);
                            m.extend_from_slice(&(len as u16).to_be_bytes());
                        }
                        _ => {
                            m.push(0xfe);
                            m.extend_from_slice(&(len as u32).to_be_bytes());
                        }
                    }
                    m.extend(blob);
                    m
                }
            };
            let got = LedgerOperation::tlv_decode(&bytes);
            assert_eq!(got.is_ok(), c["decodes"].as_bool().unwrap(), "{}: {got:?}", c["name"]);
            if let (Ok(op), Some(h)) = (&got, c["message_hex"].as_str()) {
                assert_eq!(hex::encode(op.tlv_encode()), h, "{}: encoded again", c["name"]);
                let LedgerOperation::QuorumChallengeAnswer { challenged_ledger_id, challenged_txid, challenged_anchor, challenge_answer } = op else {
                    panic!("{}: another operation", c["name"]);
                };
                assert_eq!(hex::encode(challenged_ledger_id), c["ledger"].as_str().unwrap());
                assert_eq!(hex::encode(challenged_txid), c["txid"].as_str().unwrap());
                assert_eq!(hex::encode(challenged_anchor), c["anchor"].as_str().unwrap());
                let answer: Vec<String> = challenge_answer.iter().map(hex::encode).collect();
                let want: Vec<String> = (c["answer"].as_array().unwrap().iter())
                    .map(|a| a.as_str().unwrap().to_string())
                    .collect();
                assert_eq!(answer, want);
            }
        }
    }
}

#[cfg(test)]
mod record_tests {
    use super::super::acquisition_tests::{kp, with_vault};
    use super::super::test_net::TestNet;
    use deposits_core::messages::LedgerOperation;
    use deposits_core::vault_spend::answer_record_date;
    use deposits_core::TlvEncode;

    /// What makes an answer record count, and what does not: a judge skips every other, never throws.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_answer_record_counts_only_as_its_rules_say() {
        let net = TestNet::new(1000).await;
        let (a, m1, m2, m3) = (kp(41), kp(42), kp(43), kp(44));
        let seats: Vec<_> = [m1, m2, m3].iter().map(|k| (*k, "ef".repeat(32))).collect();
        let chain = with_vault(&net, &a, "bcrt1qanswerer", &seats, 9000, 20_000_000_000, 30_000_000_000);
        let (spent, txid, anchor) = ([5u8; 32], [6u8; 32], [7u8; 32]);
        let op = |answer: Vec<Vec<u8>>, txid: [u8; 32]| LedgerOperation::QuorumChallengeAnswer {
            challenged_ledger_id: spent,
            challenged_txid: txid,
            challenged_anchor: anchor,
            challenge_answer: answer,
        };
        let record = |o: LedgerOperation, cosigners: &[&bitcoin::secp256k1::Keypair]| {
            let mut c = chain.clone();
            c.push(&a, o, 1050, cosigners);
            c.updates.last().unwrap().clone()
        };
        let answer = vec![chain.updates[0].tlv_encode()];
        let signers = [a.x_only_public_key().0, m1.x_only_public_key().0];
        let date = |r: &deposits_core::SignedLedgerUpdate, signers: &[bitcoin::secp256k1::XOnlyPublicKey], answers: bool| {
            answer_record_date(r, &chain.updates, &spent, &txid, &anchor, signers, |u| answers && !u.is_empty())
        };
        let good = record(op(answer.clone(), txid), &[&m1, &m2]);
        assert_eq!(date(&good, &signers, true), Ok(1050));
        // a party the spend does not name as a signer
        let stranger = [m1.x_only_public_key().0];
        assert!(date(&good, &stranger, true).is_err());
        // an answer that answers nothing
        assert!(date(&good, &signers, false).is_err());
        // a record of another spend
        assert!(date(&record(op(answer.clone(), [8; 32]), &[&m1, &m2]), &signers, true).is_err());
        // under its threshold
        assert!(date(&record(op(answer.clone(), txid), &[&m1]), &signers, true).is_err());
        // past its bounds: it does not decode
        let many = vec![vec![0u8]; deposits_core::messages::MAX_CHALLENGE_ANSWER_UPDATES + 1];
        let e = date(&record(op(many, txid), &[&m1, &m2]), &signers, true).unwrap_err();
        assert!(e.contains("undecodable"), "{e}");
        // undecodable updates inside: none answers
        assert!(date(&record(op(vec![vec![0xff; 4]], txid), &[&m1, &m2]), &signers, true).is_err());
        // not on the chain the judge holds of it
        let short: Vec<_> = chain.updates[..chain.updates.len() - 1].to_vec();
        assert!(answer_record_date(&good, &short, &spent, &txid, &anchor, &signers, |_| true).is_err());
    }

    /// The residual of decision 48 (c′), and its bound. An answerer whose own quorum colludes dates its
    /// record as it likes: it saves itself, and it convicts every judge that confiscated in good faith,
    /// having read no record, past its H + w + 2t + 1. It cannot date one below the last update its
    /// ledger had already published: a ledger that moved on past H + w + t can backdate nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_colluding_answering_quorum_backdates_only_to_its_own_tip() {
        use deposits_core::vault_spend::lapse_excused;
        let net = TestNet::new(1000).await;
        let (a, m1, m2, m3) = (kp(51), kp(52), kp(53), kp(54));
        let seats: Vec<_> = [m1, m2, m3].iter().map(|k| (*k, "ef".repeat(32))).collect();
        let chain = with_vault(&net, &a, "bcrt1qcolluder", &seats, 9000, 20_000_000_000, 30_000_000_000);
        let (spent, txid, anchor) = ([5u8; 32], [6u8; 32], [7u8; 32]);
        let (h, w, t) = (1000u32, 72u32, deposits_core::vault_spend::DATE_TOLERANCE);
        let op = LedgerOperation::QuorumChallengeAnswer {
            challenged_ledger_id: spent,
            challenged_txid: txid,
            challenged_anchor: anchor,
            challenge_answer: vec![chain.updates[0].tlv_encode()],
        };
        let signers = [a.x_only_public_key().0];
        let tip = chain.updates.last().unwrap().block_height;
        assert!(tip <= h + w + t, "the fixture's ledger last moved at {tip}");
        // written at block 1300, long after a confiscation confirmed at h + w + 2t + 1, dated h + w + t
        let mut c = chain.clone();
        c.push(&a, op.clone(), h + w + t, &[&m1, &m2]);
        let backdated = c.updates.last().unwrap().clone();
        let dated = answer_record_date(&backdated, &chain.updates, &spent, &txid, &anchor, &signers, |_| true);
        assert_eq!(dated, Ok(h + w + t), "nothing tells a backdated record from a timely one");
        assert!(lapse_excused(h, w, h + w + 2 * t + 1, &[h + w + t]).is_err(), "so no judge is excused");
        // the same quorum, its ledger having moved on at h + w + t + 1: no date at or before h + w + t
        let mut moved = chain.clone();
        moved.push(&a, LedgerOperation::QuorumChallenge { challenged_ledger_id: [9; 32], challenged_txid: [9; 32], challenged_anchor: [9; 32] }, h + w + t + 1, &[&m1, &m2]);
        let mut c = moved.clone();
        c.push(&a, op.clone(), h + w + t, &[&m1, &m2]);
        let late = c.updates.last().unwrap().clone();
        let e = answer_record_date(&late, &moved.updates, &spent, &txid, &anchor, &signers, |_| true).unwrap_err();
        assert!(e.contains("below its predecessor"), "{e}");
        // nor beside it, at the sequence of the update it published
        let mut beside = chain.clone();
        beside.push(&a, op.clone(), h + w + t, &[&m1, &m2]);
        let sibling = beside.updates.last().unwrap().clone();
        assert_eq!(sibling.sequence_number, moved.updates.last().unwrap().sequence_number);
        let seated = std::collections::HashMap::from([(a.x_only_public_key().0, hex::encode(chain.id))]);
        assert_eq!(super::on_its_seat(&sibling, &seated, &[]), Ok(()));
        let e = super::on_its_seat(&sibling, &seated, &moved.updates).unwrap_err();
        assert!(e.contains("another update at its sequence"), "{e}");
        // a disputant's fork of the ledger at that sequence is no equivocation of the answerer's
        let mut fork = chain.clone();
        fork.push(&m3, LedgerOperation::QuorumChallenge { challenged_ledger_id: [8; 32], challenged_txid: [8; 32], challenged_anchor: [8; 32] }, h + w + t + 2, &[]);
        assert_eq!(super::on_its_seat(&sibling, &seated, &fork.updates), Ok(()));
        // nor on a ledger opened afterwards, every update of it dated back
        let fresh = with_vault(&net, &a, "bcrt1qfresh", &seats, 9000, 20_000_000_000, 30_000_000_000);
        let mut c = fresh.clone();
        c.push(&a, op.clone(), h + w + t, &[&m1, &m2]);
        let elsewhere = c.updates.last().unwrap().clone();
        assert!(answer_record_date(&elsewhere, &fresh.updates, &spent, &txid, &anchor, &signers, |_| true).is_ok());
        let e = super::on_its_seat(&elsewhere, &seated, &[]).unwrap_err();
        assert!(e.contains("seated"), "{e}");
    }

    /// Who must collude: the operator and a strict majority of its seated ledger's quorum, for a record
    /// dated before that quorum's expiry. It is no establishment operation (DEP-05 §Lifecycle): past
    /// `quorum_expiry` no threshold cosigns it, so no record dated there counts (the fixture's expiry
    /// is 9000).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn who_must_collude_is_a_majority_before_its_quorums_expiry() {
        let net = TestNet::new(1000).await;
        let (a, m1, m2, m3) = (kp(71), kp(72), kp(73), kp(74));
        let seats: Vec<_> = [m1, m2, m3].iter().map(|k| (*k, "ef".repeat(32))).collect();
        let chain = with_vault(&net, &a, "bcrt1qlapsed", &seats, 9000, 20_000_000_000, 30_000_000_000);
        let op = LedgerOperation::QuorumChallengeAnswer {
            challenged_ledger_id: [5; 32],
            challenged_txid: [6; 32],
            challenged_anchor: [7; 32],
            challenge_answer: vec![chain.updates[0].tlv_encode()],
        };
        let signers = [a.x_only_public_key().0];
        let dated = |height: u32, cosigners: &[&bitcoin::secp256k1::Keypair]| {
            let mut c = chain.clone();
            c.push(&a, op.clone(), height, cosigners);
            let r = c.updates.last().unwrap().clone();
            answer_record_date(&r, &chain.updates, &[5; 32], &[6; 32], &[7; 32], &signers, |_| true).is_ok()
        };
        assert!(!dated(8999, &[&m1]), "one of three is no majority");
        assert!(dated(8999, &[&m1, &m2]), "two of three are");
        for late in [9000, 9720, 13032, 17064] {
            assert!(!dated(late, &[&m1, &m2, &m3]), "dated {late}, past the quorum's expiry");
            assert!(!dated(late, &[]), "nor its operator alone at {late}");
        }
    }

    /// A record on a ledger with no quorum is its operator's word alone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_answer_record_needs_a_quorum() {
        let a = kp(61);
        let bare = super::super::test_net::Chain::open(&a, "bcrt1qbare", 0, 0);
        let op = LedgerOperation::QuorumChallengeAnswer {
            challenged_ledger_id: [5; 32],
            challenged_txid: [6; 32],
            challenged_anchor: [7; 32],
            challenge_answer: vec![bare.updates[0].tlv_encode()],
        };
        let mut c = bare.clone();
        c.push(&a, op, 1050, &[]);
        let r = c.updates.last().unwrap().clone();
        let e = answer_record_date(&r, &bare.updates, &[5; 32], &[6; 32], &[7; 32], &[a.x_only_public_key().0], |_| true)
            .unwrap_err();
        assert!(e.contains("no quorum"), "{e}");
    }
}
