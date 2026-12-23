//! DEP-06 §Residue, decision 51, ruled 2026-12-22 ("no point waiting if it doesn't help").
//!
//! A member whose arm the claim counted can record a payment between its entry and its arm and keep
//! the record back: the winner walks the arm back, finds a gap, and owes nothing it can see. Once the
//! residue is due the member shows the record, and every judge convicted the winner of a debt it
//! could not have seen. So the winner's time runs from a judge's first sight of a record beneath a
//! counted arm, which the judge publishes, the record and the updates from it to the arm: one `T`
//! for a winner and a payment, kept. A gap beneath a counted arm is no verdict; the winner claims
//! regardless and keeps asking. Mirrors cl-deposits' `winner-time-verdict`; vector `winner_time.json`.

use bitcoin::hashes::Hash as _;
use deposits_core::fraud::{FraudEvidence, FraudProof, WinnerTime};
use deposits_core::messages::LedgerOperation;
use deposits_core::{SignedLedgerUpdate, TlvDecode};

/// The updates among `pool` from each `ObligationRecord` carrying `json` on to the arm after it, by
/// its author: what a judge publishes when it first sees a record beneath a counted arm.
pub(crate) fn kept_record_chain(pool: &[SignedLedgerUpdate], json: &[u8]) -> Vec<SignedLedgerUpdate> {
    use std::collections::{HashMap, HashSet};
    let mut children: HashMap<([u8; 32], [u8; 32]), &SignedLedgerUpdate> = HashMap::new();
    for u in pool {
        let by = u.operator_id.x_only_public_key().0.serialize();
        children.entry((u.previous_hash, by)).or_insert(u);
    }
    let (mut out, mut seen) = (Vec::new(), HashSet::new());
    for r in pool {
        let carries = matches!(LedgerOperation::tlv_decode(&r.message),
            Ok(LedgerOperation::ObligationRecord { uncredited_proof: Some(j), .. }) if j == json);
        if !carries {
            continue;
        }
        let by = r.operator_id.x_only_public_key().0.serialize();
        let mut at = Some(r);
        for _ in 0..64 {
            let Some(u) = at else { break };
            if seen.insert(u.chain_hash()) {
                out.push(u.clone());
            }
            if matches!(LedgerOperation::tlv_decode(&u.message), Ok(LedgerOperation::DisputeArmed { .. })) {
                break;
            }
            at = children.get(&(u.chain_hash(), by)).copied();
        }
    }
    out
}

impl crate::node::Node {
    /// Decision 51 on an `UnhonouredObligation` that verifies against `history`, the winner's chain: a
    /// payment on record only beneath an arm the claim counted, not on that chain, gives the winner its
    /// `service_response_blocks` from our first sight of it ([`deposits_core::fraud::winner_time`]). We
    /// publish the record and the updates from it to the arm (among `forks`) when we first see it, and
    /// have no verdict before `T`, nor on an update the winner signed before it.
    pub(crate) async fn winner_time_verdict(
        &self,
        proof: &FraudProof,
        history: &[SignedLedgerUpdate],
        forks: &[SignedLedgerUpdate],
    ) -> Result<(), String> {
        let FraudEvidence::UnhonouredObligation { uncredited_proof, acquire_update, proof_update, .. } =
            &proof.evidence
        else {
            return Ok(());
        };
        if uncredited_proof.is_empty() {
            return Ok(());
        }
        let decode = |h: &str| {
            hex::decode(h)
                .ok()
                .and_then(|b| SignedLedgerUpdate::tlv_decode(&b).ok())
                .ok_or_else(|| "UnhonouredObligation: an update it names does not decode".to_string())
        };
        let (au, pu) = (decode(acquire_update)?, decode(proof_update)?);
        let json = uncredited_proof.as_bytes();
        let aseq = au.sequence_number;
        let own = deposits_core::fraud::recorded_payments(history, aseq, &[], &[]);
        if own.iter().any(|j| j == json) {
            return Ok(()); // on its own chain: it had it all along
        }
        let srb = deposits_core::fraud::governing_service_response_blocks(history, aseq);
        let due = deposits_core::fraud::acquirer_quorum_begin(history, aseq)
            .map_or(0, |qb| deposits_core::fraud::residue_due(au.block_height, srb, qb.block_height));
        let key = format!(
            "owed:{}:{}:{}",
            proof.ledger_id.to_ascii_lowercase(),
            proof.accused.to_ascii_lowercase(),
            hex::encode(bitcoin::hashes::sha256::Hash::hash(json).to_byte_array())
        );
        let tip = self.wallet.get_block_height().unwrap_or(0);
        let (until, first) = self.with_answer_by(|held| {
            let first = !held.contains_key(&key);
            let until = *held.entry(key).or_insert(deposits_core::fraud::winner_time(tip, srb, due));
            ((until, first), first)
        });
        if first {
            let chain = kept_record_chain(forks, json);
            for u in &chain {
                if let Err(e) = self.nostr.broadcast_ledger_update_at(u, None).await {
                    tracing::warn!("publishing a record beneath a counted arm: {e}");
                }
            }
            tracing::info!(
                "a record beneath a counted arm of {}, first seen: published ({} updates); the winner may credit it until block {until} (decision 51)",
                &proof.ledger_id[..8.min(proof.ledger_id.len())],
                chain.len()
            );
        }
        match deposits_core::fraud::winner_time_stands(tip, until, pu.block_height) {
            WinnerTime::None => Err(format!(
                "UnhonouredObligation: {}the winner may credit it until block {until}, from when we first saw it on record (decision 51)",
                deposits_core::fraud::NO_VERDICT
            )),
            WinnerTime::TooEarly => Err(format!(
                "UnhonouredObligation: its proof update is dated {}, before block {until}: the winner had until then to credit it (decision 51)",
                pu.block_height
            )),
            WinnerTime::Stands => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use deposits_core::fraud::{winner_time, winner_time_stands, WinnerTime};

    #[test]
    fn a_winners_time_runs_from_a_judges_first_sight() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/winner_time.json")).unwrap();
        let n = |c: &serde_json::Value, k: &str| c[k].as_u64().unwrap() as u32;
        for c in v["time"].as_array().unwrap() {
            assert_eq!(winner_time(n(c, "first_sight"), n(c, "service_response_blocks"), n(c, "due")), n(c, "T"), "{c}");
        }
        for c in v["stands"].as_array().unwrap() {
            let got = match winner_time_stands(n(c, "tip"), n(c, "T"), n(c, "proof_update")) {
                WinnerTime::None => "none",
                WinnerTime::TooEarly => "too_early",
                WinnerTime::Stands => "stands",
            };
            assert_eq!(got, c["verdict"].as_str().unwrap(), "{c}");
        }
    }
}
