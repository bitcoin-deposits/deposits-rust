//! Cooperative refund handler — last-resort path for ledgers whose
//! reserves UTXO was never funded on-chain (NeverFunded). In that
//! state the standard confiscation TX can't run (nothing to spend),
//! so armed disputants instead pool their declared replacement
//! collateral into a single anchor TX whose output is the same
//! lottery script the standard confiscation would have produced.
//! From there, `recovery reveal` and `recovery lottery-claim` run
//! unchanged.
//!
//! Triggered manually via `deposits-node recovery refund <ledger_id>`.
//! Each armed disputant's daemon signs only its own RC input after:
//!   1. confirming the ledger's reserves UTXO is genuinely NeverFunded
//!      (refuses if funded — the standard flow applies);
//!   2. re-deriving the expected lottery output script from this
//!      ledger's DisputeArmed history and verifying the proposed TX
//!      pays out to that script;
//!   3. matching the requested input to one of the disputant RC
//!      declarations on the relay (only signs if THIS daemon's
//!      own RC is among them);
//!   4. recomputing the BIP143 P2WPKH sighash and comparing to the
//!      caller's claim.

use super::super::*;

impl Node {
    /// Whether nothing sits at a ledger's reserves address. Not being able to look is no evidence
    /// that nothing is there.
    pub(crate) fn reserves_never_funded(&self, address: &str) -> Result<(), String> {
        if address.is_empty() {
            return Ok(());
        }
        let unsure =
            |e: String| format!("cannot tell whether the reserves at {address} are funded: {e}");
        let spk = address
            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .and_then(|a| a.require_network(self.wallet.network()))
            .map_err(|e| unsure(e.to_string()))?
            .script_pubkey();
        match self.wallet.chain_backend().find_unspent_output_at(&spk) {
            Ok(None) => Ok(()),
            Ok(Some(_)) => Err(
                "reserves UTXO has unspent funds — use standard confiscation, not refund".into(),
            ),
            Err(e) => Err(unsure(e.to_string())),
        }
    }

    pub(crate) async fn process_cooperative_refund_sign_request(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> (bool, Option<String>, Option<String>) {
        use bitcoin::sighash::{EcdsaSighashType, SighashCache};
        use bitcoin::{Amount, Transaction};
        use deposits_core::messages::LedgerOperation;
        use deposits_core::tapscript_reserves::{LotteryParticipant, LotteryScriptBuilder};
        use deposits_core::types::LedgerState;
        use deposits_core::{SignedLedgerUpdate, TlvDecode};
        use deposits_signer_api::{SigPurpose, SignContext};

        let ledger_prefix = &request.ledger_id[..16.min(request.ledger_id.len())];

        // 1. Parse required params: unsigned_tx (hex), input_index (u64),
        //    sighash (hex).
        let unsigned_tx_hex = match request.params.get("unsigned_tx").and_then(|v| v.as_str()) {
            Some(h) => h,
            None => return (false, None, Some("missing unsigned_tx".into())),
        };
        let input_index = match request.params.get("input_index").and_then(|v| v.as_u64()) {
            Some(i) => i as usize,
            None => return (false, None, Some("missing input_index".into())),
        };
        let claimed_sighash_hex = match request.params.get("sighash").and_then(|v| v.as_str()) {
            Some(h) => h,
            None => return (false, None, Some("missing sighash".into())),
        };

        let tx_bytes = match hex::decode(unsigned_tx_hex) {
            Ok(b) => b,
            Err(e) => return (false, None, Some(format!("unsigned_tx hex: {}", e))),
        };
        let proposed_tx: Transaction = match bitcoin::consensus::encode::deserialize(&tx_bytes) {
            Ok(t) => t,
            Err(e) => return (false, None, Some(format!("unsigned_tx parse: {}", e))),
        };
        let claimed_sighash: [u8; 32] = match hex::decode(claimed_sighash_hex) {
            Ok(b) if b.len() == 32 => {
                let mut a = [0u8; 32];
                a.copy_from_slice(&b);
                a
            }
            _ => return (false, None, Some("sighash must be 32-byte hex".into())),
        };

        if input_index >= proposed_tx.input.len() {
            return (
                false,
                None,
                Some(format!(
                    "input_index {} out of range for {}-input TX",
                    input_index,
                    proposed_tx.input.len()
                )),
            );
        }
        if proposed_tx.output.len() != 1 {
            return (
                false,
                None,
                Some(format!(
                    "expected exactly 1 output, got {}",
                    proposed_tx.output.len()
                )),
            );
        }

        // 2. NeverFunded gate — refuse if reserves UTXO exists on-chain.
        //    The standard confiscation path covers funded ledgers; the
        //    cooperative refund is reserved for the case where no
        //    reserves UTXO ever materialized (e.g. quorum began but the
        //    on-chain funding TX never confirmed).
        //
        //    `resolve_ledger_id` can land on the fork compound key
        //    instead of the bare 64-char ledger_id (HashMap key order
        //    is unpredictable when both share a prefix), so normalize
        //    to the first 64 chars before looking up the fork.
        let main_ledger_id = if request.ledger_id.len() > 64 {
            request.ledger_id[..64].to_string()
        } else {
            request.ledger_id.clone()
        };
        let our_fork_key = match self.handler.find_our_fork(&main_ledger_id) {
            Some(k) => k,
            None => return (false, None, Some("no fork-branch for this ledger".into())),
        };
        let (is_armed, reserves_addr_str) = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            match ledgers.get(&our_fork_key) {
                Some(arc) => {
                    let l = arc.read().unwrap();
                    (
                        l.state.dispute_state == deposits_core::types::DisputeState::Armed,
                        l.state.reserves_key.clone(),
                    )
                }
                None => (false, String::new()),
            }
        };
        if !is_armed {
            return (
                false,
                None,
                Some("our fork-branch is not DisputeArmed".into()),
            );
        }
        if let Err(why) = self.reserves_never_funded(&reserves_addr_str) {
            return (false, None, Some(why));
        }

        // 3. Reconstruct the lottery output from DisputeArmed history.
        //    Paginated fetch — bloated forks need full pages.
        let mut updates: Vec<SignedLedgerUpdate> = self
            .fetch_settled_updates(main_ledger_id.as_str())
            .await;
        if updates.is_empty() {
            return (false, None, Some("relay returned no events".into()));
        }
        updates.sort_by_key(|u| (u.sequence_number, u.operator_id));

        let Some(custody) = deposits_core::custody::Custody::of(&updates) else {
            return (false, None, Some("no LedgerOpen at seq 0".into()));
        };

        // The latest QuorumBegin of the operator in force: one has to exist
        // (we don't need a specific last_valid_sequence for the lottery
        // rebuild — any RC-bearing DisputeArmed post-dispute is in-scope).
        let qb_members: Vec<bitcoin::secp256k1::PublicKey> = match custody
            .quorum_begin_at(&updates, u64::MAX)
            .and_then(|u| LedgerOperation::tlv_decode(&u.message).ok())
        {
            Some(LedgerOperation::QuorumBegin { quorum_members, .. }) => {
                quorum_members.iter().map(|m| m.pubkey).collect()
            }
            _ => Vec::new(),
        };
        if qb_members.is_empty() {
            return (false, None, Some("no QuorumBegin observed".into()));
        }

        // Participants: the DEP-03 eligibility cut (sorted), and the collateral it found each of
        // them to hold on chain. Not every arm's declaration: a stranger's, naming a member's coin,
        // took that member's place and it refused to sign for its own (found 2026-12-16).
        let set = match self.lottery_armer_set(main_ledger_id.as_str()).await {
            Ok(set) => set,
            Err(e) => return (false, None, Some(format!("lottery participants: {}", e))),
        };
        let rc_by_outpoint = collateral_by_outpoint(&set);
        let participants: Vec<LotteryParticipant> = set.lottery_participants();
        if participants.is_empty() {
            return (
                false,
                None,
                Some(format!(
                    "only {} lottery participants — refusing",
                    participants.len()
                )),
            );
        }

        // DEP-06: the recovery voters of the vault's governing QuorumBegin (≤ the fork point).
        let Some((recovery_voters, recovery_threshold)) =
            Box::pin(self.lottery_voters(&updates)).await
        else {
            return (
                false,
                None,
                Some(
                    "no QuorumBegin by the operator at or before the fork point"
                        .to_string(),
                ),
            );
        };
        let lottery_builder = LotteryScriptBuilder::new(
            participants,
            recovery_voters,
            recovery_threshold,
            self.wallet.network(),
        );
        let lottery_output = match lottery_builder.build() {
            Ok(o) => o,
            Err(e) => {
                return (
                    false,
                    None,
                    Some(format!("rebuild lottery output: {:?}", e)),
                )
            }
        };
        let expected_lottery_script = lottery_output.address.script_pubkey();

        if proposed_tx.output[0].script_pubkey != expected_lottery_script {
            return (
                false,
                None,
                Some("output script_pubkey ≠ rebuilt lottery script".into()),
            );
        }

        // 4. Every input MUST match a declared RC outpoint, and inputs
        //    MUST be sorted by (txid bytes, vout) for deterministic TX
        //    bytes across callers.
        let mut prev_key: Option<(Vec<u8>, u32)> = None;
        let mut total_input_value: u64 = 0;
        for (i, txin) in proposed_tx.input.iter().enumerate() {
            let txid = txin.previous_output.txid;
            let vout = txin.previous_output.vout;
            let (_, amount) = match rc_by_outpoint.get(&(txid, vout)) {
                Some(v) => v,
                None => {
                    return (
                        false,
                        None,
                        Some(format!(
                            "input {} ({}:{}) does not match any DisputeArmed RC",
                            i, txid, vout
                        )),
                    );
                }
            };
            total_input_value = total_input_value.saturating_add(*amount);

            let raw: [u8; 32] = *txid.as_ref();
            let key = (raw.to_vec(), vout);
            if let Some(prev) = &prev_key {
                if &key <= prev {
                    return (
                        false,
                        None,
                        Some(format!("inputs not sorted by (txid,vout) at index {}", i)),
                    );
                }
            }
            prev_key = Some(key);
        }

        // 5. Fee bound: deterministic — 200 sats fixed overhead + 100
        //    per input (rough 2 sat/vbyte cover for P2WPKH inputs and
        //    one Taproot output). Each side computes the same number.
        let expected_fee = expected_cooperative_refund_fee(proposed_tx.input.len());
        let output_value = proposed_tx.output[0].value.to_sat();
        let actual_fee = match total_input_value.checked_sub(output_value) {
            Some(f) => f,
            None => return (false, None, Some("output exceeds inputs".into())),
        };
        if actual_fee != expected_fee {
            return (
                false,
                None,
                Some(format!(
                    "fee {} ≠ expected {} (deterministic schedule)",
                    actual_fee, expected_fee
                )),
            );
        }

        // 6. Find the input asking US to sign — its previous_output MUST
        //    map to OUR operator pubkey via the RC declaration.
        let our_pk = self.node_id;
        let our_input = &proposed_tx.input[input_index];
        let our_rc = match rc_by_outpoint.get(&(
            our_input.previous_output.txid,
            our_input.previous_output.vout,
        )) {
            Some(rc) => rc,
            None => {
                return (
                    false,
                    None,
                    Some(format!("input {} not in our RC table", input_index)),
                )
            }
        };
        if !deposits_core::acceptance::same_party(&our_rc.0, &our_pk) {
            return (
                false,
                None,
                Some(format!(
                    "input {} RC belongs to {}, not us",
                    input_index,
                    &our_rc.0.to_string()[..16]
                )),
            );
        }

        // 7. Re-derive the BIP143 P2WPKH sighash for OUR input, over the script our pledged coin
        //    has on the chain and the value it holds, and compare to the caller's claim. The coin is a P2WPKH of our key
        //    in the form our wallet has, whichever form the ledger seats us in.
        let our_coin =
            match pledged_coin(self.wallet.chain_backend().as_ref(), &our_input.previous_output) {
                Ok(c) => c,
                Err(e) => return (false, None, Some(e)),
            };
        let our_script = our_coin.script_pubkey.clone();
        let Some(coin_key) = self.own_p2wpkh_form(&our_script) else {
            return (
                false,
                None,
                Some(format!("input {} is not a P2WPKH output of our key: we cannot sign for it", input_index)),
            );
        };
        let mut cache = SighashCache::new(&proposed_tx);
        let sighash = match cache.p2wpkh_signature_hash(
            input_index,
            &our_script,
            our_coin.value,
            EcdsaSighashType::All,
        ) {
            Ok(h) => h,
            Err(e) => return (false, None, Some(format!("sighash: {}", e))),
        };
        let sighash_bytes: [u8; 32] = *sighash.as_ref();
        if sighash_bytes != claimed_sighash {
            return (
                false,
                None,
                Some("claimed sighash ≠ re-derived sighash".into()),
            );
        }

        // 8. Sign — ECDSA over the P2WPKH sighash, valid under the key the coin commits to.
        let sig = match crate::node::self_key::sign_p2wpkh_digest(
            &*self.handler.signer,
            &self.node_id,
            &coin_key,
            sighash_bytes,
        ) {
            Ok(s) => s,
            Err(e) => return (false, None, Some(format!("ecdsa_sign_sighash: {}", e))),
        };
        let sig_der = sig.serialize_der();
        // `pubkey` is what the witness carries: the 33 bytes the coin commits to.
        let result = serde_json::json!({
            "signer": hex::encode(self.node_id.serialize()),
            "input_index": input_index,
            "signature_der": hex::encode(sig_der.as_ref()),
            "pubkey": hex::encode(coin_key.serialize()),
        });

        tracing::info!(
            "Signed cooperative_refund input {} for ledger {}",
            input_index,
            ledger_prefix
        );
        (true, Some(result.to_string()), None)
    }
}

/// The coin a refund's input spends, as the chain has it: a refund input is signed for the pledged
/// coin's own scriptPubKey and value. BIP-143 commits to both, and neither is what the ledger
/// says: the script is no function of the key the ledger names the pledger by (the declaration
/// names an outpoint the pledger controls, DEP-03 §"Replacement collateral declaration": a coin
/// of its wallet, a P2WPKH of all 33 bytes of the key the wallet has, whichever form the ledger
/// seats), and the coin may hold more than the arm declared (the cut asks only that it hold no
/// less).
pub fn pledged_coin(
    chain: &dyn crate::chain_backend::ChainBackend,
    outpoint: &bitcoin::OutPoint,
) -> Result<bitcoin::TxOut, String> {
    let tx = chain
        .get_tx(&outpoint.txid)
        .map_err(|e| format!("not yet: the chain was not read for the pledge {outpoint}: {e}"))?
        .ok_or_else(|| format!("the pledge {outpoint} is not on our chain"))?;
    tx.output
        .get(outpoint.vout as usize)
        .cloned()
        .ok_or_else(|| format!("the pledge {outpoint} does not exist"))
}

/// One input of a cooperative refund: a participant's pledged coin.
#[derive(Clone, Debug)]
pub struct RefundInput {
    pub outpoint: bitcoin::OutPoint,
    /// what its arm declared: what the refund counts of it
    pub amount: u64,
    pub owner: bitcoin::secp256k1::PublicKey,
    /// what the input's BIP-143 digest commits to: the coin's script and what it holds
    pub script: bitcoin::ScriptBuf,
    pub value: u64,
}

/// The inputs of the cooperative refund of a lottery's participants, in the transaction's order
/// (by txid bytes, then vout). Every participant pledged a coin, or there is no refund.
pub fn refund_inputs(
    chain: &dyn crate::chain_backend::ChainBackend,
    set: &crate::node::armers::ArmerSet,
) -> Result<Vec<RefundInput>, String> {
    use bitcoin::hashes::Hash;
    let mut inputs = Vec::new();
    for a in &set.participants {
        let Some(rc) = a.collateral.as_ref() else {
            return Err(format!(
                "participant {} declared no replacement collateral: nothing of its to refund from",
                &a.key.to_string()[..16]
            ));
        };
        let outpoint = bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array(rc.txid), rc.vout);
        let coin = pledged_coin(chain, &outpoint)?;
        inputs.push(RefundInput {
            outpoint,
            amount: rc.amount,
            owner: a.key,
            script: coin.script_pubkey,
            value: coin.value.to_sat(),
        });
    }
    inputs.sort_by(|a, b| {
        let (at, bt): ([u8; 32], [u8; 32]) = (*a.outpoint.txid.as_ref(), *b.outpoint.txid.as_ref());
        at.cmp(&bt).then(a.outpoint.vout.cmp(&b.outpoint.vout))
    });
    Ok(inputs)
}

/// The unsigned cooperative refund of `inputs` to the lottery's script: the pledges as declared,
/// less the scheduled fee. What a coin holds beyond its declaration is in no output: it goes with
/// the fee, a loss to its pledger alone.
pub fn refund_transaction(
    inputs: &[RefundInput],
    lottery_script: bitcoin::ScriptBuf,
) -> Result<bitcoin::Transaction, String> {
    let total: u64 = inputs.iter().map(|s| s.amount).sum();
    let value = total
        .checked_sub(expected_cooperative_refund_fee(inputs.len()))
        .ok_or("total RC inputs less than required fee")?;
    Ok(bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: inputs
            .iter()
            .map(|s| bitcoin::TxIn {
                previous_output: s.outpoint,
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: bitcoin::Witness::new(),
            })
            .collect(),
        output: vec![bitcoin::TxOut { value: bitcoin::Amount::from_sat(value), script_pubkey: lottery_script }],
    })
}

/// The BIP-143 digest each input of the refund `tx` is signed over.
pub fn refund_sighashes(tx: &bitcoin::Transaction, inputs: &[RefundInput]) -> Result<Vec<[u8; 32]>, String> {
    let mut cache = bitcoin::sighash::SighashCache::new(tx);
    inputs
        .iter()
        .enumerate()
        .map(|(i, s)| {
            cache
                .p2wpkh_signature_hash(i, &s.script, bitcoin::Amount::from_sat(s.value), bitcoin::sighash::EcdsaSighashType::All)
                .map(|h| *h.as_ref())
                .map_err(|e| format!("sighash for input {i}: {e}"))
        })
        .collect()
}

/// The coins a cooperative refund spends: what each participant of the lottery pledged, as
/// (whose, sats).
fn collateral_by_outpoint(
    set: &crate::node::armers::ArmerSet,
) -> std::collections::HashMap<(bitcoin::Txid, u32), (bitcoin::secp256k1::PublicKey, u64)> {
    use bitcoin::hashes::Hash;
    set.participants
        .iter()
        .filter_map(|a| {
            let rc = a.collateral.as_ref()?;
            let txid = bitcoin::Txid::from_byte_array(rc.txid);
            Some(((txid, rc.vout), (a.key, rc.amount)))
        })
        .collect()
}

/// Deterministic fee schedule shared by CLI builder and daemon
/// verifier. Both sides MUST agree byte-for-byte or the cosign
/// fails. Rough envelope: 200 sats fixed + 100 sats per P2WPKH
/// input — about 2 sat/vbyte at typical sizes, well within the
/// safety margin for never-funded-quorum manual recovery.
pub fn expected_cooperative_refund_fee(input_count: usize) -> u64 {
    200u64 + 100u64 * (input_count as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::armers::{Armer, ArmerSet};
    use deposits_core::messages::ReplacementCollateral;
    use deposits_core::tapscript_reserves::LotteryParticipant;

    /// An arm the cut left out names a participant's coin: the coin is still the participant's, and
    /// the sats are the ones it declared.
    #[test]
    fn an_excluded_arm_takes_no_participants_coin() {
        let arm = |seed: u8, amount: u64| {
            let sk = bitcoin::secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap();
            let key = sk.public_key(&bitcoin::secp256k1::Secp256k1::new());
            let xonly = key.x_only_public_key().0;
            Armer {
                key,
                participant: LotteryParticipant::new(xonly, [seed; 20], "t".into()),
                arm_height: 1,
                arm_seq: 1,
                digest: [0; 32],
                collateral: Some(ReplacementCollateral {
                    txid: [7; 32],
                    vout: 0,
                    amount,
                }),
            }
        };
        let (member, stranger) = (arm(1, 50_000), arm(2, 90_000));
        let set = ArmerSet {
            participants: vec![member.clone()],
            excluded: vec![(stranger, "below the floor".into())],
            ..Default::default()
        };
        let coins = collateral_by_outpoint(&set);
        let coin = (
            <bitcoin::Txid as bitcoin::hashes::Hash>::from_byte_array([7; 32]),
            0,
        );
        assert_eq!(coins.len(), 1);
        assert_eq!(coins[&coin], (member.key, 50_000));
    }
}
