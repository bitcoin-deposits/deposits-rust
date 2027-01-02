//! DEP-23 as a key of a vault acts on it: record a `QuorumRemoval` when it holds grounds (§5),
//! gather the vault's signatures on the record and on its move (§4, §6), and publish both.
//!
//! What a key checks before it signs another key's record lives in `one_vault.rs`; a record
//! this node writes is held to the same checks, by the same functions, before it asks anyone.
//! Mirrors cl-deposits' `record-removal`, `commit-vault-record`, `sign-removal-move`,
//! `pending-removal-terms`, `drive-removal` and `note-inactive-operators`.

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::PublicKey;
use deposits_core::acceptance::same_party;
use deposits_core::fraud::{FraudProof, FraudProofType};
use deposits_core::messages::{LedgerOperation, QuorumMemberRef};
use deposits_core::types::{CosignEntry, LedgerState, SignedLedgerUpdate};
use deposits_core::{TlvDecode, TlvEncode};

use super::one_vault::{self, of_party, RemovalGrounds};
use crate::vault_chain::{ChainKey, MoveTx};

/// How long a recorder waits for the vault's keys to answer one request.
fn answer_wait() -> std::time::Duration {
    let ms = std::env::var("COSIGN_TIMEOUT_MS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(super::cosign_rounds::COSIGN_RESPONSE_SECONDS * 1000);
    std::time::Duration::from_millis(ms)
}

/// What grounds ask of a ledger as it stands (§5): the keys to remove, the reason the operator
/// leaves for, and the proofs that convict, as `removal_proofs` carries them.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct RemovalTerms {
    pub removed: Vec<PublicKey>,
    pub reason: Option<u8>,
    pub proofs: Option<String>,
}

/// `proof` accuses `state`'s operator, on this ledger. A `VaultSignatureRefusal` names the
/// ledger whose vault the key froze, and convicts it as operator of every ledger of its own.
fn accuses_operator(proof: &FraudProof, state: &LedgerState) -> bool {
    deposits_core::fraud::accused_is(&proof.accused, &state.operator_key)
        && (proof.proof_type == FraudProofType::VaultSignatureRefusal
            || proof.ledger_id == state.ledger_id_hex())
}

/// `under` and `over` are `Equivocation`s, and an update of `over` extends one of `under`.
fn proof_under(under: &FraudProof, over: &FraudProof) -> bool {
    let (Some(us), Some(os)) = (
        super::built_on::proof_updates(under),
        super::built_on::proof_updates(over),
    ) else {
        return false;
    };
    under.same_fault() != over.same_fault()
        && os
            .iter()
            .any(|o| us.iter().any(|u| o.previous_hash == u.chain_hash()))
}

/// §5: what `grounds`, with the verified `proofs` they name, ask of `state` at `height`.
/// Nothing (no key and no reason) when the removal is recorded already or the operator
/// rotated the keys out.
pub(crate) fn removal_terms(
    state: &LedgerState,
    grounds: &RemovalGrounds,
    proofs: &[FraudProof],
    height: u32,
) -> RemovalTerms {
    // an operator that sits: not vacant, and not a drawn key yet to rotate
    let sits = state.vacant.is_none() && state.seated.is_none();
    let convicted = |p: &FraudProof, k: &PublicKey| {
        p.accused_keys().contains(&k.x_only_public_key().0)
    };
    let removed: Vec<PublicKey> = state
        .vault_keys()
        .into_iter()
        .filter(|k| proofs.iter().any(|p| convicted(p, k)))
        .collect();
    // §5: a winner seated and not yet passed over is the operator. Convicted, it leaves by a
    // removal for fraud, which removes its key.
    let winner = (state.seated.as_ref())
        .filter(|_| state.seat_lapse(height.max(state.last_height)).is_none())
        .map(|s| s.key);
    let reason = if winner.is_some_and(|w| removed.contains(&w)) {
        Some(1)
    } else if sits && proofs.iter().any(|p| accuses_operator(p, state)) {
        Some(1)
    } else if sits && grounds.expired && state.quorum_expiry.is_some_and(|e| height >= e) {
        Some(3)
    } else if sits
        && grounds.inactive
        && height >= state.last_height + deposits_core::onevault::INACTIVITY_BLOCKS
    {
        Some(2)
    } else {
        None
    };
    // carry what convicts: every proof against a key removed, and (reason 1) against the
    // operator; and the fork under each, which a proof of two updates that extend different
    // updates is read against
    let mut carried: Vec<&FraudProof> = proofs
        .iter()
        .filter(|p| {
            (reason == Some(1) && accuses_operator(p, state))
                || removed.iter().any(|k| convicted(p, k))
        })
        .collect();
    let under: Vec<&FraudProof> = proofs
        .iter()
        .filter(|p| {
            !carried.iter().any(|c| c.same_fault() == p.same_fault())
                && carried.iter().any(|c| proof_under(p, c))
        })
        .collect();
    carried.extend(under);
    carried.sort_by_key(|p| super::built_on::proof_order(p));
    RemovalTerms {
        removed,
        reason,
        proofs: (!carried.is_empty())
            .then(|| serde_json::to_string(&carried).expect("proofs serialize")),
    }
}

/// The `QuorumRemoval` §5 gives for `terms` on `state`, the ledger as it stood at the update
/// the removal extends, but for what its move decides (the vault, its outpoint, the amounts
/// and the rungs: [`with_move`]).
pub(crate) fn removal_draft(state: &LedgerState, terms: &RemovalTerms) -> LedgerOperation {
    let members: Vec<PublicKey> = state.quorum_members.iter().map(|m| m.pubkey).collect();
    let standbys: Vec<PublicKey> = state.quorum_standbys.iter().map(|m| m.pubkey).collect();
    let (members_left, standbys_left) =
        deposits_core::onevault::keys_left(&members, &standbys, &terms.removed);
    let seated = state.vault_key_members();
    let named = |keys: &[PublicKey]| -> Vec<QuorumMemberRef> {
        keys.iter()
            .map(|k| QuorumMemberRef {
                pubkey: *k,
                member_ledger_id: seated
                    .iter()
                    .find(|m| m.pubkey == *k)
                    .map(|m| m.ledger_id.clone())
                    .unwrap_or_default(),
            })
            .collect()
    };
    LedgerOperation::QuorumRemoval {
        reserves_id: String::new(),
        spending_txid: [0; 32],
        new_outpoint_txid: [0; 32],
        new_outpoint_vout: 0,
        amount: 0,
        ledger_hash: state.chain_tip_hash,
        quorum_members: named(&members_left),
        quorum_standbys: named(&standbys_left),
        collateral_amount: 0,
        splice_in_outpoint: None,
        splice_in_amount: None,
        rotation_rungs: Vec::new(),
        removed_keys: terms.removed.clone(),
        removal_proofs: terms.proofs.clone(),
        vacate_reason: terms.reason,
        vacate_height: match terms.reason {
            Some(2) => Some(state.last_height),
            Some(3) => state.quorum_expiry,
            _ => None,
        },
        uncredited: Vec::new(),
    }
}

/// `draft` with the move §6 builds for it from `history` and `state`: its vault, rung 0 as
/// its outpoint, its amounts and its rungs.
pub(crate) fn with_move(
    chain: &dyn crate::vault_chain::Chain,
    history: &[SignedLedgerUpdate],
    state: &LedgerState,
    draft: LedgerOperation,
    splice_depth: u32,
) -> Result<LedgerOperation, String> {
    let ladder = one_vault::removal_ladder(
        chain,
        history,
        state,
        &draft,
        state.chain_tip_hash,
        splice_depth,
    )?;
    let first = ladder.rungs.first().ok_or("the removal leaves nothing to build")?;
    let plan = ladder.plan.as_ref().ok_or("a removal has a plan")?;
    let ids: Vec<[u8; 32]> = ladder
        .rungs
        .iter()
        .map(|t| chain.tx_id(t))
        .collect::<Result<_, _>>()?;
    let mut op = draft;
    if let LedgerOperation::QuorumRemoval {
        reserves_id,
        spending_txid,
        new_outpoint_txid,
        new_outpoint_vout,
        amount,
        collateral_amount,
        rotation_rungs,
        ..
    } = &mut op
    {
        *reserves_id = ladder.next.reserves_id.clone();
        *spending_txid = ids[0];
        *new_outpoint_txid = ids[0];
        *new_outpoint_vout = chain.vault_vout(first, &ladder.next)?;
        *amount = plan.reserves_msats;
        *collateral_amount = plan.collateral_msats;
        *rotation_rungs = ids;
    }
    Ok(op)
}

/// The proofs this process verified whose fault is one of `faults`, each fault once.
fn held_proofs(faults: &[[u8; 32]]) -> Vec<FraudProof> {
    let mut out: Vec<FraudProof> = Vec::new();
    for b in super::inbound::known_broadcasts_of(faults) {
        if !out.iter().any(|p| p.same_fault() == b.proof.same_fault()) {
            out.push(b.proof);
        }
    }
    out
}

/// Where the vault a ladder spends is paid.
fn vault_destination(ladder: &one_vault::Ladder) -> &[u8] {
    &ladder.current.vault.destination
}

/// A removal's move as its recorder gathers it: the signatures of the spent vault's keys, by
/// rung, kept from one pass to the next.
#[derive(Default)]
struct MoveSignatures {
    rungs: Vec<[u8; 32]>,
    by_key: Vec<(ChainKey, Vec<Vec<u8>>)>,
    broadcast: bool,
}

fn move_signatures() -> &'static std::sync::Mutex<std::collections::HashMap<String, MoveSignatures>>
{
    static S: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, MoveSignatures>>,
    > = std::sync::OnceLock::new();
    S.get_or_init(Default::default)
}

/// §6: input 1's witness for each rung of a removal we recorded, as the request to cosign the
/// record carried them, by data directory and rung 0's id. Held in memory only: after a
/// restart we sign again.
fn removal_splice_witnesses(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, one_vault::SpliceWitnesses>> {
    static S: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, one_vault::SpliceWitnesses>>,
    > = std::sync::OnceLock::new();
    S.get_or_init(Default::default)
}

/// A recorder that would bind the vault's keys to a move it never completes, for the tests: it
/// sends no witness for its splice-in, or signatures that are not its own.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpliceFault {
    Withheld,
    Forged,
}

#[cfg(test)]
pub(crate) fn sent_splice_witnesses(
    node: &super::Node,
    rung0: &[u8; 32],
) -> Option<one_vault::SpliceWitnesses> {
    removal_splice_witnesses()
        .lock()
        .unwrap()
        .get(&node.splice_witness_key(rung0))
        .cloned()
}

#[cfg(test)]
pub(crate) fn splice_faults(
) -> &'static std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, SpliceFault>> {
    static S: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, SpliceFault>>,
    > = std::sync::OnceLock::new();
    S.get_or_init(Default::default)
}

impl super::Node {
    /// §6: our witness for input 1, the splice-in at our own key, of every rung of `ladder`.
    pub(super) fn own_splice_witnesses(
        &self,
        ladder: &one_vault::Ladder,
    ) -> Result<one_vault::SpliceWitnesses, String> {
        let s = ladder.splice.as_ref().ok_or("the move has no splice-in")?;
        let prevout = bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(s.amount),
            script_pubkey: bitcoin::ScriptBuf::from_bytes(s.destination.clone()),
        };
        ladder
            .rungs
            .iter()
            .map(|tx| {
                let t: bitcoin::Transaction = bitcoin::consensus::encode::deserialize(&tx.0)
                    .map_err(|e| format!("the rung does not parse: {e}"))?;
                let w = self
                    .own_p2wpkh_witness(&t, 1, &prevout)
                    .map_err(|e| format!("splice-in: {e}"))?;
                Ok(w.iter().map(|i| i.to_vec()).collect())
            })
            .collect()
    }

    /// Keep `witnesses`, ours for the splice-in of the move whose rung 0 is `rung0`, to
    /// assemble it with. Returns them as the request to cosign the record carries them.
    pub(super) fn keep_splice_witnesses(
        &self,
        rung0: &[u8; 32],
        #[allow(unused_mut)] mut witnesses: one_vault::SpliceWitnesses,
    ) -> one_vault::SpliceWitnesses {
        removal_splice_witnesses()
            .lock()
            .unwrap()
            .insert(self.splice_witness_key(rung0), witnesses.clone());
        #[cfg(test)]
        match splice_faults().lock().unwrap().get(&self.data_dir).copied() {
            Some(SpliceFault::Withheld) => witnesses.clear(),
            Some(SpliceFault::Forged) => {
                for w in &mut witnesses {
                    w[0][10] ^= 1;
                }
            }
            None => {}
        }
        witnesses
    }

    fn splice_witness_key(&self, rung0: &[u8; 32]) -> String {
        format!("{}|{}", self.data_dir.display(), hex::encode(rung0))
    }

    /// Our key as the vault of `state` writes it, when we hold one (we know ourselves by x,
    /// and write our key as the ledger names it).
    pub(crate) fn vault_key_in(&self, state: &LedgerState) -> Option<PublicKey> {
        state.vault_keys().into_iter().find(|k| self.is_me(k))
    }

    /// The tip of the ledger of ours that declared itself to `ledger_id` (a `QuorumJoin`):
    /// what our cosignature there cites (§2).
    pub(crate) fn declared_tip(&self, ledger_id: &str, operator: &PublicKey) -> Result<[u8; 32], String> {
        let cached = self
            .seat_ledger(ledger_id)
            .or_else(|| self.cosign_member_cache.lock().unwrap().get(ledger_id).cloned());
        let ledgers = self.handler.ledgers.lock().unwrap();
        let key = cached
            .filter(|k| ledgers.contains_key(k))
            .or_else(|| {
                ledgers.iter().find_map(|(key, arc)| {
                    let l = arc.read().unwrap();
                    (self.is_me(&l.operator_key())
                        && l.state.joined_quorums.iter().any(|jq| {
                            jq.ledger_id == ledger_id || same_party(&jq.operator_id, operator)
                        }))
                    .then(|| key.clone())
                })
            })
            .ok_or("no ledger of ours declared itself to this vault")?;
        let hash = ledgers[&key]
            .read()
            .unwrap()
            .history
            .last()
            .map(|u| u.content_hash)
            .ok_or("our declared ledger is empty")?;
        Ok(hash)
    }

    /// Chain `op`, a record a vault key writes (§4), onto `history` (which folds to `state`)
    /// with our key: checked as we would check another key's, signed by us and by the vault's
    /// keys to its requirement, taken by our replica and published. `extra` is more for the
    /// request that asks them (a removal's `splice_witnesses`, §6).
    pub(crate) async fn commit_vault_record(
        &self,
        ledger_id: &str,
        history: &[SignedLedgerUpdate],
        state: &LedgerState,
        op: LedgerOperation,
        extra: &[(&str, serde_json::Value)],
    ) -> Result<SignedLedgerUpdate, String> {
        use deposits_signer_api::{SigPurpose, SignContext};
        let me = self
            .vault_key_in(state)
            .ok_or("we hold no key of this vault")?;
        let tip = history.last().ok_or("empty replica")?;
        // DEP-02 §Block height and hash: dated at our tip, never below the chain's last height
        let chain = self.chain();
        let height = chain.height()?.max(tip.block_height);
        let block_hash = if height == tip.block_height {
            tip.block_hash
        } else {
            chain
                .block_hash(height)?
                .ok_or(format!("no block at height {height} in our chain view"))?
        };
        let mut update = SignedLedgerUpdate {
            message_type: op.message_type(),
            message: op.tlv_encode(),
            operator_signature: [0u8; 64],
            cosignatures: Vec::new(),
            operator_id: me,
            ledger_id: state.ledger_id,
            sequence_number: tip.sequence_number + 1,
            previous_hash: state.chain_tip_hash,
            content_hash: [0u8; 32],
            block_height: height,
            block_hash,
        };
        update.content_hash = update.compute_hash();
        // the ledger's own rules, as every replica will fold them
        let ctx = deposits_core::types::ApplyCtx {
            height,
            seq: update.sequence_number,
            hash: [0u8; 32],
            operator: Some(me),
        };
        let violations = deposits_core::types::with_apply_ctx(ctx, || {
            state.check_speculative_at(
                &op,
                &deposits_core::dep16::Dep16Authorizer::new(),
                height,
                height,
            )
        });
        if !violations.is_empty() {
            return Err(format!("the record does not conform: {violations:?}"));
        }
        let need = state.cosign_requirement(&op, height);
        if !need.allowed || !of_party(&need.signers, &me) {
            return Err("DEP-23 §4 does not ask our key to sign this record".into());
        }
        // §4: the recorder's own signature counts
        let cosign_data = update.cosign_data();
        let declared = self.declared_tip(ledger_id, &state.operator_key)?;
        let sign = |digest: &[u8; 32]| {
            self.handler
                .signer
                .bip340_sign(&SignContext::no_ledger(SigPurpose::Bip340Untagged), digest)
                .map_err(|e| format!("sign: {e}"))
        };
        let mine = CosignEntry {
            cosigner_pubkey: me,
            cosign_signature: sign(&SignedLedgerUpdate::cosign_digest_for_data(
                &cosign_data,
                &declared,
            ))?,
            member_ledger_hash: declared,
        };
        let others: Vec<PublicKey> = need
            .signers
            .iter()
            .copied()
            .filter(|k| !same_party(k, &me))
            .collect();
        let wanted = need.required.saturating_sub(1);
        let mut entries = vec![mine];
        if wanted > 0 {
            entries.extend(
                self.ask_vault_keys(
                    ledger_id,
                    history,
                    &update,
                    &cosign_data,
                    &me,
                    others,
                    wanted,
                    extra,
                )
                .await?,
            );
        }
        entries.sort_by(|a, b| {
            a.cosigner_pubkey
                .serialize()
                .cmp(&b.cosigner_pubkey.serialize())
        });
        update.cosignatures = entries;
        update.content_hash = update.compute_hash();
        // A vault key's record is no update of an operator's: it is signed outside the
        // signer's one-update-per-sequence record, as our cosignature of another key's is.
        update.operator_signature = sign(&update.operator_digest())?;
        // final by our own judgement before anyone sees it
        if one_vault::judge_vault_record(&self.handler, ledger_id, &update)?.is_none() {
            return Err("our replica holds this record already".into());
        }
        self.take_own_record(ledger_id, &update).await?;
        match self.nostr.broadcast_ledger_update_at(&update, None).await {
            Ok((_, ts)) => self
                .handler
                .record_created_at(ledger_id, update.content_hash, ts),
            Err(e) => tracing::warn!(
                "vault record at seq {} of {}… is kept and not yet published: {e}",
                update.sequence_number,
                &ledger_id[..16.min(ledger_id.len())]
            ),
        }
        Ok(update)
    }

    /// Our replica takes `update`, a record we wrote: through the ledger's actor, its one
    /// writer, which judges it as it judges any key's.
    async fn take_own_record(
        &self,
        ledger_id: &str,
        update: &SignedLedgerUpdate,
    ) -> Result<(), String> {
        self.ensure_actor_for(ledger_id);
        let inbox = (self.ledger_actors.lock().unwrap().get(ledger_id))
            .map(|h| h.inbox.clone())
            .ok_or("no actor for the ledger")?;
        inbox
            .send(super::ledger_actor::LedgerEvent::Inbound(Box::new(update.clone())))
            .await
            .map_err(|e| format!("actor inbox: {e}"))?;
        let held = || {
            (self.handler.ledgers.lock().unwrap().get(ledger_id)).is_some_and(|a| {
                let l = a.read().unwrap();
                l.history
                    .last()
                    .is_some_and(|u| u.chain_hash() == update.chain_hash())
            })
        };
        for _ in 0..200 {
            if held() {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        Err("our replica did not take the record we wrote".into())
    }

    /// Ask the vault's other keys to cosign `update`, a record `me` writes: `cosign_update`
    /// naming its recorder, as cl-deposits' `commit-vault-record` asks. Returns `wanted`
    /// cosignatures by `others`, or says how many came.
    #[allow(clippy::too_many_arguments)]
    async fn ask_vault_keys(
        &self,
        ledger_id: &str,
        history: &[SignedLedgerUpdate],
        update: &SignedLedgerUpdate,
        cosign_data: &[u8],
        me: &PublicKey,
        others: Vec<PublicKey>,
        wanted: usize,
        extra: &[(&str, serde_json::Value)],
    ) -> Result<Vec<CosignEntry>, String> {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        let previous: Vec<String> =
            super::coordination::cosign_piggyback(history, update.sequence_number, 20)
                .iter()
                .map(|u| BASE64.encode(u.tlv_encode()))
                .collect();
        let mut params = serde_json::json!({
            "sequence_number": update.sequence_number,
            "cosign_data_hex": hex::encode(cosign_data),
            "content_hash_hex": hex::encode(update.content_hash),
            "message_type": update.message_type,
            "recorder": hex::encode(me.serialize()),
        });
        if !previous.is_empty() {
            params["previous_updates"] = serde_json::json!(previous);
        }
        for (name, value) in extra {
            params[*name] = value.clone();
        }
        let collector =
            (self.cosign_rounds.lock().unwrap()).begin(cosign_data, wanted, std::time::Instant::now());
        let _ = collector.eligible.set(others);
        if collector.count() < wanted {
            let attested = self.operator_attestation().map_err(|e| e.to_string())?;
            let request_id = self
                .nostr
                .send_ledger_request_ext(
                    ledger_id,
                    "cosign_update",
                    params,
                    Some((&attested.0, &attested.1)),
                )
                .await
                .map_err(|e| format!("cosign_update not sent: {e:?}"))?;
            self.track_sent_event(&request_id);
            (self.cosign_rounds.lock().unwrap()).attach(cosign_data, &request_id);
            (self.pending_cosign_requests.lock().unwrap()).insert(
                request_id.clone(),
                (ledger_id.to_string(), std::sync::Arc::clone(&collector)),
            );
            tokio::select! {
                _ = collector.notify.notified() => {}
                _ = tokio::time::sleep(answer_wait()) => {}
            }
            self.pending_cosign_requests.lock().unwrap().remove(&request_id);
        }
        let results = collector.results();
        if results.len() < wanted {
            return Err(format!(
                "{} of the {wanted} other signatures the record needs (later answers count)",
                results.len()
            ));
        }
        self.cosign_rounds.lock().unwrap().finish(cosign_data);
        Ok(results
            .into_iter()
            .take(wanted)
            .map(|r| CosignEntry {
                cosigner_pubkey: r.cosigner_pubkey,
                cosign_signature: r.cosign_signature,
                member_ledger_hash: r.member_ledger_hash,
            })
            .collect())
    }

    /// DEP-06 §Acting on a proof: the ledger as it stands at its last conforming update by
    /// what we hold (our copy, what is beside it, the relays), which a removal extends. Our
    /// copy first takes the branch that leads there when it is on another. `over`: the records
    /// the removal passes over, whose moves were never sent; it extends the ledger from before
    /// them, and our copy stays as it is until the removal is recorded.
    pub(crate) async fn removal_base(
        &self,
        ledger_id: &str,
        over: Option<&super::unsent::Unsent>,
    ) -> Result<(Vec<SignedLedgerUpdate>, LedgerState), String> {
        let view = self.view_with_relays(ledger_id, None, over).await?;
        if let Some(s) = view.standing.as_ref().filter(|s| !s.double.is_empty()) {
            self.note_double(ledger_id, &s.double);
        }
        let seq = view.high;
        let standing = (view.standing.as_ref().filter(|_| seq >= view.from))
            .and_then(|s| s.chain.iter().find(|u| u.sequence_number == seq))
            .map(|u| u.chain_hash());
        let hash = match standing {
            Some(h) => h,
            None => one_vault::replica_before(&self.handler, ledger_id, seq + 1)?
                .1
                .chain_tip_hash,
        };
        self.settle_removal_anchor(ledger_id, seq, hash, None, over).await?;
        let (history, state) = self.replica_before(ledger_id, seq + 1)?;
        if state.chain_tip_hash != hash {
            return Err("our copy did not reach the update the removal extends".into());
        }
        Ok((history, state))
    }

    /// §5: record the `QuorumRemoval` `terms` ask for on `history` (which folds to `state`),
    /// the ledger at its last conforming update, with our key.
    pub(crate) async fn record_removal(
        &self,
        ledger_id: &str,
        history: &[SignedLedgerUpdate],
        state: &LedgerState,
        terms: &RemovalTerms,
    ) -> Result<SignedLedgerUpdate, String> {
        let me = self.vault_key_in(state).ok_or("we hold no key of this vault")?;
        if of_party(&terms.removed, &me) {
            return Err("the grounds convict our own key: another key records".into());
        }
        let chain = self.chain();
        let passes = self.passed_over_by(ledger_id, state.sequence + 1)?;
        if terms.reason == Some(2) {
            self.check_absent(ledger_id, state, passes.as_ref(), chain.height()?).await?;
        }
        let draft = removal_draft(state, terms);
        let mut spliced = None;
        let op = match with_move(&*chain, history, state, draft.clone(), self.deposit_depth()) {
            // §6: a removal that cannot meet a MUST takes the splice-in we were named, whole
            Err(short) if short.ends_with("it needs a splice-in") => {
                let named = self.removal_splice(ledger_id).ok_or(format!(
                    "{short}, and we were named no outpoint to splice in"
                ))?;
                let (txid, vout) = named.outpoint()?;
                let sats = chain
                    .unspent_output(&crate::vault_chain::Outpoint { txid, vout })?
                    .ok_or("the splice-in named for this removal is spent or unknown")?
                    .amount;
                let mut draft = draft;
                if let LedgerOperation::QuorumRemoval {
                    splice_in_outpoint,
                    splice_in_amount,
                    ..
                } = &mut draft
                {
                    *splice_in_outpoint = Some((txid, vout));
                    *splice_in_amount = Some(sats * 1000);
                }
                spliced = Some(sats);
                with_move(&*chain, history, state, draft, self.deposit_depth())?
            }
            built => built?,
        };
        // §4: what we record binds us as what we sign does
        if let Some(u) = &passes {
            super::unsent::note_signed(&self.data_dir, ledger_id, u);
        }
        // what a signer checks of the move, before anyone is asked
        let ladder = one_vault::check_removal_move(
            &*chain,
            history,
            state,
            &op,
            state.chain_tip_hash,
            self.deposit_depth(),
        )?;
        // §6: input 1 is ours to sign, for every rung, before any key signs the record
        let mut extra = Vec::new();
        if ladder.splice.is_some() {
            let witnesses = self.own_splice_witnesses(&ladder)?;
            one_vault::check_splice_witnesses(
                &*chain,
                &ladder.rungs,
                &ladder.spent,
                &me,
                Some(&one_vault::splice_witnesses_param(&witnesses)),
            )
            .map_err(|e| {
                format!("the outpoint named for the splice-in is not one our key spends alone ({e}): we record no removal that names it")
            })?;
            let rung0 = chain.tx_id(&ladder.rungs[0])?;
            let witnesses = self.keep_splice_witnesses(&rung0, witnesses);
            if !witnesses.is_empty() {
                extra.push((
                    "splice_witnesses",
                    one_vault::splice_witnesses_param(&witnesses),
                ));
            }
        }
        let update = self
            .commit_vault_record(ledger_id, history, state, op, &extra)
            .await?;
        if let Some(sats) = spliced {
            tracing::warn!(
                "removal on {}… takes the splice-in of {sats} sats named for it (§6)",
                &ledger_id[..16.min(ledger_id.len())]
            );
            self.clear_removal_splice(ledger_id);
        }
        tracing::warn!(
            "removal recorded on {}… at seq {}: {} key(s) removed{}",
            &ledger_id[..16.min(ledger_id.len())],
            update.sequence_number,
            terms.removed.len(),
            terms
                .reason
                .map(|r| format!(", the operator for reason {r}"))
                .unwrap_or_default()
        );
        Ok(update)
    }

    /// §6: name the outpoint (ours, confirmed: DEP-20 §4) a removal we record on `ledger_id`
    /// may take as its splice-in. It is used only by a removal that §6 says needs one, and
    /// then whole. As cl-deposits' `set-removal-splice`; kept across a restart.
    pub(crate) fn set_removal_splice(
        &self,
        ledger_id: &str,
        outpoint: ([u8; 32], u32),
    ) -> Result<(), String> {
        use super::vault_rotation::{read_splices, write_splices, SeatSplice, REMOVAL_SPLICES};
        let state = (self.handler.ledgers.lock().unwrap().get(ledger_id))
            .map(|a| a.read().unwrap().state.clone())
            .ok_or("ledger not found")?;
        if !state.is_one_vault() || self.vault_key_in(&state).is_none() {
            return Err("we hold no key of this ledger's vault: no removal of it is ours to record".into());
        }
        self.check_named_splice(outpoint)?;
        let mut all = read_splices(&self.data_dir, REMOVAL_SPLICES);
        all.insert(
            ledger_id.to_string(),
            SeatSplice {
                txid: hex::encode(outpoint.0),
                vout: outpoint.1,
                collateral_msats: None,
            },
        );
        write_splices(&self.data_dir, REMOVAL_SPLICES, &all)
    }

    /// The splice-in named for a removal we record on `ledger_id`.
    pub(crate) fn removal_splice(&self, ledger_id: &str) -> Option<super::vault_rotation::SeatSplice> {
        use super::vault_rotation::{read_splices, REMOVAL_SPLICES};
        read_splices(&self.data_dir, REMOVAL_SPLICES).remove(ledger_id)
    }

    fn clear_removal_splice(&self, ledger_id: &str) {
        use super::vault_rotation::{read_splices, write_splices, REMOVAL_SPLICES};
        let mut all = read_splices(&self.data_dir, REMOVAL_SPLICES);
        if all.remove(ledger_id).is_some() {
            let _ = write_splices(&self.data_dir, REMOVAL_SPLICES, &all);
        }
    }

    /// [`Self::sign_vault_move`] of a `QuorumRemoval` we recorded.
    pub(crate) async fn sign_removal_move(
        &self,
        ledger_id: &str,
        update: &SignedLedgerUpdate,
    ) -> Result<[u8; 32], String> {
        self.sign_vault_move(ledger_id, update).await
    }

    /// §4, §6, DEP-03 Rotation ordering: gather the spent vault's signatures on every rung of
    /// the move the final record `update` (ours: a `QuorumRemoval`, or a rotating
    /// `QuorumBegin`) names, with `rotation_sign` carrying the record; sign a splice-in of
    /// our own (DEP-20 §4); assemble, verify, broadcast rung 0 and publish every rung.
    /// Returns rung 0's id once the move is out; an error says what is still missing, and the
    /// next pass goes on from the signatures already held.
    pub(crate) async fn sign_vault_move(
        &self,
        ledger_id: &str,
        update: &SignedLedgerUpdate,
    ) -> Result<[u8; 32], String> {
        let op = LedgerOperation::tlv_decode(&update.message).map_err(|e| e.to_string())?;
        let rotation = matches!(op, LedgerOperation::QuorumBegin { .. });
        let what = if rotation { "rotation" } else { "removal" };
        let (history, state) =
            one_vault::replica_before(&self.handler, ledger_id, update.sequence_number)?;
        if state.chain_tip_hash != update.previous_hash {
            return Err(format!("our replica no longer holds what the {what} extends"));
        }
        let chain = self.chain();
        let ladder = if rotation {
            one_vault::rotation_ladder(
                &*chain,
                &history,
                &state,
                &op,
                update.block_height,
                update.previous_hash,
                1,
            )?
        } else {
            one_vault::removal_ladder(&*chain, &history, &state, &op, update.previous_hash, 1)?
        };
        let ids: Vec<[u8; 32]> = ladder
            .rungs
            .iter()
            .map(|t| chain.tx_id(t))
            .collect::<Result<_, _>>()?;
        if ids.is_empty() || ids != one_vault::record_rungs(&op) {
            return Err(format!("the rungs we build are not the ones the {what} names"));
        }
        // DEP-20 §4: a splice-in is ours to sign, at our own key
        let splice_prevout = match &ladder.splice {
            None => None,
            Some(s) if s.destination == vault_destination(&ladder) => {
                return Err("a splice-in at the vault's own script is not implemented".into())
            }
            Some(s) => Some(bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(s.amount),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(s.destination.clone()),
            }),
        };
        if let Some(p) = &splice_prevout {
            if self.own_p2wpkh_form(&p.script_pubkey).is_none() {
                return Err(format!(
                    "the {what}'s splice-in is not a P2WPKH output of our key: we cannot sign it"
                ));
            }
        }
        let vault = &ladder.current.vault;
        let key = format!("{}|{ledger_id}|{}", self.data_dir.display(), update.sequence_number);
        let verified = |ck: &ChainKey, sigs: &[Vec<u8>]| {
            sigs.len() == ladder.rungs.len()
                && ladder
                    .rungs
                    .iter()
                    .zip(sigs)
                    .all(|(tx, s)| chain.verify_rung(tx, 0, &ladder.spent, vault, ck, s))
        };
        // our own, and whatever earlier passes gathered for these rungs
        {
            let me = self.vault_key_in(&state).and_then(|k| chain.chain_key(&k));
            let signer = |h: &[u8; 32]| self.sign_on_chain(h);
            let mine = match me.filter(|k| vault.keys.contains(k)) {
                Some(k) => Some((
                    k,
                    ladder
                        .rungs
                        .iter()
                        .map(|tx| chain.sign_rung(tx, 0, &ladder.spent, vault, &signer))
                        .collect::<Result<Vec<_>, _>>()?,
                )),
                None => None,
            };
            let mut all = move_signatures().lock().unwrap();
            let held = all.entry(key.clone()).or_default();
            if held.rungs != ids {
                *held = MoveSignatures {
                    rungs: ids.clone(),
                    ..Default::default()
                };
            }
            if held.broadcast {
                return Ok(ids[0]);
            }
            if let Some((k, s)) = mine {
                if !held.by_key.iter().any(|(h, _)| *h == k) {
                    held.by_key.push((k, s));
                }
            }
        }
        let take_answers = |node: &Self| {
            let answers: Vec<serde_json::Value> = (node.handler.rung_signatures.lock().unwrap())
                .get_mut(ledger_id)
                .map(|a| std::mem::take(&mut a.inbox))
                .unwrap_or_default();
            let mut all = move_signatures().lock().unwrap();
            let held = all.entry(key.clone()).or_default();
            for a in answers {
                let signer = (a.get("signer").and_then(|v| v.as_str()))
                    .and_then(|h| hex::decode(h).ok())
                    .and_then(|b| PublicKey::from_slice(&b).ok())
                    .and_then(|k| chain.chain_key(&k));
                let sigs: Option<Vec<Vec<u8>>> = (a.get("signatures").and_then(|v| v.as_array()))
                    .and_then(|s| {
                        s.iter()
                            .map(|v| v.as_str().and_then(|h| hex::decode(h).ok()))
                            .collect()
                    });
                if let (Some(k), Some(s)) = (signer, sigs) {
                    if vault.keys.contains(&k)
                        && !held.by_key.iter().any(|(h, _)| *h == k)
                        && verified(&k, &s)
                    {
                        held.by_key.push((k, s));
                    }
                }
            }
            held.by_key.len()
        };
        let need = vault.threshold;
        if take_answers(self) < need {
            let request_id = self
                .nostr
                .send_ledger_request(
                    ledger_id,
                    "rotation_sign",
                    {
                        let mut params = serde_json::json!({
                            "quorum_begin": base64::Engine::encode(
                                &base64::engine::general_purpose::STANDARD,
                                update.tlv_encode(),
                            ),
                        });
                        if rotation {
                            // DEP-03 Rotation ordering, step 3: the unsigned rungs ride along
                            params["unsigned_rungs"] = serde_json::json!(ladder
                                .rungs
                                .iter()
                                .map(|t| chain.tx_unsigned_bytes(t).map(hex::encode))
                                .collect::<Result<Vec<_>, _>>()?);
                            if let Some(s) = &ladder.splice {
                                params["splice_in_outpoint"] = serde_json::json!(format!(
                                    "{}:{}",
                                    hex::encode(s.outpoint.txid),
                                    s.outpoint.vout
                                ));
                            }
                        }
                        params
                    },
                )
                .await
                .map_err(|e| format!("rotation_sign not sent: {e:?}"))?;
            self.track_sent_event(&request_id);
            {
                // answers to this request, however late, land in the ledger's inbox
                let mut all = self.handler.rung_signatures.lock().unwrap();
                let rkey = super::rung_signatures::RungSigKey {
                    ledger_id: ledger_id.to_string(),
                    qb_seq: update.sequence_number,
                    rungs: ids.clone(),
                };
                let acc = all
                    .entry(ledger_id.to_string())
                    .or_insert_with(|| super::rung_signatures::RungSigAccumulator::new(rkey.clone()));
                if acc.key != rkey {
                    *acc = super::rung_signatures::RungSigAccumulator::new(rkey);
                }
                acc.note_request(request_id, nostr_sdk::Timestamp::now().as_u64());
            }
            let deadline = std::time::Instant::now() + answer_wait();
            while std::time::Instant::now() < deadline && take_answers(self) < need {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
        let sigs = {
            let all = move_signatures().lock().unwrap();
            all.get(&key).map(|h| h.by_key.clone()).unwrap_or_default()
        };
        if sigs.len() < need {
            return Err(format!(
                "{what}: only {} of {need} signatures on its move",
                sigs.len()
            ));
        }
        // §6, DEP-20 §4: a splice-in carries the witnesses the request to cosign its record
        // did, which the keys verified before they signed the record
        let sent = removal_splice_witnesses()
            .lock()
            .unwrap()
            .get(&self.splice_witness_key(&ids[0]))
            .cloned()
            .filter(|w| w.len() == ladder.rungs.len());
        // the threshold and no more
        let chosen = &sigs[sigs.len() - need..];
        let mut signed: Vec<MoveTx> = Vec::new();
        for (i, tx) in ladder.rungs.iter().enumerate() {
            let per: Vec<(ChainKey, Vec<u8>)> =
                chosen.iter().map(|(k, s)| (k.clone(), s[i].clone())).collect();
            let mut s = chain.assemble(tx, 0, vault, &per)?;
            if let (Some(w), true) = (sent.as_ref().map(|w| &w[i]), splice_prevout.is_some()) {
                s = chain.with_input_witness(&s, 1, w)?;
            } else if let Some(prevout) = &splice_prevout {
                let mut t: bitcoin::Transaction = bitcoin::consensus::encode::deserialize(&s.0)
                    .map_err(|e| format!("the assembled {what} does not parse: {e}"))?;
                let w = self
                    .own_p2wpkh_witness(&t, 1, prevout)
                    .map_err(|e| format!("splice-in: {e}"))?;
                t.input
                    .get_mut(1)
                    .ok_or("the move has no splice input")?
                    .witness = w;
                s = MoveTx(bitcoin::consensus::encode::serialize(&t));
            }
            chain
                .verify_move(&s, &ladder.spent)
                .map_err(|e| format!("the assembled {what} does not verify: {e}"))?;
            signed.push(s);
        }
        match chain.broadcast(&signed[0]) {
            // Rotation ordering step 4: the rung above waits six blocks from here
            Ok(id) if rotation => self.note_rung_sent(bitcoin::Txid::from_byte_array(id)),
            Ok(_) => {}
            Err(e) => tracing::warn!(
                "{what} on {}… (seq {}): broadcast of its move failed: {e}",
                &ledger_id[..16.min(ledger_id.len())],
                update.sequence_number
            ),
        }
        let mut txs: Vec<bitcoin::Transaction> = Vec::new();
        for (i, s) in signed.iter().enumerate() {
            if let Ok(tx) = bitcoin::consensus::encode::deserialize::<bitcoin::Transaction>(&s.0) {
                self.publish_rotation_rung(ledger_id, update.sequence_number, i, &tx).await;
                txs.push(tx);
            }
        }
        if rotation && txs.len() == signed.len() {
            // kept to send again and to bump (DEP-03 §Fee ladder) until rung 0 settles
            self.handler.inflight_rotations.lock().unwrap().insert(
                bitcoin::Txid::from_byte_array(ids[0]),
                crate::handler::InflightRotation {
                    rungs: txs.into_iter().map(Some).collect(),
                    qb_height: update.block_height,
                },
            );
            super::vault_rotation::forget_rungs(&self.data_dir, ledger_id);
        }
        if let Some(h) = move_signatures().lock().unwrap().get_mut(&key) {
            h.broadcast = true;
        }
        self.handler.rung_signatures.lock().unwrap().remove(ledger_id);
        tracing::warn!(
            "{what} on {}… (seq {}): its move is signed by {} keys and broadcast",
            &ledger_id[..16.min(ledger_id.len())],
            update.sequence_number,
            sigs.len()
        );
        Ok(ids[0])
    }

    /// The watch's step for one ledger (§5): record the removal our grounds ask for, when it
    /// is ours to record now. One recorder at a time, in the order [`one_vault::removal_turn`]
    /// gives from the tip the keys share: two removals at one sequence split the vault's
    /// signatures.
    pub(crate) async fn drive_removal(
        self: &std::sync::Arc<Self>,
        ledger_id: &str,
    ) -> Option<SignedLedgerUpdate> {
        let grounds = one_vault::removal_grounds(&self.data_dir, ledger_id)?;
        let short = &ledger_id[..16.min(ledger_id.len())];
        let live = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let arc = ledgers.get(ledger_id)?;
            let l = arc.read().unwrap();
            l.state.clone()
        };
        if !live.is_one_vault() || self.operates_ledger(ledger_id) {
            return None;
        }
        // §4, §5: a removal of the operator goes against the vault on chain, and passes over
        // the records whose moves were never sent. A removal that stands at our tip did what
        // one is for, its move sent yet or not
        let over = match super::unsent::unsent_in(&self.handler, ledger_id, None) {
            Ok(over) => over.filter(|_| live.vacant.is_none()),
            Err(e) => {
                tracing::debug!("{short}…: our chain does not say whether its newest move was sent: {e}");
                None
            }
        };
        let of_the_vault_there =
            (over.as_ref()).is_some_and(|u| u.keys.iter().any(|k| self.is_me(k)));
        if self.vault_key_in(&live).is_none() && !of_the_vault_there {
            // convicted and removed, or never a key of it: nothing is ours to record
            one_vault::clear_removal_grounds(&self.data_dir, ledger_id);
            self.removal_settled(ledger_id);
            return None;
        }
        let chain = self.chain();
        let height = chain.height().ok()?;
        let passing = match &over {
            Some(u) if of_the_vault_there => {
                self.removal_passing_over(ledger_id, &live, &grounds, u, height).await
            }
            _ => Ok(None),
        };
        let base = match passing {
            Ok(Some(base)) => Ok(base),
            Ok(None) => self.removal_base(ledger_id, None).await,
            Err(e) => Err(e),
        };
        let (history, state) = match base {
            Ok(base) => base,
            Err(e) => {
                tracing::warn!("grounds for a removal on {short}…, not recording yet: {e}");
                // what it extends may be on its way (a relay's answer, a branch we lack)
                self.retry_removal_soon(ledger_id);
                return None;
            }
        };
        let me = self.vault_key_in(&state)?;
        let terms = removal_terms(&state, &grounds, &held_proofs(&grounds.proofs), height);
        if terms.removed.is_empty() && terms.reason.is_none() {
            return None;
        }
        // §5 check 1: a removal on a lapsed spend proof is not signed below the end of the
        // window the proof states
        if let Err(e) = self
            .removal_not_early(&removal_draft(&state, &terms), height)
            .await
        {
            tracing::warn!("grounds for a removal on {short}…, not recording yet: {e}");
            return None;
        }
        let turn = one_vault::removal_turn(&state, &state.chain_tip_hash, &terms.removed, &me)?;
        let waited = height.saturating_sub(grounds.since);
        // §5 check 2: the operator acts first on a key of its vault
        if terms.reason.is_none()
            && state.vacant.is_none()
            && state.seat_lapse(height).is_none()
            && waited < deposits_core::fraud::DEFAULT_DISPUTE_RESPONSE_BLOCKS
        {
            return None;
        }
        if waited < turn as u32 * one_vault::REMOVAL_TURN_BLOCKS {
            return None;
        }
        match self.record_removal(ledger_id, &history, &state, &terms).await {
            Ok(u) => {
                if let Err(e) = self.sign_removal_move(ledger_id, &u).await {
                    tracing::warn!(
                        "removal on {short}… recorded at seq {}; its move awaits signatures: {e}",
                        u.sequence_number
                    );
                }
                self.removal_settled(ledger_id);
                Some(u)
            }
            Err(e) => {
                tracing::warn!("removal on {short}… not recorded: {e}");
                // our turn has come and the record is not made: a key that had yet to hear
                // the proof may sign the next time it is asked
                self.retry_removal_soon(ledger_id);
                None
            }
        }
    }

    /// The ledger a removal that passes over `unsent` extends, when `grounds` ask for the removal
    /// of its operator there (§5). `live` is the ledger at our copy's tip: what the operator
    /// recorded on the records passed over says when it was last heard, and how long its quorum
    /// runs.
    async fn removal_passing_over(
        &self,
        ledger_id: &str,
        live: &LedgerState,
        grounds: &RemovalGrounds,
        unsent: &super::unsent::Unsent,
        height: u32,
    ) -> Result<Option<(Vec<SignedLedgerUpdate>, LedgerState)>, String> {
        let (history, state) = self.removal_base(ledger_id, Some(unsent)).await?;
        let terms = removal_terms(&state, grounds, &held_proofs(&grounds.proofs), height);
        let asked = match terms.reason {
            Some(2) => {
                let operator = state.seated_operator().ok_or("the ledger has no operator")?;
                let last = super::unsent::last_signed_height(&self.handler, ledger_id, &operator);
                height >= last + deposits_core::onevault::INACTIVITY_BLOCKS
            }
            Some(3) => live.quorum_expiry.is_none_or(|e| height >= e),
            reason => reason.is_some(),
        };
        Ok(asked.then_some((history, state)))
    }

    /// The watch's step (§5 reasons 2 and 3, §10): every ledger we hold a vault key of whose
    /// operator sits and has recorded nothing for the inactivity period, or let its quorum
    /// expire, becomes grounds for a removal, recorded in the turn order of any removal.
    /// Absence is attested, not proven: time is the signed height of the ledger's last update
    /// against our chain's, and no clock is read.
    pub(crate) fn note_absent_operators(&self) -> Vec<String> {
        let Ok(height) = self.chain().height() else {
            return Vec::new();
        };
        let candidates: Vec<(String, bool, bool, bool)> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter(|(id, _)| id.len() == 64)
                .filter_map(|(id, arc)| {
                    let l = arc.read().unwrap();
                    let s = &l.state;
                    if !s.is_one_vault()
                        || s.vacant.is_some()
                        || s.seated.is_some()
                        || self.is_me(&s.operator_key)
                    {
                        return None;
                    }
                    let inactive =
                        height >= s.last_height + deposits_core::onevault::INACTIVITY_BLOCKS;
                    let expired = s.quorum_expiry.is_some_and(|e| height >= e);
                    let key = self.vault_key_in(s).is_some();
                    (inactive || expired).then(|| (id.clone(), inactive, expired, key))
                })
                .collect()
        };
        let mut noted = Vec::new();
        for (id, inactive, expired, key) in candidates {
            // ours too: a key of the vault on chain that a rotation never sent leaves out
            let there = || {
                super::unsent::unsent_in(&self.handler, &id, None)
                    .ok()
                    .flatten()
                    .is_some_and(|u| u.keys.iter().any(|k| self.is_me(k)))
            };
            if !key && !there() {
                continue;
            }
            let held = one_vault::removal_grounds(&self.data_dir, &id);
            let seq = (self.handler.ledgers.lock().unwrap().get(&id))
                .map_or(0, |a| a.read().unwrap().state.sequence);
            if expired && !held.as_ref().is_some_and(|g| g.expired) {
                self.note_removal_grounds(&id, seq, None, Some("quorum_expired"));
                noted.push(id.clone());
            }
            if inactive && !held.as_ref().is_some_and(|g| g.inactive) {
                self.note_removal_grounds(&id, seq, None, Some("operator_inactive"));
                noted.push(id.clone());
            }
        }
        noted.dedup();
        noted
    }

    /// What a key of a vault does on its own, one pass: the main loop's periodic step.
    pub(crate) async fn drive_vault_duties(self: &std::sync::Arc<Self>) {
        self.settle_by_chain().await;
        self.drive_removals().await;
        self.drive_seats().await;
        self.drive_first_rotations().await;
        self.drive_owed_entries().await;
    }

    /// Our whole copy of `ledger_id` and the state it folds to.
    pub(crate) fn replica_now(
        &self,
        ledger_id: &str,
    ) -> Result<(Vec<SignedLedgerUpdate>, LedgerState), String> {
        let next = (self.handler.ledgers.lock().unwrap().get(ledger_id))
            .map(|a| a.read().unwrap().next_sequence())
            .ok_or("ledger not locally held")?;
        one_vault::replica_before(&self.handler, ledger_id, next)
    }

    /// §8.4: if the current round of `ledger_id`'s succession draws our key, record our
    /// `OperatorSeat` on its tip. From it we operate the ledger. An error says why the seat
    /// is not ours to take now.
    pub(crate) async fn take_seat(&self, ledger_id: &str) -> Result<SignedLedgerUpdate, String> {
        let (history, state) = self.replica_now(ledger_id)?;
        let height = self.chain().height()?;
        let round = self
            .succession_on(ledger_id, &history, &state, height)?
            .ok_or("no succession to take a seat in (or the removal's move is not confirmed)")?;
        let (hash, winner) = round.drawn.ok_or(format!(
            "round {}'s deciding block (height {}) is not final yet, or draws no key",
            round.round, round.deciding
        ))?;
        if !self.is_me(&winner) {
            return Err(format!(
                "round {} draws {}, not us",
                round.round,
                hex::encode(&winner.serialize()[..8])
            ));
        }
        let op = LedgerOperation::OperatorSeat {
            removal_hash: round.removal_hash,
            deciding_block_hash: hash,
            deciding_block_height: round.deciding,
        };
        let update = self
            .commit_vault_record(ledger_id, &history, &state, op, &[])
            .await?;
        tracing::warn!(
            "we took the seat of {}… in round {} (deciding block {}), at seq {}",
            &ledger_id[..16.min(ledger_id.len())],
            round.round,
            round.deciding,
            update.sequence_number
        );
        Ok(update)
    }

    /// The watch's step (§8.1, §8.4): take the seat of every ledger whose current round draws
    /// our key, vacant or left with a winner that was passed over; and give up a seat we were
    /// passed over in. Nothing is sent to decide it: every key reads the same block of its
    /// own chain.
    pub(crate) async fn drive_seats(&self) {
        let ids: Vec<String> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter(|(id, arc)| {
                    let l = arc.read().unwrap();
                    id.len() == 64
                        && l.state.is_one_vault()
                        && (l.state.vacant.is_some() || l.state.seated.is_some())
                        && self.vault_key_in(&l.state).is_some()
                })
                .map(|(id, _)| id.clone())
                .collect()
        };
        let Ok(height) = self.chain().height() else {
            return;
        };
        for id in ids {
            let short = &id[..16.min(id.len())];
            let round = self
                .replica_now(&id)
                .and_then(|(history, state)| {
                    Ok((self.succession_on(&id, &history, &state, height)?, state))
                });
            let (round, state) = match round {
                Ok((Some(r), state)) => (r, state),
                Ok((None, _)) => continue,
                Err(e) => {
                    tracing::debug!("succession of {short}… not read: {e}");
                    continue;
                }
            };
            // §8.1, §8.5: a seat we were passed over in is ours no more; our key stays in
            // the vault
            if let Some(seated) = state.seated.as_ref().filter(|s| self.is_me(&s.key)) {
                if state.seat_lapse(height).is_some() || round.deciding > seated.height {
                    self.give_up_seat(&id);
                }
            }
            let Some((_, winner)) = round.drawn else {
                continue;
            };
            // not the seat held already
            let held = (state.seated.as_ref())
                .is_some_and(|s| same_party(&s.key, &winner) && s.height == round.deciding);
            if self.is_me(&winner) && !held {
                if let Err(e) = self.take_seat(&id).await {
                    tracing::warn!("seat of {short}… not taken: {e}");
                }
            }
        }
    }

    /// We were passed over on `ledger_id`: its seat is the next round's, and we operate it no
    /// more. What we prepared for its rotation is dropped.
    fn give_up_seat(&self, ledger_id: &str) {
        let Some(arc) = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned() else {
            return;
        };
        let mut l = arc.write().unwrap();
        if l.role == deposits_core::ledger::LedgerRole::Operator {
            l.role = deposits_core::ledger::LedgerRole::Partner;
            self.handler.pending_rotation_plans.lock().unwrap().remove(ledger_id);
            tracing::warn!(
                "we were passed over on {}…: its seat is the next round's, and we operate it no more",
                &ledger_id[..16.min(ledger_id.len())]
            );
        }
    }

    /// The watch's step: every pending removal whose turn has come, and every move of a
    /// removal we recorded that still lacks signatures.
    pub(crate) async fn drive_removals(self: &std::sync::Arc<Self>) {
        self.note_absent_operators();
        for id in one_vault::grounds_held(&self.data_dir) {
            self.drive_removal(&id).await;
        }
        let ours: Vec<(String, SignedLedgerUpdate, bool)> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter(|(id, _)| id.len() == 64)
                .filter_map(|(id, arc)| {
                    let l = arc.read().unwrap();
                    if !l.state.is_one_vault() {
                        return None;
                    }
                    let (u, op) = one_vault::latest_vault_record(&l.history)?;
                    // a removal we recorded, or a rotation of ours (DEP-03 Rotation ordering)
                    (matches!(
                        op,
                        LedgerOperation::QuorumRemoval { .. } | LedgerOperation::QuorumBegin { .. }
                    ) && self.is_me(&u.operator_id)
                        && !one_vault::record_rungs(&op).is_empty())
                    .then(|| {
                        (id.clone(), u.clone(), l.created_at.contains_key(&u.content_hash))
                    })
                })
                .collect()
        };
        let chain = self.chain();
        for (id, u, published) in ours {
            let Ok(op) = LedgerOperation::tlv_decode(&u.message) else {
                continue;
            };
            let confirmed = one_vault::record_rungs(&op)
                .iter()
                .any(|t| matches!(chain.tx_height(t), Ok(Some(_))));
            if confirmed {
                continue;
            }
            // our copy took the record after its recorder had stopped waiting: nobody else has it
            if !published && matches!(op, LedgerOperation::QuorumRemoval { .. }) {
                match self.nostr.broadcast_ledger_update_at(&u, None).await {
                    Ok((_, ts)) => self.handler.record_created_at(&id, u.content_hash, ts),
                    Err(e) => {
                        tracing::debug!("the removal at seq {} on {}… is not published: {e}", u.sequence_number, &id[..16]);
                        continue;
                    }
                }
            }
            if let Err(e) = self.sign_vault_move(&id, &u).await {
                tracing::debug!("the move of seq {} on {}… still waits: {e}", u.sequence_number, &id[..16]);
            }
        }
    }
}

