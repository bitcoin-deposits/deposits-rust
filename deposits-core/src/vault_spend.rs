//! Unauthorised vault spend (DEP-06, `FraudProofType::UnauthorizedVaultSpend`).
//!
//! The protocol-layer dispatch settles the chain facts (the spent ledger is
//! known, the spend's block is in our chain); this module does the rest from
//! the spent ledger's own history: rebuild the reserves tapscript tree from the
//! operator in force there and the `QuorumBegin` at the governing sequence, find
//! the witness on the vault input, and verify the Schnorr signatures over the
//! BIP-341 script-path sighash. Mirrors cl-deposits'
//! `verify-unauthorized-vault-spend`.

use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{schnorr::Signature, Message, PublicKey, Secp256k1, XOnlyPublicKey};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::{Amount, Network, ScriptBuf, Transaction, TxOut};
use deposits_protocol::fraud::{BlockOracle, ChainOutput, FraudEvidence, FraudProof};
use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::tlv::TlvDecode;
use deposits_protocol::types::SignedLedgerUpdate;

use crate::custody::Custody;
use crate::ruleset;
use crate::tapscript_reserves::{TapscriptReservesBuilder, VoterSet};

/// The ruleset a `QuorumBegin` without a `protocol_version` was written under
/// is `legacy` in the reference; cl-deposits defaults to `cltv-offset-v2`
/// there. Both implementations write the field, so the default is unreachable
/// in practice.
const DEFAULT_RULESET: &str = "cltv-offset-v2";

/// `LedgerOperation` discriminant of `QuorumBegin`.
pub const QUORUM_BEGIN: u8 = 12;
/// `LedgerOperation` discriminant of `DisputeEnter`.
pub const DISPUTE_ENTER: u8 = 54;
/// `LedgerOperation` discriminant of `DisputeAcquire`.
pub const DISPUTE_ACQUIRE: u8 = 55;

/// Whether the `LedgerOperation` TLV `message` is the operation with `discriminant`, read from
/// its first record without decoding the rest. A prefilter, exact: a message decodes as that
/// operation only if it starts `[0x00, 0x01, discriminant]` (the DISCRIMINANT record, type 0, is
/// first because records are in strictly ascending type order; type and length are minimal
/// varints; a u8 is exactly one byte), so it rejects nothing a full decode would accept.
pub fn op_is(message: &[u8], discriminant: u8) -> bool {
    message.get(..3) == Some(&[0u8, 1, discriminant][..])
}

/// DEP-03 §Fee ladder: the txids of a `QuorumBegin`'s rungs, rung 0 first; one without
/// `rotation_rungs` names one, its `new_outpoint_txid`.
pub fn quorum_begin_rungs(op: &LedgerOperation) -> Vec<[u8; 32]> {
    match op {
        LedgerOperation::QuorumBegin {
            rotation_rungs,
            new_outpoint_txid,
            ..
        } => {
            if rotation_rungs.is_empty() {
                vec![*new_outpoint_txid]
            } else {
                rotation_rungs.clone()
            }
        }
        _ => Vec::new(),
    }
}

/// Every txid a recorded `QuorumBegin` of `history` names: its rungs (DEP-03 §Fee ladder) and
/// its `spending_txid`. Not an authorisation by itself (DEP-06 §Spend challenge judges spends by
/// their anchor); kept for watchers that only need to know a txid is one of the ledger's own.
pub fn authorised_spend_txids(history: &[SignedLedgerUpdate]) -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    for u in history.iter().filter(|u| op_is(&u.message, QUORUM_BEGIN)) {
        if let Ok(op @ LedgerOperation::QuorumBegin { spending_txid, .. }) =
            LedgerOperation::tlv_decode(&u.message)
        {
            out.push(spending_txid);
            out.extend(quorum_begin_rungs(&op));
        }
    }
    out
}

/// The operator whose key the vault of the `QuorumBegin` at `seq` holds: the custodian in force
/// when that quorum began (DEP-06 §Phase 4 "The acquirer's rotation"), so the one `LedgerOpen`
/// names until custody has changed hands. `None` without the `LedgerOpen`.
fn vault_operator(
    custody: &Custody,
    updates: &[SignedLedgerUpdate],
    seq: u64,
) -> Option<PublicKey> {
    let opened = |u: &SignedLedgerUpdate| {
        u.sequence_number == 0
            && matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::LedgerOpen { .. })
            )
    };
    updates
        .iter()
        .any(opened)
        .then(|| custody.operator_before(seq))
}

/// Whether `u` can be the spent ledger's `QuorumBegin` at `seq`. Once custody has changed hands a
/// list of everyone's updates can hold two at one sequence (the deposed operator signed on past the
/// fork point), and only the ledger's own created the vault.
fn governs(custody: &Custody, u: &SignedLedgerUpdate, seq: u64) -> bool {
    u.sequence_number == seq && (!custody.changed() || custody.on_chain(u))
}

/// DEP-06 §Spend challenge: the update among `updates` that answers an anchored spend `txid` of
/// the vault the `QuorumBegin` at `governing_seq` of `spent_history` created, as a rotation: a
/// `QuorumBegin` whose `previous_hash` is `anchor`, signed by the ledger's operator, whose rungs
/// include `txid`, and whose signatures by keys of tier `tier_index` (the tier the spend's witness
/// uses) reach its threshold: valid cosignatures over it, and the operator's own signature when the
/// operator's key is one of the tier's (none needed at the operator's solo tier). `updates` is whatever the judge holds of the ledger, any order, any
/// fork. Mirrors cl-deposits' `rotation-answer`; vector `tests/vectors/vault_spend_anchor.txt`.
pub fn rotation_answer<'a>(
    updates: &'a [SignedLedgerUpdate],
    spent_history: &[SignedLedgerUpdate],
    governing_seq: u64,
    anchor: &[u8; 32],
    txid: &[u8; 32],
    tier_index: usize,
) -> Option<&'a SignedLedgerUpdate> {
    #[cfg(feature = "twins")]
    let outermost = deposits_protocol::twins::enter();
    let plain = rotation_answer_plain(updates, spent_history, governing_seq, anchor, txid, tier_index);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        let v = |a: Option<&SignedLedgerUpdate>| {
            a.map(|u| hex::encode(u.content_hash)).unwrap_or_else(|| "refuses".into())
        };
        deposits_protocol::twins::again("rotation_answer", None, true, &v(plain), &|_, m| {
            let (us, hist) = (
                deposits_protocol::twins::updates(updates, m),
                deposits_protocol::twins::updates(spent_history, m),
            );
            v(rotation_answer_plain(&us, &hist, governing_seq, anchor, txid, tier_index))
        });
    }
    plain
}

/// `history` with every header key in its party's one form (`acceptance::key_forms`), borrowed
/// when it already is: what the relay funnels hand a judge, for a verifier handed a set nobody
/// restored. Custody is read from header keys, so a spent ledger held as parity copies named no
/// custodian's vault (review 2026-12-23, condition 92).
fn in_form(history: &[SignedLedgerUpdate]) -> std::borrow::Cow<'_, [SignedLedgerUpdate]> {
    let forms = crate::acceptance::key_forms(history);
    let whole = crate::acceptance::opener(history).is_some();
    let form = |k: &bitcoin::secp256k1::PublicKey| {
        let x = k.x_only_public_key().0;
        forms.get(&x).copied().unwrap_or_else(|| {
            if whole {
                x.public_key(bitcoin::secp256k1::Parity::Even)
            } else {
                *k
            }
        })
    };
    let is = |u: &SignedLedgerUpdate| {
        form(&u.operator_id) == u.operator_id
            && u.cosignatures.iter().all(|c| form(&c.cosigner_pubkey) == c.cosigner_pubkey)
    };
    if history.iter().all(is) {
        std::borrow::Cow::Borrowed(history)
    } else {
        std::borrow::Cow::Owned(
            history
                .iter()
                .map(|u| crate::acceptance::restored_update(u.clone(), &forms, whole))
                .collect(),
        )
    }
}

fn rotation_answer_plain<'a>(
    updates: &'a [SignedLedgerUpdate],
    spent_history: &[SignedLedgerUpdate],
    governing_seq: u64,
    anchor: &[u8; 32],
    txid: &[u8; 32],
    tier_index: usize,
) -> Option<&'a SignedLedgerUpdate> {
    let spent_history = &in_form(spent_history)[..];
    let (builder, config, operator) = governing_reserves(spent_history, governing_seq).ok()?;
    let tier = config.tiers.get(tier_index)?;
    let (keys, needed) = answer_cosign_need(&builder, tier, &operator)?;
    updates.iter().find(|u| {
        let Ok(op) = LedgerOperation::tlv_decode(&u.message) else {
            return false;
        };
        matches!(op, LedgerOperation::QuorumBegin { .. })
            && u.previous_hash == *anchor
            // by x: a parity copy of the answer is the answer (DEP-02 "Keys are compared by x")
            && deposits_protocol::fraud::same_x(&u.operator_id, &operator)
            && quorum_begin_rungs(&op).contains(txid)
            && u.verify_operator_signature().is_ok()
            && (tier_cosignatures(u, &keys) >= needed
                || recorded_threshold_met(u, &op, spent_history, governing_seq))
    })
}

/// DEP-06 §Spend challenge, `strict-lottery-v8` (ruled 2026-11-19): a rotating `QuorumBegin`
/// `u` (decoded `op`) that names a ruleset with the recorded-threshold answer also answers when
/// its valid cosignatures by the governing quorum's members reach what the ledger itself required
/// of it at the height it was recorded (its signed header's block height): DEP-05's establishment
/// requirement in the lifecycle tier of that height. The spent tier's floor
/// ([`answer_cosign_need`]) is still what an operator must reach before recording; this answers
/// rotations recorded below it before that floor was enforced (signet ledger C, 2653505d). It
/// cannot answer with fewer cosignatures than the ledger demanded: such a `QuorumBegin` was never
/// final, and naming `strict-lottery-v8` does not lower the count. Mirrors cl-deposits'
/// `fr:recorded-threshold-met-p`; vector `tests/vectors/rotation_answer_floor.json`.
pub fn recorded_threshold_met(
    u: &SignedLedgerUpdate,
    op: &LedgerOperation,
    spent_history: &[SignedLedgerUpdate],
    governing_seq: u64,
) -> bool {
    let LedgerOperation::QuorumBegin {
        protocol_version, ..
    } = op
    else {
        return false;
    };
    if !protocol_version
        .as_deref()
        .is_some_and(deposits_protocol::types::ruleset_recorded_threshold_answer)
        || u.block_height == 0
    {
        return false;
    }
    let Some((members, expiry, ruleset)) = governing_quorum(spent_history, governing_seq) else {
        return false;
    };
    let keys: Vec<XOnlyPublicKey> = members.iter().map(|m| m.x_only_public_key().0).collect();
    !keys.is_empty()
        && tier_cosignatures(u, &keys)
            >= deposits_protocol::cosign_threshold::establishment_requirement(
                keys.len(),
                Some(expiry),
                &ruleset,
                u.block_height,
            )
}

/// The members, quorum_expiry and ruleset name (the default when it names none) of the
/// `QuorumBegin` at `seq` of `history`.
fn governing_quorum(
    history: &[SignedLedgerUpdate],
    seq: u64,
) -> Option<(Vec<bitcoin::secp256k1::PublicKey>, u32, String)> {
    history
        .iter()
        .filter(|u| u.sequence_number == seq)
        .find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::QuorumBegin {
                quorum_members,
                quorum_expiry,
                protocol_version,
                ..
            }) => Some((
                quorum_members.iter().map(|m| m.pubkey).collect(),
                quorum_expiry,
                protocol_version.unwrap_or_else(|| DEFAULT_RULESET.to_string()),
            )),
            _ => None,
        })
}

/// DEP-06 §Spend challenge, the answer floor: the x-only keys of `tier` (of the reserves `builder`
/// builds) and how many valid cosignatures by them a `QuorumBegin` must carry to answer a spend at
/// that tier. The operator's own signature counts when its key is the tier's; the operator's solo
/// tier needs none. The operator records a rotating `QuorumBegin` only at this floor and a member
/// signs rungs only for one that reaches it: a rotation recorded below it is a spend no judge can
/// answer (signet soak 2026-11-16, ledger C: planned at tier 0 just before tier 1 opened and
/// recorded after, with the 3 cosignatures DEP-05 then asks where tier 0 needs 4; its rung was
/// signed by five, the operator's own vault watch challenged it, and the lapsed challenge proved
/// all five on 2026-11-19). Mirrors cl-deposits' `fr:answer-cosign-need`; vector
/// `tests/vectors/rotation_answer_floor.json`.
pub fn answer_cosign_need(
    builder: &TapscriptReservesBuilder,
    tier: &crate::tapscript_reserves::ThresholdTier,
    operator: &bitcoin::secp256k1::PublicKey,
) -> Option<(Vec<XOnlyPublicKey>, usize)> {
    let keys = leaf_keys(&builder.build_threshold_leaf(tier).ok()?);
    let needed = if tier.threshold == 1 && tier.requires_tie_breaker {
        0
    } else if keys.contains(&operator.x_only_public_key().0) {
        tier.threshold - 1
    } else {
        tier.threshold
    };
    Some((keys, needed))
}

/// The DEP-06 answer floor of the vault the `QuorumBegin` at `governing_seq` of `spent_history`
/// created, at `tier_index`: [`answer_cosign_need`] from the ledger's own history, as a judge
/// derives it. Vector `tests/vectors/rotation_answer_floor.json`.
pub fn answer_floor(
    spent_history: &[SignedLedgerUpdate],
    governing_seq: u64,
    tier_index: usize,
) -> Option<(Vec<XOnlyPublicKey>, usize)> {
    let (builder, config, operator) = governing_reserves(spent_history, governing_seq).ok()?;
    answer_cosign_need(&builder, config.tiers.get(tier_index)?, &operator)
}

/// How many distinct, valid cosignatures on `u` are by `keys` (x-only): one per party, by x. The
/// same signature under both parity forms verifies twice and counted twice towards a tier (review
/// 2026-12-23, a QuorumBegin seating one party in both forms). Mirrors cl-deposits'
/// `fr:tier-cosignatures`.
pub fn tier_cosignatures(u: &SignedLedgerUpdate, keys: &[XOnlyPublicKey]) -> usize {
    let secp = Secp256k1::verification_only();
    let mut seen = std::collections::HashSet::new();
    u.cosignatures
        .iter()
        .filter(|c| keys.contains(&c.cosigner_pubkey.x_only_public_key().0))
        .filter(|c| {
            Signature::from_slice(&c.cosign_signature)
                .map(|s| {
                    secp.verify_schnorr(
                        &s,
                        &Message::from_digest(u.cosign_digest(&c.member_ledger_hash)),
                        &c.cosigner_pubkey.x_only_public_key().0,
                    )
                    .is_ok()
                })
                .unwrap_or(false)
        })
        .filter(|c| seen.insert(c.cosigner_pubkey.x_only_public_key().0))
        .count()
}

/// The reserves the `QuorumBegin` at `seq` built, from the ledger's operator: (builder, tier
/// config, operator).
fn governing_reserves(
    history: &[SignedLedgerUpdate],
    seq: u64,
) -> Result<
    (
        TapscriptReservesBuilder,
        crate::tapscript_reserves::ThresholdConfig,
        bitcoin::secp256k1::PublicKey,
    ),
    String,
> {
    const NO_OPEN: &str = "no LedgerOpen on the spent ledger";
    let custody = Custody::of(history).ok_or(NO_OPEN)?;
    let operator = vault_operator(&custody, history, seq).ok_or(NO_OPEN)?;
    let qb = history
        .iter()
        .filter(|u| governs(&custody, u, seq))
        .find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(op @ LedgerOperation::QuorumBegin { .. }) => Some(op),
            _ => None,
        })
        .ok_or("no such QuorumBegin on the spent ledger")?;
    let LedgerOperation::QuorumBegin {
        quorum_expiry,
        ledger_hash,
        quorum_members,
        protocol_version,
        ..
    } = qb
    else {
        unreachable!()
    };
    let rs = ruleset::lookup(protocol_version.as_deref().unwrap_or(DEFAULT_RULESET))
        .ok_or("unknown ruleset")?;
    let voters = VoterSet::new(operator, quorum_members.iter().map(|m| m.pubkey).collect());
    let config = (rs.tier_config_factory)(voters.total_count(), quorum_expiry);
    let builder =
        TapscriptReservesBuilder::new(voters, config.clone(), Network::Bitcoin, ledger_hash);
    Ok((builder, config, operator))
}

/// The script of the vault the `QuorumBegin` `u` declares with its signer as operator (DEP-03), or
/// `None` when it declares none.
pub fn quorum_begin_vault_script(u: &SignedLedgerUpdate) -> Option<ScriptBuf> {
    let LedgerOperation::QuorumBegin {
        quorum_expiry,
        ledger_hash,
        quorum_members,
        protocol_version,
        ..
    } = LedgerOperation::tlv_decode(&u.message).ok()?
    else {
        return None;
    };
    let rs = ruleset::lookup(protocol_version.as_deref().unwrap_or(DEFAULT_RULESET))?;
    let mut members: Vec<PublicKey> = quorum_members.iter().map(|m| m.pubkey).collect();
    members.retain(|k| *k != u.operator_id);
    let voters = VoterSet::new(u.operator_id, members);
    let config = (rs.tier_config_factory)(voters.total_count(), quorum_expiry);
    TapscriptReservesBuilder::new(voters, config, Network::Bitcoin, ledger_hash)
        .build()
        .ok()
        .map(|o| o.script_pubkey())
}

/// [`deposits_protocol::fraud::LedgerProvider::vault_script`] for every verifier that can build one.
pub fn vault_script(u: &SignedLedgerUpdate) -> Result<Vec<u8>, deposits_protocol::fraud::Unproven> {
    quorum_begin_vault_script(u)
        .map(|s| s.to_bytes())
        .ok_or_else(|| "the QuorumBegin declares no vault".into())
}

pub fn parse_prevouts(strings: &[String]) -> Result<Vec<TxOut>, String> {
    strings
        .iter()
        .map(|s| {
            let (sats, spk) = s.split_once(':').ok_or("prevout is not sats:spkhex")?;
            Ok(TxOut {
                value: Amount::from_sat(sats.parse().map_err(|_| "prevout sats")?),
                script_pubkey: ScriptBuf::from_bytes(
                    hex::decode(spk).map_err(|e| format!("prevout spk: {}", e))?,
                ),
            })
        })
        .collect()
}

/// The 32-byte keys a tier leaf pushes, in script order.
fn leaf_keys(leaf: &ScriptBuf) -> Vec<XOnlyPublicKey> {
    leaf.instructions()
        .filter_map(|i| match i {
            Ok(bitcoin::script::Instruction::PushBytes(b)) if b.len() == 32 => {
                XOnlyPublicKey::from_slice(b.as_bytes()).ok()
            }
            _ => None,
        })
        .collect()
}

/// The keys whose Schnorr signatures on the tier witness of the input that
/// spends the governing `QuorumBegin`'s vault outpoint verify, provided they
/// reach the tier's threshold. `Err` when the transaction does not spend that
/// vault or carries no verifying tier witness (a rotation's sweep of it by
/// someone who merely holds the outpoint, for example).
pub fn vault_spend_signers(
    spent_history: &[SignedLedgerUpdate],
    governing_quorumbegin_seq: u64,
    tx: &Transaction,
    prevouts: &[TxOut],
) -> Result<Vec<XOnlyPublicKey>, String> {
    tier_signers_at(spent_history, governing_quorumbegin_seq, tx, prevouts, None).map(|(s, _)| s)
}

/// As [`vault_spend_signers`], with the tier index the witness uses.
/// DEP-18: the ruleset that judges spends of the vault created by the `QuorumBegin` at
/// `governing_seq` (the one it names; `""` when it names none or is absent). Proof 10 and spend
/// challenges exist only where it is `anchor-ladder-v5`.
pub fn vault_ruleset(spent_history: &[SignedLedgerUpdate], governing_seq: u64) -> String {
    spent_history
        .iter()
        .filter(|u| u.sequence_number == governing_seq)
        .find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::QuorumBegin {
                protocol_version, ..
            }) => Some(protocol_version.unwrap_or_default()),
            _ => None,
        })
        .unwrap_or_default()
}

/// Whether spends of that vault are provable at all (DEP-18).
pub fn vault_spends_provable(spent_history: &[SignedLedgerUpdate], governing_seq: u64) -> bool {
    deposits_protocol::types::ruleset_proves_vault_spends(&vault_ruleset(
        spent_history,
        governing_seq,
    ))
}

pub fn vault_spend_witness(
    spent_history: &[SignedLedgerUpdate],
    governing_quorumbegin_seq: u64,
    tx: &Transaction,
    prevouts: &[TxOut],
) -> Result<(Vec<XOnlyPublicKey>, usize), String> {
    tier_signers_at(spent_history, governing_quorumbegin_seq, tx, prevouts, None)
}

/// As [`vault_spend_signers`], for input `idx` (or, with `None`, the input spending the vault:
/// output 0 of any rung, DEP-03 §Fee ladder): DEP-20 §8.3 a migration output at the vault's
/// script is spent through a tier too. (signers, tier index).
pub fn tier_signers_at(
    spent_history: &[SignedLedgerUpdate],
    governing_quorumbegin_seq: u64,
    tx: &Transaction,
    prevouts: &[TxOut],
    input: Option<usize>,
) -> Result<(Vec<XOnlyPublicKey>, usize), String> {
    if prevouts.len() != tx.input.len() {
        return Err("prevouts do not match the inputs".into());
    }
    // Reserves from the operator in force at the governing QuorumBegin, and that QuorumBegin.
    let mut ordered: Vec<&SignedLedgerUpdate> = spent_history.iter().collect();
    ordered.sort_by_key(|u| u.sequence_number);
    let custody = Custody::of(spent_history).ok_or("no such QuorumBegin on the spent ledger")?;
    let operator = vault_operator(&custody, spent_history, governing_quorumbegin_seq);
    let mut qb = None;
    for u in ordered {
        match LedgerOperation::tlv_decode(&u.message) {
            Ok(op @ LedgerOperation::QuorumBegin { .. })
                if governs(&custody, u, governing_quorumbegin_seq) =>
            {
                qb = Some(op)
            }
            _ => {}
        }
    }
    let (
        Some(operator),
        Some(
            qb @ LedgerOperation::QuorumBegin {
                new_outpoint_vout,
                quorum_expiry,
                ledger_hash,
                ..
            },
        ),
    ) = (operator, qb)
    else {
        return Err("no such QuorumBegin on the spent ledger".into());
    };
    let rungs = quorum_begin_rungs(&qb);
    let LedgerOperation::QuorumBegin {
        quorum_members,
        protocol_version,
        ..
    } = qb
    else {
        unreachable!()
    };
    let rs = ruleset::lookup(protocol_version.as_deref().unwrap_or(DEFAULT_RULESET))
        .ok_or("unknown ruleset")?;
    let voters = VoterSet::new(operator, quorum_members.iter().map(|m| m.pubkey).collect());
    let config = (rs.tier_config_factory)(voters.total_count(), quorum_expiry);
    let builder =
        TapscriptReservesBuilder::new(voters, config.clone(), Network::Bitcoin, ledger_hash);
    let output = builder.build().map_err(|e| e.to_string())?;

    // The input spending the vault, and its witness [sig_{n-1}..sig_0, leaf, control].
    let idx = match input {
        Some(i) if i < tx.input.len() => i,
        Some(_) => return Err("no such input".into()),
        None => tx
            .input
            .iter()
            .position(|i| {
                rungs.contains(&i.previous_output.txid.to_byte_array())
                    && i.previous_output.vout == new_outpoint_vout
            })
            .ok_or("the spend does not spend the vault outpoint")?,
    };
    let stack: Vec<&[u8]> = tx.input[idx].witness.iter().collect();
    let n = stack.len();
    if n < 3 {
        return Err("no tier witness on the vault input".into());
    }
    let (leaf_bytes, control_bytes) = (stack[n - 2], stack[n - 1]);
    let leaf = ScriptBuf::from_bytes(leaf_bytes.to_vec());
    let mut tier = None;
    for (i, t) in config.tiers.iter().enumerate() {
        let script = builder.build_threshold_leaf(t).map_err(|e| e.to_string())?;
        if script == leaf {
            tier = Some((i, t));
            break;
        }
    }
    let (tier_index, tier) = tier.ok_or("the witness leaf is no tier of the reserves")?;
    let control = output
        .control_block_for_tier(tier_index)
        .ok_or("no control block for the tier")?;
    if control.serialize() != control_bytes {
        return Err("the witness control block is not the reserves'".into());
    }

    let sighash = SighashCache::new(tx)
        .taproot_script_spend_signature_hash(
            idx,
            &Prevouts::All(prevouts),
            TapLeafHash::from_script(&leaf, LeafVersion::TapScript),
            TapSighashType::Default,
        )
        .map_err(|e| format!("sighash: {:?}", e))?;
    let msg = Message::from_digest(sighash.to_byte_array());
    let secp = Secp256k1::verification_only();
    let keys = leaf_keys(&leaf);
    let sigs = stack[..n - 2].iter().rev();
    let signers: Vec<XOnlyPublicKey> = keys
        .iter()
        .zip(sigs)
        .filter(|(k, sig)| {
            sig.len() == 64
                && Signature::from_slice(sig)
                    .map(|s| secp.verify_schnorr(&s, &msg, k).is_ok())
                    .unwrap_or(false)
        })
        .map(|(k, _)| *k)
        .collect();
    if signers.len() < tier.threshold {
        return Err("no tier witness on the vault input verifies".into());
    }
    Ok((signers, tier_index))
}

/// DEP-06 §Spend challenge: the spent ledger's service window `w` at the governing `QuorumBegin`
/// (the largest `service_response_blocks` a seated member declared, 72 if none).
pub fn spend_window(spent_history: &[SignedLedgerUpdate], governing_seq: u64) -> u32 {
    let mut sorted: Vec<SignedLedgerUpdate> = spent_history.to_vec();
    sorted.sort_by_key(|u| u.sequence_number);
    deposits_protocol::fraud::governing_service_response_blocks(&sorted, governing_seq)
}

/// DEP-06 `UnauthorizedVaultSpend`. The accused must have signed (to the tier's threshold) a spend
/// of the vault (output 0 of a rung of the governing `QuorumBegin`) that `chain`, the verifier's
/// own, holds in the block the proof names: that block's height is where the spend is judged (the
/// eligibility cut of a confiscation, the start of a challenge's window), so a block the prover
/// chose is never taken for the spend's, and a chain that did not answer is no verdict (an error
/// starting [`NO_VERDICT`]). Unanchored form: the spend carries no anchor. Lapsed form: its anchor
/// `H` was challenged by `challenge_update` (a signed `QuorumChallenge` of this spend and anchor)
/// and `lapse_block_hash` is a block at least `w` past the later of the challenge's signed height
/// and the spend's. `answered(txid, anchor, tier_index)` is true when the verifier knows an answer
/// (a rotation or an authorised confiscation); a known answer rebuts the lapsed form. Mirrors
/// cl-deposits' `verify-unauthorized-vault-spend`; vector `tests/vectors/vault_spend_anchor.txt`.
/// Judges as a verifier that could read every place answers go; see
/// [`verify_unauthorized_vault_spend_read`].
pub fn verify_unauthorized_vault_spend(
    proof: &FraudProof,
    spent_history: &[SignedLedgerUpdate],
    chain: &dyn BlockOracle,
    answered: &dyn Fn(&[u8; 32], &[u8; 32], usize) -> bool,
) -> Result<(), String> {
    verify_unauthorized_vault_spend_read(proof, spent_history, chain, answered, true)
}

/// DEP-06: the height at which the verifier's own chain holds the spend `txid` in the block a
/// proof names (every transaction has an output 0). The errors are the verdicts of
/// [`verify_unauthorized_vault_spend_read`]: absent or on no block of ours rejects, a chain that
/// did not answer is no verdict.
pub fn spend_height_on_chain(
    chain: &dyn BlockOracle,
    txid: &[u8; 32],
    spend_block_hash: &[u8; 32],
) -> Result<u32, String> {
    match chain.output_in_block(txid, 0, spend_block_hash) {
        ChainOutput::Paid { height, .. } => Ok(height),
        ChainOutput::Absent => Err("the spend is not in the block the proof names".into()),
        ChainOutput::NoBlock(_) => Err("spend block not in our chain".into()),
        ChainOutput::Unread(e) => Err(format!(
            "{}the spend's block was not read ({})",
            NO_VERDICT, e
        )),
    }
}

/// The prefix of the error a lapsed form with no answer found gets from a verifier that could not
/// read the places answers go: no verdict, never a conviction (DEP-06 §Spend challenge).
pub const NO_VERDICT: &str = deposits_protocol::fraud::NO_VERDICT;

/// [`verify_unauthorized_vault_spend`], told whether the verifier could read every place DEP-06
/// says answers go (the relays and its own store). Where it could not, a lapsed form with no
/// answer found is no verdict (an error starting [`NO_VERDICT`]): a lapse asserts that no answer
/// exists, which only a judge that reads where answers go can say.
pub fn verify_unauthorized_vault_spend_read(
    proof: &FraudProof,
    spent_history: &[SignedLedgerUpdate],
    chain: &dyn BlockOracle,
    answered: &dyn Fn(&[u8; 32], &[u8; 32], usize) -> bool,
    answers_readable: bool,
) -> Result<(), String> {
    #[cfg(feature = "twins")]
    let outermost = deposits_protocol::twins::enter();
    let plain = verify_unauthorized_vault_spend_read_plain(proof, spent_history, chain, answered, answers_readable);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        deposits_protocol::twins::again("verify_unauthorized_vault_spend_read", Some(proof), true, &deposits_protocol::twins::verdict(&plain), &|p, m| {
            let _ = (&p, &m);
            let got = verify_unauthorized_vault_spend_read_plain(p.unwrap_or(proof), &deposits_protocol::twins::updates(spent_history, m), chain, answered, answers_readable);
            deposits_protocol::twins::verdict(&got)
        });
    }
    plain
}

#[allow(clippy::too_many_arguments)]
fn verify_unauthorized_vault_spend_read_plain(
    proof: &FraudProof,
    spent_history: &[SignedLedgerUpdate],
    chain: &dyn BlockOracle,
    answered: &dyn Fn(&[u8; 32], &[u8; 32], usize) -> bool,
    answers_readable: bool,
) -> Result<(), String> {
    let FraudEvidence::UnauthorizedVaultSpend {
        spent_ledger_id,
        governing_quorumbegin_seq,
        spend_tx_hex,
        spend_block_hash,
        prevouts,
        challenge_update,
        lapse_block_hash,
    } = &proof.evidence
    else {
        return Err("verify_unauthorized_vault_spend: wrong evidence type".into());
    };

    let tx: Transaction = deserialize(&hex::decode(spend_tx_hex).map_err(|e| e.to_string())?)
        .map_err(|e| format!("spend tx: {}", e))?;
    let txid = tx.compute_txid().to_byte_array();
    let prevouts = parse_prevouts(prevouts)?;
    let (signers, tier_index) =
        vault_spend_witness(spent_history, *governing_quorumbegin_seq, &tx, &prevouts)?;
    // DEP-18: proof 10 is a rule of anchor-ladder-v5, judged under the vault's ruleset.
    if !vault_spends_provable(spent_history, *governing_quorumbegin_seq) {
        let rs = vault_ruleset(spent_history, *governing_quorumbegin_seq);
        return Err(format!(
            "the vault's ruleset ({}) has no UnauthorizedVaultSpend",
            if rs.is_empty() { "none" } else { &rs }
        ));
    }
    let accused = hex::decode(&proof.accused).map_err(|e| format!("accused hex: {}", e))?;
    let accused = bitcoin::secp256k1::PublicKey::from_slice(&accused)
        .map_err(|e| format!("accused pubkey: {}", e))?
        .x_only_public_key()
        .0;
    if !signers.contains(&accused) {
        return Err("the accused is not among the verified signers".into());
    }
    // What the accused signed is settled; now the chain: the spend is in the block the proof names.
    let spend_height = spend_height_on_chain(chain, &txid, spend_block_hash)?;
    let Some(anchor) = crate::tapscript_reserves::anchor_of(&tx) else {
        return match challenge_update {
            Some(_) => Err("an unanchored spend needs no challenge".into()),
            None => Ok(()),
        };
    };
    let Some(cu) = challenge_update else {
        return Err("an anchored spend is proven only by a lapsed challenge".into());
    };
    let cu = <SignedLedgerUpdate as deposits_protocol::tlv::TlvDecode>::tlv_decode(
        &hex::decode(cu).map_err(|e| format!("challenge hex: {}", e))?,
    )
    .map_err(|e| format!("challenge update: {:?}", e))?;
    if cu.verify_operator_signature().is_err() {
        return Err("the challenge is not a signed QuorumChallenge".into());
    }
    let Ok(LedgerOperation::QuorumChallenge {
        challenged_ledger_id,
        challenged_txid,
        challenged_anchor,
    }) = LedgerOperation::tlv_decode(&cu.message)
    else {
        return Err("the challenge is not a signed QuorumChallenge".into());
    };
    if hex::encode(challenged_ledger_id) != *spent_ledger_id
        || challenged_txid != txid
        || challenged_anchor != anchor
    {
        return Err("the challenge names another spend".into());
    }
    let lapse = lapse_block_hash
        .as_ref()
        .map(|b| chain.confirms_read(b))
        .transpose()
        .map_err(|e| format!("{NO_VERDICT}{e}"))?
        .flatten()
        .ok_or("the lapse block is not in our chain")?;
    let w = spend_window(spent_history, *governing_quorumbegin_seq);
    if lapse < cu.block_height.max(spend_height) + w {
        return Err(format!(
            "the challenge's window ({} blocks) has not lapsed",
            w
        ));
    }
    if answered(&txid, &anchor, tier_index) {
        return Err("the spend is answered".into());
    }
    if !answers_readable {
        return Err(format!(
            "{}the places answers go could not be read",
            NO_VERDICT
        ));
    }
    Ok(())
}

/// DEP-02: how far from its tip a cosigner accepts an update's `block_height`, either way (`t`).
/// An update can be dated up to `t` blocks earlier than it was made.
pub const DATE_TOLERANCE: u32 = 6;

/// DEP-06 §Spend challenge, decision 48 (c′): whether a signer of a confiscation that rests on a
/// lapsed challenge is excused, though the spend was answered after all. Its own ledger holds a
/// cosigned `QuorumChallenge` of the spend dated `h`; the signers' window is `w`; the confiscation
/// confirmed at `confirmed`; `answer_dates` are the dates of the answer records of the spend
/// ([`answer_record_date`]). Excused iff the confiscation confirmed at or after `h + w + 2t + 1`
/// and no answer record is dated at or before `h + w + t`. Vector `answer_excuse.json`.
pub fn lapse_excused(h: u32, w: u32, confirmed: u32, answer_dates: &[u32]) -> Result<(), String> {
    let t = DATE_TOLERANCE;
    let deadline = h.saturating_add(w).saturating_add(t);
    let first = h.saturating_add(w).saturating_add(2 * t + 1);
    if confirmed < first {
        return Err(format!(
            "the confiscation confirmed at {confirmed}, before {first} (its challenge at {h}, window {w})"
        ));
    }
    match answer_dates.iter().filter(|d| **d <= deadline).min() {
        Some(d) => Err(format!("an answer was recorded at {d}, by {deadline}")),
        None => Ok(()),
    }
}

/// DEP-06 §Spend challenge, decision 48 (c′) point 4: whether a judge whose own challenge of a spend
/// is dated `h` may sign, at `tip`, a confiscation that rests on that challenge's lapse (having read
/// no answer): not before `h + w + 2t + 1`. Vector `answer_excuse.json`.
pub fn may_sign_on_lapse(h: u32, w: u32, tip: u32) -> bool {
    tip >= h.saturating_add(w).saturating_add(2 * DATE_TOLERANCE + 1)
}

/// DEP-06 §Spend challenge, decision 48 (c′): the date of `record`, an answer record of the spend
/// `txid` (anchored at `anchor`) of `spent_ledger_id`'s vault, if it counts: a
/// `QuorumChallengeAnswer` of that spend, by a party the spend names as a signer (`spend_signers`,
/// x-only: a copy under the key's other parity is the same party), authentic, the next update of
/// `answerer_chain` (its ledger from the `LedgerOpen`, in order) and cosigned there at its
/// threshold, whose answer `answers` says answers the spend. Its date is its `block_height`, which
/// its cosigners accepted within [`DATE_TOLERANCE`] of their tips. Anything else (undecodable, past
/// the bounds, another spend, a stranger's, under-cosigned) is `Err`: skipped, never a throw.
/// Vector `answer_excuse.json`.
pub fn answer_record_date(
    record: &SignedLedgerUpdate,
    answerer_chain: &[SignedLedgerUpdate],
    spent_ledger_id: &[u8; 32],
    txid: &[u8; 32],
    anchor: &[u8; 32],
    spend_signers: &[XOnlyPublicKey],
    answers: impl Fn(&[SignedLedgerUpdate]) -> bool,
) -> Result<u32, String> {
    let op = LedgerOperation::tlv_decode(&record.message).map_err(|e| format!("undecodable: {e}"))?;
    let LedgerOperation::QuorumChallengeAnswer {
        challenged_ledger_id,
        challenged_txid,
        challenged_anchor,
        challenge_answer,
    } = &op
    else {
        return Err("not a QuorumChallengeAnswer".into());
    };
    if (challenged_ledger_id, challenged_txid, challenged_anchor) != (spent_ledger_id, txid, anchor) {
        return Err("an answer record of another spend".into());
    }
    if let Some(why) = deposits_protocol::messages::challenge_answer_refusal(challenge_answer) {
        return Err(why);
    }
    let by = record.operator_id.x_only_public_key().0;
    if !spend_signers.contains(&by) {
        return Err("by a party that did not sign the spend".into());
    }
    own_cosigned_update(record, answerer_chain)?;
    let updates: Vec<SignedLedgerUpdate> = (challenge_answer.iter())
        .filter_map(|b| SignedLedgerUpdate::tlv_decode(b).ok())
        .collect();
    if !answers(&updates) {
        return Err("its answer answers nothing".into());
    }
    Ok(record.block_height)
}

/// That `u` is its operator's own update, authentic, the next of `chain` (its ledger from the
/// `LedgerOpen`, in order), and cosigned there at its threshold (`acceptance::cosigned`): what its
/// `block_height` then says, its cosigners accepted within [`DATE_TOLERANCE`] of their tips.
/// The operation, decoded.
pub fn own_cosigned_update(u: &SignedLedgerUpdate, chain: &[SignedLedgerUpdate]) -> Result<LedgerOperation, String> {
    let op = LedgerOperation::tlv_decode(&u.message).map_err(|e| format!("undecodable: {e}"))?;
    let record = u;
    let by = record.operator_id.x_only_public_key().0;
    record.verify_authentic()?;
    let answerer_chain = chain;
    let genesis = answerer_chain.first().ok_or("no chain of the answerer's")?;
    let mut state = deposits_protocol::fraud::genesis_state(genesis)?;
    for (i, u) in answerer_chain.iter().enumerate() {
        if i > 0 {
            let prev = &answerer_chain[i - 1];
            if u.sequence_number != prev.sequence_number + 1 || u.previous_hash != prev.chain_hash() {
                return Err(format!("the answerer's chain breaks at {}", u.sequence_number));
            }
        }
        state
            .apply_update_in_place(u)
            .map_err(|e| format!("the answerer's chain does not replay: {e}"))?;
    }
    let last = answerer_chain.last().expect("non-empty");
    if record.sequence_number != last.sequence_number + 1 || record.previous_hash != last.chain_hash() {
        return Err("not the next update of the answerer's chain".into());
    }
    // DEP-02 §Block height and hash: heights along a chain do not decrease; a record dated below its
    // predecessor is dated by nobody (the bound on what a colluding quorum can backdate, decision 48)
    if record.block_height < last.block_height {
        return Err(format!("dated {} below its predecessor's {}", record.block_height, last.block_height));
    }
    if state.operator_key.x_only_public_key().0 != by {
        return Err("not the answerer's own ledger".into());
    }
    // a ledger of its own whose quorum is active (DEP-06): with none, its operator alone signs
    if state.quorum_members.is_empty() {
        return Err("no quorum on the answerer's ledger".into());
    }
    crate::acceptance::cosigned(&state, &op, record)?;
    Ok(op)
}
