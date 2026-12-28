//! Unauthorised vault spend (DEP-06, `FraudProofType::UnauthorizedVaultSpend`) under DEP-23's
//! one vault.
//!
//! The protocol-layer dispatch settles the chain facts (the spent ledger is known, the spend's
//! block is in our chain); this module does the rest from the spent ledger's own history:
//! rebuild the vault of the record at the governing sequence (a `QuorumBegin` or a
//! `QuorumRemoval`: one `T`-of-`N` of the keys it seats), find the witness on the vault input,
//! and verify the Schnorr signatures over the BIP-341 script-path sighash. A spend is authorised
//! by the ledger record it anchors (DEP-23 §4), so an anchored spend is proven only by a
//! challenge nobody answered. Mirrors cl-deposits' `verify-unauthorized-vault-spend`.

use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{schnorr::Signature, Message, PublicKey, Secp256k1, XOnlyPublicKey};
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};
use deposits_protocol::fraud::{BlockOracle, ChainOutput, FraudEvidence, FraudProof};
use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::onevault::Vault;
use deposits_protocol::tlv::TlvDecode;
use deposits_protocol::types::SignedLedgerUpdate;

use crate::ruleset;
use crate::tapscript_reserves::TapscriptReservesBuilder;

/// The ruleset that builds the vault of a `QuorumBegin` without a `protocol_version`: the
/// current one, as cl-deposits reads it (`migration-vault-spk`). Both implementations write
/// the field on what they record; the shared vectors hold records without it.
const DEFAULT_RULESET: &str = deposits_protocol::onevault::RULESET;

/// `LedgerOperation` discriminant of `QuorumBegin`.
pub const QUORUM_BEGIN: u8 = 12;
/// `LedgerOperation` discriminant of `DisputeEnter`.
pub const DISPUTE_ENTER: u8 = 54;
/// `LedgerOperation` discriminant of `DisputeAcquire`.
pub const DISPUTE_ACQUIRE: u8 = 55;
/// `LedgerOperation` discriminant of `LedgerOpen`.
pub const LEDGER_OPEN: u8 = 1;
/// `LedgerOperation` discriminant of `QuorumRemoval` (DEP-23 §5).
pub const QUORUM_REMOVAL: u8 = 120;
/// `LedgerOperation` discriminant of `OperatorSeat` (DEP-23 §8.4).
pub const OPERATOR_SEAT: u8 = 121;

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

/// The script of the vault the `QuorumBegin` `u` declares: DEP-23 §3's one vault of the keys it
/// seats, members and standbys, with no key of its signer's. `None` when it declares none, or
/// under a ruleset this build does not run.
pub fn quorum_begin_vault_script(u: &SignedLedgerUpdate) -> Option<ScriptBuf> {
    let LedgerOperation::QuorumBegin {
        ledger_hash,
        quorum_members,
        quorum_standbys,
        protocol_version,
        ..
    } = LedgerOperation::tlv_decode(&u.message).ok()?
    else {
        return None;
    };
    ruleset::lookup(protocol_version.as_deref().unwrap_or(DEFAULT_RULESET))?;
    let keys: Vec<PublicKey> = (quorum_members.iter().chain(&quorum_standbys))
        .map(|m| m.pubkey)
        .collect();
    deposits_protocol::onevault::Vault::build(&keys, ledger_hash)
        .ok()
        .map(|v| v.script_pubkey())
}

/// [`deposits_protocol::fraud::LedgerProvider::vault_script`] for every verifier that can build one.
pub fn vault_script(u: &SignedLedgerUpdate) -> Result<Vec<u8>, deposits_protocol::fraud::Unproven> {
    quorum_begin_vault_script(u)
        .map(|s| s.to_bytes())
        .ok_or_else(|| "the QuorumBegin declares no vault".into())
}

fn parse_prevouts(strings: &[String]) -> Result<Vec<TxOut>, String> {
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

/// The txids of the rungs of a record that makes a vault, rung 0 first (DEP-03 §Fee ladder): a
/// `QuorumBegin`'s or a `QuorumRemoval`'s `rotation_rungs`, or, when it carries none, its
/// `new_outpoint_txid`. Empty for any other operation. Mirrors cl-deposits' `rotation-rungs`.
pub fn vault_record_rungs(op: &LedgerOperation) -> Vec<[u8; 32]> {
    match op {
        LedgerOperation::QuorumBegin {
            rotation_rungs,
            new_outpoint_txid,
            ..
        }
        | LedgerOperation::QuorumRemoval {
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

/// The vault a record of a ledger made, as a judge of its spends rebuilds it (DEP-23 §3): one
/// `T`-of-`N` of the keys the record seats, members and standbys, with no key of the operator's.
#[derive(Clone, Debug)]
pub struct SpentVault {
    pub vault: Vault,
    /// The txids of the record's rungs: the vault is output `vout` of whichever confirmed.
    pub rungs: Vec<[u8; 32]>,
    pub vout: u32,
    /// The ledger's operator at the record: the key seated last at or below it (DEP-23 §8.4),
    /// else the one its `LedgerOpen` names.
    pub operator: PublicKey,
    /// The ruleset that judges spends of the vault (DEP-18): the one the record names, or, for
    /// a `QuorumRemoval`, the one the `QuorumBegin` before it names. `None` when none is named.
    pub ruleset: Option<String>,
}

impl SpentVault {
    /// The vault's x-only keys, in the order its leaf lists them.
    pub fn keys(&self) -> &[XOnlyPublicKey] {
        &self.vault.chain_keys
    }

    /// `T`: how many of the keys a spend, or a final record, needs (DEP-23 §3).
    pub fn threshold(&self) -> usize {
        self.vault.threshold
    }
}

/// The vault the record at `governing_seq` of `history` made (`history`: the spent ledger's
/// updates, any order). The record is a `QuorumBegin`, or a `QuorumRemoval`, which makes a
/// vault too, of the keys it leaves (DEP-23 §5). Mirrors cl-deposits' `spent-vault`.
pub fn spent_vault(history: &[SignedLedgerUpdate], governing_seq: u64) -> Result<SpentVault, String> {
    const NONE: &str = "no such QuorumBegin on the spent ledger";
    let mut operator: Option<PublicKey> = None;
    let mut record: Option<LedgerOperation> = None;
    let mut prior: Option<(u64, LedgerOperation)> = None;
    let mut seat: Option<&SignedLedgerUpdate> = None;
    for u in history {
        // only the updates it needs are decoded whole
        let first = u.message.get(..3);
        let is = |d: u8| first == Some(&[0u8, 1, d][..]);
        if !(is(LEDGER_OPEN) || is(QUORUM_BEGIN) || is(QUORUM_REMOVAL) || is(OPERATOR_SEAT)) {
            continue;
        }
        let Ok(op) = LedgerOperation::tlv_decode(&u.message) else {
            continue;
        };
        match op {
            LedgerOperation::LedgerOpen { operator_id, .. } => {
                if operator.is_none() && u.sequence_number == 0 {
                    operator = Some(operator_id);
                }
            }
            // DEP-23 §8.4: the key seated last at or below the governing record operates its vault
            LedgerOperation::OperatorSeat { .. } => {
                if u.sequence_number <= governing_seq
                    && seat.is_none_or(|s| u.sequence_number > s.sequence_number)
                {
                    seat = Some(u);
                }
            }
            LedgerOperation::QuorumBegin { .. } => {
                if record.is_none() && u.sequence_number == governing_seq {
                    record = Some(op);
                } else if u.sequence_number < governing_seq
                    && prior.as_ref().is_none_or(|(s, _)| u.sequence_number > *s)
                {
                    // the QuorumBegin a removal's vault takes its ruleset from
                    prior = Some((u.sequence_number, op));
                }
            }
            LedgerOperation::QuorumRemoval { .. } => {
                if record.is_none() && u.sequence_number == governing_seq {
                    record = Some(op);
                }
            }
            _ => {}
        }
    }
    if let Some(s) = seat {
        operator = Some(s.operator_id);
    }
    let (Some(record), Some(operator)) = (record, operator) else {
        return Err(NONE.into());
    };
    let named = |op: &LedgerOperation| match op {
        LedgerOperation::QuorumBegin {
            protocol_version, ..
        } => protocol_version.clone(),
        _ => None,
    };
    let ruleset = named(&record).or_else(|| prior.as_ref().and_then(|(_, op)| named(op)));
    if let Some(name) = &ruleset {
        ruleset::lookup(name).ok_or_else(|| format!("unknown ruleset {name:?}"))?;
    }
    let (members, standbys, ledger_hash, vout) = match &record {
        LedgerOperation::QuorumBegin {
            quorum_members,
            quorum_standbys,
            ledger_hash,
            new_outpoint_vout,
            ..
        }
        | LedgerOperation::QuorumRemoval {
            quorum_members,
            quorum_standbys,
            ledger_hash,
            new_outpoint_vout,
            ..
        } => (quorum_members, quorum_standbys, *ledger_hash, *new_outpoint_vout),
        _ => unreachable!("a QuorumBegin or a QuorumRemoval"),
    };
    let keys: Vec<PublicKey> = members.iter().chain(standbys).map(|m| m.pubkey).collect();
    Ok(SpentVault {
        vault: Vault::build(&keys, ledger_hash)?,
        rungs: vault_record_rungs(&record),
        vout,
        operator,
        ruleset,
    })
}

/// DEP-06 §Spend challenge, DEP-23 §4: the update among `updates` that could answer an anchored
/// spend `txid` of `vault`: a `QuorumBegin` or a `QuorumRemoval` whose `previous_hash` is
/// `anchor`, whose rungs include `txid`, and that is final by the vault's keys (`T` valid
/// cosignatures by them, one per key). A `QuorumBegin` is signed by the ledger's operator at
/// that update too: `seats` are the ledger's `OperatorSeat`s, and a key seated after the vault
/// was made (DEP-23 §8.4) rotates it, so the operator at a `QuorumBegin` is the recorder of the
/// seat last below it, else the vault's. `updates` is whatever the judge holds of the ledger,
/// any order, any fork. A candidate only: the record names the spend, and a record that only
/// names a txid excuses nothing; the judge rebuilds the spend from it (DEP-23 §4). Mirrors
/// cl-deposits' `rotation-answer`; vector `tests/vectors/vault_spend_anchor.txt`.
pub fn rotation_answer<'a>(
    updates: &'a [SignedLedgerUpdate],
    anchor: &[u8; 32],
    txid: &[u8; 32],
    vault: &SpentVault,
    seats: &[SignedLedgerUpdate],
) -> Option<&'a SignedLedgerUpdate> {
    #[cfg(feature = "twins")]
    let outermost = deposits_protocol::twins::enter();
    let plain = rotation_answer_plain(updates, anchor, txid, vault, seats);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        let v = |a: Option<&SignedLedgerUpdate>| {
            a.map(|u| hex::encode(u.content_hash)).unwrap_or_else(|| "refuses".into())
        };
        deposits_protocol::twins::again("rotation_answer", None, true, &v(plain), &|_, m| {
            let (us, ss) = (
                deposits_protocol::twins::updates(updates, m),
                deposits_protocol::twins::updates(seats, m),
            );
            v(rotation_answer_plain(&us, anchor, txid, vault, &ss))
        });
    }
    plain
}

fn rotation_answer_plain<'a>(
    updates: &'a [SignedLedgerUpdate],
    anchor: &[u8; 32],
    txid: &[u8; 32],
    vault: &SpentVault,
    seats: &[SignedLedgerUpdate],
) -> Option<&'a SignedLedgerUpdate> {
    let operator_at = |u: &SignedLedgerUpdate| {
        seats
            .iter()
            .filter(|s| op_is(&s.message, OPERATOR_SEAT) && s.sequence_number < u.sequence_number)
            .max_by_key(|s| s.sequence_number)
            .map_or(vault.operator, |s| s.operator_id)
    };
    updates.iter().find(|u| {
        if u.previous_hash != *anchor
            || !(op_is(&u.message, QUORUM_BEGIN) || op_is(&u.message, QUORUM_REMOVAL))
        {
            return false;
        }
        let Ok(op) = LedgerOperation::tlv_decode(&u.message) else {
            return false;
        };
        vault_record_rungs(&op).contains(txid)
            && (matches!(op, LedgerOperation::QuorumRemoval { .. })
                // by x: a parity copy of the answer is the answer (DEP-02 "Keys are compared by x")
                || (deposits_protocol::fraud::same_x(&u.operator_id, &operator_at(u))
                    && u.verify_operator_signature().is_ok()))
            && tier_cosignatures(u, vault.keys()) >= vault.threshold()
    })
}

/// The keys whose Schnorr signatures in the witness of the input of `tx` that spends `vault`
/// (output `vault.vout` of one of its rungs) verify over the script-path sighash, with the index
/// of that input, provided at least the vault's threshold did; else `None`. Mirrors cl-deposits'
/// `vault-spend-signers`.
pub fn vault_spend_signers(
    tx: &Transaction,
    prevouts: &[TxOut],
    vault: &SpentVault,
) -> Option<(Vec<XOnlyPublicKey>, usize)> {
    let idx = tx.input.iter().position(|i| {
        vault.rungs.contains(&i.previous_output.txid.to_byte_array())
            && i.previous_output.vout == vault.vout
    })?;
    let stack: Vec<&[u8]> = tx.input[idx].witness.iter().collect();
    let n = stack.len();
    if n < 3
        || stack[n - 2] != vault.vault.leaf.as_bytes()
        || stack[n - 1] != vault.vault.control_block().serialize()
    {
        return None;
    }
    let sighash = vault.vault.sighash(tx, idx, prevouts).ok()?;
    let msg = Message::from_digest(sighash);
    let secp = Secp256k1::verification_only();
    let signers: Vec<XOnlyPublicKey> = (vault.keys().iter())
        .zip(stack[..n - 2].iter().rev())
        .filter(|(k, sig)| {
            // 64 bytes: the default hash type, the only one a vault's signers use
            sig.len() == 64
                && Signature::from_slice(sig).is_ok_and(|s| secp.verify_schnorr(&s, &msg, k).is_ok())
        })
        .map(|(k, _)| *k)
        .collect();
    (signers.len() >= vault.threshold()).then_some((signers, idx))
}

/// DEP-06 §Spend challenge: the spent ledger's service window `w` at the governing `QuorumBegin`
/// (the largest `service_response_blocks` a seated member declared, 72 if none).
pub fn spend_window(spent_history: &[SignedLedgerUpdate], governing_seq: u64) -> u32 {
    let mut sorted: Vec<SignedLedgerUpdate> = spent_history.to_vec();
    sorted.sort_by_key(|u| u.sequence_number);
    deposits_protocol::fraud::governing_service_response_blocks(&sorted, governing_seq)
}

/// What a judge knows of an answer to an anchored spend: `answered(txid, anchor, vault,
/// spend_height)` is `Ok(true)` when it holds one (a `QuorumBegin` or `QuorumRemoval` that
/// rebuilds the spend), `Ok(false)` when it found none, and `Err` when it could not tell (it
/// does not hold the ledger the move is rebuilt from): no verdict.
pub type Answered<'a> = dyn Fn(&[u8; 32], &[u8; 32], &SpentVault, u32) -> Result<bool, String> + 'a;

/// How a vault-spend proof is judged (DEP-06 §Spend challenge, DEP-23 §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Judging {
    /// False when the verifier could not read every place DEP-06 says answers go (the relays and
    /// its own store): a lapsed form with no answer found is then no verdict (an error starting
    /// [`NO_VERDICT`]), never a conviction. A lapse asserts that no answer exists, which only a
    /// judge that reads where answers go can say.
    pub answers_readable: bool,
    /// The proof is judged as a final `QuorumRemoval` carries it (DEP-23 §5). Its keys signed it
    /// once the challenge's window had ended, and it is conforming whatever is published
    /// afterwards: the lapsed form is then judged by the spend, the challenge and the lapse
    /// alone, and no answer, found or unread, rebuts it.
    pub standing: bool,
}

impl Judging {
    /// A received proof, judged by a verifier that could read every place answers go.
    pub const READ: Judging = Judging {
        answers_readable: true,
        standing: false,
    };
}

/// DEP-06 `UnauthorizedVaultSpend` under DEP-23's one vault. `spent_history` is what the judge
/// holds of the spent ledger (any order). The accused must have signed, with at least the
/// vault's threshold of its keys, a spend of the vault (output `vout` of a rung of the governing
/// record) that `chain`, the verifier's own, holds in the block the proof names: that block's
/// height is where the spend is judged (the start of a challenge's window), so a block the
/// prover chose is never taken for the spend's, and a chain that did not answer is no verdict
/// (an error starting [`NO_VERDICT`]). Unanchored form: the spend carries no anchor. Lapsed
/// form: its anchor `H` was challenged by `challenge_update` (a signed `QuorumChallenge` of
/// this spend and anchor) and `lapse_block_hash` is a block at least `w` past the later of the
/// challenge's signed height and the spend's; a known answer ([`Answered`]) rebuts it, unless
/// the proof stands in a final removal ([`Judging::standing`]). Every key whose signature is in
/// the witness is convicted by its own copy of the proof (DEP-23 §10;
/// `FraudProof::accused_keys`). Mirrors cl-deposits' `verify-unauthorized-vault-spend`; vector
/// `tests/vectors/vault_spend_anchor.txt`.
pub fn verify_unauthorized_vault_spend(
    proof: &FraudProof,
    spent_history: &[SignedLedgerUpdate],
    chain: &dyn BlockOracle,
    answered: &Answered<'_>,
    how: Judging,
) -> Result<(), String> {
    #[cfg(feature = "twins")]
    let outermost = deposits_protocol::twins::enter();
    let plain = verify_unauthorized_vault_spend_plain(proof, spent_history, chain, answered, how);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        deposits_protocol::twins::again("verify_unauthorized_vault_spend", Some(proof), true, &deposits_protocol::twins::verdict(&plain), &|p, m| {
            let got = verify_unauthorized_vault_spend_plain(p.unwrap_or(proof), &deposits_protocol::twins::updates(spent_history, m), chain, answered, how);
            deposits_protocol::twins::verdict(&got)
        });
    }
    plain
}

/// DEP-06: the height at which the verifier's own chain holds the spend `txid` in the block a
/// proof names (every transaction has an output 0). The errors are the verdicts of
/// [`verify_unauthorized_vault_spend`]: absent or on no block of ours rejects, a chain that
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

/// The prefix of the error of a proof that cannot be judged yet: no verdict, never a conviction
/// (DEP-06 §Spend challenge).
pub const NO_VERDICT: &str = deposits_protocol::fraud::NO_VERDICT;

fn verify_unauthorized_vault_spend_plain(
    proof: &FraudProof,
    spent_history: &[SignedLedgerUpdate],
    chain: &dyn BlockOracle,
    answered: &Answered<'_>,
    how: Judging,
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
    let anchor = deposits_protocol::onevault::anchor_of(&tx);
    let prevouts = parse_prevouts(prevouts)?;
    let vault = spent_vault(spent_history, *governing_quorumbegin_seq)?;
    // DEP-18: proof 10 is a gated rule, judged under the vault's ruleset.
    if !vault.ruleset.as_deref().is_some_and(|rs| {
        deposits_protocol::types::ruleset_one_vault(rs)
            && deposits_protocol::types::ruleset_proves_vault_spends(rs)
    }) {
        return Err(format!(
            "the vault's ruleset ({}) has no UnauthorizedVaultSpend",
            vault.ruleset.as_deref().unwrap_or("none")
        ));
    }
    if prevouts.len() != tx.input.len() {
        return Err("prevouts do not match the inputs".into());
    }
    let (signers, _) = vault_spend_signers(&tx, &prevouts, &vault)
        .ok_or("no witness on the vault input verifies")?;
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
    let Some(anchor) = anchor else {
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
    // a final removal stands, whatever was published since
    if how.standing {
        return Ok(());
    }
    if answered(&txid, &anchor, &vault, spend_height).map_err(|e| format!("{NO_VERDICT}{e}"))? {
        return Err("the spend is answered".into());
    }
    if !how.answers_readable {
        return Err(format!(
            "{}the places answers go could not be read",
            NO_VERDICT
        ));
    }
    Ok(())
}
