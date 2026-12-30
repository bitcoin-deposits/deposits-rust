//! The proofs DEP-23 adds to DEP-06, and the one it changes.
//!
//! `VaultSignatureRefusal` (type 12, DEP-23 §10): a key of a vault that saw a final record
//! moving it, signed none of the record's rungs and went on signing past its own window.
//!
//! `DisputeDereliction` (type 4) in its linked form: what the accused saw is what its own
//! signatures reach. A key that holds a proof records a `DisputeEnter` carrying it on the
//! ledger it declared (the disclosure). Its next cosignature on the accused's declared ledger
//! cites that ledger at or past the disclosure, and the accused signs over the cosignature
//! (the link). When the accused next cosigns the defrauded ledger citing its own at or past
//! the link (visibility), it has extended that ledger with the proof in hand, and its window
//! opens. No height anyone but the accused wrote opens or closes the window.
//!
//! Both verifiers give three answers: a copy that does not reach what the proof names yet is
//! no reason to reject it.

use crate::fraud::{
    replay_canonical, same_x, verify_equivocation, FraudBroadcast, FraudEvidence, FraudProof,
    FraudProofType, DEFAULT_DISPUTE_RESPONSE_BLOCKS,
};
use crate::messages::LedgerOperation;
use crate::tlv::{TlvDecode, TlvEncode};
use crate::types::SignedLedgerUpdate;
use bitcoin::secp256k1::PublicKey;
use std::collections::HashMap;
use std::str::FromStr;

/// What a verifier says of a proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every check holds.
    Proven,
    /// A check fails: the proof convicts no one.
    Invalid(String),
    /// The verifier's copies do not reach what the proof names yet.
    NoVerdict(String),
}

impl Verdict {
    /// `Ok` when proven; the reason otherwise, whichever kind.
    pub fn into_result(self) -> Result<(), String> {
        match self {
            Verdict::Proven => Ok(()),
            Verdict::Invalid(why) | Verdict::NoVerdict(why) => Err(why),
        }
    }

    pub fn is_proven(&self) -> bool {
        matches!(self, Verdict::Proven)
    }
}

/// What a `VaultSignatureRefusal`'s verifier knows beyond the ledger.
#[derive(Default, Clone, Copy)]
pub struct RefusalView<'a> {
    /// Whether a transaction is confirmed on the verifier's chain. Without one: no verdict.
    pub confirmed: Option<&'a dyn Fn(&[u8; 32]) -> bool>,
    /// Whether the verifier holds the accused's signatures on the record's rungs.
    pub answered: Option<&'a dyn Fn(&SignedLedgerUpdate, &PublicKey) -> bool>,
    /// Why the verifier itself would not sign the record's move, if it would not.
    pub signable: Option<&'a dyn Fn(&SignedLedgerUpdate) -> Option<String>>,
}

fn decode(hex_text: &str, what: &str) -> Result<SignedLedgerUpdate, Verdict> {
    let bytes = hex::decode(hex_text).map_err(|e| Verdict::Invalid(format!("{what}: {e}")))?;
    SignedLedgerUpdate::tlv_decode(&bytes).map_err(|e| Verdict::Invalid(format!("{what}: {e:?}")))
}

fn op_of(u: &SignedLedgerUpdate) -> Option<LedgerOperation> {
    LedgerOperation::tlv_decode(&u.message).ok()
}

/// One update, in whichever form each copy gives its header keys (DEP-02: no hash covers the
/// parity byte): what was signed, the cosignatures on it, and the operator's signature.
fn same(a: &SignedLedgerUpdate, b: &SignedLedgerUpdate) -> bool {
    a.tlv_encode() == b.tlv_encode()
        || (a.compute_hash() == b.compute_hash()
            && a.operator_signature == b.operator_signature
            && same_x(&a.operator_id, &b.operator_id))
}

fn is_vault_record(u: &SignedLedgerUpdate) -> bool {
    matches!(
        op_of(u),
        Some(LedgerOperation::QuorumBegin { .. } | LedgerOperation::QuorumRemoval { .. })
    )
}

fn key(hex_text: &str, what: &str) -> Result<PublicKey, Verdict> {
    PublicKey::from_str(hex_text).map_err(|e| Verdict::Invalid(format!("{what}: {e}")))
}

fn id32(hex_text: &str, what: &str) -> Result<[u8; 32], Verdict> {
    hex::decode(hex_text)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Verdict::Invalid(format!("{what} is not 32 bytes of hex")))
}

/// Whether cosignature `c` on `u` verifies.
fn cosignature_verifies(u: &SignedLedgerUpdate, c: &crate::types::CosignEntry) -> bool {
    use bitcoin::secp256k1::{schnorr::Signature, Message, Secp256k1};
    let Ok(sig) = Signature::from_slice(&c.cosign_signature) else {
        return false;
    };
    Secp256k1::verification_only()
        .verify_schnorr(
            &sig,
            &Message::from_digest(u.cosign_digest(&c.member_ledger_hash)),
            &c.cosigner_pubkey.x_only_public_key().0,
        )
        .is_ok()
}

/// How `key` signed `u`, if it did.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Signed {
    AsOperator,
    AsCosigner,
}

fn signed_by(u: &SignedLedgerUpdate, key: &PublicKey) -> Option<Signed> {
    if same_x(&u.operator_id, key) && u.verify_operator_signature().is_ok() {
        return Some(Signed::AsOperator);
    }
    let c = (u.cosignatures.iter()).find(|c| same_x(&c.cosigner_pubkey, key))?;
    cosignature_verifies(u, c).then_some(Signed::AsCosigner)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Extends,
    Cites,
}

/// DEP-06 §Broadcast, one link: `b` was signed after `a`. `b` extends `a` on `a`'s ledger, or
/// a cosignature on `b` (`by`'s, when given) that verifies cites `a`.
fn causal_step(
    a: &SignedLedgerUpdate,
    b: &SignedLedgerUpdate,
    by: Option<&PublicKey>,
) -> Option<Step> {
    if a.ledger_id == b.ledger_id
        && b.sequence_number == a.sequence_number + 1
        && b.previous_hash == a.chain_hash()
    {
        return Some(Step::Extends);
    }
    let cited = a.compute_hash();
    b.cosignatures
        .iter()
        .any(|c| {
            c.member_ledger_hash == cited
                && by.map_or(true, |k| same_x(&c.cosigner_pubkey, k))
                && cosignature_verifies(b, c)
        })
        .then_some(Step::Cites)
}

/// `u` and, of `updates`, those its hash links reach, newest first.
fn chain_back_from<'a>(
    u: &'a SignedLedgerUpdate,
    updates: &'a [SignedLedgerUpdate],
) -> Vec<&'a SignedLedgerUpdate> {
    let by_hash: HashMap<[u8; 32], &SignedLedgerUpdate> =
        updates.iter().map(|x| (x.chain_hash(), x)).collect();
    let mut out = vec![u];
    let mut at = u;
    while let Some(p) = by_hash.get(&at.previous_hash) {
        if p.sequence_number >= at.sequence_number {
            break;
        }
        out.push(p);
        at = p;
    }
    out
}

/// DEP-03 §Fee ladder: the txids of a vault record's rungs, rung 0 first; a record with no
/// `rotation_rungs` names one, its `new_outpoint_txid`.
pub fn rotation_rungs(op: &LedgerOperation) -> Vec<[u8; 32]> {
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

/// The rung txids of every record in `history` (any order, any fork), and of `record`, that
/// moves the vault `governing` made: the next vault record on a chain from it. A `QuorumBegin`
/// that rotates nothing names `governing`'s own outpoint, which is no move.
fn vault_moves(
    history: &[SignedLedgerUpdate],
    governing: &SignedLedgerUpdate,
    record: &SignedLedgerUpdate,
) -> Vec<[u8; 32]> {
    let made = op_of(governing)
        .map(|o| rotation_rungs(&o))
        .unwrap_or_default();
    let mut out: Vec<[u8; 32]> = Vec::new();
    for u in std::iter::once(record).chain(history) {
        if !is_vault_record(u) || u.sequence_number <= governing.sequence_number {
            continue;
        }
        let before = chain_back_from(u, history)
            .into_iter()
            .skip(1)
            .find(|x| is_vault_record(x));
        if before.map(|b| b.chain_hash()) != Some(governing.chain_hash()) {
            continue;
        }
        for txid in op_of(u).map(|o| rotation_rungs(&o)).unwrap_or_default() {
            if !made.contains(&txid) && !out.contains(&txid) {
                out.push(txid);
            }
        }
    }
    out
}

/// `member`'s own `dispute_response_blocks`: from its latest `QuorumAddMember` at or before
/// `record_seq`, else DEP-11's default.
fn member_response_blocks(
    chain: &[&SignedLedgerUpdate],
    member: &PublicKey,
    record_seq: u64,
) -> u32 {
    let mut found: Option<(u64, Option<u32>)> = None;
    for u in chain {
        if u.sequence_number > record_seq || found.is_some_and(|(at, _)| at > u.sequence_number) {
            continue;
        }
        if let Some(LedgerOperation::QuorumAddMember {
            quorum_member,
            dispute_response_blocks,
            ..
        }) = op_of(u)
        {
            if same_x(&quorum_member, member) {
                found = Some((u.sequence_number, dispute_response_blocks));
            }
        }
    }
    found
        .and_then(|(_, blocks)| blocks)
        .unwrap_or(DEFAULT_DISPUTE_RESPONSE_BLOCKS)
}

macro_rules! check {
    ($result:expr) => {
        match $result {
            Ok(v) => v,
            Err(verdict) => return verdict,
        }
    };
}

/// DEP-23 §10's checks. `history`: the verifier's copy of the ledger the proof names, in any
/// order, forks included.
pub fn verify_vault_signature_refusal(
    proof: &FraudProof,
    history: &[SignedLedgerUpdate],
    view: RefusalView<'_>,
) -> Verdict {
    let no = |why: &str| Verdict::Invalid(why.to_string());
    let later = |why: &str| Verdict::NoVerdict(why.to_string());
    let FraudEvidence::VaultSignatureRefusal {
        record_update,
        visibility_update,
        active_update,
        causal_path,
    } = &proof.evidence
    else {
        return no("not a VaultSignatureRefusal's evidence");
    };
    if proof.proof_type != FraudProofType::VaultSignatureRefusal {
        return no("not a VaultSignatureRefusal");
    }
    let mk = check!(key(&proof.accused, "accused"));
    let id = check!(id32(&proof.ledger_id, "ledger_id"));
    let r = check!(decode(record_update, "record_update"));
    let Some(r_op) = op_of(&r) else {
        return no("record_update carries no operation");
    };
    let vis = check!(decode(visibility_update, "visibility_update"));
    let active = check!(decode(active_update, "active_update"));
    let mut path = Vec::new();
    for p in causal_path {
        path.push(check!(decode(p, "causal_path")));
    }
    let updates: Vec<SignedLedgerUpdate> = history
        .iter()
        .filter(|u| u.ledger_id == id)
        .cloned()
        .collect();

    // 1. R: a record of the ledger named, on our copy of it, final and conforming
    let begins = matches!(r_op, LedgerOperation::QuorumBegin { .. });
    if !begins && !matches!(r_op, LedgerOperation::QuorumRemoval { .. }) {
        return no("record_update is not a QuorumBegin or a QuorumRemoval");
    }
    if r.ledger_id != id {
        return no("record_update is not on the ledger named");
    }
    if r.verify_operator_signature().is_err() {
        return no("record_update is not signed by its recorder");
    }
    let Some(pred) = updates
        .iter()
        .find(|u| u.sequence_number + 1 == r.sequence_number && u.chain_hash() == r.previous_hash)
    else {
        return later("the update the record extends is not in our copy of the ledger");
    };
    let chain = chain_back_from(pred, &updates);
    let prefix: Vec<&SignedLedgerUpdate> = chain.iter().rev().copied().collect();
    if prefix.len() as u64 != r.sequence_number {
        return later("our copy of the ledger does not reach back from the record");
    }
    let mut ledger = match replay_canonical(&prefix) {
        Ok(l) => l,
        Err(e) => return no(&e),
    };
    let Some(governing) = chain.iter().copied().find(|u| is_vault_record(u)) else {
        return no("the record moves no vault: the ledger has none before it");
    };
    let vault = ledger.vault_keys();
    let recorder_ok = if begins {
        (ledger.seated_operator()).is_some_and(|o| same_x(&o, &r.operator_id))
    } else {
        vault.iter().any(|k| same_x(k, &r.operator_id))
    };
    if !recorder_ok {
        return no(
            "the record is not recorded by the ledger's operator (a QuorumBegin) or a key of its vault (a QuorumRemoval)",
        );
    }
    let need = ledger.cosign_requirement(&r_op, r.block_height);
    let mut seen: Vec<PublicKey> = Vec::new();
    for c in &r.cosignatures {
        // one party once, and only the set the record is judged against: by x (DEP-23 §4)
        if seen.iter().any(|k| same_x(k, &c.cosigner_pubkey))
            || !need.signers.iter().any(|k| same_x(k, &c.cosigner_pubkey))
            || !cosignature_verifies(&r, c)
        {
            return no("the record is not final: a cosignature on it does not count");
        }
        seen.push(c.cosigner_pubkey);
    }
    if seen.len() < need.required {
        return no(&format!(
            "the record is not final: {} of {} cosignatures",
            seen.len(),
            need.required
        ));
    }
    if let Err(e) = ledger.apply_update_in_place(&r) {
        return no(&format!("the record does not conform: {e}"));
    }
    let moves = vault_moves(&updates, governing, &r);
    if !rotation_rungs(&r_op).iter().any(|t| moves.contains(t)) {
        return no("the record names no move of the vault");
    }
    if let Some(why) = view.signable.and_then(|f| f(&r)) {
        return no(&format!("the record's move is not one a key signs: {why}"));
    }
    // 2. the accused holds a key of the vault the record's move spends
    if !vault.iter().any(|k| same_x(k, &mk)) {
        return no("the accused holds no key of the vault the record's move spends");
    }
    // 3. visibility: an update the accused signed, whose causal chain reaches R
    let Some(how) = signed_by(&vis, &mk) else {
        return no("visibility_update is not signed by the accused");
    };
    if same(&vis, &r) {
        if !path.is_empty() {
            return no("a causal path from the record to itself");
        }
    } else {
        let mut steps: Vec<&SignedLedgerUpdate> = vec![&r];
        steps.extend(path.iter());
        steps.push(&vis);
        for (i, pair) in steps.windows(2).enumerate() {
            // the last link is one the accused signed over: as the operator it signs every
            // cosignature, as a cosigner only its own
            let last = i + 2 == steps.len();
            let ok = if !last || how == Signed::AsOperator {
                causal_step(pair[0], pair[1], None).is_some()
            } else {
                causal_step(pair[0], pair[1], None) == Some(Step::Extends)
                    || causal_step(pair[0], pair[1], Some(&mk)).is_some()
            };
            if !ok {
                return no("the causal chain does not lead from the record to visibility_update");
            }
        }
    }
    // 4. active past its own window
    if signed_by(&active, &mk).is_none() {
        return no("active_update is not signed by the accused");
    }
    let window = member_response_blocks(&prefix, &mk, governing.sequence_number);
    if active.block_height < vis.block_height.saturating_add(window) {
        return no(&format!(
            "active_update is only {} blocks past visibility_update; its window is {}",
            i64::from(active.block_height) - i64::from(vis.block_height),
            window
        ));
    }
    // 5. answered: the accused's signatures on the record's rungs, whenever given
    if view.answered.is_some_and(|f| f(&r, &mk)) {
        return no("answered: the accused signed the record's rungs");
    }
    // 6. lapsed: an authorised move of that vault confirmed
    let Some(confirmed) = view.confirmed else {
        return later("no chain view: whether a move of the vault confirmed cannot be said");
    };
    if moves.iter().any(confirmed) {
        return no("lapsed: a move of the vault has confirmed");
    }
    Verdict::Proven
}

/// Build a `VaultSignatureRefusal` against `accused` on the ledger of `record`.
pub fn make_vault_signature_refusal_proof(
    accused: &PublicKey,
    record: &SignedLedgerUpdate,
    visibility: &SignedLedgerUpdate,
    active: &SignedLedgerUpdate,
    causal_path: &[SignedLedgerUpdate],
) -> FraudProof {
    let text = |u: &SignedLedgerUpdate| hex::encode(u.tlv_encode());
    FraudProof {
        proof_type: FraudProofType::VaultSignatureRefusal,
        accused: hex::encode(accused.serialize()),
        ledger_id: hex::encode(record.ledger_id),
        evidence: FraudEvidence::VaultSignatureRefusal {
            record_update: text(record),
            visibility_update: text(visibility),
            active_update: text(active),
            causal_path: causal_path.iter().map(text).collect(),
        },
    }
}

/// The proof the `DisputeEnter` `enter` carries (TLV 345) and cites (TLV 344), if it does.
pub fn disclosed_proof(enter: &SignedLedgerUpdate) -> Option<FraudProof> {
    let Some(LedgerOperation::DisputeEnter {
        fraud_proof_hash: Some(cited),
        fraud_proof: Some(body),
        ..
    }) = op_of(enter)
    else {
        return None;
    };
    let proof = serde_json::from_str::<FraudBroadcast>(&body)
        .map(|b| b.proof)
        .or_else(|_| serde_json::from_str::<FraudProof>(&body))
        .ok()?;
    (proof.proof_hash() == cited).then_some(proof)
}

/// The sequence that a valid cosignature on `u` by `member` (`None`: by anyone) cites, when
/// what it cites is among `from` (content hash -> sequence).
fn member_link_in(
    u: &SignedLedgerUpdate,
    member: Option<&PublicKey>,
    from: &HashMap<[u8; 32], u64>,
) -> Option<u64> {
    u.cosignatures.iter().find_map(|c| {
        let seq = *from.get(&c.member_ledger_hash)?;
        (member.map_or(true, |m| same_x(&c.cosigner_pubkey, m)) && cosignature_verifies(u, c))
            .then_some(seq)
    })
}

/// The first `QuorumChallenge` (lowest sequence) on `chain`, updates of a ledger `key`
/// operates, that `key` signed and that names the spend the lapsed vault-spend proof `original`
/// is about (its ledger, txid and anchor), at or below sequence `upto`. `None` when `original` is
/// not a vault spend's proof in its lapsed form, or there is no such challenge. Mirrors
/// cl-deposits' `own-challenge-of`.
pub fn own_challenge_of<'a>(
    original: &FraudProof,
    chain: &[&'a SignedLedgerUpdate],
    key: &PublicKey,
    upto: u64,
) -> Option<&'a SignedLedgerUpdate> {
    let FraudEvidence::UnauthorizedVaultSpend {
        spent_ledger_id,
        spend_tx_hex,
        challenge_update: Some(_),
        ..
    } = &original.evidence
    else {
        return None;
    };
    let tx: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&hex::decode(spend_tx_hex).ok()?).ok()?;
    let txid: [u8; 32] = *AsRef::<[u8; 32]>::as_ref(&tx.compute_txid());
    let anchor = crate::onevault::anchor_of(&tx)?;
    let spent: [u8; 32] = hex::decode(spent_ledger_id).ok()?.try_into().ok()?;
    chain
        .iter()
        .copied()
        .filter(|u| {
            u.sequence_number <= upto
                && same_x(&u.operator_id, key)
                && matches!(
                    op_of(u),
                    Some(LedgerOperation::QuorumChallenge {
                        challenged_ledger_id,
                        challenged_txid,
                        challenged_anchor,
                    }) if challenged_ledger_id == spent
                        && challenged_txid == txid
                        && challenged_anchor == anchor
                )
                && u.verify_operator_signature().is_ok()
        })
        .min_by_key(|u| u.sequence_number)
}

/// The height at which the window of `key`'s dereliction on `original` opens (DEP-23 §10):
/// `visibility`'s signed height. But a proof that a spend challenge lapsed has no verdict at a key
/// before the end of that key's own challenge window, and until then the key enters it nowhere
/// (DEP-06 §Spend challenge: the window is the judge's own). So for such an original that `key`
/// challenged itself on `chain`, its own ledger, at or below sequence `upto`
/// ([`own_challenge_of`]), the window opens no earlier than that challenge's signed height plus
/// `w`, the spent ledger's window, which `spend_window` tells from the caller's copy of that
/// ledger. Every height is one `key` signed. `Ok((height, whether its own challenge moved it))`,
/// or `Err(())` when `w` is needed and cannot be told. Mirrors cl-deposits'
/// `dereliction-opens`; vector `tests/vectors/lapsed_dereliction.json`.
pub fn dereliction_opens(
    original: &FraudProof,
    visibility: &SignedLedgerUpdate,
    chain: &[&SignedLedgerUpdate],
    key: &PublicKey,
    upto: u64,
    spend_window: Option<&dyn Fn(&FraudProof) -> Option<u32>>,
) -> Result<(u32, bool), ()> {
    let Some(own) = own_challenge_of(original, chain, key, upto) else {
        return Ok((visibility.block_height, false));
    };
    let w = spend_window.and_then(|f| f(original)).ok_or(())?;
    let ends = own.block_height.saturating_add(w);
    Ok((visibility.block_height.max(ends), ends > visibility.block_height))
}

/// DEP-06's seven checks of a linked `DisputeDereliction`. `member_history`: the verifier's
/// copy of the ledger the proof names (the one the accused is convicted on);
/// `declared_updates`: its copy of `member_ledger_id`; `defrauded_updates`: its copy of the
/// defrauded ledger. `verify_original` judges an original that is no equivocation; without
/// one such an original is rejected. `spend_window`: the window `w` of the ledger whose vault a
/// lapsed vault-spend original says was spent, from the verifier's copy of it
/// ([`dereliction_opens`]); asked only when the accused challenged that spend itself.
pub fn verify_dispute_dereliction(
    proof: &FraudProof,
    member_history: &[SignedLedgerUpdate],
    declared_updates: &[SignedLedgerUpdate],
    defrauded_updates: &[SignedLedgerUpdate],
    verify_original: Option<&dyn Fn(&FraudProof) -> Verdict>,
    spend_window: Option<&dyn Fn(&FraudProof) -> Option<u32>>,
) -> Verdict {
    let no = |why: &str| Verdict::Invalid(why.to_string());
    let later = |why: &str| Verdict::NoVerdict(why.to_string());
    let FraudEvidence::DisputeDereliction {
        original_proof: original,
        original_fraud_hash,
        disclosure_update,
        quorum_begin_update,
        visibility_update,
        member_ledger_id,
        member_active_sequence,
        member_pubkey,
        link_sequence,
        record_path,
    } = &proof.evidence
    else {
        return no("not a DisputeDereliction's evidence");
    };
    let h = original.proof_hash();
    let mk = check!(key(&proof.accused, "accused"));
    let d_id = check!(id32(&original.ledger_id, "the original proof's ledger_id"));
    let l_id = check!(id32(member_ledger_id, "member_ledger_id"));
    let named = check!(id32(&proof.ledger_id, "ledger_id"));
    let disc = check!(decode(disclosure_update, "disclosure_update"));
    let mut path = Vec::new();
    for p in record_path {
        path.push(check!(decode(p, "record_path")));
    }
    let rec = check!(decode(quorum_begin_update, "quorum_begin_update"));
    let vis_given = check!(decode(visibility_update, "visibility_update"));
    let Some(link_seq) = *link_sequence else {
        return no("no link_sequence: not the linked form");
    };
    let d_updates: Vec<SignedLedgerUpdate> = defrauded_updates
        .iter()
        .filter(|u| u.ledger_id == d_id)
        .cloned()
        .collect();
    let l_updates: Vec<SignedLedgerUpdate> = declared_updates
        .iter()
        .filter(|u| u.ledger_id == l_id)
        .cloned()
        .collect();
    if !crate::fraud::accused_is(member_pubkey, &mk) {
        return no("member_pubkey is not the accused");
    }
    // 1. a real fraud, proven by what the accused extended
    if original.proof_type == FraudProofType::DisputeDereliction {
        return no("the original proof is itself a DisputeDereliction");
    }
    if !original_fraud_hash.eq_ignore_ascii_case(&hex::encode(h)) {
        return no("original_fraud_hash is not the carried proof's hash");
    }
    if d_updates.is_empty() {
        return later("we hold none of the defrauded ledger's updates");
    }
    let Some(vis) = d_updates.iter().find(|u| same(u, &vis_given)) else {
        return later("the visibility update is not in our copy of the defrauded ledger");
    };
    let d_chain = chain_back_from(vis, &d_updates);
    let before_vis: Vec<SignedLedgerUpdate> =
        d_chain.iter().skip(1).rev().map(|u| (*u).clone()).collect();
    // An equivocation is judged on the chain the accused extended; any other original by
    // the caller, who holds the ledgers and the chain it rests on.
    let judged = match (&original.proof_type, verify_original) {
        (FraudProofType::Equivocation, _) => match verify_equivocation(original, &before_vis) {
            Ok(()) => Verdict::Proven,
            Err(e) => Verdict::Invalid(e),
        },
        (_, Some(judge)) => judge(original),
        (other, None) => Verdict::Invalid(format!("cannot verify {other:?} here")),
    };
    match judged {
        Verdict::Proven => {}
        Verdict::Invalid(why) => {
            return Verdict::Invalid(format!(
                "the original proof does not verify on what the accused extended: {why}"
            ))
        }
        Verdict::NoVerdict(why) => {
            return Verdict::NoVerdict(format!(
                "the original proof does not verify on what the accused extended: {why}"
            ))
        }
    }
    // 2. the disclosure
    let disc_cites = match op_of(&disc) {
        Some(LedgerOperation::DisputeEnter {
            fraud_proof_hash, ..
        }) if disc.verify_operator_signature().is_ok() => fraud_proof_hash,
        _ => return no("the disclosure is not a signed DisputeEnter"),
    };
    if disc_cites != Some(h) || disclosed_proof(&disc).map(|p| p.proof_hash()) != Some(h) {
        return no("the disclosure does not carry the proof and its hash");
    }
    if same_x(&disc.operator_id, &mk) {
        return no("the accused recorded the disclosure: it acted");
    }
    // 3. the record whose vault governs at the visibility update
    let governing = d_chain.iter().skip(1).copied().find(|u| is_vault_record(u));
    if !governing.is_some_and(|g| same(g, &rec)) {
        return no(
            "quorum_begin_update is not the record of D whose vault governs at visibility_update",
        );
    }
    let (members, standbys) = match op_of(&rec) {
        Some(
            LedgerOperation::QuorumBegin {
                quorum_members,
                quorum_standbys,
                ..
            }
            | LedgerOperation::QuorumRemoval {
                quorum_members,
                quorum_standbys,
                ..
            },
        ) => (quorum_members, quorum_standbys),
        _ => return no("quorum_begin_update is no vault record"),
    };
    // a record lists a declared ledger for each member; a standby has none there
    let seats: Vec<_> = members.iter().chain(standbys.iter()).collect();
    let Some(seat) = seats.iter().position(|m| same_x(&m.pubkey, &mk)) else {
        return no("the accused holds no seat in that record's vault");
    };
    if !seats.iter().any(|m| m.pubkey == disc.operator_id) {
        return no("the discloser holds no seat in that record's vault");
    }
    if seat >= members.len()
        || !seats[seat]
            .member_ledger_id
            .eq_ignore_ascii_case(member_ledger_id)
    {
        return no("member_ledger_id is not the ledger that record lists for the accused");
    }
    // the ledger it is convicted on is one it operates: our copy holds an update it signed
    // there as the operator (a vault key signs only removals and seats)
    let operates = member_history.iter().any(|u| {
        same_x(&u.operator_id, &mk)
            && u.ledger_id == named
            && !matches!(
                op_of(u),
                Some(LedgerOperation::QuorumRemoval { .. } | LedgerOperation::OperatorSeat { .. })
            )
            && u.verify_operator_signature().is_ok()
    });
    if !operates {
        return no("the accused does not operate the ledger named");
    }
    // 4. the record path, and the link
    let mut trail: Vec<&SignedLedgerUpdate> = vec![&disc];
    trail.extend(path.iter());
    for pair in trail.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        if b.previous_hash != a.chain_hash()
            || b.sequence_number != a.sequence_number + 1
            || b.ledger_id != a.ledger_id
        {
            return no("the record path does not chain from the disclosure");
        }
    }
    let Some(active) = l_updates.iter().find(|u| {
        same_x(&u.operator_id, &mk)
            && u.sequence_number == *member_active_sequence
            && u.verify_operator_signature().is_ok()
    }) else {
        return later(
            "no update at member_active_sequence signed by the accused in our copy of member_ledger_id",
        );
    };
    // only what its activity extends: a rival signed beside its chain answers nothing
    let l_chain = chain_back_from(active, &l_updates);
    let Some(link) = l_chain.iter().find(|u| u.sequence_number == link_seq) else {
        return later("no update at link_sequence in our copy of member_ledger_id");
    };
    if !same_x(&link.operator_id, &mk) || link.verify_operator_signature().is_err() {
        return no("the update at link_sequence is not signed by the accused");
    }
    let last = trail[trail.len() - 1];
    let cited: HashMap<[u8; 32], u64> = [(last.compute_hash(), last.sequence_number)].into();
    if member_link_in(link, None, &cited).is_none() {
        return no("no valid cosignature on the update at link_sequence cites the record path's last update");
    }
    // 5. visibility: the accused extended D citing its own ledger at or past the link. An
    // update of the operator the proof accuses: what a vault key records on D and what a later
    // operator signs are not that operator's (DEP-23 §4).
    let accused_operator = check!(key(&original.accused, "the original proof's accused"));
    if !same_x(&vis.operator_id, &accused_operator) {
        return no("visibility_update is not an update of the operator the proof accuses");
    }
    let past_link: HashMap<[u8; 32], u64> = l_chain
        .iter()
        .filter(|u| u.sequence_number >= link_seq)
        .map(|u| (u.compute_hash(), u.sequence_number))
        .collect();
    let Some(seen) = member_link_in(vis, Some(&mk), &past_link) else {
        return no(
            "no cosignature by the accused on visibility_update cites its ledger at or past link_sequence",
        );
    };
    let before: Vec<&SignedLedgerUpdate> = before_vis.iter().collect();
    let window = member_response_blocks(&before, &mk, rec.sequence_number);
    // 6. active past its own window
    if matches!(
        op_of(active),
        Some(
            LedgerOperation::QuorumAddMember { .. }
                | LedgerOperation::QuorumRemoveMember { .. }
                | LedgerOperation::QuorumBegin { .. }
        )
    ) {
        return no("the update at member_active_sequence only re-establishes a quorum");
    }
    // On a lapsed vault-spend proof the accused challenged itself, its window opens when its
    // own challenge's window ends: before that it had no verdict, and nothing to enter.
    let Ok((opens, own)) = dereliction_opens(
        original,
        vis,
        &l_chain,
        &mk,
        active.sequence_number,
        spend_window,
    ) else {
        return later(
            "the accused challenged the spend itself, and the spent ledger's window is not known here: its window opens when that one ends",
        );
    };
    if active.block_height < opens.saturating_add(window) {
        return no(&if own {
            format!(
                "member-active block only {} past the end of the accused's own challenge window (block {}); its window is {}",
                i64::from(active.block_height) - i64::from(opens),
                opens,
                window
            )
        } else {
            format!(
                "member-active block only {} past visibility; its window is {}",
                i64::from(active.block_height) - i64::from(vis.block_height),
                window
            )
        });
    }
    // 7. its answer: a DisputeEnter carrying the proof, on its declared ledger, in time. In
    // whichever form (DEP-06: one fault earns one entry): by its hash, a discloser that wrote the
    // proof with another parity byte convicted a key that had entered it.
    let fault = original.same_fault();
    let answered = l_chain.iter().any(|u| {
        seen < u.sequence_number
            && u.sequence_number <= active.sequence_number
            && same_x(&u.operator_id, &mk)
            && disclosed_proof(u).is_some_and(|p| p.same_fault() == fault)
    });
    if answered {
        return no(
            "the accused recorded a DisputeEnter carrying the proof before member_active_sequence",
        );
    }
    Verdict::Proven
}
