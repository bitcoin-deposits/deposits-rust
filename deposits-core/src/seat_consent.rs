//! Whose seat a dispute winner may take as consented, and a member may cosign (node behaviour,
//! DEP-06 §Phase 4 "Whom it seats"; any rule of validity awaits decision 62). Shared with cl-deposits
//! (acquire.lisp `seat-consented-p`, `acquisition-seat-refusal`); vector `seat_consent_check.json`.

use crate::types::{quorum_member_response_digest, QuorumMemberResponse};
use crate::TlvDecode;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{schnorr::Signature, Message, PublicKey, Secp256k1};

fn verifies(member: &PublicKey, digest: [u8; 32], sig: &[u8]) -> bool {
    Signature::from_slice(sig).is_ok_and(|s| {
        Secp256k1::verification_only()
            .verify_schnorr(&s, &Message::from_digest(digest), &member.x_only_public_key().0)
            .is_ok()
    })
}

/// Whether a `QuorumAddMember` of `member` on `ledger_id`, written by `operator`, carries the member's
/// own consent: `consent`, BIP-340 under its x-only key of SHA256("COLLATERAL_CONSENT" || operator ||
/// ledger id as ASCII), what an operator checks of the answer it takes; and its member-response `blob`,
/// when there is one or `require_blob`, names the member, the operator and the ledger and verifies under it.
pub fn seat_consented(
    operator: &PublicKey,
    ledger_id: &str,
    member: &PublicKey,
    consent: &[u8; 64],
    blob: Option<&[u8]>,
    blob_sig: Option<&[u8; 64]>,
    require_blob: bool,
) -> bool {
    let mut content = b"COLLATERAL_CONSENT".to_vec();
    content.extend_from_slice(&operator.serialize());
    content.extend_from_slice(ledger_id.as_bytes());
    if !verifies(member, sha256::Hash::hash(&content).to_byte_array(), consent) {
        return false;
    }
    match (blob, require_blob) {
        (None, false) => true,
        (None, true) => false,
        (Some(b), _) => {
            let Ok(r) = QuorumMemberResponse::tlv_decode(b) else { return false };
            r.member_pubkey == *member
                && r.operator_pubkey == *operator
                && r.operator_ledger_id == ledger_id
                && blob_sig.is_some_and(|s| verifies(member, quorum_member_response_digest(b), s))
        }
    }
}

/// What a member asked to cosign a winner's first `QuorumBegin` checks of whom it seats (node
/// behaviour; refusing is always allowed): none of `seated` is `operator`, the custodian, by x-only key
/// (it never seats itself, and a fork point's quorum may hold it), and every one is of `former`, the
/// quorum at the fork point (by x-only key), or `consented` says its stage carries its consent and a
/// member-response that verify for this operator and ledger. The first that breaks it, as a refusal.
pub fn acquisition_seat_refusal(
    operator: &PublicKey,
    former: &[PublicKey],
    seated: &[PublicKey],
    consented: impl Fn(&PublicKey) -> bool,
) -> Option<String> {
    let x = |k: &PublicKey| k.x_only_public_key().0;
    let short = |m: &PublicKey| hex::encode(m.serialize())[..16].to_string();
    seated.iter().find_map(|m| {
        if x(m) == x(operator) {
            Some(format!("it seats {}, the custodian's own key", short(m)))
        } else if !former.iter().any(|f| x(f) == x(m)) && !consented(m) {
            Some(format!(
                "it seats {}, which is not of the quorum at the fork point and whose consent does not verify",
                short(m)
            ))
        } else {
            None
        }
    })
}
