//! What a wallet warns of in the quorums a ledger's chain seats (DEP-04 "What a wallet warns of in a
//! quorum"). A warning, not a refusal: no rule of validity says it is wrong, and the ledger stays as it
//! reads. Under one vault (DEP-23) one warning is left: a seat nobody can show was agreed to. One party
//! seated twice and the operator's own key are refused by the rules of validity there, and there is no
//! dispute winner and no custodian. As cl-deposits' custody-read.lisp `seat-warnings`; vector
//! `seat_warnings.json`, of which the warnings of that kind are read.

use crate::messages::LedgerOperation;
use crate::types::{quorum_member_response_digest, QuorumMemberResponse};
use crate::{SignedLedgerUpdate, TlvDecode};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{schnorr::Signature, Message, PublicKey, Secp256k1, XOnlyPublicKey};
use std::collections::{HashMap, HashSet};

/// What a warning is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeatWarningKind {
    /// Keys not of the quorum before, whose stage lacks a consent and member-response that verify.
    Unconsented,
}

impl SeatWarningKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Unconsented => "unconsented",
        }
    }
}

/// One warning: of the `QuorumBegin` at `seq`, about `keys`, in its order, members then standbys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatWarning {
    pub kind: SeatWarningKind,
    pub seq: u64,
    pub keys: Vec<PublicKey>,
}

impl SeatWarning {
    /// The sentence a wallet says.
    pub fn line(&self) -> String {
        let names = self
            .keys
            .iter()
            .map(|k| hex::encode(k.serialize())[..16].to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let (seq, n, s) = (
            self.seq,
            self.keys.len(),
            if self.keys.len() == 1 { "" } else { "s" },
        );
        match self.kind {
            SeatWarningKind::Unconsented => format!(
                "the QuorumBegin at seq {seq} seats {n} key{s} nobody can show agreed to sit ({names}): no consent and member-response that verify"
            ),
        }
    }
}

fn verifies(member: &PublicKey, digest: [u8; 32], sig: &[u8]) -> bool {
    Signature::from_slice(sig).is_ok_and(|s| {
        Secp256k1::verification_only()
            .verify_schnorr(
                &s,
                &Message::from_digest(digest),
                &member.x_only_public_key().0,
            )
            .is_ok()
    })
}

/// Whether a `QuorumAddMember` of `member` on `ledger_id`, written by `operator`, carries the member's own
/// consent: `consent`, BIP-340 under its x-only key of SHA256("COLLATERAL_CONSENT" || operator || ledger id
/// as ASCII), and a member-response `blob` naming the member, the operator and the ledger, `blob_sig` under
/// the member's key over its digest. As seat-consent's `seat_consented` with `require_blob`
/// (`seat_consent_check.json`, `consented_with_member_response`).
pub fn seat_stage_consented(
    operator: &PublicKey,
    ledger_id: &str,
    member: &PublicKey,
    consent: &[u8],
    blob: Option<&[u8]>,
    blob_sig: Option<&[u8]>,
) -> bool {
    let mut content = b"COLLATERAL_CONSENT".to_vec();
    content.extend_from_slice(&operator.serialize());
    content.extend_from_slice(ledger_id.as_bytes());
    if !verifies(
        member,
        sha256::Hash::hash(&content).to_byte_array(),
        consent,
    ) {
        return false;
    }
    let (Some(b), Some(sig)) = (blob, blob_sig) else {
        return false;
    };
    let Ok(r) = QuorumMemberResponse::tlv_decode(b) else {
        return false;
    };
    r.member_pubkey == *member
        && r.operator_pubkey == *operator
        && r.operator_ledger_id == ledger_id
        && verifies(member, quorum_member_response_digest(b), sig)
}

/// What a wallet warns of in the quorums `chain` seats (the ledger's updates on its chain, any order, a
/// custody reading's or the whole): for each `QuorumBegin`, by sequence, the keys it seats, members then
/// standbys, that were not of the quorum before it (by x-only key) and whose latest `QuorumAddMember`
/// since, by the same author, lacks a consent and a member-response that verify.
pub fn seat_warnings(chain: &[SignedLedgerUpdate], ledger_id: &str) -> Vec<SeatWarning> {
    let Ok(id) = hex::decode(ledger_id) else {
        return Vec::new();
    };
    let mut us: Vec<&SignedLedgerUpdate> = Vec::new();
    let mut once = HashSet::new();
    use crate::tlv::TlvEncode;
    for u in chain.iter().filter(|u| u.ledger_id[..] == id[..]) {
        if once.insert(u.tlv_encode()) {
            us.push(u);
        }
    }
    us.sort_by_key(|u| u.sequence_number);
    let x = |k: &PublicKey| -> XOnlyPublicKey { k.x_only_public_key().0 };
    let mut before: Vec<XOnlyPublicKey> = Vec::new();
    let mut stages: HashMap<
        (PublicKey, PublicKey),
        (&[u8; 64], Option<&Vec<u8>>, Option<&[u8; 64]>),
    > = HashMap::new();
    let mut out = Vec::new();
    let decoded: Vec<Option<LedgerOperation>> = us
        .iter()
        .map(|u| LedgerOperation::tlv_decode(&u.message).ok())
        .collect();
    for (u, op) in us.iter().zip(&decoded) {
        let by = u.operator_id;
        match op {
            Some(LedgerOperation::QuorumAddMember {
                quorum_member,
                quorum_member_signature,
                member_response,
                member_signature,
                ..
            }) => {
                stages.insert(
                    (by, *quorum_member),
                    (
                        quorum_member_signature,
                        member_response.as_ref(),
                        member_signature.as_ref(),
                    ),
                );
            }
            Some(LedgerOperation::QuorumBegin {
                quorum_members,
                quorum_standbys,
                ..
            }) => {
                let seats = quorum_members.iter().chain(quorum_standbys);
                let ms: Vec<PublicKey> = seats.map(|m| m.pubkey).collect();
                let keys: Vec<PublicKey> = ms
                    .iter()
                    .filter(|m| {
                        !before.contains(&x(m))
                            && !stages.get(&(by, **m)).is_some_and(|(consent, blob, sig)| {
                                seat_stage_consented(
                                    &by,
                                    ledger_id,
                                    m,
                                    *consent,
                                    blob.map(|b| &b[..]),
                                    sig.map(|s| &s[..]),
                                )
                            })
                    })
                    .copied()
                    .collect();
                if !keys.is_empty() {
                    out.push(SeatWarning {
                        kind: SeatWarningKind::Unconsented,
                        seq: u.sequence_number,
                        keys,
                    });
                }
                before = ms.iter().map(x).collect();
                stages.clear();
            }
            _ => {}
        }
    }
    out
}
