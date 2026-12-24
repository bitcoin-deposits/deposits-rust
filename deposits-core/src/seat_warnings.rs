//! What a wallet warns of in the quorums a ledger's chain seats (DEP-04 "What a wallet warns of in a
//! quorum"). A warning, not a refusal: no rule of validity says any of these is wrong (decisions 59, 60
//! and 62 are the user's), and the ledger stays as it reads. As cl-deposits' custody-read.lisp
//! `seat-warnings`; vector `seat_warnings.json`.

use crate::messages::LedgerOperation;
use crate::types::{quorum_member_response_digest, QuorumMemberResponse};
use crate::{SignedLedgerUpdate, TlvDecode};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{schnorr::Signature, Message, PublicKey, Secp256k1, XOnlyPublicKey};
use std::collections::{HashMap, HashSet};

/// What a warning is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeatWarningKind {
    /// Members two or more of which share an x-only key: one party holding two votes.
    SeatedTwice,
    /// Members with the x-only key of the `QuorumBegin`'s author: the custodian voting in its own quorum.
    CustodianSeated,
    /// Members not of the quorum before, whose stage lacks a consent and member-response that verify.
    Unconsented,
    /// On a custodian's first `QuorumBegin` after a `DisputeAcquire`, the members the ledger never
    /// seated before, when they are more than half.
    WinnerStrangers,
    /// The chain ends in a `DisputeAcquire` no `QuorumBegin` followed: its new custodian holds the
    /// vault's worth alone, under one key, since the acquire's block.
    CustodianAlone,
}

impl SeatWarningKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::SeatedTwice => "seated_twice",
            Self::CustodianSeated => "custodian_seated",
            Self::Unconsented => "unconsented",
            Self::WinnerStrangers => "winner_strangers",
            Self::CustodianAlone => "custodian_alone",
        }
    }
}

/// One warning: of the `QuorumBegin` at `seq`, about `keys`, in its order; for
/// [`SeatWarningKind::CustodianAlone`], of the acquire at `seq`, its custodian, and its `block`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatWarning {
    pub kind: SeatWarningKind,
    pub seq: u64,
    pub keys: Vec<PublicKey>,
    pub block: Option<u32>,
}

impl SeatWarning {
    /// The sentence a wallet says.
    pub fn line(&self) -> String {
        self.line_at(None)
    }

    /// The sentence a wallet says, at `height`, the height it goes by, if known.
    pub fn line_at(&self, height: Option<u32>) -> String {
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
            SeatWarningKind::SeatedTwice => format!(
                "the QuorumBegin at seq {seq} seats one party twice, in both parities of one key ({names}): it holds two of the quorum's votes"
            ),
            SeatWarningKind::CustodianSeated => format!(
                "the QuorumBegin at seq {seq} seats its own key, the custodian's in the other parity ({names}): the custodian holds votes in its own quorum"
            ),
            SeatWarningKind::Unconsented => format!(
                "the QuorumBegin at seq {seq} seats {n} member{s} nobody can show agreed to sit ({names}): no consent and member-response that verify"
            ),
            SeatWarningKind::WinnerStrangers => format!(
                "the dispute winner's first QuorumBegin, at seq {seq}, seats {n} member{s} this ledger never seated before ({names})"
            ),
            SeatWarningKind::CustodianAlone => {
                let block = self.block.unwrap_or(0);
                let ago = match height {
                    Some(h) if h > block => format!(", {} blocks ago", h - block),
                    _ => String::new(),
                };
                format!(
                    "this ledger's custodian ({names}) has not formed a quorum since block {block}{ago}: your balance is held by one key"
                )
            }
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
/// custody reading's or the whole): for each `QuorumBegin`, by sequence, the warnings of
/// [`SeatWarningKind`] in that order; last, [`SeatWarningKind::CustodianAlone`] when it applies.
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
    let (mut seen, mut before): (HashSet<XOnlyPublicKey>, Vec<XOnlyPublicKey>) =
        (HashSet::new(), Vec::new());
    let mut stages: HashMap<
        (PublicKey, PublicKey),
        (&[u8; 64], Option<&Vec<u8>>, Option<&[u8; 64]>),
    > = HashMap::new();
    let mut acquired = false;
    let mut alone: Option<SeatWarning> = None;
    let mut out = Vec::new();
    let decoded: Vec<Option<LedgerOperation>> = us
        .iter()
        .map(|u| LedgerOperation::tlv_decode(&u.message).ok())
        .collect();
    for (u, op) in us.iter().zip(&decoded) {
        let by = u.operator_id;
        match op {
            Some(LedgerOperation::LedgerOpen { .. }) => {
                seen.insert(x(&by));
            }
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
            Some(LedgerOperation::DisputeAcquire { new_custodian, .. }) => {
                acquired = true;
                alone = Some(SeatWarning {
                    kind: SeatWarningKind::CustodianAlone,
                    seq: u.sequence_number,
                    keys: vec![*new_custodian],
                    block: Some(u.block_height),
                });
            }
            Some(LedgerOperation::QuorumBegin { quorum_members, .. }) => {
                let ms: Vec<PublicKey> = quorum_members.iter().map(|m| m.pubkey).collect();
                let xs: Vec<XOnlyPublicKey> = ms.iter().map(x).collect();
                let mut say = |kind, keys: Vec<PublicKey>| {
                    if !keys.is_empty() {
                        out.push(SeatWarning {
                            kind,
                            seq: u.sequence_number,
                            keys,
                            block: None,
                        });
                    }
                };
                say(
                    SeatWarningKind::SeatedTwice,
                    ms.iter()
                        .filter(|m| xs.iter().filter(|k| **k == x(m)).count() > 1)
                        .copied()
                        .collect(),
                );
                say(
                    SeatWarningKind::CustodianSeated,
                    ms.iter().filter(|m| x(m) == x(&by)).copied().collect(),
                );
                say(
                    SeatWarningKind::Unconsented,
                    ms.iter()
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
                        .collect(),
                );
                if acquired {
                    let new: Vec<PublicKey> = ms
                        .iter()
                        .filter(|m| !seen.contains(&x(m)))
                        .copied()
                        .collect();
                    if 2 * new.len() > ms.len() {
                        say(SeatWarningKind::WinnerStrangers, new);
                    }
                }
                before = xs.clone();
                acquired = false;
                alone = None;
                seen.insert(x(&by));
                seen.extend(xs);
                stages.clear();
            }
            _ => {}
        }
    }
    out.extend(alone);
    out
}
