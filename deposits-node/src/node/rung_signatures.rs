//! DEP-03 §Rotation ordering, steps 3-4: the members' signatures on a recorded rotation's rungs,
//! gathered ACROSS `rotation_sign` rounds.
//!
//! A member answers a `rotation_sign` request when its replica has caught up and it has rebuilt
//! the ladder, which on the signet devnet took 60-90 s, while the operator gave each round 45 s and
//! counted only that round's answers. Every round then ended short ("only 2/3", "0/2") although
//! every member had signed some round: ledger D, 2026-12-14, request at 12:00:41, the round given
//! up at 12:01:27, and ref4/5/6's signatures at 12:02:10-11, for days. A signature is a signature
//! on a rung's sighash whichever request asked for it, so the operator keeps every one it can
//! verify, keyed by the recording `QuorumBegin` (ledger, sequence, rung txids), accepts answers to
//! any request it sent for that `QuorumBegin`, however late, and broadcasts as soon as the
//! threshold is met.

use bitcoin::secp256k1::PublicKey;
use std::collections::BTreeMap;

/// Per-rung signatures of one signer: (input 0, input 1 when the splice-in is at the vault's own
/// script).
pub type RungSigs = (Vec<[u8; 64]>, Vec<[u8; 64]>);

/// Least seconds between two `rotation_sign` requests for one recorded rotation: members answer
/// late, and every request is a rebuild of the ladder on every member.
pub const ROTATION_SIGN_REREQUEST_SECS: u64 = 180;

/// Request ids kept per rotation (oldest dropped first).
pub const ROTATION_SIGN_MAX_REQUESTS: usize = 64;

/// What identifies the rotation the signatures are on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RungSigKey {
    pub ledger_id: String,
    pub qb_seq: u64,
    pub rungs: Vec<[u8; 32]>,
}

/// The signatures gathered on one recorded rotation's rungs.
#[derive(Clone, Debug)]
pub struct RungSigAccumulator {
    pub key: RungSigKey,
    /// `rotation_sign` requests sent for it: (event id, unix seconds).
    pub requests: Vec<(String, u64)>,
    /// Verified signatures by signer.
    pub sigs: BTreeMap<PublicKey, RungSigs>,
    /// Answers delivered by the subscription, not yet verified (the plan holds the sighashes).
    pub inbox: Vec<serde_json::Value>,
    /// When the relay was last asked for answers (unix seconds), so the next fetch starts there.
    pub last_harvest: u64,
}

impl RungSigAccumulator {
    pub fn new(key: RungSigKey) -> Self {
        Self {
            key,
            requests: Vec::new(),
            sigs: BTreeMap::new(),
            inbox: Vec::new(),
            last_harvest: 0,
        }
    }

    pub fn note_request(&mut self, id: String, now: u64) {
        self.requests.push((id, now));
        if self.requests.len() > ROTATION_SIGN_MAX_REQUESTS {
            self.requests.remove(0);
        }
    }

    /// `id` is one of our requests for this rotation.
    pub fn owns_request(&self, id: &str) -> bool {
        self.requests.iter().any(|(r, _)| r == id)
    }

    pub fn last_request_at(&self) -> Option<u64> {
        self.requests.iter().map(|(_, t)| *t).max()
    }

    pub fn first_request_at(&self) -> Option<u64> {
        self.requests.iter().map(|(_, t)| *t).min()
    }

    /// A new request is due: none sent yet, or the last is [`ROTATION_SIGN_REREQUEST_SECS`] old.
    pub fn request_due(&self, now: u64) -> bool {
        self.last_request_at()
            .is_none_or(|t| now.saturating_sub(t) >= ROTATION_SIGN_REREQUEST_SECS)
    }

    /// Where the next relay fetch of answers starts (unix seconds): the last fetch, or the first
    /// request, less a minute for clock skew between us and the relay.
    pub fn harvest_since(&self) -> Option<u64> {
        let from = if self.last_harvest > 0 {
            self.last_harvest
        } else {
            self.first_request_at()?
        };
        Some(from.saturating_sub(60))
    }

    /// Drop every signature that does not verify against `h0`/`h1` (a plan rebuilt with other
    /// sighashes, which the key should already exclude).
    pub fn retain_valid(&mut self, h0: &[[u8; 32]], h1: &[[u8; 32]], splice_vault: bool) {
        self.sigs.retain(|pk, (s0, s1)| {
            verify_all(pk, h0, s0) && (!splice_vault || verify_all(pk, h1, s1))
        });
    }

    /// Offer one `rotation_sign` answer's `result` object. It is kept when its signer is in
    /// `eligible` (the spent vault's voters), not already held, and every signature verifies
    /// against its rung's sighash. Returns whether it was kept.
    pub fn offer(
        &mut self,
        result: &serde_json::Value,
        h0: &[[u8; 32]],
        h1: &[[u8; 32]],
        splice_vault: bool,
        eligible: &[PublicKey],
    ) -> bool {
        let Some(pk) = result
            .get("signer")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<PublicKey>().ok())
        else {
            return false;
        };
        if !eligible.contains(&pk) || self.sigs.contains_key(&pk) {
            return false;
        }
        let list = |k: &str| -> Vec<[u8; 64]> {
            result
                .get(k)
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .filter_map(|h| hex::decode(h).ok())
                        .filter_map(|b| b.try_into().ok())
                        .collect()
                })
                .unwrap_or_default()
        };
        let (ss, ss1) = (list("signatures"), list("splice_signatures"));
        if verify_all(&pk, h0, &ss) && (!splice_vault || verify_all(&pk, h1, &ss1)) {
            self.sigs.insert(pk, (ss, ss1));
            true
        } else {
            false
        }
    }

    /// Offer every answer the subscription delivered.
    pub fn drain_inbox(
        &mut self,
        h0: &[[u8; 32]],
        h1: &[[u8; 32]],
        splice_vault: bool,
        eligible: &[PublicKey],
    ) -> usize {
        let inbox = std::mem::take(&mut self.inbox);
        inbox
            .iter()
            .filter(|r| self.offer(r, h0, h1, splice_vault, eligible))
            .count()
    }
}

/// Every signature in `ss` verifies against the sighash at its index in `hs` (BIP-340, `pk`'s
/// x-only key), and there is one per sighash.
pub fn verify_all(pk: &PublicKey, hs: &[[u8; 32]], ss: &[[u8; 64]]) -> bool {
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    hs.len() == ss.len()
        && hs.iter().zip(ss).all(|(h, sg)| {
            bitcoin::secp256k1::schnorr::Signature::from_slice(sg)
                .map(|sig| {
                    secp.verify_schnorr(
                        &sig,
                        &bitcoin::secp256k1::Message::from_digest(*h),
                        &pk.x_only_public_key().0,
                    )
                    .is_ok()
                })
                .unwrap_or(false)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};

    fn key(i: u8) -> Keypair {
        Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[i; 32]).unwrap())
    }

    fn answer(k: &Keypair, hs: &[[u8; 32]]) -> serde_json::Value {
        let secp = Secp256k1::new();
        let sigs: Vec<String> = hs
            .iter()
            .map(|h| {
                hex::encode(
                    secp.sign_schnorr_no_aux_rand(&Message::from_digest(*h), k)
                        .serialize(),
                )
            })
            .collect();
        serde_json::json!({ "signer": k.public_key().to_string(), "signatures": sigs })
    }

    fn acc() -> RungSigAccumulator {
        RungSigAccumulator::new(RungSigKey {
            ledger_id: "d".repeat(64),
            qb_seq: 7,
            rungs: vec![[1; 32], [2; 32]],
        })
    }

    /// Ledger D, 2026-12-14: three members' answers to round 1 arrived after round 1 was given
    /// up and round 2 had begun. Every one counts, the threshold is met in round 2, and nothing
    /// that does not verify is kept.
    #[test]
    fn late_answers_count_across_rounds() {
        let hs = vec![[9u8; 32], [8u8; 32]];
        let (m1, m2, m3, outsider) = (key(1), key(2), key(3), key(4));
        let eligible = vec![m1.public_key(), m2.public_key(), m3.public_key()];
        let mut a = acc();
        // round 1 at t=100: no answer inside its window
        assert!(a.request_due(100));
        a.note_request("req1".into(), 100);
        assert_eq!(a.sigs.len(), 0);
        // round 2 at t=160 is not due yet (members answer late); answers to round 1 arrive
        assert!(!a.request_due(160));
        assert_eq!(a.harvest_since(), Some(40));
        a.inbox.push(answer(&m1, &hs));
        a.inbox.push(answer(&m2, &hs));
        // a duplicate, an outsider, and a signature over other sighashes are not kept
        a.inbox.push(answer(&m1, &hs));
        a.inbox.push(answer(&outsider, &hs));
        a.inbox.push(answer(&m3, &[[7u8; 32], [8u8; 32]]));
        assert_eq!(a.drain_inbox(&hs, &[], false, &eligible), 2);
        assert_eq!(a.sigs.len(), 2);
        // a later request; the third member answers it
        assert!(a.request_due(100 + ROTATION_SIGN_REREQUEST_SECS));
        a.note_request("req2".into(), 300);
        assert!(a.owns_request("req1") && a.owns_request("req2"));
        assert!(a.offer(&answer(&m3, &hs), &hs, &[], false, &eligible));
        assert_eq!(a.sigs.len(), 3);
        // nothing is lost when revalidated against the same sighashes, all of it when they change
        a.retain_valid(&hs, &[], false);
        assert_eq!(a.sigs.len(), 3);
        a.retain_valid(&[[5u8; 32], [8u8; 32]], &[], false);
        assert_eq!(a.sigs.len(), 0);
    }

    #[test]
    fn a_splice_at_the_vault_needs_both_inputs_signed() {
        let hs = vec![[9u8; 32]];
        let h1 = vec![[3u8; 32]];
        let m1 = key(1);
        let eligible = vec![m1.public_key()];
        let mut a = acc();
        assert!(!a.offer(&answer(&m1, &hs), &hs, &h1, true, &eligible));
        let mut full = answer(&m1, &hs);
        full["splice_signatures"] = answer(&m1, &h1)["signatures"].clone();
        assert!(a.offer(&full, &hs, &h1, true, &eligible));
    }

    #[test]
    fn requests_are_bounded() {
        let mut a = acc();
        for i in 0..(ROTATION_SIGN_MAX_REQUESTS + 5) {
            a.note_request(format!("r{i}"), i as u64);
        }
        assert_eq!(a.requests.len(), ROTATION_SIGN_MAX_REQUESTS);
        assert!(!a.owns_request("r0"));
        assert_eq!(a.first_request_at(), Some(5));
    }
}
