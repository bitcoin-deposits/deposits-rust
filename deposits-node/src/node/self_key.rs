//! A node knows itself by the x-coordinate of its key (DEP-02 "Keys are compared by x").
//!
//! A ledger's records may name this node in the parity its own key does not have: an operator
//! writes whatever 33 bytes it likes into a `QuorumAddMember`, a `QuorumBegin` or a
//! `DisputeAcquire`, and the vault's scripts, which are x-only, hold the node's key either way.
//! So the node recognises its seat, its fork, its entry and its arm by x ([`is_me`]), and writes
//! its key, in a cosignature and in the header of an update on its own dispute fork, in the form
//! the ledger names for it ([`key_form_on`]): the form `key_forms_from` gives its x, which every
//! reader restores a header key to, and which the 33-byte comparisons of a node without this
//! count. On its own ledger, and where the ledger does not name it, that is its own key.
//! Vector `self_key_form.json` (shared with cl-deposits' `self-key`).

use bitcoin::secp256k1::PublicKey;
use deposits_core::acceptance::{key_forms_from, same_party, seated_keys};
use deposits_core::SignedLedgerUpdate;

/// The form of `own` that a ledger names: the first key of `seats` (the replica's seats in
/// `seated_keys` order: operator, quorum members, next quorum members) with its x; else the form
/// the ledger's `history` first gives that x in chain order; else `own` itself.
pub fn key_form_on(own: &PublicKey, seats: &[PublicKey], history: &[SignedLedgerUpdate]) -> PublicKey {
    if let Some(k) = seats.iter().find(|k| same_party(k, own)) {
        return *k;
    }
    key_forms_from(history, seats)
        .get(&own.x_only_public_key().0)
        .copied()
        .unwrap_or(*own)
}

/// [`key_form_on`] a ledger as held.
pub fn key_form_in(own: &PublicKey, ledger: &deposits_core::ledger::Ledger) -> PublicKey {
    key_form_on(own, &seated_keys(&ledger.state), &ledger.history)
}

/// Which form of `own` the P2WPKH script `spk` pays, if either. A P2WPKH output commits to all 33
/// bytes of a key, so a coin of ours is of one form: the key we have (a coin of our wallet), or
/// the other where a ledger that names us so pays us (the change of a respectful confiscation
/// goes to hash160 of the operator's 33 bytes as written, DEP-03 §Confiscation).
pub fn p2wpkh_form(own: &PublicKey, spk: &bitcoin::Script) -> Option<PublicKey> {
    let mut other = own.serialize();
    other[0] ^= 1;
    [Some(*own), PublicKey::from_slice(&other).ok()]
        .into_iter()
        .flatten()
        .find(|k| spk == bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::CompressedPublicKey(*k).wpubkey_hash()).as_script())
}

/// An ECDSA signature over the BIP-143 `digest` that verifies under `key`, a form of `own`, by
/// the signer that holds `own`'s secret d. The other form's secret is n − d, which no signer of
/// ours holds: a signature (r, s) by d over −z is one by −d over z, since s = k⁻¹(−z + r d) and
/// s⁻¹(z G + r (−d) G) = −k G, whose x is r. So the digest is negated and d signs it.
pub fn sign_p2wpkh_digest<S: deposits_signer_api::Signer + ?Sized>(
    signer: &S,
    own: &PublicKey,
    key: &PublicKey,
    mut digest: [u8; 32],
) -> Result<bitcoin::secp256k1::ecdsa::Signature, String> {
    use deposits_signer_api::{SigPurpose, SignContext};
    if !same_party(own, key) {
        return Err("not a form of our key".to_string());
    }
    if key != own {
        digest = bitcoin::secp256k1::SecretKey::from_slice(&digest)
            .map_err(|e| format!("sighash: {e}"))?
            .negate()
            .secret_bytes();
    }
    signer
        .ecdsa_sign_sighash(&SignContext::no_ledger(SigPurpose::OnchainSighash), &digest)
        .map_err(|e| format!("sighash sign: {e}"))
}

/// The base ledger's id of a key of the ledger table (`<ledger_id>` or a fork tracking key
/// `<ledger_id>_<seq>_<pk16>`).
pub(crate) fn base_id(key: &str) -> &str {
    key.get(..64).unwrap_or(key)
}

/// Whether the fork tracking key `key` (`<ledger_id>_<seq:06>_<pk16>`) is of a fork of `who`'s,
/// under either form of its key: the key's last 14 hex digits are x's first seven bytes.
pub fn fork_key_is_of(key: &str, who: &PublicKey) -> bool {
    let x = hex::encode(&who.serialize()[1..8]);
    key.len() > 64 && key.rsplit('_').next().is_some_and(|pk16| pk16.len() == 16 && pk16.ends_with(&x))
}

impl super::Node {
    /// Whether `k` is this node's key, in either form.
    pub(crate) fn is_me(&self, k: &PublicKey) -> bool {
        same_party(k, &self.node_id)
    }

    /// The ledger of ours that our seat on `ledger_id` names: the one a taker of our cosignature
    /// there looks for what it cites in. A node that operates more than one ledger may have joined
    /// from another before (the first with a `QuorumJoin` was cited, and no cosignature of ours was
    /// taken: one-vault devnet, 2026-12-30). `None` where our replica seats us nowhere, or by a
    /// ledger we do not operate.
    pub(crate) fn seat_ledger(&self, ledger_id: &str) -> Option<String> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        let named = {
            let l = ledgers.get(ledger_id)?.read().unwrap();
            // the vault's keys first; one staged is seated only by the QuorumBegin it cosigns
            let s = &l.state;
            let mut seats = s.vault_key_members().into_iter().chain(s.next_quorum_members.iter());
            seats.find(|m| self.is_me(&m.pubkey)).map(|m| m.ledger_id.clone())?
        };
        let ours = ledgers.get(&named)?.read().unwrap();
        self.is_me(&ours.operator_key()).then_some(named)
    }

    /// This node's key as it writes it on the ledger held as `l` ([`key_form_in`]): for a caller
    /// that holds `l`'s lock.
    pub(crate) fn key_in(&self, l: &deposits_core::ledger::Ledger) -> PublicKey {
        key_form_in(&self.node_id, l)
    }

    /// The key an update that follows `ours`, an update of our own fork, is written under: the
    /// form `ours` has.
    pub(crate) fn named_as(&self, ours: &SignedLedgerUpdate) -> PublicKey {
        if self.is_me(&ours.operator_id) {
            ours.operator_id
        } else {
            self.node_id
        }
    }

    /// [`p2wpkh_form`] of our key.
    pub(crate) fn own_p2wpkh_form(&self, spk: &bitcoin::Script) -> Option<PublicKey> {
        p2wpkh_form(&self.node_id, spk)
    }

    /// The witness that spends input `index` of `tx`, a P2WPKH output of our key in either form
    /// (`prevout`), or why we cannot: the output is not ours.
    pub(crate) fn own_p2wpkh_witness(
        &self,
        tx: &bitcoin::Transaction,
        index: usize,
        prevout: &bitcoin::TxOut,
    ) -> Result<bitcoin::Witness, String> {
        use bitcoin::sighash::{EcdsaSighashType, SighashCache};
        let Some(key) = self.own_p2wpkh_form(&prevout.script_pubkey) else {
            return Err("not a P2WPKH output of our key".to_string());
        };
        let h = SighashCache::new(tx)
            .p2wpkh_signature_hash(index, &prevout.script_pubkey, prevout.value, EcdsaSighashType::All)
            .map_err(|e| format!("sighash: {e}"))?;
        let sig = sign_p2wpkh_digest(&*self.handler.signer, &self.node_id, &key, *h.as_ref())?;
        let mut der = sig.serialize_der().to_vec();
        der.push(EcdsaSighashType::All as u8);
        let mut w = bitcoin::Witness::new();
        w.push(&der);
        w.push(key.serialize());
        Ok(w)
    }

    /// [`crate::handler::DepositsHandler::key_on`].
    pub(crate) fn key_on(&self, ledger_id: &str) -> PublicKey {
        self.handler.key_on(ledger_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn flip(k: &PublicKey) -> PublicKey {
        let mut b = k.serialize();
        b[0] ^= 1;
        PublicKey::from_slice(&b).unwrap()
    }

    fn k(seed: u8) -> PublicKey {
        crate::node::acquisition_tests::kp(seed).public_key()
    }

    #[test]
    fn the_form_a_ledger_names() {
        let (me, op, a, b) = (k(3), k(4), k(5), k(6));
        // not named: our own key
        assert_eq!(key_form_on(&me, &[op, a, b], &[]), me);
        // seated as we are, or in the other form
        assert_eq!(key_form_on(&me, &[op, a, me], &[]), me);
        assert_eq!(key_form_on(&me, &[op, a, flip(&me)], &[]), flip(&me));
        // both forms seated: the first in seat order
        assert_eq!(key_form_on(&me, &[op, flip(&me), me], &[]), flip(&me));
        assert_eq!(key_form_on(&me, &[op, me, flip(&me)], &[]), me);
        // the operator's own form wins over a seat
        assert_eq!(key_form_on(&me, &[me, flip(&me)], &[]), me);
    }

    #[test]
    fn a_fork_key_is_its_partys_under_either_form() {
        let me = k(3);
        let id = "ab".repeat(32);
        for form in [me, flip(&me)] {
            let key = crate::handler::DepositsHandler::fork_tracking_key(&id, 7, &form);
            assert!(fork_key_is_of(&key, &me) && fork_key_is_of(&key, &flip(&me)));
            assert!(!fork_key_is_of(&key, &k(4)));
        }
        assert!(!fork_key_is_of(&id, &me));
    }

    /// The shared vector, cl-deposits' `inspect/vectors/self_key_form.json`: what each program
    /// writes as its key, given what the ledger seats.
    #[test]
    fn self_key_form_vector() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/self_key_form.json");
        let Ok(text) = std::fs::read_to_string(path) else {
            eprintln!("self_key_form.json is not here yet");
            return;
        };
        let cases: Vec<serde_json::Value> = serde_json::from_str(&text).unwrap();
        assert!(!cases.is_empty());
        let key = |v: &serde_json::Value| PublicKey::from_str(v.as_str().unwrap()).unwrap();
        let keys = |v: &serde_json::Value| -> Vec<PublicKey> {
            v.as_array().map(|a| a.iter().map(key).collect()).unwrap_or_default()
        };
        for c in &cases {
            let mut seats = Vec::new();
            if !c["operator"].is_null() {
                seats.push(key(&c["operator"]));
            }
            seats.extend(keys(&c["quorum_members"]));
            seats.extend(keys(&c["next_quorum_members"]));
            assert_eq!(
                key_form_on(&key(&c["own_key"]), &seats, &[]),
                key(&c["expect"]),
                "{}",
                c["name"]
            );
        }
    }
}
