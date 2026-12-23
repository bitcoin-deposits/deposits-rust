// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Glue between the dep-16 calculus and the deposits protocol.
//!
//! The calculus itself lives in our fork of rust-miniscript (under the `dep16` feature, in
//! `third_party/rust-miniscript/src/calculus/`). This module is the deposits-core side of the
//! integration: it re-exports the calculus's surface under a name callers can spell without
//! reaching into the miniscript crate's submodules, and provides the [`ProtocolLedgerState`]
//! adapter that future phases will populate with real protocol bookkeeping.
//!
//! Phase 1 was the wiring
//! (this module's re-exports + the [`ProtocolLedgerState`] adapter); phase 2 ([`operations`])
//! defines the per-operation translation. Phases 3 onward fill in the per-deposit nonce/expiry
//! plumbing, the `Authorizer` trait, and the call-site switchover.

mod arity;
pub mod authorizer;
pub mod operations;
pub mod validity;

pub use arity::MAX_EVALUATION_STEPS;
pub use authorizer::{
    receive_refusal, Dep16Authorizer, ReceiveWitness, MAX_WITNESS_TRIALS, RECEIVE_REORG_MARGIN,
};

/// The calculus's surface, re-exported. Callers can spell
/// `deposits_core::dep16::Descriptor` instead of
/// `miniscript::calculus::Descriptor`, etc. Kept narrow on purpose — names not exported here are
/// still reachable via `miniscript::calculus::*` for cases that need them.
pub use miniscript::calculus::{
    evaluate, parse, Descriptor, EvalError, HashValue, LedgerState, Obligation, Operation,
    OperationData, Symbol, Value, Witness,
};

/// The fraud-proof bundle and replay primitive — used by phase-7 work but kept exported here so
/// callers reach for it via the same path as everything else.
pub use miniscript::calculus::{replay, FraudProof, ReplayOutcome};

/// Admission and capability surface. A descriptor that hasn't passed [`admit`] should never reach
/// the evaluator; the protocol runs admission at deposit-open and re-runs it on every candidate
/// produced by a modification (see PLAN phases 4 and 5).
pub use miniscript::calculus::{admit, AdmissionError, CapabilitySet};

/// Project a [`CapabilitySet`] to three string lists, suitable for inclusion in a Kind 39100
/// `LedgerAdvertisement` (DEP-04 §"capabilities"). Names are the canonical lowercase
/// spec-spellings from DEP-16: obligations use `"pk"`, `"pk_h"`, `"pk_any"`, `"pk_threshold"`,
/// `"hashlock"`, `"pointlock"`, `"attest"`; state predicates and value functions use the
/// `name()` method on their respective enums.
///
/// Returns `(obligations, state_preds, value_fns)`. Each list is sorted by the underlying
/// `BTreeSet` order (the enum's `Ord` derive) for deterministic output across operators that
/// advertise the same set.
pub fn capability_set_to_wire_strings(
    c: &CapabilitySet,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let obligations = c.obligations.iter().map(|k| k.name().to_string()).collect();
    let state_preds = c.state_preds.iter().map(|p| p.name().to_string()).collect();
    let value_fns = c.value_fns.iter().map(|f| f.name().to_string()).collect();
    (obligations, state_preds, value_fns)
}

/// Real-crypto verifiers — both ECDSA (33-byte compressed secp keys) and BIP-340 Schnorr (32-byte
/// x-only keys). The evaluator is generic over [`Verifier`], so an integration test that doesn't
/// want real crypto can substitute a mock.
pub use miniscript::calculus::{EcdsaVerifier, SchnorrVerifier, Signature, Verifier};

/// What the evaluator reads of the ledger: what [`Readings`] holds. Any other reading answers zero
/// and is remembered: one that no ledger records makes the evaluation no verdict
/// ([`ProtocolLedgerState::unread`]); in a release condition, any but the height authorizes nothing
/// ([`ProtocolLedgerState::refused`], DEP-09 §Enforcement).
///
/// [`Readings`]: deposits_protocol::types::Readings
pub struct ProtocolLedgerState {
    readings: deposits_protocol::types::Readings,
    unread: std::cell::Cell<Option<&'static str>>,
    refused: std::cell::Cell<bool>,
}

impl Default for ProtocolLedgerState {
    fn default() -> Self {
        Self::of(&deposits_protocol::types::Readings::Unknown)
    }
}

impl ProtocolLedgerState {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn of(readings: &deposits_protocol::types::Readings) -> Self {
        Self {
            readings: *readings,
            unread: std::cell::Cell::new(None),
            refused: std::cell::Cell::new(false),
        }
    }

    /// What the evaluation asked for that is not recorded, if anything.
    pub fn unread(&self) -> Option<&'static str> {
        self.unread.get()
    }

    /// Whether a release condition read more than the height.
    pub fn refused(&self) -> bool {
        self.refused.get()
    }

    fn missing(&self, what: &'static str) -> i128 {
        use deposits_protocol::types::Readings;
        match self.readings {
            Readings::Release { .. } => self.refused.set(true),
            _ => {
                if self.unread.get().is_none() {
                    self.unread.set(Some(what))
                }
            }
        }
        0
    }

    /// The deposit's reading `f`, or a reading of `what` that is not there.
    fn deposit(&self, what: &'static str, f: impl Fn(u64, u32, u32, u32) -> i128) -> i128 {
        match self.readings {
            deposits_protocol::types::Readings::Deposit {
                balance,
                last_signed_activity,
                opened_at_block,
                height,
            } => f(balance, last_signed_activity, opened_at_block, height),
            _ => self.missing(what),
        }
    }
}

impl LedgerState for ProtocolLedgerState {
    fn blocks_since_activity(&self) -> i128 {
        self.deposit("the deposit's last activity", |_, activity, _, h| {
            h.saturating_sub(activity) as i128
        })
    }
    fn blocks_since_open(&self) -> i128 {
        self.deposit("the deposit's age", |_, _, open, h| {
            h.saturating_sub(open) as i128
        })
    }
    fn blocks_since_received(&self) -> i128 {
        self.missing("the deposit's last credit")
    }
    fn balance(&self) -> i128 {
        self.deposit("the balance", |balance, _, _, _| balance as i128)
    }
    fn rolling_window(&self, _field: &str, _period: i128) -> i128 {
        self.missing("a rolling window")
    }
    fn cumulative_spent_via(&self, _path: &[usize]) -> i128 {
        self.missing("the spending by path")
    }
    fn current_height(&self) -> i128 {
        use deposits_protocol::types::Readings;
        match self.readings {
            Readings::Deposit { height, .. } | Readings::Release { height } => height as i128,
            Readings::Unknown => self.missing("the height"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::PublicKey;
    use std::collections::BTreeMap;

    /// Phase-1 smoke test. Exercises the full wire-up:
    /// - the calculus re-exports compile (`Descriptor`, `Witness`, `Operation`, `evaluate`)
    /// - a bitcoin secp keypair flows through the dep-17 operation preimage construction
    /// - the real ECDSA verifier authorizes a real signature
    /// - the [`ProtocolLedgerState`] adapter satisfies [`LedgerState`] (un-read for this
    ///   trivial descriptor, so its panicking readings never fire)
    ///
    /// The descriptor is the minimum-meaningful dep-16 policy: `wsh(pk(K))` — K signs anything.
    /// No `match(operation_type(), …)`, no ledger reads, no modification. Just "did K sign?"
    #[test]
    fn smoke_test_evaluates_a_trivial_descriptor() {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x42; 32]).expect("valid secret key");
        let pk = PublicKey::new(bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk));

        let descriptor_src = format!("wsh(pk({}))", pk);
        let d = parse::<PublicKey>(&descriptor_src).expect("descriptor parses");

        // A minimal operation: type "spend", no args, deposit_id zeroed, nonce 0, expiry MAX.
        // The operation-mapping translation layer (phase 2) is what eventually builds these from
        // `LedgerOperation` variants; for this smoke test we synthesize one directly.
        let op = OperationData::<PublicKey> {
            op_type: miniscript::calculus::Symbol::new("spend"),
            args: BTreeMap::new(),
            deposit_id: [0u8; 32],
            nonce: 0,
            expiry: u32::MAX,
        };

        let verifier = EcdsaVerifier::new();
        let message = miniscript::calculus::operation_preimage(&op);
        let sig = verifier.sign(&sk, &message);
        let witness = Witness::empty().with_signature(pk, sig);
        let state = ProtocolLedgerState::empty();

        let verdict = evaluate(&d, &op, &state, &witness, &verifier).expect("evaluate");
        assert!(
            verdict,
            "K signed the operation preimage; the descriptor accepts"
        );
    }

    /// Negative case: a different message under the same key produces a different operation
    /// preimage, so the signature won't verify. Confirms the wire-up actually checks
    /// signatures (rather than silently accepting anything).
    #[test]
    fn smoke_test_rejects_a_signature_over_the_wrong_message() {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x42; 32]).expect("valid secret key");
        let pk = PublicKey::new(bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk));

        let descriptor_src = format!("wsh(pk({}))", pk);
        let d = parse::<PublicKey>(&descriptor_src).expect("descriptor parses");

        // Two operations differing only in nonce — distinct preimages, distinct sighashes.
        let op_signed = OperationData::<PublicKey> {
            op_type: miniscript::calculus::Symbol::new("spend"),
            args: BTreeMap::new(),
            deposit_id: [0u8; 32],
            nonce: 1,
            expiry: u32::MAX,
        };
        let op_evaluated = OperationData::<PublicKey> {
            nonce: 2,
            ..op_signed.clone()
        };

        let verifier = EcdsaVerifier::new();
        let sig = verifier.sign(&sk, &miniscript::calculus::operation_preimage(&op_signed));
        let witness = Witness::empty().with_signature(pk, sig);
        let state = ProtocolLedgerState::empty();

        assert!(
            !evaluate(&d, &op_evaluated, &state, &witness, &verifier).expect("evaluate"),
            "signature over a different operation must not authorize this one",
        );
    }
}
