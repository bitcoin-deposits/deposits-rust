// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! [`Dep16Authorizer`] — the real `Authorizer` impl for the deposits protocol.
//!
//! Wires the dep-16 evaluator into [`deposits_protocol::Authorizer`]: takes a descriptor
//! string + a [`LedgerOperation`], parses the descriptor as dep-16 source, translates the
//! operation via [`super::operations::to_dep16`], converts the byte-stack witness into the
//! dep-16 keyed `Witness` shape (by trying each stack signature against each key the
//! descriptor mentions), and evaluates. Currently used by `DepositKeyRotate`'s conformance
//! check — later phases extend it to the lock-side
//! variants and remove the old `WitnessVerifier` path.
//!
//! v1 scope: the descriptor's keys are read as 33-byte compressed secp256k1 pubkeys
//! (bitcoin::PublicKey). x-only (BIP-340) and tr key-path support land in a later phase
//! when the descriptor catalogue introduces tr deposits.

use bitcoin::PublicKey;
use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::types::DescriptorWitness;
use deposits_protocol::types::{Authority, Readings};
use deposits_protocol::Authorizer;

use super::{
    operations, Descriptor, EcdsaVerifier, HashValue, Obligation, OperationData, Value,
    Verifier as Dep16Verifier, Witness as Dep16Witness,
};
use miniscript::calculus::ast::{BTerm, Scheme, VTerm};
use miniscript::calculus::Signature as Dep16Signature;

/// dep-16-backed `Authorizer`. Holds a single ECDSA verifier; produces verdicts by
/// evaluating the calculus on the operation's translated form.
pub struct Dep16Authorizer {
    verifier: EcdsaVerifier,
}

impl Default for Dep16Authorizer {
    fn default() -> Self {
        Self::new()
    }
}

impl Dep16Authorizer {
    pub fn new() -> Self {
        Self {
            verifier: EcdsaVerifier::new(),
        }
    }
}

impl Authorizer for Dep16Authorizer {
    fn authorize(&self, descriptor: &str, operation: &LedgerOperation) -> bool {
        self.judge(descriptor, operation) == Authority::Granted
    }

    fn judge(&self, descriptor: &str, operation: &LedgerOperation) -> Authority {
        self.judge_reading(descriptor, operation, &Readings::Unknown)
    }

    fn judge_reading(
        &self,
        descriptor: &str,
        operation: &LedgerOperation,
        readings: &Readings,
    ) -> Authority {
        contained(|| authorize_inner(&self.verifier, descriptor, operation, readings))
    }

    fn validate_descriptor(&self, descriptor: &str) -> Option<String> {
        super::validity::descriptor_violation(descriptor)
    }
}

/// Inbound receive authorization wire format. The wallet signs the dep-17 preimage of
/// [`super::operations::receive_op`] with the same `(deposit_id, nonce, expiry, transfer_id)`
/// the node will use, and sends this struct as the `receive_witness` / `receive_signature`
/// request param.
///
/// `signatures` is a map of compressed-pubkey hex → 64-byte ECDSA signature hex. Multi-key
/// descriptors (`pk_threshold`, `pk_any`) collect one entry per signer.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ReceiveWitness {
    /// Bound into the operation preimage. An operator takes a nonce once per deposit and
    /// ledger, and remembers it until `expiry` (DEP-08 §Receive Authorization).
    pub nonce: u64,
    /// Absolute block height after which this signature is no longer accepted.
    pub expiry: u32,
    /// `compressed-pubkey-hex → 64-byte ECDSA sig hex`.
    pub signatures: std::collections::BTreeMap<String, String>,
}

impl Dep16Authorizer {
    /// Authorize an inbound receive against a deposit's descriptor. Builds the synthetic
    /// receive op (via [`super::operations::receive_op`]) with the same inputs the wallet
    /// signed against, converts the wire signatures into the dep-16 keyed witness shape, and
    /// evaluates the descriptor under `op_type = receive`.
    ///
    /// Replaces the legacy `verify_witness(descriptor, &DescriptorWitness, &message)` path
    /// for receive-side authorization. Two call sites:
    /// - admission-time receive on a `receive_requires_sig` deposit (invoice / offer creation)
    ///   — pass `transfer_id = None`
    /// - destination-side receive on a transfer release — pass `transfer_id = Some(...)`
    pub fn authorize_receive(
        &self,
        descriptor: &str,
        deposit_id: &deposits_protocol::types::DepositId,
        scope: &super::operations::ReceiveScope,
        receive_witness: &ReceiveWitness,
    ) -> bool {
        self.authorize_receive_reading(
            descriptor,
            deposit_id,
            scope,
            receive_witness,
            &Readings::Unknown,
        )
    }

    /// [`Self::authorize_receive`] with what the descriptor may read of the deposit.
    pub fn authorize_receive_reading(
        &self,
        descriptor: &str,
        deposit_id: &deposits_protocol::types::DepositId,
        scope: &super::operations::ReceiveScope,
        receive_witness: &ReceiveWitness,
        readings: &Readings,
    ) -> bool {
        contained(|| {
            authorize_receive_inner(
                &self.verifier,
                descriptor,
                deposit_id,
                scope,
                receive_witness,
                readings,
            )
        }) == Authority::Granted
    }
}

/// DEP-08: a receive witness needs this many blocks to go before its expiry, and an operator keeps
/// its spent nonce this many blocks past it, so a reorganisation of up to twice this depth (DEP-02's
/// 6) takes no witness twice.
pub const RECEIVE_REORG_MARGIN: u32 = 6;

/// DEP-08 §Receive authorization: why the `receive_witness` a request carries (`None`: it carries none)
/// does not let the deposit of `descriptor` and `deposit_id` receive what `scope` names at `tip`, or
/// `None` when it does. Refused when it is missing, has not the shape of a [`ReceiveWitness`], has
/// expires too soon (`expiry < tip + RECEIVE_REORG_MARGIN`), expires past `tip + window` (the quorum's `max_op_expiry_blocks`: an
/// operator keeps a spent nonce until its expiry, and none for ever), or does not satisfy the
/// descriptor reading `readings`. Whether its nonce was spent already is the operator's to say. The
/// one judgement every request handler makes, pinned by the shared vector `receive_witness.json`
/// (cl-deposits `cf:receive-refusal` passes the same file).
pub fn receive_refusal(
    descriptor: &str,
    deposit_id: &deposits_protocol::types::DepositId,
    scope: &super::operations::ReceiveScope,
    receive_witness: Option<&serde_json::Value>,
    tip: u32,
    window: u32,
    readings: &Readings,
) -> Option<String> {
    let Some(value) = receive_witness else {
        return Some("the deposit requires a receive_witness".to_string());
    };
    let witness: ReceiveWitness = match serde_json::from_value(value.clone()) {
        Ok(w) => w,
        Err(e) => {
            return Some(format!(
                "the receive_witness has not the shape {{nonce, expiry, signatures}}: {e}"
            ))
        }
    };
    if u64::from(witness.expiry) < u64::from(tip) + u64::from(RECEIVE_REORG_MARGIN) {
        return Some(format!(
            "the receive_witness expires too soon (expiry {} < tip {} + {})",
            witness.expiry, tip, RECEIVE_REORG_MARGIN
        ));
    }
    if u64::from(witness.expiry) > u64::from(tip) + u64::from(window) {
        return Some(format!(
            "the receive_witness expiry {} is past tip {} + max_op_expiry_blocks {}",
            witness.expiry, tip, window
        ));
    }
    // Each key 33 bytes of hex that is a point, each signature 64 bytes of hex, either case: else
    // refused in so many words, as cl-deposits `cf:receive-refusal` refuses it.
    let hex_of = |t: &str, n: usize| {
        (t.len() == 2 * n && t.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| hex::decode(t).ok())
            .flatten()
    };
    if witness.signatures.iter().any(|(k, sig)| {
        hex_of(k, 33)
            .and_then(|b| bitcoin::secp256k1::PublicKey::from_slice(&b).ok())
            .is_none()
            || hex_of(sig, 64).is_none()
    }) {
        return Some("the receive_witness names no key, or no signature, it could".to_string());
    }
    if Dep16Authorizer::new().authorize_receive_reading(
        descriptor,
        deposit_id,
        scope,
        &witness,
        readings,
    ) {
        None
    } else {
        Some("the receive_witness does not satisfy the deposit's descriptor".to_string())
    }
}

/// The verdict of an evaluation of strangers' text, which must not take the process down: what it
/// could not evaluate, and a fault of the evaluator itself, is no verdict. (In a build that aborts on
/// a panic, the browser's, only the first half holds.)
fn contained(evaluate: impl FnOnce() -> Option<Authority>) -> Authority {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(evaluate)) {
        Ok(verdict) => verdict.unwrap_or(Authority::Denied),
        Err(_) => Authority::Unjudged("the evaluator failed".into()),
    }
}

/// Evaluate `d`. `None`: an evaluation error, which every implementation meets alike, so a refusal.
fn verdict(
    d: &Descriptor<PublicKey>,
    op: &OperationData<PublicKey>,
    witness: &Dep16Witness<PublicKey>,
    verifier: &EcdsaVerifier,
    readings: &Readings,
) -> Option<Authority> {
    let state = super::ProtocolLedgerState::of(readings);
    let result = super::arity::evaluate(d, op, &state, witness, verifier);
    if state.refused() {
        return Some(Authority::Denied);
    }
    if let Some(what) = state.unread() {
        return Some(Authority::Unjudged(format!(
            "the descriptor reads {what}, which no ledger records"
        )));
    }
    Some(if result.ok()? {
        Authority::Granted
    } else {
        Authority::Denied
    })
}

fn authorize_receive_inner(
    verifier: &EcdsaVerifier,
    descriptor: &str,
    deposit_id: &deposits_protocol::types::DepositId,
    scope: &super::operations::ReceiveScope,
    receive_witness: &ReceiveWitness,
    readings: &Readings,
) -> Option<Authority> {
    let d = miniscript::calculus::parse::<PublicKey>(descriptor).ok()?;
    let op = super::operations::receive_op(
        deposit_id,
        receive_witness.nonce,
        receive_witness.expiry,
        scope,
    );
    let mut witness = Dep16Witness::<PublicKey>::empty();
    for (key_hex, sig_hex) in &receive_witness.signatures {
        let key_bytes = hex::decode(key_hex).ok()?;
        if key_bytes.len() != 33 {
            return None;
        }
        let key = PublicKey::from_slice(&key_bytes).ok()?;
        let sig_bytes = hex::decode(sig_hex).ok()?;
        if sig_bytes.len() != 64 {
            return None;
        }
        witness = witness.with_signature(key, Dep16Signature(sig_bytes));
    }
    verdict(&d, &op, &witness, verifier, readings)
}

/// The actual authorization logic, factored out so the trait method can `unwrap_or(false)`
/// on any error (parse failure, missing witness, ledger-state read on an op that doesn't
/// have one). Phase 4 keeps the "unauthorized on any error" stance from the legacy
/// `verify_witness` path; phase 5 may surface specific errors as conformance violations.
fn authorize_inner(
    verifier: &EcdsaVerifier,
    descriptor: &str,
    operation: &LedgerOperation,
    readings: &Readings,
) -> Option<Authority> {
    // 1. Parse descriptor as dep-16 source.
    let d = miniscript::calculus::parse::<PublicKey>(descriptor).ok()?;

    // 2. Translate the protocol op into the dep-16 Operation form. None for variants
    //    that don't go through descriptor evaluation (fulfill, administrative ops).
    let dep16_op = operations::to_dep16(operation)?;

    // 3. The signing preimage the witness signatures must verify against.
    let preimage = miniscript::calculus::operation_preimage(&dep16_op);

    // 4. Convert the byte-stack witness to the dep-16 keyed shape. Walks the descriptor
    //    for pk(K) leaves; for each (signature, key) pair, tests verification; binds
    //    matches into the dep-16 witness.
    let byte_witness = extract_witness(operation)?;
    let dep16_witness = stack_to_keyed(verifier, &d, &byte_witness.stack, &preimage)?;

    // 5. Evaluate.
    verdict(&d, &dep16_op, &dep16_witness, verifier, readings)
}

/// Pull the `witness` (or `script_witness`) field out of a `LedgerOperation` variant.
/// Returns `None` for variants that don't carry a witness or aren't routed through the
/// dep-16 path.
fn extract_witness(op: &LedgerOperation) -> Option<&DescriptorWitness> {
    match op {
        LedgerOperation::InvoiceLock { witness, .. } => Some(witness),
        LedgerOperation::OnchainLock { witness, .. } => Some(witness),
        LedgerOperation::TransferLock { witness, .. } => Some(witness),
        LedgerOperation::DepositKeyRotate { witness, .. } => Some(witness),
        LedgerOperation::ExitRequest { witness, .. } => Some(witness),
        LedgerOperation::ExitCancel { witness, .. } => Some(witness),
        // TransferComplete's script_witness is the lock's release-descriptor witness;
        // the caller routes this through Authorizer against the lock's completion_script.
        LedgerOperation::TransferComplete { script_witness, .. } => Some(script_witness),
        _ => None,
    }
}

/// How many times an item of a stack may be tried against a target before the witness authorizes
/// nothing: a trial of a signature costs a verification. A consensus rule (DEP-16 §The stack).
pub const MAX_WITNESS_TRIALS: usize = 1000;

/// Bind a ledger witness, a stack of byte strings, to `descriptor`'s obligations (DEP-16 §The stack).
/// Each item, in the stack's order, goes to the first target it fits that has none yet: of 64 bytes, a
/// key whose signature over `preimage` it is; then, of any length, a hash it hashes to; then, of 32
/// bytes, a point whose scalar it is. `None` past [`MAX_WITNESS_TRIALS`].
fn stack_to_keyed(
    verifier: &EcdsaVerifier,
    descriptor: &Descriptor<PublicKey>,
    stack: &[Vec<u8>],
    preimage: &[u8],
) -> Option<Dep16Witness<PublicKey>> {
    let targets = Targets::of(descriptor);
    let mut witness = Dep16Witness::empty();
    let mut trials = 0;
    // The first of `targets` not `bound` that `fits`.
    fn bind<'t, T>(
        trials: &mut usize,
        targets: &'t [T],
        bound: impl Fn(&T) -> bool,
        fits: impl Fn(&T) -> bool,
    ) -> Option<Option<&'t T>> {
        for target in targets.iter().filter(|t| !bound(t)) {
            *trials += 1;
            if *trials > MAX_WITNESS_TRIALS {
                return None;
            }
            if fits(target) {
                return Some(Some(target));
            }
        }
        Some(None)
    }
    for item in stack {
        if item.len() == 64 {
            let sig = Dep16Signature(item.clone());
            let key = bind(
                &mut trials,
                &targets.keys,
                |k| witness.signatures.contains_key(k),
                |k| verifier.verify_signature(k, &sig, preimage),
            )?;
            if let Some(key) = key {
                witness = witness.with_signature(*key, sig);
                continue;
            }
        }
        let hash = bind(
            &mut trials,
            &targets.hashes,
            |h| witness.preimages.contains_key(h),
            |h| hashes_to(h, item),
        )?;
        if let Some(hash) = hash {
            witness = witness.with_preimage(hash.clone(), item.clone());
            continue;
        }
        if let Ok(scalar) = <[u8; 32]>::try_from(item.as_slice()) {
            let point = bind(
                &mut trials,
                &targets.points,
                |p| witness.scalars.contains_key(p),
                |p| verifier.point_is_scalar_image(p, &scalar),
            )?;
            if let Some(point) = point {
                witness = witness.with_scalar(*point, scalar);
            }
        }
    }
    Some(witness)
}

/// Whether `bytes` hashes to `target` with the function it is tagged with.
fn hashes_to(target: &HashValue, bytes: &[u8]) -> bool {
    use bitcoin::hashes::{hash160, ripemd160, sha256, sha256d, Hash};
    match target {
        HashValue::Sha256(h) => sha256::Hash::hash(bytes).to_byte_array() == *h,
        HashValue::Hash256(h) => sha256d::Hash::hash(bytes).to_byte_array() == *h,
        HashValue::Ripemd160(h) => ripemd160::Hash::hash(bytes).to_byte_array() == *h,
        HashValue::Hash160(h) => hash160::Hash::hash(bytes).to_byte_array() == *h,
    }
}

/// What a stack's items can be bound to, each once, in the order they stand in the text: the keys of
/// `pk`, `pk_any` and `multi`, with `tr`'s internal key before them, the hashes of `hashlock` and the
/// points of `pointlock`. A name stands for the constant it is bound to; a computed value is no
/// target. `pk_h` and `attest` have none: a stack has no item for them, and a `pk_h` is satisfied
/// only by a signature that another obligation's key was bound to.
#[derive(Default)]
struct Targets {
    keys: Vec<PublicKey>,
    hashes: Vec<HashValue>,
    points: Vec<PublicKey>,
}

impl Targets {
    fn of(d: &Descriptor<PublicKey>) -> Self {
        let mut t = Targets::default();
        if let Scheme::Tr { internal_key, .. } = &d.scheme {
            t.keys.push(*internal_key);
        }
        if let Some(body) = d.body() {
            walk_obligations(body, &mut |o| t.add(d, o));
        }
        t
    }

    fn add(&mut self, d: &Descriptor<PublicKey>, o: &Obligation<PublicKey>) {
        fn push<T: PartialEq + Clone>(out: &mut Vec<T>, v: &T) {
            if !out.contains(v) {
                out.push(v.clone());
            }
        }
        let value = match o {
            Obligation::Pk(v)
            | Obligation::PkAny(v)
            | Obligation::Multi(_, v)
            | Obligation::Hashlock(v)
            | Obligation::Pointlock(v) => match v {
                VTerm::Lit(v) => Some(v),
                VTerm::Var(name) => d.constants.get(name),
                VTerm::Op(..) => None,
            },
            Obligation::PkH(_) | Obligation::Attest(..) => None,
        };
        match (o, value) {
            (Obligation::Pk(_), Some(Value::Key(k))) => push(&mut self.keys, k),
            (Obligation::PkAny(_) | Obligation::Multi(..), Some(Value::List(items))) => {
                for item in items {
                    if let Value::Key(k) = item {
                        push(&mut self.keys, k);
                    }
                }
            }
            (Obligation::Hashlock(_), Some(Value::Hash(h))) => push(&mut self.hashes, h),
            (Obligation::Pointlock(_), Some(Value::Key(k))) => push(&mut self.points, k),
            _ => {}
        }
    }
}

/// Whether `d` has a `pk_h` no witness can satisfy: its hash, a literal or a name bound to one, is
/// not the hash160 of a key that a `pk`, `pk_any` or `multi` of `d` names, nor of `tr`'s internal
/// key (DEP-16 §The stack: a `pk_h` is satisfied only by the signature of a key another obligation
/// names). One whose hash is computed is not judged here.
pub(crate) fn keyless_pk_h(d: &Descriptor<PublicKey>) -> bool {
    use bitcoin::hashes::Hash;
    let keys = Targets::of(d).keys;
    let mut keyless = false;
    if let Some(body) = d.body() {
        walk_obligations(body, &mut |o| {
            if let Obligation::PkH(v) = o {
                let value = match v {
                    VTerm::Lit(v) => Some(v),
                    VTerm::Var(name) => d.constants.get(name),
                    VTerm::Op(..) => None,
                };
                let named =
                    |h: &[u8; 20]| keys.iter().any(|k| k.pubkey_hash().to_byte_array() == *h);
                match value {
                    None => {}
                    Some(Value::Hash(HashValue::Hash160(h))) if named(h) => {}
                    Some(_) => keyless = true,
                }
            }
        });
    }
    keyless
}

/// Visit every `Prove(obligation)` leaf in a body term.
fn walk_obligations<F: FnMut(&Obligation<PublicKey>)>(t: &BTerm<PublicKey>, f: &mut F) {
    match t {
        BTerm::Prove(ob) => f(ob),
        BTerm::And(bs) | BTerm::Or(bs) | BTerm::Thresh(_, bs) => {
            for b in bs {
                walk_obligations(b, f);
            }
        }
        BTerm::Not(b) => walk_obligations(b, f),
        BTerm::If(c, t2, e) => {
            walk_obligations(c, f);
            walk_obligations(t2, f);
            walk_obligations(e, f);
        }
        BTerm::Match { arms, default, .. } => {
            for (_, body) in arms {
                walk_obligations(body, f);
            }
            walk_obligations(default, f);
        }
        BTerm::Const(_) | BTerm::Cmp(..) | BTerm::State(..) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use deposits_protocol::types::DescriptorWitness;

    fn keypair(seed: u8) -> (SecretKey, PublicKey) {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[seed; 32]).unwrap();
        let pk = PublicKey::new(bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk));
        (sk, pk)
    }

    fn dummy_deposit_id() -> [u8; 16] {
        let mut id = [0u8; 16];
        id[0] = 0xde;
        id[1] = 0xad;
        id
    }

    /// A real keypair signs a DepositKeyRotate against a wsh(pk(K)) deposit; the
    /// Dep16Authorizer accepts. Exercises: descriptor parse, operation translation,
    /// preimage construction, key-collection walk, witness conversion, evaluation.
    #[test]
    fn authorizes_deposit_key_rotate_when_owner_signs() {
        let (sk, pk) = keypair(0x11);
        let descriptor = format!("wsh(prove(pk({})))", pk);
        let auth = Dep16Authorizer::new();

        let op = LedgerOperation::DepositKeyRotate {
            deposit_id: dummy_deposit_id(),
            new_descriptor: format!("wsh(prove(pk({})))", keypair(0x22).1),
            nonce: 1,
            expiry: u32::MAX,
            witness: DescriptorWitness::new(), // filled below
        };

        // Sign the operation preimage with the deposit's owner key.
        let dep16_op = operations::to_dep16(&op).unwrap();
        let preimage = miniscript::calculus::operation_preimage(&dep16_op);
        let verifier = EcdsaVerifier::new();
        let sig = verifier.sign(&sk, &preimage);

        // Re-build the op with the signature in its witness stack.
        let op_signed = LedgerOperation::DepositKeyRotate {
            deposit_id: dummy_deposit_id(),
            new_descriptor: format!("wsh(prove(pk({})))", keypair(0x22).1),
            nonce: 1,
            expiry: u32::MAX,
            witness: DescriptorWitness { stack: vec![sig.0] },
        };

        assert!(
            auth.authorize(&descriptor, &op_signed),
            "owner-signed rotation must be authorized"
        );
    }

    /// A signature by a different key does not authorize. Confirms the Dep16Authorizer
    /// actually verifies signatures rather than accepting blindly.
    #[test]
    fn rejects_deposit_key_rotate_signed_by_wrong_key() {
        let (_, owner_pk) = keypair(0x11);
        let (impostor_sk, _) = keypair(0x99);
        let descriptor = format!("wsh(prove(pk({})))", owner_pk);
        let auth = Dep16Authorizer::new();

        let op = LedgerOperation::DepositKeyRotate {
            deposit_id: dummy_deposit_id(),
            new_descriptor: format!("wsh(prove(pk({})))", keypair(0x22).1),
            nonce: 1,
            expiry: u32::MAX,
            witness: DescriptorWitness::new(),
        };
        let dep16_op = operations::to_dep16(&op).unwrap();
        let preimage = miniscript::calculus::operation_preimage(&dep16_op);
        let verifier = EcdsaVerifier::new();
        let sig = verifier.sign(&impostor_sk, &preimage);

        let op_signed = LedgerOperation::DepositKeyRotate {
            deposit_id: dummy_deposit_id(),
            new_descriptor: format!("wsh(prove(pk({})))", keypair(0x22).1),
            nonce: 1,
            expiry: u32::MAX,
            witness: DescriptorWitness { stack: vec![sig.0] },
        };
        assert!(
            !auth.authorize(&descriptor, &op_signed),
            "impostor-signed rotation must be rejected",
        );
    }

    /// A signature over a *different* operation does not authorize this one. The
    /// dep-17 operation preimage embeds nonce, expiry, deposit_id, op_type and args;
    /// a signature over op_a's preimage cannot replay against op_b. This is the
    /// concrete replay-protection property dep-17 was designed for.
    #[test]
    fn signature_over_different_operation_is_rejected() {
        let (sk, pk) = keypair(0x11);
        let descriptor = format!("wsh(prove(pk({})))", pk);
        let auth = Dep16Authorizer::new();

        // Sign op_a's preimage.
        let op_a = LedgerOperation::DepositKeyRotate {
            deposit_id: dummy_deposit_id(),
            new_descriptor: "wsh(prove(pk(_a)))".to_string(),
            nonce: 1,
            expiry: u32::MAX,
            witness: DescriptorWitness::new(),
        };
        let preimage_a =
            miniscript::calculus::operation_preimage(&operations::to_dep16(&op_a).unwrap());
        let verifier = EcdsaVerifier::new();
        let sig_a = verifier.sign(&sk, &preimage_a);

        // Attach sig_a to op_b (different new_descriptor — different preimage).
        let op_b = LedgerOperation::DepositKeyRotate {
            deposit_id: dummy_deposit_id(),
            new_descriptor: "wsh(prove(pk(_b)))".to_string(),
            nonce: 1,
            expiry: u32::MAX,
            witness: DescriptorWitness {
                stack: vec![sig_a.0],
            },
        };
        assert!(
            !auth.authorize(&descriptor, &op_b),
            "signature over a different op must not authorize this one",
        );
    }

    /// A 2-of-3 multisig descriptor authorizes when any two of three sign. The
    /// stack_to_keyed helper has to bind two distinct signatures to two of the
    /// three keys; the dep-16 evaluator's pk_threshold sees two valid sigs and
    /// the threshold is met.
    #[test]
    fn authorizes_threshold_with_two_of_three() {
        let (sk_a, pk_a) = keypair(0x01);
        let (sk_b, pk_b) = keypair(0x02);
        let (_, pk_c) = keypair(0x03);
        let descriptor = format!(
            "wsh(prove(pk_threshold(2, [{}, {}, {}])))",
            pk_a, pk_b, pk_c
        );
        let auth = Dep16Authorizer::new();

        let op = LedgerOperation::DepositKeyRotate {
            deposit_id: dummy_deposit_id(),
            new_descriptor: format!("wsh(prove(pk({})))", keypair(0xee).1),
            nonce: 1,
            expiry: u32::MAX,
            witness: DescriptorWitness::new(),
        };
        let preimage =
            miniscript::calculus::operation_preimage(&operations::to_dep16(&op).unwrap());
        let verifier = EcdsaVerifier::new();
        let sig_a = verifier.sign(&sk_a, &preimage);
        let sig_b = verifier.sign(&sk_b, &preimage);

        let op_signed = LedgerOperation::DepositKeyRotate {
            deposit_id: dummy_deposit_id(),
            new_descriptor: format!("wsh(prove(pk({})))", keypair(0xee).1),
            nonce: 1,
            expiry: u32::MAX,
            witness: DescriptorWitness {
                stack: vec![sig_a.0, sig_b.0],
            },
        };
        assert!(
            auth.authorize(&descriptor, &op_signed),
            "2-of-3 with two sigs must satisfy the threshold",
        );

        // Same descriptor, only one signature → under-threshold, rejected.
        let only_a = LedgerOperation::DepositKeyRotate {
            deposit_id: dummy_deposit_id(),
            new_descriptor: format!("wsh(prove(pk({})))", keypair(0xee).1),
            nonce: 1,
            expiry: u32::MAX,
            witness: DescriptorWitness {
                stack: vec![verifier.sign(&sk_a, &preimage).0],
            },
        };
        assert!(
            !auth.authorize(&descriptor, &only_a),
            "2-of-3 with one sig must NOT satisfy the threshold",
        );
    }

    /// validate_descriptor rejects unparseable strings, accepts parseable ones.
    #[test]
    fn validate_descriptor_round_trips() {
        let auth = Dep16Authorizer::new();
        let (_, pk) = keypair(0x11);
        let valid = format!("wsh(prove(pk({})))", pk);
        assert!(auth.validate_descriptor(&valid).is_none());
        assert!(auth.validate_descriptor("not a descriptor").is_some());
    }

    /// Operations that don't go through descriptor evaluation (fulfills,
    /// administrative ops) return false — the Authorizer has nothing to evaluate
    /// against. The caller decides what that means (typically: don't run the check
    /// for these variants at all).
    #[test]
    fn unevaluable_operations_return_false() {
        let (_, pk) = keypair(0x11);
        let descriptor = format!("wsh(prove(pk({})))", pk);
        let auth = Dep16Authorizer::new();

        let fulfill = LedgerOperation::InvoiceFulfill {
            deposit_id: dummy_deposit_id(),
            amount: 50,
            payment_id: [0xab; 32],
            sequence_number: 1,
            preimage: [0xee; 32],
            witness: DescriptorWitness::new(),
            commitment: None,
        };
        assert!(!auth.authorize(&descriptor, &fulfill));

        let close = LedgerOperation::DepositClose {
            deposit_id: dummy_deposit_id(),
            commitment: None,
        };
        assert!(!auth.authorize(&descriptor, &close));
    }

    /// HTLC release: a `TransferComplete` whose script_witness reveals the
    /// correct preimage satisfies the lock's `sha256(H)` completion_script.
    /// This is the enforcement the bridge and courier flows rest on — before
    /// the preimage walk in `stack_to_keyed`, this authorize() returned
    /// false for EVERY hashlock witness, correct or not.
    #[test]
    fn authorizes_hashlock_release_with_correct_preimage() {
        use bitcoin::hashes::{sha256, Hash};
        let preimage_bytes = [0xab; 32];
        let hash = sha256::Hash::hash(&preimage_bytes).to_byte_array();
        let completion_script = format!("sha256({})", hex::encode(hash));
        let auth = Dep16Authorizer::new();

        let good = LedgerOperation::TransferComplete {
            fee: None,
            transfer_id: [0x77; 32],
            script_witness: DescriptorWitness {
                stack: vec![preimage_bytes.to_vec()],
            },
            commitment: None,
            dest_commitment: None,
        };
        assert!(
            auth.authorize(&completion_script, &good),
            "correct preimage must satisfy sha256 lock"
        );

        let bad = LedgerOperation::TransferComplete {
            fee: None,
            transfer_id: [0x77; 32],
            script_witness: DescriptorWitness {
                stack: vec![vec![0xcd; 32]],
            },
            commitment: None,
            dest_commitment: None,
        };
        assert!(
            !auth.authorize(&completion_script, &bad),
            "wrong preimage must NOT satisfy sha256 lock"
        );

        let empty = LedgerOperation::TransferComplete {
            fee: None,
            transfer_id: [0x77; 32],
            script_witness: DescriptorWitness::new(),
            commitment: None,
            dest_commitment: None,
        };
        assert!(
            !auth.authorize(&completion_script, &empty),
            "empty witness must NOT satisfy sha256 lock"
        );
    }

    /// PTLC release: a `TransferComplete` revealing the scalar `s` whose
    /// curve image is `P` satisfies `pointlock(P)`; a scalar for a different
    /// point does not. Mirrors the hashlock test for the PTLC path.
    #[test]
    fn authorizes_pointlock_release_with_correct_scalar() {
        let (sk, pk) = keypair(0x42);
        let completion_script = format!("pointlock({})", pk);
        let auth = Dep16Authorizer::new();

        let good = LedgerOperation::TransferComplete {
            fee: None,
            transfer_id: [0x88; 32],
            script_witness: DescriptorWitness {
                stack: vec![sk.secret_bytes().to_vec()],
            },
            commitment: None,
            dest_commitment: None,
        };
        assert!(
            auth.authorize(&completion_script, &good),
            "matching scalar must satisfy pointlock"
        );

        let (other_sk, _) = keypair(0x43);
        let bad = LedgerOperation::TransferComplete {
            fee: None,
            transfer_id: [0x88; 32],
            script_witness: DescriptorWitness {
                stack: vec![other_sk.secret_bytes().to_vec()],
            },
            commitment: None,
            dest_commitment: None,
        };
        assert!(
            !auth.authorize(&completion_script, &bad),
            "scalar for a different point must NOT satisfy pointlock"
        );
    }

    /// Combined lock: `sha256(H) and pk(K)` needs BOTH the preimage and the
    /// signature in one stack — exercises signature + preimage binding from
    /// a single walk, including the 64-byte-entry fall-through (a 64-byte
    /// hashlock preimage must not be swallowed by the signature path).
    #[test]
    fn authorizes_combined_hashlock_and_pk() {
        use bitcoin::hashes::{sha256, Hash};
        let (sk, pk) = keypair(0x55);
        // 64-byte preimage on purpose: lands in the signature-size branch
        // first, fails sig verification, falls through to preimage binding.
        let preimage_bytes = [0x5a; 64];
        let hash = sha256::Hash::hash(&preimage_bytes).to_byte_array();
        let script = format!("and(sha256({}), pk({}))", hex::encode(hash), pk);
        let auth = Dep16Authorizer::new();

        let op_unsigned = LedgerOperation::TransferComplete {
            fee: None,
            transfer_id: [0x99; 32],
            script_witness: DescriptorWitness::new(),
            commitment: None,
            dest_commitment: None,
        };
        let msg =
            miniscript::calculus::operation_preimage(&operations::to_dep16(&op_unsigned).unwrap());
        let verifier = EcdsaVerifier::new();
        let sig = verifier.sign(&sk, &msg);

        let both = LedgerOperation::TransferComplete {
            fee: None,
            transfer_id: [0x99; 32],
            script_witness: DescriptorWitness {
                stack: vec![preimage_bytes.to_vec(), sig.0.clone()],
            },
            commitment: None,
            dest_commitment: None,
        };
        assert!(
            auth.authorize(&script, &both),
            "preimage + signature must satisfy the combined lock"
        );

        let only_preimage = LedgerOperation::TransferComplete {
            fee: None,
            transfer_id: [0x99; 32],
            script_witness: DescriptorWitness {
                stack: vec![preimage_bytes.to_vec()],
            },
            commitment: None,
            dest_commitment: None,
        };
        assert!(
            !auth.authorize(&script, &only_preimage),
            "preimage alone must NOT satisfy and(hashlock, pk)"
        );
    }
}

#[cfg(test)]
mod unjudged_tests {
    use super::*;
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};

    /// No text a stranger can put in a descriptor panics the evaluator, whatever it is given.
    #[test]
    fn what_cannot_be_evaluated_is_no_verdict() {
        let k =
            Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[9; 32]).unwrap())
                .public_key();
        let op = LedgerOperation::ExitCancel {
            deposit_id: [1; 16],
            exit_request_id: [2; 32],
            nonce: 1,
            expiry: 9,
            witness: DescriptorWitness { stack: vec![] },
        };
        let names = [
            "older",
            "after",
            "amount_at_most",
            "amount_in_range",
            "amount_at_most_pct",
            "destination_is",
            "destination_in",
            "balance_at_least",
            "balance_at_most",
            "blocks_since_activity_at_least",
            "blocks_since_open_below",
            "blocks_since_open_at_least",
            "blocks_since_received_at_least",
            "rolling_amount_below",
            "rolling_amount_below_pct",
            "subtree_at",
        ];
        let values = [
            "add",
            "sub",
            "mul",
            "div",
            "min",
            "max",
            "pct",
            "bps",
            "operation_type",
            "operation_arg",
            "operation_path",
            "operation_subtree",
            "blocks_since_activity",
            "blocks_since_open",
            "deposit_balance",
            "rolling_window",
            "cumulative_spent_via",
            "ast_ref",
            "ast_shape_at",
            "path",
            "blocks_since_received",
        ];
        let lists = [
            "",
            "1",
            "1,2",
            "1,2,3",
            "path(),1",
            "path(-1)",
            "amount_out,1",
        ];
        let mut terms: Vec<String> = Vec::new();
        for a in lists {
            terms.extend(names.iter().map(|n| format!("{n}({a})")));
            terms.extend(values.iter().map(|n| format!("cmp(=,{n}({a}),{n}({a}))")));
        }
        let auth = Dep16Authorizer::new();
        let (mut parsed, mut unjudged) = (0, 0);
        for t in &terms {
            for d in [t.clone(), format!("not({t})"), format!("and({t},pk({k}))")] {
                parsed += usize::from(super::super::parse::<PublicKey>(&d).is_ok());
                match auth.judge(&d, &op) {
                    Authority::Unjudged(why) => {
                        assert!(why.contains("no ledger records"), "{d}: {why}");
                        unjudged += 1;
                    }
                    Authority::Granted => assert!(!d.contains("pk("), "{d}"),
                    Authority::Denied => {}
                }
            }
        }
        assert!(parsed > 300 && unjudged > 50, "{parsed} {unjudged}");
        let reads = |d: &str| matches!(auth.judge(d, &op), Authority::Unjudged(_));
        assert!(reads("older(1)") && reads("after(1)") && reads("balance_at_least(1)"));
        assert_eq!(auth.judge("older()", &op), Authority::Denied);
        assert_eq!(auth.judge("not(older())", &op), Authority::Denied);
    }
}
