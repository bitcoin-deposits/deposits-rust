//! Fraud proof construction and verification.
//!
//! A fraud proof has two parts:
//!
//! 1. **The proof** (`FraudProof`): evidence of dishonesty. This is hashed
//!    and the hash embedded into a ledger chain as wallet-controlled data
//!    (e.g., a transfer nonce). The proof is constructed before embedding.
//!
//! 2. **The broadcast** (`FraudBroadcast`): the proof plus a causal chain
//!    showing how the hash got entangled into the accused operator's ledger.
//!    Constructed after embedding, once the causal chain has formed.
//!
//! Embedding targets (in order of preference):
//! - Direct: transfer nonce on the operator's own ledger
//! - One hop: on a quorum member's ledger, entangled at next co-signature
//! - Further: any ledger in the web, wait for causal propagation
//!
//! Verification: hash the proof, walk the causal chain from the embedding
//! to the operator's ledger, confirm each link is a signed update.
//!
//! Embedding and causal chain apply only to off-ledger / timing-dependent
//! proof types. A proof that is itself cryptographic evidence of
//! non-conformity is self-evident and verifies on its evidence alone; see
//! [`FraudProofType::requires_embedding`].

use bitcoin::hashes::{sha256, Hash};
use serde::{Deserialize, Serialize};

// ============================================================================
// The Proof (hashable, constructed before embedding)
// ============================================================================

/// Evidence of operator or quorum member dishonesty.
///
/// This is the hashable part — `proof_hash()` produces the 32-byte value
/// that gets embedded into a ledger chain.
#[derive(Clone, Debug, Serialize)]
pub struct FraudProof {
    /// Type of fraud being proven.
    pub proof_type: FraudProofType,
    /// The operator or member being accused (66-char hex pubkey).
    pub accused: String,
    /// The ledger where the fraud occurred (64-char hex).
    pub ledger_id: String,
    /// Evidence specific to the proof type.
    pub evidence: FraudEvidence,
}

/// Why a proof's JSON is no proof by DEP-06 "Hex in a proof is lower-case".
pub const UPPER_CASE_HEX: &str = "hex in a proof is lower-case";

/// Whether a string of `v`, at any depth, is hex digits and nothing else, not empty, and has a
/// digit in upper case. By what the string holds, not by the field it is in: both programs refuse
/// the same set.
pub(crate) fn has_upper_case_hex(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::String(s) => {
            !s.is_empty()
                && s.bytes().all(|b| b.is_ascii_hexdigit())
                && s.bytes().any(|b| b.is_ascii_uppercase())
        }
        serde_json::Value::Array(a) => a.iter().any(has_upper_case_hex),
        serde_json::Value::Object(o) => o.values().any(has_upper_case_hex),
        _ => false,
    }
}

/// The one place a proof is read from JSON (a broadcast's, a `DisputeEnter`'s carried proof, an
/// `ObligationRecord`'s, a proof another carries): the rule is on the JSON, before anything is read
/// from it, and nothing lower-cases and goes on. Two texts that differ in the case of a hex digit
/// were one fault with two proof hashes, and for a field `same_fault` does not write one way, two
/// faults.
impl<'de> Deserialize<'de> for FraudProof {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        #[derive(Deserialize)]
        struct Read {
            proof_type: FraudProofType,
            accused: String,
            ledger_id: String,
            evidence: FraudEvidence,
        }
        let v = serde_json::Value::deserialize(d)?;
        if has_upper_case_hex(&v) {
            return Err(D::Error::custom(UPPER_CASE_HEX));
        }
        let Read { proof_type, accused, ledger_id, evidence } =
            serde_json::from_value(v).map_err(D::Error::custom)?;
        Ok(FraudProof { proof_type, accused, ledger_id, evidence })
    }
}

/// The five types of fraud from the protocol specification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FraudProofType {
    /// Operator offered to credit a deposit for on-chain funds but didn't,
    /// despite signing updates proving they saw sufficient confirmations.
    UncreditedOnchainPayment,
    /// Operator created a cosigned invoice but didn't credit the deposit
    /// despite the preimage being revealed (provable via causal ordering).
    UncreditedLightningPayment,
    /// A co-signature declares a member_ledger_hash that precedes the
    /// member's own later hash — proving the co-signer backdated.
    StaleCosignature,
    /// A quorum member was active (their ledger has updates) but didn't
    /// initiate a dispute within the required block window.
    DisputeDereliction,
    /// The operator signed a ledger update that violates protocol rules.
    NonConformingUpdate,
    /// The operator failed to rotate the quorum before `quorum_expiry`.
    /// The only respectful fraud-proof type — confiscation tx is
    /// bifurcated (obligations to lottery, change to operator), and
    /// the proof does NOT propagate cross-ledger. Evidence is just an
    /// anchor block hash whose height in the verifier's chain exceeds
    /// the ledger's recorded `quorum_expiry`.
    QuorumExpired,
    /// The lottery winner broadcast a claim TX whose shape deviates
    /// from the `replacement_collateral` they declared in their
    /// `DisputeArmed`. Punitive: attributed to the winner's new
    /// operator pubkey on whatever ledger they're operating after
    /// takeover. Cross-ledger contagion applies as for any other
    /// punitive proof. See DEP-03 §"Claim transaction (multi-input)"
    /// for the canonical claim shape.
    WinnerCollateralDeviation,
    /// Operator double-signed: two distinct `SignedLedgerUpdate`s
    /// at the same `(ledger_id, sequence_number)`, both bearing the
    /// operator's BIP-340 signature, with differing `content_hash`.
    /// Self-contained — verification needs nothing beyond the two
    /// updates themselves; no relay fetch, no block oracle, no
    /// cosigner ledger lookup. Punitive: a chain can have exactly
    /// one canonical update per sequence, so the operator's signature
    /// on two of them at the same seq is proof of misbehavior.
    /// `last_valid_sequence` is the equivocation point minus one —
    /// everything strictly before the double-signed seq is intact
    /// and inherits to the fork branch.
    Equivocation,
    /// Accused operator was party to a non-conforming update on
    /// another (or their own) ledger: their key appears either as
    /// the update's `operator_id` (they issued it) OR in
    /// `cosignatures` (they cosigned it). Either way they're on the
    /// hook.
    ///
    /// Why the framing differs from a naive "operator signed bad
    /// update": with majority-cosign enforced, an operator can't
    /// unilaterally land a non-conforming update — cosigners are
    /// expected to refuse. So the only way a non-conforming update
    /// lives is collusion (or buggy cosigner that ignored its own
    /// conformance check). The fraud is *putting your key on it*,
    /// not *being the operator of the ledger it sits on*.
    ///
    /// The disputed ledger (`FraudProof::ledger_id`) is one of the
    /// accused's *own* ledgers — cross-ledger punitive contagion.
    /// The fault ledger (`fault_ledger_id` inside the evidence) is
    /// where the bad update sits; usually a different ledger from
    /// the disputed one.
    NonConformingCosignature,
    /// A quorum member signed (to threshold) an on-chain spend of the
    /// vault outpoint its ledger's `QuorumBegin` names, and the spend is
    /// neither a recorded rotation nor a confiscation (DEP-06
    /// "unauthorised vault spend"). Self-evident: the signatures on the
    /// transaction are the evidence. Discriminant 10 (the spec's own
    /// numbering collides with the implementations' 1–9).
    UnauthorizedVaultSpend,
    /// DEP-23 §10: a key of a vault saw a final record that moves it, signed none of the
    /// record's rungs and went on signing past its own window. Every element is signed: no
    /// embedding. Judged by [`crate::fraud_one_vault::verify_vault_signature_refusal`].
    VaultSignatureRefusal,
    /// DEP-06 §Confiscation obligations: after a custody change the new operator left the residue
    /// of a dangling migration uncredited past the ledger's service_response_blocks.
    UnhonouredObligation,
}

impl FraudProofType {
    /// Whether this fraud proof is *respectful* (operator wasn't
    /// provably dishonest, just failed to maintain the schedule) or
    /// *punitive* (provably misbehaved).
    ///
    /// Drives:
    /// - the confiscation tx shape (respectful = bifurcated, change to
    ///   operator's pubkey; punitive = full UTXO confiscated and split
    ///   among the Q cosigners).
    /// - cross-ledger propagation (punitive proofs cascade to the
    ///   operator's *other* quorums; respectful do not).
    pub fn is_respectful(&self) -> bool {
        matches!(self, Self::QuorumExpired)
    }

    /// The `DisputeEnter.reason` a dispute on this ground carries (DEP-05 §Deposed operator):
    /// the variant in snake_case, so a peer can tell a `quorum_expired` dispute from a freezing
    /// one by its label alone.
    pub fn dispute_reason(&self) -> &'static str {
        match self {
            Self::UncreditedOnchainPayment => "uncredited_onchain_payment",
            Self::UncreditedLightningPayment => "uncredited_lightning_payment",
            Self::StaleCosignature => "stale_cosignature",
            Self::DisputeDereliction => "dispute_dereliction",
            Self::NonConformingUpdate => "non_conforming_update",
            Self::QuorumExpired => "quorum_expired",
            Self::WinnerCollateralDeviation => "winner_collateral_deviation",
            Self::Equivocation => "equivocation",
            Self::NonConformingCosignature => "non_conforming_cosignature",
            Self::UnauthorizedVaultSpend => "unauthorized_vault_spend",
            Self::VaultSignatureRefusal => "vault_signature_refusal",
            Self::UnhonouredObligation => "unhonoured_obligation",
        }
    }

    /// Whether a broadcast of this proof type must carry an embedding and
    /// causal chain (DEP-06), or is *self-evident*.
    ///
    /// The rule: embedding exists for censorship and off-ledger fraud, where
    /// there is no signed, on-ledger evidence of non-conformity and the
    /// causal ordering of the evidence is what proves the fault. **A fraud
    /// proof that is itself cryptographic evidence of non-conformity needs
    /// no embedding and no causal chain**: its verdict does not depend on
    /// when the proof became known, so ordering adds nothing. It is also
    /// often unsatisfiable: a quorum member reporting its own operator after
    /// the fraud cannot get a causal link (the accused chain now holds the
    /// invalid update, and honest members never cosign past it), and a
    /// direct embedding needs the fraudster to sign the reporter's hash.
    ///
    /// Self-evident (embedding optional, ignored when present):
    /// - `NonConformingUpdate`: the operator's own signed update.
    /// - `Equivocation`: two operator-signed updates at one sequence.
    /// - `NonConformingCosignature`: the accused's cosignature on a
    ///   non-conforming update.
    /// - `StaleCosignature`: two signed hashes from the member's own chain.
    /// - `QuorumExpired`: a block anchor past the ledger's signed expiry.
    /// - `WinnerCollateralDeviation`: the claim TX against the winner's
    ///   signed `DisputeArmed`.
    /// - `DisputeDereliction` (inactive quorum member): the proof is its own
    ///   evidence — the response window is anchored by
    ///   `original_fraud_block_hash`, a block the verifier confirms in its
    ///   own chain, and the member's own signed, confirmed update proves it
    ///   stayed active past the deadline. Nothing off-ledger, and the
    ///   verdict does not depend on a separate embedding of *this* proof's
    ///   hash (cl-deposits' `verify-dispute-dereliction` classifies it the
    ///   same way; see `make_dispute_dereliction_proof`).
    ///
    /// Embedding required (off-ledger and timing-dependent):
    /// - `UncreditedLightningPayment`: the preimage says nothing about when
    ///   the payment settled, so the proof must be shown to precede the
    ///   operator's (non-)response.
    ///
    /// `UncreditedOnchainPayment` dates itself (DEP-06 §Embedding,
    /// 2026-11-04): the payment's confirming block is on the chain, and the
    /// proof update is signed by the accused and dated by its own
    /// `block_height` at least `service_response_blocks` later, with no
    /// credit at or before it. Requiring an embedding for it made us refuse
    /// disputes cl-deposits entered on offer proofs.
    ///
    /// The match is exhaustive on purpose: a new proof type must be
    /// classified here.
    pub fn requires_embedding(&self) -> bool {
        match self {
            Self::UncreditedLightningPayment => true,
            Self::UncreditedOnchainPayment
            | Self::DisputeDereliction
            | Self::NonConformingUpdate
            | Self::Equivocation
            | Self::NonConformingCosignature
            | Self::UnauthorizedVaultSpend
            | Self::VaultSignatureRefusal
            | Self::UnhonouredObligation
            | Self::StaleCosignature
            | Self::QuorumExpired
            | Self::WinnerCollateralDeviation => false,
        }
    }

    /// DEP-06 §Entering a dispute: whether the rule lets a member enter a
    /// dispute on a proof of this type whose own evidence verified, given
    /// whether its broadcast's embedding verified in the accused's history.
    /// It holds under every ruleset. Vector: `dispute_entry.txt`.
    pub fn entry_permitted(&self, embedding_verified: bool) -> bool {
        !self.requires_embedding() || embedding_verified
    }

    /// The complement of [`Self::requires_embedding`]: the proof is its own
    /// evidence and verifies without an embedding or causal chain.
    pub fn is_self_evident(&self) -> bool {
        !self.requires_embedding()
    }
}

/// Evidence specific to each proof type.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum FraudEvidence {
    /// Operator didn't credit an on-chain payment.
    UncreditedOnchain {
        /// The cosigned offer (hex offer_id, funding_address, cosignature).
        offer_id: String,
        /// DEP-10: the deposit the cosigned offer names (hex), and its descriptor (which must
        /// hash to it): the payment's owner and address.
        #[serde(default)]
        deposit_id: String,
        #[serde(default)]
        descriptor: String,
        funding_address: String,
        /// Operator pubkey that issued the offer (binds the cosigner's
        /// signature to a specific operator).
        accused_operator_pubkey: String,
        /// Block height the offer commits to as its expiration.
        deadline_block: u32,
        cosigner_pubkey: String,
        /// Cosigner's own ledger hash at cosign time. Required to
        /// reconstruct the offer signing message.
        cosigner_ledger_hash: String,
        cosign_signature: String,
        /// On-chain payment.
        txid: String,
        vout: u32,
        amount_sats: u64,
        /// Block hash anchoring when the payment confirmed. Verifier
        /// independently confirms this hash is in its chain — the
        /// height is read out of the verifier's chain, not trusted from
        /// the proof.
        #[serde(with = "crate::types::serde_32_hex")]
        confirmed_at_block_hash: [u8; 32],
        required_confirmations: u32,
        /// Operator signed an update at this sequence — its `block_hash`
        /// (read from the SignedLedgerUpdate, also confirmed via the
        /// oracle) proves the operator saw enough confirmations but
        /// still didn't credit by then.
        proof_sequence: u64,
        /// DEP-10: the least and the most the operator signed to credit, and its signature on the
        /// offer (hex). Absent in evidence recorded before operators signed their offers.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_sats: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_sats: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operator_signature: Option<String>,
    },

    /// DEP-20 §8.3: a receiver didn't credit a dormancy migration it accepted (proof type
    /// `UncreditedOnchainPayment`). The source's signed `DormancyNotice` carries the receiver's
    /// signed accept and the offered manifest; the source's signed `QuorumBegin` records the
    /// migrated entries and the output.
    UncreditedMigration {
        /// The source's DormancyNotice update (TLV hex).
        source_notice_update: String,
        /// The source's QuorumBegin update that paid the migration (TLV hex).
        source_qb_update: String,
        /// Block in which the migration output (the rotation) confirmed.
        #[serde(with = "crate::types::serde_32_hex")]
        confirmed_at_block_hash: [u8; 32],
        /// The receiver's signed update (TLV hex) its own `service_response_blocks` or more
        /// after that block; the deadline is never carried (the verifier reads the receiver's terms).
        proof_update: String,
        /// The source ledger's updates (TLV hex), or none: for a verifier whose relays withhold
        /// them. No part of the proof's hash; what they prove is judged, not believed.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        source_chain: Vec<String>,
    },

    /// DEP-06 §Confiscation obligations (proof 11).
    UnhonouredObligation {
        /// Migration form: the source's notice and consuming QuorumBegin (TLV hex); empty for a
        /// payment.
        #[serde(default)]
        source_notice_update: String,
        #[serde(default)]
        source_qb_update: String,
        /// Payment form: the UncreditedOnchainPayment proof (JSON text); empty for a migration.
        #[serde(default)]
        uncredited_proof: String,
        /// The accused's DisputeAcquire update (TLV hex), naming the confiscation.
        acquire_update: String,
        /// The confiscation transaction (hex, unsigned form).
        confiscation_tx: String,
        /// The accused's update past the deadline (TLV hex).
        proof_update: String,
    },

    /// Operator didn't credit a lightning payment.
    UncreditedLightning {
        /// The cosigned invoice (BOLT11).
        invoice: String,
        payment_hash: String,
        /// Deposit the invoice was minted against.
        #[serde(with = "crate::types::serde_deposit_id")]
        deposit_id: crate::types::DepositId,
        /// Invoice amount in millisatoshis (signed over by the cosigner).
        amount_msat: u64,
        cosigner_pubkey: String,
        /// The cosigner's own ledger hash at cosign time. Required to
        /// reconstruct the BIP-340 signing message; without it the
        /// cosig signature can't be verified.
        cosigner_ledger_hash: String,
        cosign_signature: String,
        /// The preimage proving payment.
        preimage: String,
        /// Operator signed an update after the preimage was known.
        proof_sequence: u64,
    },

    /// Co-signer backdated their ledger hash.
    StaleCosign {
        /// The update with the stale co-signature.
        stale_update_sequence: u64,
        stale_update_hash: String,
        /// The member_ledger_hash declared in the co-signature.
        declared_member_hash: String,
        /// A later update on the member's ledger proving the hash is stale.
        member_later_sequence: u64,
        member_later_hash: String,
        member_ledger_id: String,
    },

    /// Quorum member saw a disclosed fraud and stayed active without acting
    /// (DEP-19 §6). Every element is signed or on chain: no embedding.
    DisputeDereliction {
        /// The fraud proof the member ignored, carried whole and verified
        /// against the defrauded ledger (`original_proof.ledger_id`).
        original_proof: Box<FraudProof>,
        /// Its proof hash (hex); must equal `original_proof.proof_hash()`.
        original_fraud_hash: String,
        /// A seated co-member's signed `DisputeEnter` on the defrauded ledger
        /// whose `fraud_proof_hash` is the proof's: its block is the anchor.
        disclosure_update: String,
        /// The defrauded ledger's `QuorumBegin` governing at the disclosure's
        /// `last_valid_sequence`, seating both the discloser and the member.
        quorum_begin_update: String,
        /// An update of the defrauded ledger, at or after the anchor, carrying
        /// the member's cosignature: it had seen the ledger since.
        visibility_update: String,
        /// The member's ledger the proof is presented on (slashed).
        member_ledger_id: String,
        /// An update the member signed there, at least its own
        /// `dispute_response_blocks` after the visibility update.
        member_active_sequence: u64,
        member_pubkey: String,
        /// The update of `member_ledger_id` the accused signed over a cosignature citing the
        /// record path's last update (the link). Absent: not the linked form, and no proof.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        link_sequence: Option<u64>,
        /// The updates after the disclosure on the discloser's ledger, up to the one the
        /// link's cosignature cites (DEP-02 encoding, hex), oldest first.
        #[serde(default)]
        record_path: Vec<String>,
    },

    /// Operator signed a non-conforming update.
    NonConforming {
        /// The non-conforming update (base64 TLV).
        sequence: u64,
        update_b64: String,
        /// What rule was violated.
        violation: String,
    },

    /// Operator failed to rotate before `quorum_expiry`. The verifier
    /// confirms `anchor_block_hash` is in its own chain, looks up its
    /// height, and checks the height exceeds the ledger's recorded
    /// `quorum_expiry` (also carried here for binding + redundancy).
    /// Block heights are never trusted from the proof — only the hash's
    /// presence in the verifier's chain.
    /// Lottery winner's broadcast claim TX deviates from their declared
    /// replacement collateral. Verifier confirms `claim_block_hash` is
    /// in its chain, fetches/inspects the named claim TX, and compares
    /// against the winner's signed `DisputeArmed` declaration.
    WinnerCollateralDeviation {
        /// The winner's `DisputeArmed` SignedLedgerUpdate (TLV bytes,
        /// lowercase hex). Carries the declared `replacement_collateral`
        /// and the winner's signature, binding the declaration to them.
        winner_armed_update_hex: String,
        /// Hex txid of the claim TX the winner broadcast on-chain.
        claim_txid: String,
        /// Block hash anchoring the claim TX's confirmation. Verifier
        /// confirms this hash is in its chain via `BlockOracle`.
        #[serde(with = "crate::types::serde_32_hex")]
        claim_block_hash: [u8; 32],
    },

    QuorumExpired {
        /// Anchor block whose chain-height proves the deadline has
        /// passed. Verifier looks this up via the BlockOracle.
        #[serde(with = "crate::types::serde_32_hex")]
        anchor_block_hash: [u8; 32],
        /// The expired quorum's `quorum_expiry`, as recorded on the
        /// ledger's most recent `QuorumBegin`. Carried in the evidence
        /// for explicit binding — verifier reads it from ledger state
        /// and checks it matches before consulting the chain.
        quorum_expiry: u32,
    },

    /// Two distinct cosigned updates at the same `(ledger_id, seq)`,
    /// both signed by the operator. Carries both updates inline so
    /// the verifier doesn't need to fetch anything — equivocation is
    /// the only fraud type whose proof is fully self-contained.
    ///
    /// `sequence` is the shared `sequence_number` of both updates;
    /// the daemon uses `sequence - 1` as `last_valid_sequence` when
    /// driving the dispute (every update strictly before the
    /// equivocation point remains canonical and propagates onto the
    /// fork branch).
    Equivocation {
        /// Shared `sequence_number` of both updates. Carried
        /// redundantly with the embedded updates so the daemon can
        /// compute `last_valid_sequence` without decoding the TLV
        /// payloads up front — encoding is bound (verifier still
        /// checks both updates carry the same sequence).
        sequence: u64,
        /// First `SignedLedgerUpdate` (TLV bytes, lowercase hex).
        /// Hex (vs base64) keeps the encoding alphabet identical to
        /// every other on-the-wire blob in this enum and avoids
        /// pulling base64 into deposits-protocol.
        update_a_hex: String,
        /// Second `SignedLedgerUpdate` (TLV bytes, lowercase hex).
        /// Must have the same `operator_id`, `ledger_id`, and
        /// `sequence_number` as `update_a_hex`, with a different
        /// `content_hash` — and both signatures must verify.
        update_b_hex: String,
    },

    /// Accused was party to a non-conforming update on `fault_ledger_id`.
    /// Verifier fetches that ledger's *prior* history (via the
    /// `LedgerProvider`), replays seq 0 → `fault_sequence - 1` to
    /// reconstruct state, then applies the inline `fault_update_hex`
    /// and checks for `ConformanceViolation` or apply failure.
    ///
    /// The fault update is carried inline (not fetched) because
    /// cosigners reject non-conforming updates at the ledger_actor
    /// edge — they never make it to disk, so a from-disk fetch
    /// would always come up empty. The relay carries the broadcast,
    /// but verifier-side gap-fill from the relay is currently
    /// limited to ledger updates that pass apply.
    ///
    /// Conformance is ruleset-dependent; the proof binds explicitly
    /// to the `QuorumBegin` at `governing_quorumbegin_seq` so the
    /// verifier can't be tricked into checking under a later
    /// rotation's rules.
    NonConformingCosignature {
        /// Ledger that holds the bad update. Distinct from the
        /// outer `FraudProof::ledger_id` (which is the accused's
        /// own ledger being slashed).
        fault_ledger_id: String,
        /// Sequence number of the bad update on `fault_ledger_id`.
        /// Used to assert the inline update's sequence_number matches
        /// (redundancy check). The daemon does NOT derive
        /// `last_valid_sequence` from this — the disputed ledger is
        /// the *accused's own* and is slashed at its current tip.
        fault_sequence: u64,
        /// Sequence on `fault_ledger_id` whose `QuorumBegin`
        /// declared the active ruleset under which `fault_sequence`
        /// is non-conforming. Must satisfy
        /// `governing_quorumbegin_seq <= fault_sequence`. Pinning the
        /// QB prevents replaying the conformance check under a
        /// later (more permissive or more restrictive) ruleset and
        /// fishing for an alternate verdict.
        governing_quorumbegin_seq: u64,
        /// The non-conforming `SignedLedgerUpdate` (TLV bytes,
        /// lowercase hex). Verifier checks both signature paths
        /// (operator's BIP-340 and majority-cosig) before treating
        /// the inline update as authentic, then applies it to
        /// replayed state to confirm non-conformance.
        fault_update_hex: String,
    },

    /// An on-chain spend of a ledger's vault outpoint signed by quorum
    /// members, which no recorded rotation or confiscation accounts for.
    ///
    /// The proof's `ledger_id` is a ledger the accused operates (cross-ledger
    /// contagion); `spent_ledger_id` is the ledger whose vault was spent.
    UnauthorizedVaultSpend {
        /// Ledger whose vault was spent (64-char hex).
        spent_ledger_id: String,
        /// Sequence of the `QuorumBegin` on `spent_ledger_id` that names the
        /// vault outpoint and so fixes the reserves' tapscript tree.
        governing_quorumbegin_seq: u64,
        /// The spending transaction (consensus bytes, lowercase hex).
        spend_tx_hex: String,
        /// Block the spend confirmed in; the verifier must know it.
        #[serde(with = "crate::types::serde_32_hex")]
        spend_block_hash: [u8; 32],
        /// One `"sats:scriptpubkeyhex"` per input of the spend, in order:
        /// the amounts and scripts the taproot sighash commits to.
        prevouts: Vec<String>,
        /// DEP-06 lapsed form: the challenger's signed update carrying a `QuorumChallenge` of
        /// the spend's anchor (DEP-02 encoding, hex). Absent in the unanchored form.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        challenge_update: Option<String>,
        /// DEP-06 lapsed form: a block at least the spent ledger's service window past the
        /// later of the challenge and the spend.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "crate::types::serde_opt_32_hex"
        )]
        lapse_block_hash: Option<[u8; 32]>,
    },

    /// DEP-23 §10, against a key of the vault a record's move spends.
    VaultSignatureRefusal {
        /// R: a final `QuorumBegin` or `QuorumRemoval` of the ledger named (DEP-02 encoding, hex).
        record_update: String,
        /// An update the accused signed whose causal chain reaches R (R itself when it signed R).
        visibility_update: String,
        /// An update the accused signed at least its own window after `visibility_update`.
        active_update: String,
        /// The updates between R and `visibility_update`, oldest first.
        #[serde(default)]
        causal_path: Vec<String>,
    },

    /// The operator BIP-340-signed a ledger update that is structurally
    /// non-conforming on their OWN ledger — it does not chain onto the
    /// canonical tip (wrong `previous_hash`) or its `content_hash` is not
    /// the correct `compute_hash()`. Unlike `NonConformingCosignature`,
    /// no cosignatures are required: an operator-signed update that breaks
    /// the hash chain is unilateral operator fraud (only the operator's key
    /// can produce the signature, and an honest operator never signs an
    /// update that doesn't extend its canonical chain). This is the fault
    /// that `recovery start`'s hash-chain scan detects; the durable bad
    /// update on the relay is self-verifying evidence.
    NonConformingUpdate {
        /// Sequence number of the bad update on the accused's ledger.
        /// Redundancy check against the inline update's `sequence_number`.
        fault_sequence: u64,
        /// The non-conforming `SignedLedgerUpdate` (TLV bytes, lowercase
        /// hex). Verifier checks the operator's BIP-340 signature, then
        /// reconstructs the accused operator's canonical chain from the
        /// supplied history to confirm the update neither chains onto its
        /// predecessor nor carries a valid `content_hash`.
        fault_update_hex: String,
    },
}

impl FraudProof {
    /// The ledger sequences this proof's evidence rests on: for each, a ledger
    /// and the sequence a verifier's replica of it must have reached before a
    /// failed verdict means "invalid" rather than "cannot judge yet, history
    /// missing". A NonConformingUpdate whose fault is at seq N follows an
    /// update at N-1 at the latest, so a replica that stops short of N-1 cannot
    /// bind the fault to the ledger ("follows an update that is not in this
    /// ledger's history") however honest the proof is. Empty for evidence
    /// resting on no ledger sequence (QuorumExpired, WinnerCollateralDeviation).
    ///
    /// Regtest 1120-075609: ref7, 3 s behind ledger 7341c3d1 at seq 4, refused
    /// four seq-9 proofs for good and never re-judged them once it caught up.
    pub fn history_needs(&self) -> Vec<(String, u64)> {
        use crate::TlvDecode;
        let accused = self.ledger_id.clone();
        let seq_of = |hex_update: &str| -> Option<u64> {
            let bytes = hex::decode(hex_update).ok()?;
            crate::types::SignedLedgerUpdate::tlv_decode(&bytes)
                .ok()
                .map(|u| u.sequence_number)
        };
        match &self.evidence {
            FraudEvidence::NonConformingUpdate { fault_sequence, .. } => {
                vec![(accused, fault_sequence.saturating_sub(1))]
            }
            FraudEvidence::NonConforming { sequence, .. }
            | FraudEvidence::Equivocation { sequence, .. } => {
                vec![(accused, sequence.saturating_sub(1))]
            }
            FraudEvidence::UncreditedOnchain { proof_sequence, .. }
            | FraudEvidence::UncreditedLightning { proof_sequence, .. } => {
                vec![(accused, *proof_sequence)]
            }
            FraudEvidence::UncreditedMigration { proof_update, .. }
            | FraudEvidence::UnhonouredObligation { proof_update, .. } => seq_of(proof_update)
                .map(|s| vec![(accused, s)])
                .unwrap_or_default(),
            FraudEvidence::StaleCosign {
                stale_update_sequence,
                member_later_sequence,
                member_ledger_id,
                ..
            } => vec![
                (accused, *stale_update_sequence),
                (member_ledger_id.clone(), *member_later_sequence),
            ],
            FraudEvidence::DisputeDereliction {
                member_ledger_id,
                member_active_sequence,
                ..
            } => vec![(member_ledger_id.clone(), *member_active_sequence)],
            FraudEvidence::NonConformingCosignature {
                fault_ledger_id,
                fault_sequence,
                ..
            } => vec![(fault_ledger_id.clone(), fault_sequence.saturating_sub(1))],
            FraudEvidence::UnauthorizedVaultSpend {
                spent_ledger_id,
                governing_quorumbegin_seq,
                ..
            } => vec![(spent_ledger_id.clone(), *governing_quorumbegin_seq)],
            FraudEvidence::VaultSignatureRefusal { record_update, .. } => seq_of(record_update)
                .map(|seq| vec![(accused, seq.saturating_sub(1))])
                .unwrap_or_default(),
            FraudEvidence::QuorumExpired { .. }
            | FraudEvidence::WinnerCollateralDeviation { .. } => Vec::new(),
        }
    }

    /// DEP-03 §Lottery: the x-only keys this proof convicts, from its own evidence: its accused,
    /// plus the signers of the faulty update (non-conforming update or cosignature), the keys that
    /// signed both updates where the two extend different updates (equivocation), or the spend's
    /// witness signers (unauthorised vault spend). A cosigner signed an update only if its
    /// cosignature verifies: the operator's signature does not cover the pubkey beside it, so a
    /// copy of the proof could name an honest armer there. An omission or an expiry convicts only
    /// its accused. Such keys never win the dispute's lottery. Mirrors cl-deposits'
    /// `proof-accused-keys`.
    ///
    /// DEP-06 §What a signature covers, "An `Equivocation` convicts a cosigner only across two
    /// parents": a member cosigns every draft that chains onto the tip of its copy, and an
    /// operator may ask for more than one at a sequence (DEP-05 §Cosign Rounds), so the operator
    /// alone can hold two updates on one parent that honest members cosigned. A copy holds one
    /// update at a sequence, so cosignatures on updates whose `previous_hash`es differ do convict.
    pub fn accused_keys(&self) -> Vec<bitcoin::secp256k1::XOnlyPublicKey> {
        use crate::TlvDecode;
        fn signers(
            u: &crate::types::SignedLedgerUpdate,
        ) -> Vec<bitcoin::secp256k1::XOnlyPublicKey> {
            let mut v = vec![u.operator_id.x_only_public_key().0];
            v.extend(
                u.cosignatures
                    .iter()
                    .filter(|c| u.cosignature_verifies(c))
                    .map(|c| c.cosigner_pubkey.x_only_public_key().0),
            );
            v
        }
        fn update(hex_s: &str) -> Option<crate::types::SignedLedgerUpdate> {
            crate::types::SignedLedgerUpdate::tlv_decode(&hex::decode(hex_s).ok()?).ok()
        }
        let mut out: Vec<bitcoin::secp256k1::XOnlyPublicKey> = hex::decode(&self.accused)
            .ok()
            .and_then(|b| bitcoin::secp256k1::PublicKey::from_slice(&b).ok())
            .map(|k| vec![k.x_only_public_key().0])
            .unwrap_or_default();
        match &self.evidence {
            FraudEvidence::NonConformingUpdate {
                fault_update_hex, ..
            }
            | FraudEvidence::NonConformingCosignature {
                fault_update_hex, ..
            } => {
                if let Some(u) = update(fault_update_hex) {
                    out.extend(signers(&u));
                }
            }
            FraudEvidence::Equivocation {
                update_a_hex,
                update_b_hex,
                ..
            } => {
                if let (Some(a), Some(b)) = (update(update_a_hex), update(update_b_hex)) {
                    if a.previous_hash != b.previous_hash {
                        let b = signers(&b);
                        out.extend(signers(&a).into_iter().filter(|k| b.contains(k)));
                    }
                }
            }
            FraudEvidence::UnauthorizedVaultSpend {
                spend_tx_hex,
                prevouts,
                ..
            } => {
                if let Some(tx) = hex::decode(spend_tx_hex)
                    .ok()
                    .and_then(|b| bitcoin::consensus::deserialize::<bitcoin::Transaction>(&b).ok())
                {
                    out.extend(witness_signer_keys(&tx, prevouts));
                }
            }
            _ => {}
        }
        out.sort_by_key(|k| k.serialize());
        out.dedup();
        out
    }

    /// The key every form of one proof shares (DEP-06 "The accused is a party, not 33 bytes";
    /// vector `accused_form.json`): the `proof_hash` of the proof with `accused` written as
    /// 02 || x, and every update its evidence carries (also inside a proof it carries) encoded, in
    /// lower-case hex, with its operator key as 02 || x and every cosigner key as 02 || x if that
    /// leaves the cosignatures' sorted order as it was (all of them, or else none). Evidence that
    /// is no update's hex stays as it is, a proof carried as text included. Whatever counts, keeps
    /// or deduplicates proofs goes by this, not by `proof_hash`.
    pub fn same_fault(&self) -> [u8; 32] {
        use crate::tlv::{TlvDecode, TlvEncode};
        use bitcoin::secp256k1::{Parity, PublicKey};
        let even = |k: &PublicKey| k.x_only_public_key().0.public_key(Parity::Even);
        fn walk(v: &mut serde_json::Value, f: &dyn Fn(&str) -> Option<String>) {
            match v {
                serde_json::Value::String(s) => {
                    if let Some(n) = f(s) {
                        *s = n;
                    }
                }
                serde_json::Value::Array(a) => a.iter_mut().for_each(|x| walk(x, f)),
                serde_json::Value::Object(o) => o.values_mut().for_each(|x| walk(x, f)),
                _ => {}
            }
        }
        let update = |h: &str| -> Option<String> {
            let bytes = hex::decode(h).ok()?;
            let mut u = crate::types::SignedLedgerUpdate::tlv_decode(&bytes).ok()?;
            if u.tlv_encode() != bytes {
                return None;
            }
            u.operator_id = even(&u.operator_id);
            let order = |ks: Vec<[u8; 33]>| {
                let mut idx: Vec<usize> = (0..ks.len()).collect();
                idx.sort_by(|&a, &b| ks[a].cmp(&ks[b]));
                idx
            };
            let was = order(u.cosignatures.iter().map(|c| c.cosigner_pubkey.serialize()).collect());
            let now = order(u.cosignatures.iter().map(|c| even(&c.cosigner_pubkey).serialize()).collect());
            if was == now {
                for c in u.cosignatures.iter_mut() {
                    c.cosigner_pubkey = even(&c.cosigner_pubkey);
                }
            }
            Some(hex::encode(u.tlv_encode()))
        };
        let Ok(mut v) = serde_json::to_value(self) else {
            return self.proof_hash();
        };
        if let Some(e) = v.get_mut("evidence") {
            // (a carried proof's own accused stays as that proof has it)
            walk(e, &update);
        }
        let mut p: FraudProof = match serde_json::from_value(v) {
            Ok(p) => p,
            Err(_) => return self.proof_hash(),
        };
        if let Some(k) = hex::decode(&self.accused).ok().and_then(|b| PublicKey::from_slice(&b).ok()) {
            p.accused = hex::encode(even(&k).serialize());
        }
        p.proof_hash()
    }

    /// Compute the 32-byte hash for embedding into a ledger chain.
    ///
    /// Uses BIP-340 tagged hashing for domain separation.
    pub fn proof_hash(&self) -> [u8; 32] {
        let tag = b"deposits/fraud_proof";
        let tag_hash = sha256::Hash::hash(tag);

        let mut input = Vec::new();
        input.extend_from_slice(tag_hash.as_byte_array());
        input.extend_from_slice(tag_hash.as_byte_array());
        input.push(self.proof_type.discriminant());
        input.extend_from_slice(self.accused.as_bytes());
        input.extend_from_slice(self.ledger_id.as_bytes());
        input.extend_from_slice(&self.evidence.canonical_bytes());

        sha256::Hash::hash(&input).to_byte_array()
    }

    /// Whether this proof needs an embedding (DEP-06): its type's rule, except that DEP-20 §8.3
    /// migration evidence is self-evident — the source's signed updates and the receiver's own
    /// late update date it, so nothing off the ledger needs timestamping.
    pub fn requires_embedding(&self) -> bool {
        self.proof_type.requires_embedding()
            && !matches!(self.evidence, FraudEvidence::UncreditedMigration { .. })
    }

    /// Verify that a given 32-byte value matches this proof's hash.
    pub fn verify_embedding(&self, embedded_hash: &[u8; 32]) -> bool {
        &self.proof_hash() == embedded_hash
    }
}

// ============================================================================
// Per-type evidence verifiers (pure)
// ============================================================================
//
// Each verifier consumes a `FraudProof` and the ledger views it needs to
// confirm the claim, returning `Ok(())` if the evidence demonstrates real
// fraud and `Err(...)` describing the first reason it doesn't. The
// verifiers don't perform I/O — block-confirmation and ledger fetching are
// the caller's responsibility, supplied as either slice references or a
// `BlockOracle` callback.

/// Block-confirmation oracle. Daemon implementations look the hash up
/// against bitcoind/esplora and return the height if the hash is part of
/// the validator's confirmed chain. Test implementations use a static
/// `HashMap<[u8; 32], u32>`.
pub trait BlockOracle {
    fn confirms(&self, block_hash: &[u8; 32]) -> Option<u32>;

    /// [`Self::confirms`], or why the chain did not say. No block known is an answer; no answer is
    /// not "no such block", which refused a true proof for good.
    fn confirms_read(&self, block_hash: &[u8; 32]) -> Result<Option<u32>, String> {
        Ok(self.confirms(block_hash))
    }

    /// Output `vout` of `txid` (internal byte order) in the block `block_hash`, read from the
    /// verifier's own chain (DEP-06 §The payment). An oracle that reads no transactions answers
    /// `Unread`: a verdict that rests on a payment is then never reached, not guessed.
    fn output_in_block(&self, _txid: &[u8; 32], _vout: u32, _block_hash: &[u8; 32]) -> ChainOutput {
        ChainOutput::Unread("this verifier reads no transactions".into())
    }

    /// Output `vout` of `txid` in whichever block of the verifier's best chain holds it; `Absent`
    /// when none does (unknown, or still unconfirmed).
    fn output_confirmed(&self, _txid: &[u8; 32], _vout: u32) -> ChainOutput {
        ChainOutput::Unread("this verifier reads no transactions".into())
    }
}

/// What the verifier's own chain says of an output a proof names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainOutput {
    /// The chain did not answer.
    Unread(String),
    /// The named block is not on the verifier's best chain, whose tip is at this height.
    NoBlock(u32),
    /// The block is on it, and holds no such transaction, or the transaction no such output.
    Absent,
    Paid {
        height: u32,
        script: Vec<u8>,
        sats: u64,
    },
}

/// Why evidence convicts no one: it never will, or it cannot be judged yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unproven {
    Invalid(String),
    /// The verifier's chain did not answer, or has not reached the height the evidence needs. The
    /// proof is neither accepted nor rejected: it is judged again later.
    NoVerdict(String),
}

/// How every error that is no verdict reads ([`is_no_verdict`]): the proof is kept and judged again.
pub const NO_VERDICT: &str = "no verdict yet: ";

impl std::fmt::Display for Unproven {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unproven::Invalid(e) => f.write_str(e),
            Unproven::NoVerdict(e) => write!(f, "{NO_VERDICT}{e}"),
        }
    }
}

impl From<String> for Unproven {
    fn from(e: String) -> Self {
        Unproven::Invalid(e)
    }
}

impl From<&str> for Unproven {
    fn from(e: &str) -> Self {
        Unproven::Invalid(e.into())
    }
}

/// Whether a verifier's error, however wrapped, says [`Unproven::NoVerdict`].
pub fn is_no_verdict(e: &str) -> bool {
    e.contains(NO_VERDICT)
}

/// The output a proof says went uncredited, as `oracle`'s chain holds it: (height, script, sats).
/// A block the verifier does not have is a verdict only once its tip is past `latest`, the
/// greatest height at which the payment could have confirmed and still convict: anyone can name a
/// block that never was, and such a proof must not stay undecided for good.
fn chain_payment(
    oracle: &dyn BlockOracle,
    txid: &[u8; 32],
    vout: u32,
    block: &[u8; 32],
    latest: u32,
) -> Result<(u32, Vec<u8>, u64), Unproven> {
    let named = format!("{}:{vout}", hex::encode(txid));
    match oracle.output_in_block(txid, vout, block) {
        ChainOutput::Paid {
            height,
            script,
            sats,
        } => Ok((height, script, sats)),
        ChainOutput::Absent => Err(format!("{named} is not in the block the proof names").into()),
        ChainOutput::NoBlock(tip) if tip >= latest => Err(format!(
            "confirmed_at_block_hash {} not in verifier's confirmed chain",
            hex::encode(&block[..8])
        )
        .into()),
        ChainOutput::NoBlock(tip) => Err(Unproven::NoVerdict(format!(
            "block {} is not on our chain, whose tip is {tip}",
            hex::encode(&block[..8])
        ))),
        ChainOutput::Unread(e) => Err(Unproven::NoVerdict(format!("{named} was not read: {e}"))),
    }
}

/// DEP-10 §Depth: the confirmations at which a payment on `network` is credited, and its credit
/// cosigned.
pub const fn deposit_depth(network: bitcoin::Network) -> u32 {
    match network {
        bitcoin::Network::Bitcoin => 6,
        bitcoin::Network::Regtest => 1,
        _ => 3,
    }
}

/// [`deposit_depth`] of the network an offer's `funding_address` is written for: what a judge, who
/// is told no network, has to go by.
fn address_deposit_depth(address: &str) -> u32 {
    deposit_depth(match address {
        a if a.starts_with("bcrt1") => bitcoin::Network::Regtest,
        a if a.starts_with("bc1") => bitcoin::Network::Bitcoin,
        _ => bitcoin::Network::Signet,
    })
}

/// DEP-06 §The payment: how long past the depth a credit waits for an operator always has: the
/// blocks a member's tip may be behind or ahead of its own (DEP-02).
pub const CREDIT_MARGIN_BLOCKS: u32 = 6;

/// DEP-06 §The payment: the blocks after a payment confirmed by which its credit must be on the
/// ledger: the ledger's own `terms`, never fewer than its `depth` and [`CREDIT_MARGIN_BLOCKS`].
/// Terms shorter than that would convict an operator for waiting as DEP-10 §Depth has it wait.
/// Mirrors cl-deposits' `credit-terms`.
pub fn credit_terms(terms: u32, depth: u32) -> u32 {
    terms.max(depth + CREDIT_MARGIN_BLOCKS)
}

/// The blocks the operator of the ledger `history` is has to credit a payment to `funding_address`,
/// as a proof at `proof_sequence` is judged (DEP-06 §The payment).
pub fn ledger_credit_terms(
    history: &[crate::types::SignedLedgerUpdate],
    proof_sequence: u64,
    funding_address: &str,
) -> u32 {
    credit_terms(
        governing_service_response_blocks(history, proof_sequence),
        address_deposit_depth(funding_address),
    )
}

/// The scriptPubKey of an offer's `funding_address`: a segwit address, as DEP-10 writes one.
pub fn offer_address_script(address: &str) -> Result<Vec<u8>, String> {
    let segwit = ["bc1", "tb1", "bcrt1"]
        .iter()
        .any(|p| address.starts_with(p))
        && !address.bytes().any(|b| b.is_ascii_uppercase());
    address
        .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
        .ok()
        .filter(|_| segwit)
        .map(|a| a.assume_checked().script_pubkey().to_bytes())
        .ok_or_else(|| "funding_address is not a segwit address".into())
}

/// Who can have cosigned an offer or invoice of the ledger's operator (DEP-06 §The cosigner), from
/// `history`, the ledger's own chain: the operator at `seq`, and every member of a quorum in force
/// while it has operated the ledger, up to `seq`: the one it inherited with a `DisputeAcquire`,
/// and each it began, at a signed height at or below `height` when given. A quorum since replaced
/// counts, as an offer outlives the quorum that cosigned it. `None` without the chain's start.
/// Whether two keys are one party's (DEP-02 "Keys are compared by x"): the parity byte of an
/// update's header keys is under no hash and no signature, and the verifiers here are handed, and
/// carry, sets nobody need have restored (review 2026-12-23, condition 92). Never for the proof's
/// own `accused`, which is under `proof_hash` and stays exact against what the ledger names.
pub fn same_x(a: &bitcoin::secp256k1::PublicKey, b: &bitcoin::secp256k1::PublicKey) -> bool {
    a.x_only_public_key().0 == b.x_only_public_key().0
}

/// Whether a proof's `accused` (a 33-byte key in hex) is `key`'s party: by x (DEP-06 "The accused is
/// a party, not 33 bytes"). A proof that names the accused with the other parity byte, or carries an
/// update as a parity copy, is a proof of the same fault against the same party.
pub fn accused_is(accused: &str, key: &bitcoin::secp256k1::PublicKey) -> bool {
    hex::decode(accused)
        .ok()
        .and_then(|b| bitcoin::secp256k1::PublicKey::from_slice(&b).ok())
        .is_some_and(|a| same_x(&a, key))
}

/// The key a `LedgerOpen` names inside its hash where that is its signer's (by x): the opener in
/// the form the ledger gives it, whatever the header's parity byte says; else the header's.
fn opener_of(open: &crate::types::SignedLedgerUpdate) -> bitcoin::secp256k1::PublicKey {
    use crate::tlv::TlvDecode;
    match crate::messages::LedgerOperation::tlv_decode(&open.message) {
        Ok(crate::messages::LedgerOperation::LedgerOpen { operator_id, .. })
            if same_x(&operator_id, &open.operator_id) =>
        {
            operator_id
        }
        _ => open.operator_id,
    }
}

fn cosigners_of_operator(
    history: &[crate::types::SignedLedgerUpdate],
    seq: u64,
    height: Option<u32>,
) -> Option<(
    bitcoin::secp256k1::PublicKey,
    Vec<bitcoin::secp256k1::PublicKey>,
)> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    let mut chain: Vec<&crate::types::SignedLedgerUpdate> = history
        .iter()
        .filter(|u| u.sequence_number <= seq)
        .collect();
    chain.sort_by_key(|u| u.sequence_number);
    let first = chain.first().filter(|u| u.sequence_number == 0)?;
    let mut operator = opener_of(first);
    let mut quorum = Vec::new();
    let mut seats = Vec::new();
    for u in &chain {
        match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::QuorumBegin { quorum_members, .. }) => {
                quorum = quorum_members.iter().map(|m| m.pubkey).collect();
                if height.is_none_or(|h| u.block_height <= h) {
                    seats.extend(quorum.iter().copied());
                }
            }
            Ok(LedgerOperation::DisputeAcquire { new_custodian, .. }) => {
                operator = new_custodian;
                seats = quorum.clone();
            }
            // DEP-23 §8.4: the drawn key takes the seat, and inherits the quorum in force.
            Ok(LedgerOperation::OperatorSeat { .. }) => {
                operator = u.operator_id;
                seats = quorum.clone();
            }
            _ => {}
        }
    }
    Some((operator, seats))
}

/// The offer or invoice is the accused's debt on this ledger, and one of its quorum vouched for it:
/// the accused operated the ledger at `pu`, which it signed, and `cosigner` is one of
/// [`cosigners_of_operator`].
fn check_cosigner(
    history: &[crate::types::SignedLedgerUpdate],
    proof: &FraudProof,
    cosigner: &bitcoin::secp256k1::PublicKey,
    pu: &crate::types::SignedLedgerUpdate,
    height: Option<u32>,
) -> Result<(), Unproven> {
    // The digest holds the id as text, so only the one spelling of it counts.
    if proof.ledger_id != hex::encode(pu.ledger_id) {
        return Err("the proof names another ledger".into());
    }
    let (operator, seats) =
        cosigners_of_operator(history, pu.sequence_number, height).ok_or_else(|| {
            Unproven::NoVerdict("the ledger's chain is not held from its start".into())
        })?;
    if !accused_is(&proof.accused, &operator) || !same_x(&pu.operator_id, &operator) {
        return Err("the accused did not operate the ledger at proof_sequence".into());
    }
    if !seats.contains(cosigner) {
        return Err("the cosigner was in no quorum of the accused's on this ledger then".into());
    }
    Ok(())
}

/// The sequence of the first update in `history` whose `OnchainCredit`, alone or in a `Batch`,
/// names output `vout` of `txid` (internal byte order): what answers offer evidence of that
/// payment (DEP-06 §The payment), and what an operator asks before crediting it again.
pub fn onchain_credit_seq(
    history: &[crate::SignedLedgerUpdate],
    txid: &[u8; 32],
    vout: u32,
) -> Option<u64> {
    fn credits(op: &crate::LedgerOperation, txid: &[u8; 32], vout: u32) -> bool {
        match op {
            crate::LedgerOperation::OnchainCredit {
                txid: t, vout: v, ..
            } => credits_txid(t, txid) && *v == vout,
            crate::LedgerOperation::Batch(inner) => inner.iter().any(|o| credits(o, txid, vout)),
            _ => false,
        }
    }
    history
        .iter()
        .filter(|u| {
            <crate::LedgerOperation as crate::tlv::TlvDecode>::tlv_decode(&u.message)
                .is_ok_and(|op| credits(&op, txid, vout))
        })
        .map(|u| u.sequence_number)
        .min()
}

/// Whether an `OnchainCredit`'s txid names `txid` (internal byte order). deposits-rust before
/// 2026-12 recorded the txid as it is displayed, so a credit counts in either order: whoever
/// credited the payment owes nothing for it.
pub fn credits_txid(credit: &[u8; 32], txid: &[u8; 32]) -> bool {
    credit == txid || credit.iter().eq(txid.iter().rev())
}

impl<F: Fn(&[u8; 32]) -> Option<u32>> BlockOracle for F {
    fn confirms(&self, block_hash: &[u8; 32]) -> Option<u32> {
        self(block_hash)
    }
}

fn parse_hex32(s: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(s).map_err(|e| format!("{}: {}", label, e))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("{}: expected 32 bytes", label))?;
    Ok(arr)
}

/// Verify a `StaleCosignature` claim.
///
/// The accusation: the cosigner declared a `member_ledger_hash` that
/// referred to an already-stale state of their own ledger when they
/// signed. To prove this, evidence must show:
///   1. The accused operator's ledger has a SignedLedgerUpdate at
///      `stale_update_sequence` whose `content_hash` matches.
///   2. That update carries a `CosignEntry` whose `member_ledger_hash`
///      matches `declared_member_hash`.
///   3. The member's ledger has a SignedLedgerUpdate at
///      `member_later_sequence` whose `chain_hash()` matches
///      `member_later_hash`.
///   4. The member's chain reached past `declared_member_hash` BEFORE
///      the accused operator cosigned. Concretely: there exists a
///      sequence S on the member's chain whose `chain_hash()` matches
///      `declared_member_hash` (so the declared hash WAS valid at some
///      point), AND at least one later member update has a block_height
///      no greater than the accused's stale-update block_height (member
///      had advanced before the operator's cosign).
///
///   5. The declared hash is the cosigner's own statement: the cosignature
///      carrying it verifies, under the key that signed the member's update
///      it names. The operator's signature does not cover
///      `member_ledger_hash`, so without this a copy of an honest update
///      with an old hash written in passes every other check.
///   6. The accused is that member. (It accused the ledger's operator, so any
///      one member could have an honest operator's ledger confiscated.)
/// The `needs` (from [`FraudProof::history_needs`]) a verifier's replicas have
/// not reached: `tip_of(ledger)` is its replica's highest sequence, `None` when
/// it holds no replica. A proof that fails while this is non-empty CANNOT BE
/// JUDGED YET; one that fails with it empty is invalid.
pub fn unmet_history_needs(
    needs: &[(String, u64)],
    tip_of: impl Fn(&str) -> Option<u64>,
) -> Vec<(String, u64)> {
    needs
        .iter()
        .filter(|(l, s)| tip_of(l).is_none_or(|t| t < *s))
        .cloned()
        .collect()
}

/// DEP-06 §Judging a proof: what a member does with a proof, from whether it
/// verified and whether the history it rests on is in the member's replicas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofVerdict {
    /// It verified: act on it.
    Judge,
    /// It failed while a need is unmet: hold it, catch up, judge it again. Not invalid.
    Park,
    /// It failed with every need met: invalid.
    Refuse,
}

/// [`ProofVerdict`] for a proof with `needs` ([`FraudProof::history_needs`]),
/// replica tips `tip_of`, and verification result `verifies`.
/// Vector: `tests/vectors/proof_history_needs.json`.
pub fn proof_verdict(
    needs: &[(String, u64)],
    tip_of: impl Fn(&str) -> Option<u64>,
    verifies: bool,
) -> ProofVerdict {
    if verifies {
        ProofVerdict::Judge
    } else if unmet_history_needs(needs, tip_of).is_empty() {
        ProofVerdict::Refuse
    } else {
        ProofVerdict::Park
    }
}

pub fn verify_stale_cosignature(
    proof: &FraudProof,
    accused_history: &[crate::types::SignedLedgerUpdate],
    member_history: &[crate::types::SignedLedgerUpdate],
) -> Result<(), String> {
    #[cfg(feature = "twins")]
    let outermost = crate::twins::enter();
    let plain = verify_stale_cosignature_plain(proof, accused_history, member_history);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        crate::twins::again("verify_stale_cosignature", Some(proof), true, &crate::twins::verdict(&plain), &|p, m| {
            let _ = (&p, &m);
            let got = verify_stale_cosignature_plain(p.unwrap_or(proof), &crate::twins::updates(accused_history, m), &crate::twins::updates(member_history, m));
            crate::twins::verdict(&got)
        });
    }
    plain
}

#[allow(clippy::too_many_arguments)]
fn verify_stale_cosignature_plain(
    proof: &FraudProof,
    accused_history: &[crate::types::SignedLedgerUpdate],
    member_history: &[crate::types::SignedLedgerUpdate],
) -> Result<(), String> {
    let FraudEvidence::StaleCosign {
        stale_update_sequence,
        stale_update_hash,
        declared_member_hash,
        member_later_sequence,
        member_later_hash,
        member_ledger_id: _,
    } = &proof.evidence
    else {
        return Err("verify_stale_cosignature: wrong evidence type".into());
    };

    let stale_hash_bytes = parse_hex32(stale_update_hash, "stale_update_hash")?;
    let declared_bytes = parse_hex32(declared_member_hash, "declared_member_hash")?;
    let later_hash_bytes = parse_hex32(member_later_hash, "member_later_hash")?;

    // (1) accused has the stale update at the claimed sequence + content hash.
    let stale_update = accused_history
        .iter()
        .find(|u| u.sequence_number == *stale_update_sequence)
        .ok_or_else(|| {
            format!(
                "stale_update_sequence {} not in accused history",
                stale_update_sequence
            )
        })?;
    if stale_update.content_hash != stale_hash_bytes {
        return Err(format!(
            "stale_update_hash mismatch at seq {}: claimed {}, actual {}",
            stale_update_sequence,
            hex::encode(&stale_hash_bytes[..8]),
            hex::encode(&stale_update.content_hash[..8])
        ));
    }

    // (2) the declared_member_hash appears in one of that update's CosignEntries.
    let declaring: Vec<_> = stale_update
        .cosignatures
        .iter()
        .filter(|c| c.member_ledger_hash == declared_bytes)
        .collect();
    if declaring.is_empty() {
        return Err(format!(
            "declared_member_hash {} not found among CosignEntries on stale update",
            hex::encode(&declared_bytes[..8])
        ));
    }

    // (3) member has the later update at the claimed sequence + chain hash.
    let later_update = member_history
        .iter()
        .find(|u| u.sequence_number == *member_later_sequence)
        .ok_or_else(|| {
            format!(
                "member_later_sequence {} not in member history",
                member_later_sequence
            )
        })?;
    if later_update.chain_hash() != later_hash_bytes {
        return Err(format!(
            "member_later_hash mismatch at seq {}: claimed {}, actual {}",
            member_later_sequence,
            hex::encode(&later_hash_bytes[..8]),
            hex::encode(&later_update.chain_hash()[..8])
        ));
    }

    // (4) prove staleness: declared_member_hash WAS the member's chain_hash
    //     at some sequence S < member_later_sequence, AND the member has
    //     advanced past it at a block_height ≤ the accused's stale-update
    //     block_height (so at the time of cosign, the member was past S).
    let s_match = member_history
        .iter()
        .find(|u| u.chain_hash() == declared_bytes && u.sequence_number < *member_later_sequence);
    let s = s_match.ok_or_else(|| {
        format!(
            "declared_member_hash {} doesn't appear in member history before seq {}",
            hex::encode(&declared_bytes[..8]),
            member_later_sequence
        )
    })?;

    // (5) the member declared it.
    if !declaring
        .iter()
        .any(|c| c.cosigner_pubkey == s.operator_id && stale_update.cosignature_verifies(c))
    {
        return Err("the cosignature declaring that hash is not the member's".into());
    }
    // (6) and it is the member that is accused (DEP-06, list 3: the co-signer backdated its
    // attestation). The operator did not sign the hash, nor can it know the member's tip.
    if !accused_is(&proof.accused, &s.operator_id) {
        return Err("the accused is not the member that declared the hash".into());
    }

    let advance_at_or_before_cosign = member_history.iter().any(|u| {
        u.sequence_number > s.sequence_number
            && u.sequence_number <= *member_later_sequence
            && u.block_height <= stale_update.block_height
    });
    if !advance_at_or_before_cosign {
        return Err(format!(
            "member did not advance past declared_member_hash before cosign at block {}",
            stale_update.block_height
        ));
    }

    Ok(())
}

/// Verify an `UncreditedLightningPayment` claim.
///
/// The accusation: operator cosigned a Lightning invoice, the preimage
/// was revealed (so the payment definitively succeeded), and yet the
/// operator never credited the deposit.
///
/// Checks:
///   1. `sha256(preimage) == payment_hash` — proof of payment.
///   2. The accused's ledger has a SignedLedgerUpdate at `proof_sequence`
///      (operator was alive after the preimage was knowable).
///   3. No `InvoiceCredit` or `InvoiceFulfill` for `payment_hash` in
///      accused history at sequence ≤ `proof_sequence` (operator did
///      not credit).
///
///   4. The invoice's cosignature is valid, by a member of a quorum the accused had on the ledger
///      ([`check_cosigner`]): anyone can make a preimage, its hash, and a key to sign with.
pub fn verify_uncredited_lightning(
    proof: &FraudProof,
    accused_history: &[crate::types::SignedLedgerUpdate],
) -> Result<(), String> {
    #[cfg(feature = "twins")]
    let outermost = crate::twins::enter();
    let plain = verify_uncredited_lightning_plain(proof, accused_history);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        crate::twins::again("verify_uncredited_lightning", Some(proof), true, &crate::twins::verdict(&plain), &|p, m| {
            let _ = (&p, &m);
            let got = verify_uncredited_lightning_plain(p.unwrap_or(proof), &crate::twins::updates(accused_history, m));
            crate::twins::verdict(&got)
        });
    }
    plain
}

#[allow(clippy::too_many_arguments)]
fn verify_uncredited_lightning_plain(
    proof: &FraudProof,
    accused_history: &[crate::types::SignedLedgerUpdate],
) -> Result<(), String> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;

    let FraudEvidence::UncreditedLightning {
        invoice: _,
        payment_hash,
        deposit_id,
        amount_msat,
        cosigner_pubkey,
        cosigner_ledger_hash,
        cosign_signature,
        preimage,
        proof_sequence,
    } = &proof.evidence
    else {
        return Err("verify_uncredited_lightning: wrong evidence type".into());
    };

    let payment_hash_bytes = parse_hex32(payment_hash, "payment_hash")?;
    let cosigner_ledger_hash_bytes = parse_hex32(cosigner_ledger_hash, "cosigner_ledger_hash")?;
    let preimage_bytes = parse_hex32(preimage, "preimage")?;

    // (1) hash(preimage) == payment_hash.
    let computed: [u8; 32] = sha256::Hash::hash(&preimage_bytes).to_byte_array();
    if computed != payment_hash_bytes {
        return Err(format!(
            "preimage doesn't hash to payment_hash: computed {} vs claimed {}",
            hex::encode(&computed[..8]),
            hex::encode(&payment_hash_bytes[..8])
        ));
    }

    // (1b) cosignature on the invoice is a valid BIP-340 schnorr sig
    // from cosigner_pubkey over the canonical invoice signing message.
    {
        use bitcoin::secp256k1::{schnorr::Signature, Message, PublicKey, Secp256k1};
        use std::str::FromStr;

        let cosigner_pk = PublicKey::from_str(cosigner_pubkey)
            .map_err(|e| format!("invalid cosigner_pubkey: {}", e))?;
        let sig_bytes = hex::decode(cosign_signature)
            .map_err(|e| format!("cosign_signature hex decode: {}", e))?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| "cosign_signature: expected 64 bytes".to_string())?;
        let sig = Signature::from_slice(&sig_arr)
            .map_err(|e| format!("cosign_signature parse: {}", e))?;

        let msg_hash = crate::signature_utils::invoice_cosign_signing_message(
            &proof.ledger_id,
            &payment_hash_bytes,
            deposit_id,
            *amount_msat,
            &cosigner_ledger_hash_bytes,
        );
        let msg = Message::from_digest(msg_hash);
        let (xonly, _) = cosigner_pk.x_only_public_key();

        if Secp256k1::verification_only()
            .verify_schnorr(&sig, &msg, &xonly)
            .is_err()
        {
            return Err(format!(
                "invoice cosignature failed BIP-340 verification (cosigner {})",
                hex::encode(&cosigner_pk.serialize()[..8])
            ));
        }
    }

    // (2) accused has an update at proof_sequence (operator was alive).
    let proof_update = accused_history
        .iter()
        .find(|u| u.sequence_number == *proof_sequence)
        .ok_or_else(|| format!("proof_sequence {} not in accused history", proof_sequence))?;
    {
        use std::str::FromStr;
        let cosigner = bitcoin::secp256k1::PublicKey::from_str(cosigner_pubkey)
            .map_err(|e| format!("invalid cosigner_pubkey: {}", e))?;
        check_cosigner(accused_history, proof, &cosigner, proof_update, None)
            .map_err(|e| e.to_string())?;
    }

    // (3) no InvoiceCredit / InvoiceFulfill for this payment_hash
    //     anywhere at seq ≤ proof_sequence. Recurses into Batch contents
    //     so a batched credit isn't hidden from the scanner.
    fn check_op(
        op: &LedgerOperation,
        seq: u64,
        payment_hash_bytes: [u8; 32],
    ) -> Result<(), String> {
        match op {
            LedgerOperation::InvoiceCredit {
                payment_hash: ph, ..
            } if *ph == payment_hash_bytes => Err(format!(
                "InvoiceCredit found at seq {} — operator did credit, not fraud",
                seq
            )),
            LedgerOperation::InvoiceFulfill {
                preimage: ff_preimage,
                ..
            } if sha256::Hash::hash(ff_preimage).to_byte_array() == payment_hash_bytes => {
                Err(format!(
                    "InvoiceFulfill found at seq {} — operator fulfilled, not fraud",
                    seq
                ))
            }
            LedgerOperation::Batch(inner_ops) => {
                for inner in inner_ops {
                    check_op(inner, seq, payment_hash_bytes)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    for u in accused_history
        .iter()
        .filter(|u| u.sequence_number <= *proof_sequence)
    {
        let Ok(op) = LedgerOperation::tlv_decode(&u.message) else {
            continue;
        };
        check_op(&op, u.sequence_number, payment_hash_bytes)?;
    }

    Ok(())
}

/// DEP-11's default `dispute_response_blocks` when a member declared none.
pub const DEFAULT_DISPUTE_RESPONSE_BLOCKS: u32 = 144;

/// Verify a `QuorumExpired` claim.
///
/// The accusation: the operator failed to rotate before the recorded
/// `quorum_expiry`. Cosigners refuse to cosign past the deadline (see
/// `Ledger::validate_for_cosign`), so a missed rotation is fatal to
/// the current quorum and the lottery — bifurcated, returning
/// collateral to the operator — is the recovery.
///
/// Checks:
///   1. `anchor_block_hash` is in the verifier's confirmed chain. The
///      verifier reads its height directly from the oracle; no height
///      claimed by the proof creator is ever trusted.
///   2. `anchor_height > evidence.quorum_expiry`. The anchor block must
///      be strictly after the deadline — exactly at the deadline is
///      still cosignable per the cosigner-edge rule.
///   3. `evidence.quorum_expiry` matches the ledger's recorded
///      `quorum_expiry`. The verifier reads the ledger state and
///      confirms the binding — without this, a forged proof could cite
///      an arbitrary expiry block to fabricate an "expired" claim.
pub fn verify_quorum_expired(
    proof: &FraudProof,
    accused_history: &[crate::types::SignedLedgerUpdate],
    block_oracle: &dyn BlockOracle,
) -> Result<(), String> {
    #[cfg(feature = "twins")]
    let outermost = crate::twins::enter();
    let plain = verify_quorum_expired_plain(proof, accused_history, block_oracle);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        crate::twins::again("verify_quorum_expired", Some(proof), true, &crate::twins::verdict(&plain), &|p, m| {
            let _ = (&p, &m);
            let got = verify_quorum_expired_plain(p.unwrap_or(proof), &crate::twins::updates(accused_history, m), block_oracle);
            crate::twins::verdict(&got)
        });
    }
    plain
}

#[allow(clippy::too_many_arguments)]
fn verify_quorum_expired_plain(
    proof: &FraudProof,
    accused_history: &[crate::types::SignedLedgerUpdate],
    block_oracle: &dyn BlockOracle,
) -> Result<(), String> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;

    let FraudEvidence::QuorumExpired {
        anchor_block_hash,
        quorum_expiry: claimed_expiry,
    } = &proof.evidence
    else {
        return Err("verify_quorum_expired: wrong evidence type".into());
    };

    // (1) anchor block confirmed.
    let anchor_height = block_oracle.confirms_read(anchor_block_hash);
    let anchor_height = anchor_height
        .map_err(|e| format!("{NO_VERDICT}{e}"))?
        .ok_or_else(|| {
            format!(
                "anchor_block_hash {} not in verifier's confirmed chain",
                hex::encode(&anchor_block_hash[..8])
            )
        })?;

    // (2) anchor strictly after the claimed deadline.
    if anchor_height <= *claimed_expiry {
        return Err(format!(
            "anchor block at height {} is not past quorum_expiry {} \
             (expiry block itself is still cosignable; need anchor > expiry)",
            anchor_height, claimed_expiry
        ));
    }

    // (3) claimed_expiry matches the ledger's most recent QuorumBegin.
    // Walk the accused's history and find the most recent QuorumBegin's
    // declared `quorum_expiry`. The fraud proof is bound to that exact
    // value — it can't fabricate an arbitrary one.
    let mut last_begin_expiry: Option<u32> = None;
    for u in accused_history.iter() {
        if let Ok(LedgerOperation::QuorumBegin { quorum_expiry, .. }) =
            LedgerOperation::tlv_decode(&u.message)
        {
            last_begin_expiry = Some(quorum_expiry);
        }
    }
    let actual_expiry = last_begin_expiry.ok_or_else(|| {
        "accused ledger has no QuorumBegin — quorum was never active, \
         can't be 'expired'"
            .to_string()
    })?;
    if *claimed_expiry != actual_expiry {
        return Err(format!(
            "claimed quorum_expiry {} doesn't match the ledger's most \
             recent QuorumBegin's quorum_expiry {}",
            claimed_expiry, actual_expiry
        ));
    }

    Ok(())
}

/// Verify an `Equivocation` claim.
///
/// The accusation: the operator double-signed — two distinct
/// `SignedLedgerUpdate`s at the same `(ledger_id, sequence_number)`,
/// both bearing the operator's BIP-340 signature. A canonical chain
/// can only have one update per seq, so two operator signatures at
/// the same seq is unrecoverable proof of misbehavior.
///
/// Self-contained: needs nothing beyond the two updates in the
/// evidence. No relay fetch, no block oracle, no cosigner ledger
/// lookup.
///
/// Checks:
///   1. Both updates TLV-decode cleanly.
///   2. Same `operator_id` (proves the operator's key signed both,
///      not two different operators colliding).
///   3. Same `ledger_id` (binds the equivocation to the ledger named
///      in the proof's outer `ledger_id` field — and they match each
///      other).
///   4. Same `sequence_number` (matches the evidence's `sequence`
///      field, redundancy for the daemon's LVS computation).
///   5. Different `operator_digest`: the operator signed two statements. Not
///      `content_hash`, which also covers each cosignature's
///      `member_ledger_hash`; the operator's signature does not, so anyone can
///      alter one in a copy of an honest update and the copy still verifies.
///   6. Both `operator_signature`s verify (via
///      `SignedLedgerUpdate::verify_operator_signature`). Without
///      this anyone could fabricate "evidence" by hand.
///   7. The proof's outer `accused` field matches both updates'
///      `operator_id` (no impersonation: the operator named on the
///      proof must be the one whose signature appears on both).
///   8. Both are bound to this ledger by the hash chain in `history`.
///   9. The accused operates the ledger at that sequence: the
///      `parent_pubkey` of the prefix each update follows, replayed from
///      genesis (so custody moves at a `DisputeAcquire`). Otherwise "the
///      accused does not operate the ledger at that sequence".
pub fn verify_equivocation(
    proof: &FraudProof,
    history: &[crate::types::SignedLedgerUpdate],
) -> Result<(), String> {
    #[cfg(feature = "twins")]
    let outermost = crate::twins::enter();
    let plain = verify_equivocation_plain(proof, history);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        crate::twins::again("verify_equivocation", Some(proof), true, &crate::twins::verdict(&plain), &|p, m| {
            let _ = (&p, &m);
            let got = verify_equivocation_plain(p.unwrap_or(proof), &crate::twins::updates(history, m));
            crate::twins::verdict(&got)
        });
    }
    plain
}

#[allow(clippy::too_many_arguments)]
fn verify_equivocation_plain(
    proof: &FraudProof,
    history: &[crate::types::SignedLedgerUpdate],
) -> Result<(), String> {
    verify_equivocation_rooted(proof, history, None)
}

/// [`verify_equivocation`] for a history that may be pruned below its genesis: `root` is the
/// verifier's own verified checkpoint of the ledger (replayed from genesis, never a peer's),
/// through which steps (8) and (9) bind and replay when the genesis is not in `history`.
/// Signet 2026-11-20: ref7 refused its own Equivocation on 5effb9e8 at seq 432510 ("update_a
/// does not follow an update of this ledger in its history") because its in-memory history
/// starts 50 000 updates back (`HISTORY_RETAIN`), while the NonConformingUpdate path already
/// judged from the checkpoint.
pub fn verify_equivocation_rooted(
    proof: &FraudProof,
    history: &[crate::types::SignedLedgerUpdate],
    root: Option<&crate::types::LedgerState>,
) -> Result<(), String> {
    #[cfg(feature = "twins")]
    let outermost = crate::twins::enter();
    let plain = verify_equivocation_rooted_plain(proof, history, root, &[]);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        crate::twins::again("verify_equivocation_rooted", Some(proof), true, &crate::twins::verdict(&plain), &|p, m| {
            let _ = (&p, &m);
            let got = verify_equivocation_rooted_plain(p.unwrap_or(proof), &crate::twins::updates(history, m), root, &[]);
            crate::twins::verdict(&got)
        });
    }
    plain
}

/// [`verify_equivocation_rooted`] for a verifier that holds, beside the ledger's chain, updates
/// the accused signed on this ledger off that chain: `beside`, the updates of the
/// `Equivocation`s it has already verified. DEP-06 §Acting on a proof, *Two updates at one
/// sequence*: "an update of an `Equivocation` is bound to the ledger when it follows an update
/// of the ledger's chain, or an update that an `Equivocation` the verifier has verified shows
/// the operator signed there". So the proof of the two updates that follow two versions (the
/// one that convicts whoever cosigned both) reads after the proof of the versions.
///
/// An update of `beside` counts only when the accused signed it and it follows, link by link,
/// an update of `history`. Nothing beside the chain seats an operator: who operates the ledger
/// is read where the branch leaves `history`. Mirrors cl-deposits' `verify-equivocation`
/// `:beside`.
pub fn verify_equivocation_beside(
    proof: &FraudProof,
    history: &[crate::types::SignedLedgerUpdate],
    root: Option<&crate::types::LedgerState>,
    beside: &[crate::types::SignedLedgerUpdate],
) -> Result<(), String> {
    if beside.is_empty() {
        return verify_equivocation_rooted(proof, history, root);
    }
    verify_equivocation_rooted_plain(proof, history, root, beside)
}

#[allow(clippy::too_many_arguments)]
fn verify_equivocation_rooted_plain(
    proof: &FraudProof,
    history: &[crate::types::SignedLedgerUpdate],
    root: Option<&crate::types::LedgerState>,
    beside: &[crate::types::SignedLedgerUpdate],
) -> Result<(), String> {
    use crate::tlv::TlvDecode;

    let FraudEvidence::Equivocation {
        sequence,
        update_a_hex,
        update_b_hex,
    } = &proof.evidence
    else {
        return Err("verify_equivocation: wrong evidence type".into());
    };

    // (1) Decode.
    let bytes_a = hex::decode(update_a_hex).map_err(|e| format!("update_a hex decode: {}", e))?;
    let bytes_b = hex::decode(update_b_hex).map_err(|e| format!("update_b hex decode: {}", e))?;
    let update_a = crate::types::SignedLedgerUpdate::tlv_decode(&bytes_a)
        .map_err(|e| format!("update_a TLV decode: {:?}", e))?;
    let update_b = crate::types::SignedLedgerUpdate::tlv_decode(&bytes_b)
        .map_err(|e| format!("update_b TLV decode: {:?}", e))?;

    // (2) Same operator_id.
    if !same_x(&update_a.operator_id, &update_b.operator_id) {
        return Err(format!(
            "update_a.operator_id {} ≠ update_b.operator_id {} — not the \
             same operator double-signing",
            hex::encode(&update_a.operator_id.serialize()[..8]),
            hex::encode(&update_b.operator_id.serialize()[..8])
        ));
    }

    // (3) Same ledger_id (and binds to the proof's outer ledger_id).
    if update_a.ledger_id != update_b.ledger_id {
        return Err(format!(
            "update_a.ledger_id {} ≠ update_b.ledger_id {} — equivocation \
             requires both updates on the same ledger",
            hex::encode(&update_a.ledger_id[..8]),
            hex::encode(&update_b.ledger_id[..8])
        ));
    }
    let outer_ledger_bytes =
        hex::decode(&proof.ledger_id).map_err(|e| format!("outer ledger_id hex: {}", e))?;
    if outer_ledger_bytes.len() != 32 || outer_ledger_bytes[..] != update_a.ledger_id[..] {
        return Err(format!(
            "outer ledger_id {} ≠ updates' ledger_id {}",
            &proof.ledger_id[..16.min(proof.ledger_id.len())],
            hex::encode(&update_a.ledger_id[..8])
        ));
    }

    // (4) Same sequence_number, and matches evidence.sequence.
    if update_a.sequence_number != update_b.sequence_number {
        return Err(format!(
            "update_a.seq {} ≠ update_b.seq {} — equivocation requires \
             the same sequence number",
            update_a.sequence_number, update_b.sequence_number
        ));
    }
    if update_a.sequence_number != *sequence {
        return Err(format!(
            "evidence.sequence {} ≠ updates' sequence_number {} — \
             redundancy check failed (encoding-corrupted or forged)",
            sequence, update_a.sequence_number
        ));
    }

    // (5) Different operator digests: what the operator signed. The same
    //     update twice, or a copy someone altered where the operator's
    //     signature does not reach, is one statement.
    if update_a.operator_digest() == update_b.operator_digest() {
        return Err("update_a and update_b have one operator digest — \
                    the operator signed one statement, not an equivocation"
            .into());
    }

    // (6) Both signatures verify. Without this, anyone could
    //     fabricate "evidence" by writing two arbitrary updates and
    //     stuffing in zero bytes for operator_signature.
    update_a
        .verify_operator_signature()
        .map_err(|e| format!("update_a signature verification: {}", e))?;
    update_b
        .verify_operator_signature()
        .map_err(|e| format!("update_b signature verification: {}", e))?;

    // (7) Accused matches the operator that signed.
    let accused_bytes = hex::decode(&proof.accused).map_err(|e| format!("accused hex: {}", e))?;
    if !accused_is(&proof.accused, &update_a.operator_id) {
        return Err(format!(
            "outer accused {} ≠ updates' operator_id {} — impersonation \
             check",
            &proof.accused[..16.min(proof.accused.len())],
            hex::encode(&update_a.operator_id.serialize()[..8])
        ));
    }

    // (8) Both are on this ledger by what the operator signed. The
    //     `ledger_id` field is signed by no one and one key runs several
    //     ledgers, so two honest updates at the same sequence on the
    //     operator's ledgers X and Y, one relabelled, pass (1)-(7). Each
    //     must be a genesis opening this ledger or follow an update whose
    //     chain reaches that genesis in the ledger's history.
    //     Or (DEP-06 §Acting on a proof) follow one the accused signed there, by an
    //     `Equivocation` the verifier verified before: `beside`.
    let own: std::collections::HashSet<[u8; 32]> =
        history.iter().map(|u| u.chain_hash()).collect();
    let off_chain: Vec<crate::types::SignedLedgerUpdate> = beside
        .iter()
        .filter(|u| {
            !own.contains(&u.chain_hash())
                && same_x(&u.operator_id, &update_a.operator_id)
                && u.ledger_id == update_a.ledger_id
                && u.verify_operator_signature().is_ok()
        })
        .cloned()
        .collect();
    let off: std::collections::HashSet<[u8; 32]> =
        off_chain.iter().map(|u| u.chain_hash()).collect();
    let pool: Vec<crate::types::SignedLedgerUpdate>;
    let history = if off_chain.is_empty() {
        history
    } else {
        pool = history.iter().cloned().chain(off_chain).collect();
        &pool[..]
    };
    let index = OperatorIndex::all(history, u64::MAX);
    let bound = index.bound_hashes_rooted(&update_a.ledger_id, root);
    for (name, u) in [("update_a", &update_a), ("update_b", &update_b)] {
        if !update_binds_to_ledger(u, &update_a.ledger_id, &bound) {
            return Err(format!(
                "{} does not follow an update of this ledger in its history — \
                 nothing binds it to this ledger (ledger_id is not signed, \
                 DEP-02), so it may be another ledger's update. Fail closed",
                name
            ));
        }
    }

    // (9) The accused operates the ledger at that sequence, by the prefix
    //     each update follows replayed from genesis (which follows any
    //     DisputeAcquire). A seq-0 update bound at (8) is the accused's own
    //     LedgerOpen. Without this, only the index's operator filter kept a
    //     quorum member from signing two updates onto the operator's tip and
    //     accusing itself.
    if *sequence > 0 {
        let mut judged: Vec<[u8; 32]> = Vec::new();
        for u in [&update_a, &update_b] {
            if judged.contains(&u.previous_hash) {
                continue;
            }
            judged.push(u.previous_hash);
            // Where the update follows the accused's own updates off the chain, the operator
            // is read at the update of the chain they leave: nothing beside it seats one.
            let mut parent = u.previous_hash;
            while off.contains(&parent) {
                match index.by_hash.get(&parent) {
                    Some(p) => parent = p.previous_hash,
                    None => break,
                }
            }
            // The checkpoint's own update may be pruned too: following its tip is the state.
            let state = match (index.by_hash.get(&parent).copied(), root) {
                (Some(anchor), _) => index.prefix_state(anchor, &update_a.ledger_id, root)?.0,
                (None, Some(cp))
                    if cp.chain_tip_hash == parent
                        && (parent != u.previous_hash
                            || cp.sequence + 1 == u.sequence_number) =>
                {
                    cp.clone()
                }
                (None, _) => {
                    return Err(
                        "an update's predecessor is not in the history — fail closed".to_string(),
                    )
                }
            };
            check_accused_operates(&state, u, &update_a.operator_id)?;
        }
    }

    Ok(())
}

/// Verify a `NonConformingCosignature` claim.
///
/// The accusation: the accused put their BIP-340 key on (operator-signed OR
/// cosigned) a non-conforming update on `fault_ledger_id`. With
/// majority-cosign in force, the only way a non-conforming update lands is
/// collusion — every party who put a signature on it is on the hook.
///
/// The disputed ledger is the accused's *own* (proof.ledger_id); the fault
/// ledger (`fault_ledger_id` inside the evidence) is where the bad update
/// sits. Cross-ledger contagion is the punitive vehicle, for cosigners and
/// the fault's operator alike ([`contagion_proofs`]).
///
/// Checks:
///   1. The inline fault update decodes, and its sequence and ledger match
///      the evidence. Its operator signature verifies.
///   2. The accused is the update's operator, or a cosigner whose
///      cosignature on it verifies (a listed pubkey with a bogus signature
///      is the operator's claim, not the cosigner's act). The operator is
///      accused for operator contagion (DEP-19 §5: the accused "MUST appear
///      on the update as `operator_id` or in `cosignatures`"): its own
///      signature, checked in (1), is the evidence, and no cosignature check
///      applies. Either way the fault is then judged as a
///      `NonConformingUpdate` of the fault ledger's operator (3–5), so an
///      operator-accused proof about a conforming update is refused.
///   3. The fault links (`previous_hash`) to an update in `fault_history`,
///      and that update's chain walks back by hash links to a genesis that
///      opens `fault_ledger_id`. The fault's signatures fix that prefix; no
///      other signature needs checking. Anything missing: fail closed.
///   4. `governing_quorumbegin_seq` is ≤ `fault_sequence` and is a
///      `QuorumBegin` on that prefix (pinning the ruleset).
///   5. The prefix is replayed from genesis with the ledger's own replay
///      step (`LedgerState::apply_update_in_place`, which records deposit
///      open heights and the QuorumBegin as the ledger does), and the fault
///      applied to that state. The proof holds exactly when the state
///      machine refuses it or conformance reports a violation that proves
///      non-conformance on the signed evidence; a fault that applies
///      cleanly is refused.
///
/// As for `NonConformingUpdate`: conformance runs with the caller's
/// `authorizer` (a node passes the dep-16 descriptor verifier; never `DenyAll`,
/// which reports every honest withdrawal and is how this verifier used to
/// accuse honest operators), and the fault's signer must operate the ledger
/// at that sequence by the replayed prefix.
pub fn verify_non_conforming_cosignature(
    proof: &FraudProof,
    fault_history: &[crate::types::SignedLedgerUpdate],
    authorizer: &impl crate::types::Authorizer,
) -> Result<(), String> {
    #[cfg(feature = "twins")]
    let outermost = crate::twins::enter();
    let plain = verify_non_conforming_cosignature_plain(proof, fault_history, authorizer);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        crate::twins::again("verify_non_conforming_cosignature", Some(proof), true, &crate::twins::verdict(&plain), &|p, m| {
            let _ = (&p, &m);
            let got = verify_non_conforming_cosignature_plain(p.unwrap_or(proof), &crate::twins::updates(fault_history, m), authorizer);
            crate::twins::verdict(&got)
        });
    }
    plain
}

#[allow(clippy::too_many_arguments)]
fn verify_non_conforming_cosignature_plain(
    proof: &FraudProof,
    fault_history: &[crate::types::SignedLedgerUpdate],
    authorizer: &impl crate::types::Authorizer,
) -> Result<(), String> {
    verify_non_conforming_cosignature_rooted(proof, fault_history, None, authorizer)
}

/// [`verify_non_conforming_cosignature`] with the fault ledger's verified checkpoint as `root`
/// (see [`verify_equivocation_rooted`]): the prefix is replayed from it when the genesis is not
/// in `fault_history`, and a governing `QuorumBegin` at or before the checkpoint is the one the
/// checkpoint's state was seated by (`quorum_begin_sequence`), or the proof fails closed.
pub fn verify_non_conforming_cosignature_rooted(
    proof: &FraudProof,
    fault_history: &[crate::types::SignedLedgerUpdate],
    root: Option<&crate::types::LedgerState>,
    authorizer: &impl crate::types::Authorizer,
) -> Result<(), String> {
    #[cfg(feature = "twins")]
    let outermost = crate::twins::enter();
    let plain = verify_non_conforming_cosignature_rooted_plain(proof, fault_history, root, authorizer);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        crate::twins::again("verify_non_conforming_cosignature_rooted", Some(proof), true, &crate::twins::verdict(&plain), &|p, m| {
            let _ = (&p, &m);
            let got = verify_non_conforming_cosignature_rooted_plain(p.unwrap_or(proof), &crate::twins::updates(fault_history, m), root, authorizer);
            crate::twins::verdict(&got)
        });
    }
    plain
}

#[allow(clippy::too_many_arguments)]
fn verify_non_conforming_cosignature_rooted_plain(
    proof: &FraudProof,
    fault_history: &[crate::types::SignedLedgerUpdate],
    root: Option<&crate::types::LedgerState>,
    authorizer: &impl crate::types::Authorizer,
) -> Result<(), String> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;

    let FraudEvidence::NonConformingCosignature {
        fault_ledger_id,
        fault_sequence,
        governing_quorumbegin_seq,
        fault_update_hex,
    } = &proof.evidence
    else {
        return Err("verify_non_conforming_cosignature: wrong evidence type".into());
    };

    // (1) Decode the inline fault update + sanity checks.
    let fault_update_bytes =
        hex::decode(fault_update_hex).map_err(|e| format!("fault_update_hex decode: {}", e))?;
    let fault_update = crate::types::SignedLedgerUpdate::tlv_decode(&fault_update_bytes)
        .map_err(|e| format!("fault_update TLV decode: {:?}", e))?;

    if fault_update.sequence_number != *fault_sequence {
        return Err(format!(
            "evidence.fault_sequence {} ≠ inline update.sequence_number {}",
            fault_sequence, fault_update.sequence_number
        ));
    }
    let fault_ledger_bytes: [u8; 32] = hex::decode(fault_ledger_id)
        .map_err(|e| format!("fault_ledger_id hex: {}", e))?
        .try_into()
        .map_err(|_| "fault_ledger_id must be 32 bytes".to_string())?;
    if fault_ledger_bytes != fault_update.ledger_id {
        return Err(format!(
            "fault_ledger_id {} ≠ inline update.ledger_id {}",
            &fault_ledger_id[..16.min(fault_ledger_id.len())],
            hex::encode(&fault_update.ledger_id[..8])
        ));
    }

    // Without this, anyone could fabricate a "non-conforming update" with
    // random bytes and stuff in the accused's pubkey.
    fault_update
        .verify_operator_signature()
        .map_err(|e| format!("fault update operator_signature: {}", e))?;

    // (2) The accused signed it: as operator, or with a cosignature that
    //     verifies.
    let accused_bytes = hex::decode(&proof.accused).map_err(|e| format!("accused hex: {}", e))?;
    if accused_bytes.len() != 33 {
        return Err(format!(
            "accused pubkey must be 33-byte compressed: got {} bytes",
            accused_bytes.len()
        ));
    }
    let accused_is_operator = accused_is(&proof.accused, &fault_update.operator_id);
    if !accused_is_operator {
        let Some(entry) = fault_update
            .cosignatures
            .iter()
            .find(|e| accused_is(&proof.accused, &e.cosigner_pubkey))
        else {
            return Err(format!(
                "accused {} is not operator nor cosigner on fault update at seq {} \
                 — proof doesn't tie them to the non-conforming work",
                &proof.accused[..16.min(proof.accused.len())],
                fault_sequence
            ));
        };
        let mut only_theirs = fault_update.clone();
        only_theirs.cosignatures = vec![entry.clone()];
        only_theirs
            .verify_cosign_signatures(&[entry.cosigner_pubkey], 1)
            .map_err(|e| {
                format!(
                    "accused's cosignature on the fault update does not verify ({}) \
                     — the operator listed them, they did not sign",
                    e
                )
            })?;
    }

    if *governing_quorumbegin_seq > *fault_sequence {
        return Err(format!(
            "governing_quorumbegin_seq {} > fault_sequence {} — \
             a future QB can't govern a past update",
            governing_quorumbegin_seq, fault_sequence
        ));
    }
    if *fault_sequence == 0 {
        return Err("a seq-0 LedgerOpen has no quorum to cosign it".into());
    }

    // (3) The prefix the fault's signatures fix.
    let index = OperatorIndex::all(fault_history, *fault_sequence);
    let linked = index
        .at_seq(fault_sequence - 1)
        .find(|p| p.chain_hash() == fault_update.previous_hash)
        .ok_or_else(|| {
            format!(
                "fault update at seq {} links to no update in the fault ledger's \
                 history — its predecessor can't be established, fail closed",
                fault_sequence
            )
        })?;
    let (state, prefix) = index.prefix_state(linked, &fault_ledger_bytes, root)?;

    // (4) The governing QuorumBegin is on that prefix (or is the fault), or, on a prefix that
    //     starts past a checkpoint, the one the checkpoint's state was seated by.
    let governing = if *governing_quorumbegin_seq == *fault_sequence {
        Some(&fault_update)
    } else {
        prefix
            .iter()
            .copied()
            .find(|u| u.sequence_number == *governing_quorumbegin_seq)
    };
    // DEP-23 §6: a QuorumRemoval makes a vault as a QuorumBegin does, and governs after it.
    let governing_op = governing.and_then(|g| LedgerOperation::tlv_decode(&g.message).ok());
    let is_qb = match governing {
        Some(_) => matches!(
            governing_op,
            Some(LedgerOperation::QuorumBegin { .. } | LedgerOperation::QuorumRemoval { .. })
        ),
        None => root.is_some_and(|cp| {
            prefix
                .first()
                .is_some_and(|u| u.sequence_number == cp.sequence + 1)
                && cp.quorum_begin_sequence == Some(*governing_quorumbegin_seq)
        }),
    };
    if !is_qb {
        return Err(format!(
            "update at governing_quorumbegin_seq {} is not a QuorumBegin or a QuorumRemoval",
            governing_quorumbegin_seq
        ));
    }
    // The governing record names the accused: among its members, or (DEP-23 §4) among its
    // standbys when the fault is one they sign, a record, a seat, or the update that completes
    // a drawn operator's staging (§8.4).
    let fault_op = LedgerOperation::tlv_decode(&fault_update.message).ok();
    if let (
        false,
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
        ),
    ) = (accused_is_operator, &governing_op)
    {
        let named = |set: &[crate::messages::QuorumMemberRef]| {
            set.iter()
                .any(|m| m.pubkey.serialize() == accused_bytes[..])
        };
        let standbys_sign = fault_op.as_ref().is_some_and(|op| {
            matches!(
                op,
                LedgerOperation::QuorumBegin { .. }
                    | LedgerOperation::QuorumRemoval { .. }
                    | LedgerOperation::OperatorSeat { .. }
            ) || state.staging_completes(op)
        });
        if !(named(quorum_members) || (standbys_sign && named(quorum_standbys))) {
            return Err("the governing record does not name the accused".into());
        }
    }

    // (5) Judge. The fault's signer must be the ledger's operator
    //     at that sequence: an update anyone else signed is not the ledger's.
    // DEP-23 §4: a key of the vault records a removal and takes the seat; those are the
    // ledger's updates too.
    // Such a record is judged as a `NonConformingUpdate` against its recorder judges it
    // ([`verify_recorded_fault`]): a key that cosigned it is convicted by what convicts its
    // recorder, and by nothing else.
    if let Some(op) = recorded_op(&state, &fault_update) {
        return verify_recorded_fault(
            &state,
            linked,
            &fault_update,
            &op,
            fault_history,
            root,
            authorizer,
            None,
        );
    }
    if !same_x(&state.parent_pubkey, &fault_update.operator_id) {
        return Err(format!(
            "the fault update's signer does not operate the ledger at seq {}: \
             its operator there is {} — not this ledger's update, fail closed",
            fault_sequence,
            hex::encode(&state.parent_pubkey.serialize()[..8]),
        ));
    }
    match fault_rejection(&state, Some(linked), &fault_update, authorizer)? {
        Some(_reason) => Ok(()),
        None => Err(format!(
            "fault update at seq {} applies cleanly with no conformance violation \
             that the signed evidence proves — proof is wrong",
            fault_sequence
        )),
    }
}

/// Verify a `NonConformingUpdate` claim.
///
/// The accusation: the accused operator BIP-340-signed an update on their own
/// ledger that the protocol does not allow. It is self-evident (DEP-06): the
/// signed update is itself the evidence, so the proof verifies on it and the
/// accused ledger's history alone, with no embedding. Two ways to be
/// non-conforming:
///
/// - **It does not chain.** Its `previous_hash` names an update of this
///   ledger at other than the previous sequence (a rewind or a skip). An
///   honest daemon always signs onto its tip at the next sequence, so this
///   alone proves it. A `previous_hash` that names nothing in the ledger's
///   history is *not* proof: the operator signature does not cover
///   `ledger_id` (DEP-02 §Signing) and one key operates several ledgers, so
///   such an update may be an honest update of another ledger relabelled.
/// - **It chains, but breaks a rule.** The canonical history is replayed from
///   genesis to the fault's predecessor and the fault is applied to that
///   state. The proof holds exactly when the state machine refuses it or
///   conformance reports a violation: a credit past reserves
///   (`InsufficientReserves`), a quorum below its collateral floor
///   (`CollateralBelowFloor`), a
///   debit past a deposit's balance, a zero-amount lock, a wrong balance
///   commitment, and so on. A fault that applies cleanly is conforming and
///   the proof is refused.
///
/// `history` is the accused ledger's updates, in any order (the caller
/// supplies the relay history, which nothing has authenticated). The history
/// a chaining fault is judged on is the one its own signed `previous_hash`
/// fixes: walked back by hash links to a genesis that opens this ledger, it
/// is authenticated by the fault's signature alone, so only the fault and the
/// candidates at its predecessor's sequence need a signature check. Index,
/// walk and replay are each linear: about 160 ms for a 100,000-update ledger
/// in a release build, where checking every update's signature took 8.7 s.
///
/// Conformance runs with `authorizer`, which checks each signature-bearing
/// operation's witness against its deposit's descriptor. This crate has no
/// descriptor evaluator: a node passes deposits-core's `Dep16Authorizer`, so
/// a forged or missing depositor witness (`InvalidWitness`) is proof while an
/// honest, correctly witnessed spend is not. Only callers with no evaluator
/// (this crate's own tests) pass `AllowAll`, under which a fault whose only
/// defect is its witness is not proved. Never `DenyAll`: it reports every
/// honest withdrawal. Height-dependent violations count: the v2 signing
/// covers the heights they are judged at (`proves_non_conformance`).
///
/// The accused must operate the ledger at the fault's sequence: the
/// `parent_pubkey` of the prefix the fault follows, replayed from genesis, so
/// custody moves at a `DisputeAcquire`. The prefix may hold updates by
/// several signers for that reason. Anything else is refused ("the accused
/// does not operate the ledger at that sequence").
///
/// Also `Err`: the fault not signed by the accused, a missing link back to
/// this ledger's genesis, a prefix that does not
/// replay, or a fault whose operation does not decode (an honest operator on
/// newer software may sign an operation this verifier does not know).
///
/// A same-sequence sibling that chains and applies cleanly is not this fault:
/// that is `Equivocation`, which has its own verifier.
/// DEP-02 §Block height and hash: `None` when `update`'s header conforms after `predecessor`
/// (`None` at sequence 0), else the broken rule. Heights never decrease along a chain (equal is
/// fine), and every update names a block. The hash is never judged against any chain: a
/// reorganised-out block is not a fault.
pub fn header_violation(
    predecessor: Option<&crate::types::SignedLedgerUpdate>,
    update: &crate::types::SignedLedgerUpdate,
    enforce: bool,
) -> Option<String> {
    // A rule of anchor-ladder-v5 (DEP-18): `enforce` is whether it judges this update.
    if !enforce {
        return None;
    }
    if update.block_hash == [0u8; 32] {
        return Some(format!(
            "MissingBlockHash: seq {} names no block",
            update.sequence_number
        ));
    }
    match predecessor {
        Some(p) if update.block_height < p.block_height => Some(format!(
            "HeightDecreases: seq {} at height {} follows height {}",
            update.sequence_number, update.block_height, p.block_height
        )),
        _ => None,
    }
}

/// DEP-18: does the signed-header rule judge `update`? Under `state`, the ledger's state before
/// it (its active ruleset); a `LedgerOpen` at sequence 0 under the ruleset it names itself.
/// Mirrors cl-deposits' `signed-header-applies-p`; vector `tests/vectors/ruleset_gating.txt`.
pub fn signed_header_applies(
    state: Option<&crate::types::LedgerState>,
    update: &crate::types::SignedLedgerUpdate,
) -> bool {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    let ruleset = if update.sequence_number == 0 {
        match LedgerOperation::tlv_decode(&update.message) {
            Ok(LedgerOperation::LedgerOpen {
                protocol_version: Some(v),
                ..
            }) => v,
            _ => String::new(),
        }
    } else {
        state
            .map(|s| s.active_ruleset_name.clone())
            .unwrap_or_default()
    };
    crate::types::ruleset_requires_signed_header(&ruleset)
}

pub fn verify_non_conforming_update(
    proof: &FraudProof,
    history: &[crate::types::SignedLedgerUpdate],
    authorizer: &impl crate::types::Authorizer,
) -> Result<(), String> {
    #[cfg(feature = "twins")]
    let outermost = crate::twins::enter();
    let plain = verify_non_conforming_update_plain(proof, history, authorizer);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        crate::twins::again("verify_non_conforming_update", Some(proof), true, &crate::twins::verdict(&plain), &|p, m| {
            let _ = (&p, &m);
            let got = verify_non_conforming_update_plain(p.unwrap_or(proof), &crate::twins::updates(history, m), authorizer);
            crate::twins::verdict(&got)
        });
    }
    plain
}

#[allow(clippy::too_many_arguments)]
fn verify_non_conforming_update_plain(
    proof: &FraudProof,
    history: &[crate::types::SignedLedgerUpdate],
    authorizer: &impl crate::types::Authorizer,
) -> Result<(), String> {
    verify_non_conforming_update_rooted(proof, history, None, authorizer)
}

/// [`verify_non_conforming_update`] with the ledger's verified checkpoint as `root` (see
/// [`verify_equivocation_rooted`]). A node's inbound path already judged this type from the
/// checkpoint (`verify_non_conforming_update_from`); this is the same fallback inside the
/// verifier, so a proof re-verified elsewhere (a dereliction's original proof) binds too.
pub fn verify_non_conforming_update_rooted(
    proof: &FraudProof,
    history: &[crate::types::SignedLedgerUpdate],
    root: Option<&crate::types::LedgerState>,
    authorizer: &impl crate::types::Authorizer,
) -> Result<(), String> {
    #[cfg(feature = "twins")]
    let outermost = crate::twins::enter();
    let plain = verify_non_conforming_update_rooted_plain(proof, history, root, authorizer);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        crate::twins::again("verify_non_conforming_update_rooted", Some(proof), true, &crate::twins::verdict(&plain), &|p, m| {
            let _ = (&p, &m);
            let got = verify_non_conforming_update_rooted_plain(p.unwrap_or(proof), &crate::twins::updates(history, m), root, authorizer);
            crate::twins::verdict(&got)
        });
    }
    plain
}

#[allow(clippy::too_many_arguments)]
fn verify_non_conforming_update_rooted_plain(
    proof: &FraudProof,
    history: &[crate::types::SignedLedgerUpdate],
    root: Option<&crate::types::LedgerState>,
    authorizer: &impl crate::types::Authorizer,
) -> Result<(), String> {
    non_conforming_update_rooted(proof, history, root, authorizer, None)
}

/// [`verify_non_conforming_update_rooted`] for a verifier that can tell the window of a ledger
/// whose vault a lapsed vault-spend proof says was spent (`spend_window`, see
/// [`removal_lapse_fault`]): what a `QuorumRemoval` that carries such a proof is judged by
/// (DEP-23 §5 check 1). Without it such a removal has no verdict.
pub fn verify_non_conforming_update_with(
    proof: &FraudProof,
    history: &[crate::types::SignedLedgerUpdate],
    root: Option<&crate::types::LedgerState>,
    authorizer: &impl crate::types::Authorizer,
    spend_window: SpendWindow<'_>,
) -> Result<(), String> {
    non_conforming_update_rooted(proof, history, root, authorizer, spend_window)
}

fn non_conforming_update_rooted(
    proof: &FraudProof,
    history: &[crate::types::SignedLedgerUpdate],
    root: Option<&crate::types::LedgerState>,
    authorizer: &impl crate::types::Authorizer,
    spend_window: SpendWindow<'_>,
) -> Result<(), String> {
    use crate::tlv::TlvDecode;

    let FraudEvidence::NonConformingUpdate {
        fault_sequence,
        fault_update_hex,
    } = &proof.evidence
    else {
        return Err("verify_non_conforming_update: wrong evidence type".into());
    };

    // (1) Decode the inline fault update.
    let bytes =
        hex::decode(fault_update_hex).map_err(|e| format!("fault_update hex decode: {}", e))?;
    let fault = crate::types::SignedLedgerUpdate::tlv_decode(&bytes)
        .map_err(|e| format!("fault_update TLV decode: {:?}", e))?;

    // (2) Redundancy: inline seq matches the evidence seq.
    if fault.sequence_number != *fault_sequence {
        return Err(format!(
            "evidence.fault_sequence {} ≠ fault update's sequence_number {} \
             — redundancy check failed (encoding-corrupted or forged)",
            fault_sequence, fault.sequence_number
        ));
    }

    // (3) The fault update is on the proof's ledger.
    let outer_ledger_bytes =
        hex::decode(&proof.ledger_id).map_err(|e| format!("outer ledger_id hex: {}", e))?;
    if outer_ledger_bytes.len() != 32 || outer_ledger_bytes[..] != fault.ledger_id[..] {
        return Err(format!(
            "outer ledger_id {} ≠ fault update's ledger_id {}",
            &proof.ledger_id[..16.min(proof.ledger_id.len())],
            hex::encode(&fault.ledger_id[..8])
        ));
    }

    // (4) The accused is the operator that signed the fault update. Only
    //     the accused's key could have produced the signature verified at
    //     (5), so this binds the fraud to them (no impersonation).
    let accused_bytes = hex::decode(&proof.accused).map_err(|e| format!("accused hex: {}", e))?;
    if !accused_is(&proof.accused, &fault.operator_id) {
        return Err(format!(
            "outer accused {} ≠ fault update's operator_id {} — impersonation check",
            &proof.accused[..16.min(proof.accused.len())],
            hex::encode(&fault.operator_id.serialize()[..8])
        ));
    }

    // (5) The operator actually signed this update. Without it, anyone could
    //     fabricate "evidence" by writing an arbitrary non-conforming update
    //     and stuffing in zero bytes for operator_signature.
    fault
        .verify_operator_signature()
        .map_err(|e| format!("fault update signature verification: {}", e))?;

    // (6) Defensive: content_hash must be the correct compute_hash(). In
    //     practice the TLV wire format does NOT carry content_hash (it is
    //     re-derived on decode — see SignedLedgerUpdate::tlv_decode), so any
    //     update that travelled the relay already has content_hash ==
    //     compute_hash(); this branch only bites an in-memory update with a
    //     hand-corrupted hash. The load-bearing structural signal is the
    //     previous_hash link checked at (8).
    if fault.content_hash != fault.compute_hash() {
        return Ok(());
    }

    // Binding to the ledger. Neither the operator signature nor the
    // content_hash covers `ledger_id` (DEP-02 §Signing: the operator signs
    // sequence, previous_hash, message and the cosignatures), and operators
    // use one key for several ledgers (cl-deposits signs every ledger with
    // its node key, and so does this daemon). So `fault.ledger_id` proves
    // nothing: an honest update from the operator's ledger X, relabelled Y,
    // still verifies. What binds an update to a ledger is what it signs: a
    // seq-0 LedgerOpen's operation derives the ledger id, and any later
    // update's previous_hash names the update it follows.

    // (6a) seq 0: it must open this ledger; then linking to anything but the
    //      zero hash is non-conforming.
    if fault.sequence_number == 0 {
        let opens_this_ledger = update_opens_ledger(&fault, &fault.ledger_id);
        if !opens_this_ledger {
            return Err(
                "fault update at seq 0 is not a LedgerOpen of this ledger by \
                        the accused — not bound to it, fail closed"
                    .into(),
            );
        }
        if header_violation(None, &fault, signed_header_applies(None, &fault)).is_some() {
            return Ok(());
        }
        return if fault.previous_hash == [0u8; 32] {
            Err("fault update at seq 0 chains onto the zero hash and its \
                 content_hash is valid — conforming, proof not demonstrated"
                .into())
        } else {
            Ok(())
        };
    }

    // (7) The update the fault follows, by its signed previous_hash, among
    //     the accused's updates on this ledger (one pass). Its content, and
    //     everything before it, is fixed by the fault's signature through
    //     the hash chain, so no other signature needs checking. Walking it
    //     back to a genesis that opens this ledger is what binds the fault to
    //     the ledger.
    //     The index holds every signer's updates: after a DisputeAcquire the
    //     chain the fault follows has more than one.
    let index = OperatorIndex::all(history, u64::MAX);
    let Some(&anchor) = index.by_hash.get(&fault.previous_hash) else {
        return Err(format!(
            "fault update at seq {} follows an update that is not in this \
             ledger's history, so nothing binds it to this ledger: the operator \
             signature does not cover ledger_id (DEP-02), and the same key may \
             operate other ledgers. Not proof here; fail closed",
            fault.sequence_number
        ));
    };
    let (state, _) = index.prefix_state(anchor, &fault.ledger_id, root)?;

    // (7a) DEP-23 §5, §8.4, §10: a QuorumRemoval and an OperatorSeat are recorded by a key of
    //      the vault, not by the ledger's operator, and the proof is against that recorder.
    if let Some(op) = recorded_op(&state, &fault) {
        return verify_recorded_fault(
            &state,
            anchor,
            &fault,
            &op,
            history,
            root,
            authorizer,
            spend_window,
        );
    }

    // (7b) The accused operates the ledger at the fault's sequence, by the
    //      prefix it follows. Only the operator's updates can be its fault.
    check_accused_operates(&state, &fault, &fault.operator_id)?;

    // (8) Structural verdict: it follows an update of this ledger, but not
    //     the one at the previous sequence (a rewind or a skip). An honest
    //     daemon always signs onto its tip at the next sequence.
    if anchor.sequence_number + 1 != fault.sequence_number {
        return Ok(());
    }

    // (9) It chains, so it must break a rule: apply the fault to the state
    //     the prefix it follows replays to.
    match fault_rejection(&state, Some(anchor), &fault, authorizer)? {
        Some(_reason) => Ok(()),
        None => Err(
            match fault_unjudged(&state, Some(anchor), &fault, authorizer) {
                Some(why) => format!(
                    "fault update at seq {} chains onto its predecessor and no violation of \
                     its is proven — {UNJUDGED_FAULT}{why}",
                    fault.sequence_number
                ),
                None => format!(
                    "fault update at seq {} chains onto its predecessor and applies \
                     cleanly with no conformance violation — conforming, proof not \
                     demonstrated",
                    fault.sequence_number
                ),
            },
        ),
    }
}

/// [`verify_non_conforming_update`], judged from a checkpoint instead of from genesis: the
/// state after the update at `segment[0]` (`checkpoint`, which the caller replayed itself,
/// never copied from a replica's live state), and the updates that follow it. The fault must
/// chain, link by link, onto that segment. DEP-06 "Verify before publishing": a node judges its
/// own proof this way before publishing it, so a long ledger whose early history it no longer
/// holds can still be judged, and judged from replayed state.
///
/// Outer `Err`: this checkpoint and segment cannot judge the proof (the fault is at or before the
/// checkpoint, or does not chain onto the segment); fall back to the full history. Inner result:
/// the verdict.
pub fn verify_non_conforming_update_from(
    proof: &FraudProof,
    checkpoint: &crate::types::LedgerState,
    segment: &[crate::types::SignedLedgerUpdate],
    authorizer: &impl crate::types::Authorizer,
) -> Result<Result<(), String>, String> {
    #[cfg(feature = "twins")]
    let outermost = crate::twins::enter();
    let plain = verify_non_conforming_update_from_plain(proof, checkpoint, segment, authorizer);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        crate::twins::again("verify_non_conforming_update_from", Some(proof), true, &crate::twins::verdict(&plain.clone().and_then(|r| r)), &|p, m| {
            let _ = (&p, &m);
            let got = verify_non_conforming_update_from_plain(p.unwrap_or(proof), checkpoint, &crate::twins::updates(segment, m), authorizer);
            crate::twins::verdict(&got.clone().and_then(|r| r))
        });
    }
    plain
}

#[allow(clippy::too_many_arguments)]
fn verify_non_conforming_update_from_plain(
    proof: &FraudProof,
    checkpoint: &crate::types::LedgerState,
    segment: &[crate::types::SignedLedgerUpdate],
    authorizer: &impl crate::types::Authorizer,
) -> Result<Result<(), String>, String> {
    use crate::tlv::TlvDecode;
    let FraudEvidence::NonConformingUpdate {
        fault_sequence,
        fault_update_hex,
    } = &proof.evidence
    else {
        return Err("not a NonConformingUpdate".into());
    };
    let bytes =
        hex::decode(fault_update_hex).map_err(|e| format!("fault_update hex decode: {}", e))?;
    let fault = crate::types::SignedLedgerUpdate::tlv_decode(&bytes)
        .map_err(|e| format!("fault_update TLV decode: {:?}", e))?;
    let base = segment.first().ok_or("empty segment")?;
    if base.chain_hash() != checkpoint.chain_tip_hash || base.sequence_number != checkpoint.sequence
    {
        return Err("the segment does not start at the checkpoint".into());
    }
    if fault.sequence_number <= base.sequence_number {
        return Err("the fault is at or before the checkpoint".into());
    }
    // The update the fault follows, and the chain back from it to the checkpoint.
    let by_hash: std::collections::HashMap<[u8; 32], usize> = segment
        .iter()
        .enumerate()
        .map(|(i, u)| (u.chain_hash(), i))
        .collect();
    let Some(&anchor_i) = by_hash.get(&fault.previous_hash) else {
        return Err("the fault does not follow an update of this segment".into());
    };
    let mut i = anchor_i;
    while i > 0 {
        let u = &segment[i];
        match by_hash.get(&u.previous_hash) {
            Some(&p) if segment[p].sequence_number + 1 == u.sequence_number => i = p,
            _ => return Err("the segment does not chain back to the checkpoint".into()),
        }
    }
    // The checks that need no history: the same as `verify_non_conforming_update` (1)-(5).
    if fault.sequence_number != *fault_sequence {
        return Ok(Err(
            "evidence.fault_sequence does not match the fault update".into(),
        ));
    }
    let outer = hex::decode(&proof.ledger_id).map_err(|e| format!("ledger_id hex: {}", e))?;
    if outer.len() != 32 || outer[..] != fault.ledger_id[..] {
        return Ok(Err("outer ledger_id does not match the fault update".into()));
    }
    let accused = hex::decode(&proof.accused).map_err(|e| format!("accused hex: {}", e))?;
    if !accused_is(&proof.accused, &fault.operator_id) {
        return Ok(Err("the accused did not sign the fault update".into()));
    }
    if let Err(e) = fault.verify_operator_signature() {
        return Ok(Err(format!("fault update signature verification: {}", e)));
    }
    if fault.content_hash != fault.compute_hash() {
        return Ok(Ok(()));
    }
    // Replay from the checkpoint through the anchor, then judge as from genesis.
    let mut state = checkpoint.clone();
    let mut j = 1;
    while j <= anchor_i {
        let u = &segment[j];
        if u.sequence_number != base.sequence_number + j as u64 {
            return Err("the segment is not contiguous".into());
        }
        state.apply_update_in_place(u).map_err(|e| {
            format!(
                "the segment does not replay at seq {}: {}",
                u.sequence_number, e
            )
        })?;
        j += 1;
    }
    let anchor = &segment[anchor_i];
    // DEP-23 §5, §8.4: a record a key of the vault wrote, as `verify_non_conforming_update` (7a).
    // What this segment cannot judge yet (it tells no ledger's window) goes to the full history.
    if let Some(op) = recorded_op(&state, &fault) {
        let verdict = verify_recorded_fault(
            &state,
            anchor,
            &fault,
            &op,
            segment,
            Some(checkpoint),
            authorizer,
            None,
        );
        return match verdict {
            Err(e) if is_no_verdict(&e) => Err(e),
            v => Ok(v),
        };
    }
    if let Err(e) = check_accused_operates(&state, &fault, &fault.operator_id) {
        return Ok(Err(e));
    }
    if anchor.sequence_number + 1 != fault.sequence_number {
        return Ok(Ok(()));
    }
    Ok(
        match fault_rejection(&state, Some(anchor), &fault, authorizer) {
            Ok(Some(_)) => Ok(()),
            Ok(None) => Err(format!(
                "fault update at seq {} chains onto its predecessor and applies cleanly with no \
             conformance violation — conforming, proof not demonstrated",
                fault.sequence_number
            )),
            Err(e) => Err(e),
        },
    )
}

/// An operator's updates below a sequence, indexed by `chain_hash` and by
/// sequence in one pass. Nothing here checks signatures: a chain walked
/// backwards by `previous_hash` from an update whose signature is checked is
/// fixed by that signature, because each `previous_hash` commits to the
/// predecessor's `chain_hash`, which commits to its `content_hash`, which
/// commits to its sequence, `previous_hash`, operation and cosignatures. The
/// walk is O(n) in hashes; checking every update's signature instead cost
/// ~90 µs each (8.7 s for 100,000 updates).
struct OperatorIndex<'a> {
    by_hash: std::collections::HashMap<[u8; 32], &'a crate::types::SignedLedgerUpdate>,
    by_seq: std::collections::HashMap<u64, Vec<&'a crate::types::SignedLedgerUpdate>>,
}

impl<'a> OperatorIndex<'a> {
    /// `operator`'s updates in `history` with sequence below `below_seq` and
    /// a correct `content_hash`. Where two share a `chain_hash` (copies that
    /// differ only in unhashed envelope fields) the first is kept.
    fn new(
        history: &'a [crate::types::SignedLedgerUpdate],
        operator: &bitcoin::secp256k1::PublicKey,
        below_seq: u64,
    ) -> Self {
        Self::build(history, Some(operator), below_seq)
    }

    /// The index a search for `operator`'s faults walks: its own updates when it opened the ledger,
    /// else (it acquired the ledger: DEP-06 §Phase 4) everyone's, since its chain starts with the
    /// updates of those before it. The search then picks out `operator`'s.
    fn searching(
        history: &'a [crate::types::SignedLedgerUpdate],
        operator: &bitcoin::secp256k1::PublicKey,
    ) -> Self {
        if history
            .iter()
            .any(|u| u.sequence_number == 0 && same_x(&u.operator_id, operator))
        {
            Self::new(history, operator, u64::MAX)
        } else {
            Self::all(history, u64::MAX)
        }
    }

    /// Every update in `history` below `below_seq` with a correct
    /// `content_hash`, whoever signed it. A ledger's chain changes signer at
    /// a `DisputeAcquire`, so a fault's prefix may hold updates by more than
    /// one operator; who operates the ledger at a sequence is read off the
    /// replayed prefix (`parent_pubkey`), never off this index.
    fn all(history: &'a [crate::types::SignedLedgerUpdate], below_seq: u64) -> Self {
        Self::build(history, None, below_seq)
    }

    fn build(
        history: &'a [crate::types::SignedLedgerUpdate],
        operator: Option<&bitcoin::secp256k1::PublicKey>,
        below_seq: u64,
    ) -> Self {
        let mut by_hash = std::collections::HashMap::new();
        let mut by_seq: std::collections::HashMap<u64, Vec<_>> = std::collections::HashMap::new();
        for u in history {
            if u.sequence_number < below_seq
                && operator.is_none_or(|o| same_x(&u.operator_id, o))
                && u.content_hash == u.compute_hash()
            {
                by_hash.entry(u.chain_hash()).or_insert(u);
                by_seq.entry(u.sequence_number).or_default().push(u);
            }
        }
        OperatorIndex { by_hash, by_seq }
    }

    /// The sequences it holds updates at, in order. Never every number up to the highest: anyone
    /// signs an update at 2^64 - 2.
    fn seqs(&self) -> Vec<u64> {
        let mut seqs: Vec<u64> = self.by_seq.keys().copied().collect();
        seqs.sort_unstable();
        seqs
    }

    fn at_seq(&self, seq: u64) -> impl Iterator<Item = &'a crate::types::SignedLedgerUpdate> + '_ {
        self.by_seq.get(&seq).into_iter().flatten().copied()
    }

    /// The chain from the genesis to `tip`, oldest first (element `i` at
    /// sequence `i`), following `previous_hash` back to a seq-0 update that
    /// links to the zero hash and opens `ledger_id`. `Err` when a link is
    /// missing from the history or the genesis opens another ledger.
    fn chain_to_genesis(
        &self,
        tip: &'a crate::types::SignedLedgerUpdate,
        ledger_id: &[u8; 32],
    ) -> Result<Vec<&'a crate::types::SignedLedgerUpdate>, String> {
        use crate::messages::LedgerOperation;
        use crate::tlv::TlvDecode;

        let mut chain = vec![tip];
        while let Some(&last) = chain.last().filter(|u| u.sequence_number > 0) {
            match self.by_hash.get(&last.previous_hash) {
                Some(&p) if p.sequence_number + 1 == last.sequence_number => chain.push(p),
                _ => {
                    return Err(format!(
                        "the update at seq {} links to one not in the supplied \
                         history — inconclusive, fail closed",
                        last.sequence_number
                    ))
                }
            }
        }
        chain.reverse();
        let opens_ledger = update_opens_ledger(chain[0], ledger_id);
        if !opens_ledger {
            return Err("the chain's seq 0 is not this ledger's LedgerOpen by its \
                        operator — inconclusive, fail closed"
                .into());
        }
        Ok(chain)
    }
}

impl<'a> OperatorIndex<'a> {
    /// The `chain_hash`es of the updates whose chain walks back to a genesis
    /// that opens `ledger_id`: one forward pass by sequence. An update
    /// belongs to the ledger when it is such a genesis or its
    /// `previous_hash` is in this set (see [`update_binds_to_ledger`]).
    /// [`Self::bound_hashes`], plus, when `root` is the verifier's own verified checkpoint
    /// (a state replayed from genesis, so its `chain_tip_hash` is bound), every update whose
    /// chain walks back to that tip: a history pruned below its genesis still binds what
    /// follows the checkpoint.
    fn bound_hashes_rooted(
        &self,
        ledger_id: &[u8; 32],
        root: Option<&crate::types::LedgerState>,
    ) -> std::collections::HashSet<[u8; 32]> {
        let mut bound = self.bound_hashes(ledger_id);
        if let Some(cp) = root {
            let mut from_cp = std::collections::HashSet::from([cp.chain_tip_hash]);
            for seq in self.seqs().into_iter().filter(|s| *s > cp.sequence) {
                for u in self.at_seq(seq) {
                    if from_cp.contains(&u.previous_hash) {
                        from_cp.insert(u.chain_hash());
                    }
                }
            }
            bound.extend(from_cp);
        }
        bound
    }

    /// The state after `anchor` and the chain it closes, oldest first: from genesis
    /// ([`Self::chain_to_genesis`], replayed), or, when that is not in the history and `root` is
    /// the verifier's verified checkpoint, from the checkpoint state forward over the updates
    /// after it (the chain then starts just past the checkpoint, and is empty when `anchor` IS
    /// the checkpoint's update). The same fallback `verify_non_conforming_update_from` makes for
    /// a node's pruned history (DEP-06 §Verification: judged from a replayed checkpoint).
    fn prefix_state(
        &self,
        anchor: &'a crate::types::SignedLedgerUpdate,
        ledger_id: &[u8; 32],
        root: Option<&crate::types::LedgerState>,
    ) -> Result<
        (
            crate::types::LedgerState,
            Vec<&'a crate::types::SignedLedgerUpdate>,
        ),
        String,
    > {
        let genesis_err = match self.chain_to_genesis(anchor, ledger_id) {
            Ok(prefix) => {
                let state = replay_canonical(&prefix)?;
                return Ok((state, prefix));
            }
            Err(e) => e,
        };
        let Some(cp) = root else {
            return Err(genesis_err);
        };
        if anchor.sequence_number == cp.sequence && anchor.chain_hash() == cp.chain_tip_hash {
            return Ok((cp.clone(), Vec::new()));
        }
        let mut chain = vec![anchor];
        loop {
            let last = *chain.last().expect("non-empty");
            if last.sequence_number <= cp.sequence {
                return Err(format!(
                    "{genesis_err}; and it does not reach our verified checkpoint at seq {}",
                    cp.sequence
                ));
            }
            if last.sequence_number == cp.sequence + 1 {
                if last.previous_hash == cp.chain_tip_hash {
                    break;
                }
                return Err(format!(
                    "{genesis_err}; and it does not follow our verified checkpoint at seq {}",
                    cp.sequence
                ));
            }
            match self.by_hash.get(&last.previous_hash) {
                Some(&p) if p.sequence_number + 1 == last.sequence_number => chain.push(p),
                _ => {
                    return Err(format!(
                        "{genesis_err}; and the update at seq {} links to one not in the \
                         supplied history above our verified checkpoint at seq {}",
                        last.sequence_number, cp.sequence
                    ))
                }
            }
        }
        chain.reverse();
        let mut state = cp.clone();
        for u in &chain {
            state.apply_update_in_place(u).map_err(|e| {
                format!(
                    "history does not replay from our verified checkpoint at seq {}: {} — \
                     inconclusive, fail closed",
                    u.sequence_number, e
                )
            })?;
        }
        Ok((state, chain))
    }

    fn bound_hashes(&self, ledger_id: &[u8; 32]) -> std::collections::HashSet<[u8; 32]> {
        let mut bound = std::collections::HashSet::new();
        for seq in self.seqs() {
            for u in self.at_seq(seq) {
                let binds = if seq == 0 {
                    u.previous_hash == [0u8; 32] && update_opens_ledger(u, ledger_id)
                } else {
                    bound.contains(&u.previous_hash)
                };
                if binds {
                    bound.insert(u.chain_hash());
                }
            }
        }
        bound
    }
}

/// Whether `update` is a seq-0 `LedgerOpen`, by its own operator, whose
/// operation derives `ledger_id`. The operator signs the operation, so this
/// binds a genesis to its ledger; the `ledger_id` field does not (it is
/// covered by neither the content_hash nor the operator signature).
pub fn update_opens_ledger(
    update: &crate::types::SignedLedgerUpdate,
    ledger_id: &[u8; 32],
) -> bool {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    update.sequence_number == 0
        && matches!(
            LedgerOperation::tlv_decode(&update.message),
            Ok(LedgerOperation::LedgerOpen { operator_id, ref reserves_id, genesis_block, .. })
                if same_x(&operator_id, &update.operator_id)
                    && crate::types::LedgerState::compute_ledger_id(
                        &operator_id, reserves_id, genesis_block,
                    ) == *ledger_id
        )
}

/// Whether `update` belongs to `ledger_id` by what its operator signed: a
/// genesis that opens it, or an update whose `previous_hash` is in
/// `bound` (from `OperatorIndex::bound_hashes`).
fn update_binds_to_ledger(
    update: &crate::types::SignedLedgerUpdate,
    ledger_id: &[u8; 32],
    bound: &std::collections::HashSet<[u8; 32]>,
) -> bool {
    if update.sequence_number == 0 {
        update_opens_ledger(update, ledger_id)
    } else {
        bound.contains(&update.previous_hash)
    }
}

/// The ledger state after `chain` (a chain from genesis), replayed from a
/// fresh state at its seq-0 `LedgerOpen` with the same step as every other
/// replay (`LedgerState::apply_update_in_place`). An update that fails to
/// replay is an error: a verdict on the fault needs the exact state before it.
/// The empty state a ledger's seq-0 `LedgerOpen` starts from, before it is applied.
pub fn genesis_state(
    genesis: &crate::types::SignedLedgerUpdate,
) -> Result<crate::types::LedgerState, String> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    match LedgerOperation::tlv_decode(&genesis.message) {
        Ok(LedgerOperation::LedgerOpen {
            operator_id,
            reserves_id,
            genesis_block,
            ..
        }) => Ok(crate::types::LedgerState::new(
            operator_id,
            reserves_id,
            genesis_block,
        )),
        _ => Err("canonical seq 0 is not a LedgerOpen".into()),
    }
}

pub(crate) fn replay_canonical(
    chain: &[&crate::types::SignedLedgerUpdate],
) -> Result<crate::types::LedgerState, String> {
    let genesis = chain.first().ok_or("empty canonical chain")?;
    let mut state = genesis_state(genesis)?;
    for u in chain {
        state.apply_update_in_place(u).map_err(|e| {
            format!(
                "canonical history does not replay at seq {}: {} — inconclusive, fail closed",
                u.sequence_number, e
            )
        })?;
    }
    Ok(state)
}

/// Refuse unless `accused` operates the ledger at `fault`'s sequence: the
/// `parent_pubkey` of `state`, the prefix `fault` follows replayed from
/// genesis (so it follows every `DisputeAcquire` on it). Only the operator
/// signs a ledger's updates, so an update anyone else signed at that
/// sequence is not the operator's fault, whatever it holds: a quorum member
/// can sign two updates chained onto the operator's tip and accuse itself,
/// and that must not freeze the honest ledger.
fn check_accused_operates(
    state: &crate::types::LedgerState,
    fault: &crate::types::SignedLedgerUpdate,
    accused: &bitcoin::secp256k1::PublicKey,
) -> Result<(), String> {
    if !same_x(&state.parent_pubkey, accused) {
        return Err(format!(
            "the accused does not operate the ledger at that sequence: at seq {} \
             the ledger's operator is {}, not the accused {}",
            fault.sequence_number,
            hex::encode(&state.parent_pubkey.serialize()[..8]),
            hex::encode(&accused.serialize()[..8]),
        ));
    }
    Ok(())
}

/// Whether a conformance violation proves non-conformance on the signed
/// evidence alone. Under the v2 signing (DEP-02 §Signing) every one does except
/// the two descriptor-validity refusals (below), the height-dependent ones
/// included:
///
/// - `ExpiryPassed` and `NonceReplay` are judged at the fault's own
///   `block_height`, which is in its `cosign_data`, so in its `content_hash`
///   and under its operator signature; the nonces already seen come from the
///   operations of the prefix, which the fault's `previous_hash` fixes.
/// - `FeeWindowNotElapsed` and `FeeExceedsAssessment` are judged at the
///   FeeCollect's own `block_height` field (in the signed operation) against
///   the deposit's last assessment: a previous FeeCollect's operation, or the
///   DepositOpen update's `block_height`, which its `content_hash` covers and
///   the hash chain from the fault fixes.
///
/// Under v1 no signature covered an update's `block_height`, so a relay could
/// rewrite one and frame an honest operator; these four were excluded then.
/// Now a rewritten height breaks the signature. An honest operator judges an
/// operation at the very height it stamps on the update (`stage_operation`
/// runs `check_speculative` at it), so it never signs one of these.
///
/// The match is exhaustive so that a new violation is classified on purpose.
pub fn proves_non_conformance(v: &crate::types::ConformanceViolation) -> bool {
    use crate::types::ConformanceViolation as V;
    match v {
        V::InsufficientReserves { .. }
        | V::InvalidWitness { .. }
        | V::ZeroAmount { .. }
        | V::EmptyDestination
        | V::CollateralBelowFloor { .. }
        | V::FeeWindowNotElapsed { .. }
        | V::FeeExceedsAssessment { .. }
        | V::UnknownRuleset { .. }
        | V::BalanceCommitmentMismatch { .. }
        | V::MissingBalanceCommitment { .. }
        | V::RulesetFamilyMismatch { .. }
        | V::RulesetUnsupportedByMember { .. }
        | V::NonceReplay { .. }
        | V::ExpiryPassed { .. }
        | V::ProtocolRule { .. }
        | V::StateMachineRejected { .. } => true,
        // DEP-16 §Descriptor validity: grounds to refuse a cosignature, never
        // to convict. The descriptor is the depositor's own; an invalid one
        // harms only that deposit, and cl-deposits admitted such descriptors
        // until the shared validity vector existed, so convicting on them
        // would convict history recorded before the rule.
        V::UnparseableDescriptor { .. } | V::DescriptorTooLarge { .. } => false,
        // No verdict: what this node cannot evaluate, it cannot convict on.
        V::Unjudged { .. } => false,
    }
}

/// Why a draft proves nothing ([`record_is_draft`]).
pub const DRAFT_NO_PROOF: &str =
    "a record short of its signatures is a draft: not an update, and no proof";

/// DEP-23 §4, §10: `update` is a record of DEP-23 (a `QuorumBegin`, a `QuorumRemoval` or an
/// `OperatorSeat`) that carries fewer signatures than `state`, the ledger before it, asks of it:
/// verified cosignatures by distinct keys of the set it is judged against. Such a record is a
/// draft. It is refused, it is not an update, and it proves nothing against whoever signed it:
/// only a record that has its signatures and breaks a rule is non-conforming. Mirrors
/// cl-deposits' `record-draft-p`; vector `tests/vectors/record_drafts.json`.
pub fn record_is_draft(
    state: &crate::types::LedgerState,
    op: &crate::messages::LedgerOperation,
    update: &crate::types::SignedLedgerUpdate,
) -> bool {
    use crate::messages::LedgerOperation;
    if !crate::types::is_record(op) {
        return false;
    }
    let one_vault = match op {
        LedgerOperation::QuorumBegin {
            protocol_version: Some(v),
            ..
        } => crate::types::ruleset_one_vault(v),
        _ => state.is_one_vault(),
    };
    if !one_vault {
        return false;
    }
    let need = state.cosign_requirement(op, update.block_height);
    let mut signed: Vec<bitcoin::secp256k1::XOnlyPublicKey> = Vec::new();
    for c in &update.cosignatures {
        let x = c.cosigner_pubkey.x_only_public_key().0;
        if signed.contains(&x) || !need.signers.iter().any(|k| same_x(k, &c.cosigner_pubkey)) {
            continue;
        }
        let mut only = update.clone();
        only.cosignatures = vec![c.clone()];
        if only
            .verify_cosign_signatures(&[c.cosigner_pubkey], 1)
            .is_ok()
        {
            signed.push(x);
        }
    }
    signed.len() < need.required
}

/// What [`judge_in_place`] made of an update.
enum Judged {
    Conforms,
    /// Applied, and the only violations found are ones this program cannot evaluate
    /// (`ConformanceViolation::Unjudged`): not a fault that is proven, and not a conforming
    /// update that is shown.
    Unjudged(String),
    /// A record short of its signatures ([`record_is_draft`]): refused, and no evidence against
    /// anyone. The state is as it was.
    Draft,
    /// Applied, and it breaks a rule.
    Breaks(String),
    /// The state machine refuses it: the state is as it was.
    Refused(String),
}

/// The one judgment of `update`, after `predecessor`, whose state `state` is: DEP-02's header rule,
/// what the state machine refuses, and every conformance violation that [`proves_non_conformance`],
/// at the update's own height. `state` becomes the state after it. The verifiers ([`fault_rejection`])
/// and the searches ([`first_rule_break`]) both judge by this, so one finds what the other proves.
/// `Err` when its operation does not decode (not judged: fail closed).
fn judge_in_place(
    state: &mut crate::types::LedgerState,
    predecessor: Option<&crate::types::SignedLedgerUpdate>,
    update: &crate::types::SignedLedgerUpdate,
    authorizer: &impl crate::types::Authorizer,
) -> Result<Judged, String> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;

    // DEP-02 §Block height and hash: judged before the state machine sees it.
    let header = header_violation(
        predecessor,
        update,
        signed_header_applies(Some(state), update),
    );
    let op = match LedgerOperation::tlv_decode(&update.message) {
        Ok(op) => op,
        Err(_) if header.is_some() => return Ok(Judged::Refused(header.unwrap_or_default())),
        Err(e) => {
            return Err(format!(
                "fault update at seq {} does not decode ({}) — not judged, fail closed",
                update.sequence_number, e
            ))
        }
    };
    // DEP-23 §4: a record short of its signatures is a draft, and nobody is accused of one
    if record_is_draft(state, &op, update) {
        return Ok(Judged::Draft);
    }
    let before = state.before(&op);
    if let Err(e) = state.apply_update_in_place(update) {
        return Ok(Judged::Refused(
            header.unwrap_or_else(|| format!("state machine refuses it: {}", e)),
        ));
    }
    if let Some(v) = header {
        return Ok(Judged::Breaks(v));
    }
    let found = state.check_conformance(&op, &before, authorizer, update.block_height);
    let unjudged = found
        .iter()
        .find(|v| matches!(v, crate::types::ConformanceViolation::Unjudged { .. }))
        .map(|v| format!("{:?}", v));
    let proving: Vec<_> = found.into_iter().filter(proves_non_conformance).collect();
    Ok(if let (true, Some(why)) = (proving.is_empty(), unjudged) {
        Judged::Unjudged(why)
    } else if proving.is_empty() {
        Judged::Conforms
    } else {
        Judged::Breaks(format!("conformance violations: {:?}", proving))
    })
}

/// Why `fault` may not follow `state`, or `None` when it applies cleanly ([`judge_in_place`]).
/// `authorizer`: see [`verify_non_conforming_update`].
fn fault_rejection(
    state: &crate::types::LedgerState,
    predecessor: Option<&crate::types::SignedLedgerUpdate>,
    fault: &crate::types::SignedLedgerUpdate,
    authorizer: &impl crate::types::Authorizer,
) -> Result<Option<String>, String> {
    Ok(
        match judge_in_place(&mut state.clone(), predecessor, fault, authorizer)? {
            Judged::Conforms => None,
            Judged::Unjudged(_) => None,
            Judged::Draft => return Err(DRAFT_NO_PROOF.into()),
            Judged::Breaks(why) | Judged::Refused(why) => Some(why),
        },
    )
}

/// How a `NonConformingUpdate` that is not proven reads when its fault applies and the only
/// violations found are ones this program cannot evaluate ([`fault_unjudged`]).
pub const UNJUDGED_FAULT: &str = "not judged here: ";

/// Why `fault`, which [`fault_rejection`] found no proven fault in, is not shown to conform
/// either: a violation this program cannot evaluate. `None` when it conforms.
fn fault_unjudged(
    state: &crate::types::LedgerState,
    predecessor: Option<&crate::types::SignedLedgerUpdate>,
    fault: &crate::types::SignedLedgerUpdate,
    authorizer: &impl crate::types::Authorizer,
) -> Option<String> {
    match judge_in_place(&mut state.clone(), predecessor, fault, authorizer) {
        Ok(Judged::Unjudged(why)) => Some(why),
        _ => None,
    }
}

/// The rules of the one-vault fold whose breach by a `QuorumRemoval` or an `OperatorSeat`
/// convicts its signers (DEP-23 §5, §8.4, §10; DEP-06 "For `NonConformingUpdate`"): each is
/// judged from the ledger before the record and the record alone. A refusal of any other kind
/// (a reason this program does not implement, proofs it cannot read) is no verdict. Mirrors
/// cl-deposits' `+record-rules+`.
pub const RECORD_RULES: &[&str] = &[
    "no_vault",
    "removal_recorder",
    "removed_keys",
    "removal_empty",
    "vacate_reason",
    "ledger_vacant",
    "seated_winner",
    "not_inactive",
    "not_expired",
    "uncredited",
    "removal_proofs",
    "keys_left",
    "member_ledger_ids",
    "removal_splice",
    "removal_amounts",
    "not_vacant",
    "seat_not_a_vault_key",
    "passed_over",
];

/// The window `w` of the ledger whose vault a lapsed vault-spend proof says was spent, from the
/// caller's copy of that ledger; `None` from a caller that cannot tell.
pub type SpendWindow<'a> = Option<&'a dyn Fn(&FraudProof) -> Option<u32>>;

/// The `QuorumRemoval` or `OperatorSeat` that `fault` is, when `state`, the ledger before it, is
/// a one-vault ledger: a record a key of the vault writes, not the ledger's operator (DEP-23 §4).
fn recorded_op(
    state: &crate::types::LedgerState,
    fault: &crate::types::SignedLedgerUpdate,
) -> Option<crate::messages::LedgerOperation> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    if !state.is_one_vault() {
        return None;
    }
    LedgerOperation::tlv_decode(&fault.message)
        .ok()
        .filter(|op| {
            matches!(
                op,
                LedgerOperation::QuorumRemoval { .. } | LedgerOperation::OperatorSeat { .. }
            )
        })
}

/// The proofs a `QuorumRemoval` carries that this program reads as proofs.
pub fn carried_proofs(op: &crate::messages::LedgerOperation) -> Vec<FraudProof> {
    let crate::messages::LedgerOperation::QuorumRemoval {
        removal_proofs: Some(text),
        ..
    } = op
    else {
        return Vec::new();
    };
    match serde_json::from_str(text) {
        Ok(serde_json::Value::Array(a)) => a
            .into_iter()
            .filter_map(|p| serde_json::from_value::<FraudProof>(p).ok())
            .collect(),
        _ => Vec::new(),
    }
}

/// The end of the window the lapsed vault-spend `proof` states, with `w` the spent ledger's
/// window: the signed `block_height` of the challenge it carries, plus `w`. `None` when it
/// carries no signed challenge. Mirrors cl-deposits' `lapse-window-end`.
pub fn lapse_window_end(proof: &FraudProof, w: u32) -> Option<u32> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    let FraudEvidence::UnauthorizedVaultSpend {
        challenge_update: Some(c),
        ..
    } = &proof.evidence
    else {
        return None;
    };
    let cu = crate::types::SignedLedgerUpdate::tlv_decode(&hex::decode(c).ok()?).ok()?;
    let challenges = matches!(
        LedgerOperation::tlv_decode(&cu.message),
        Ok(LedgerOperation::QuorumChallenge { .. })
    );
    (challenges && cu.verify_operator_signature().is_ok()).then(|| cu.block_height.saturating_add(w))
}

/// DEP-23 §5 check 1, for the lapsed vault-spend proofs the `QuorumRemoval` `op` carries: a
/// removal signed at `height` (its `block_height`) is early when `height` is below the end of
/// the window a proof states, its challenge's height plus `w` ([`lapse_window_end`]).
/// `Ok(Some(why))` when the removal is early; `Ok(None)` when no proof makes it early and every
/// window was told; `Err(())` when some proof's window could not be told and none was found
/// early. Mirrors cl-deposits' `removal-lapse-fault`.
pub fn removal_lapse_fault(
    op: &crate::messages::LedgerOperation,
    height: u32,
    spend_window: SpendWindow<'_>,
) -> Result<Option<String>, ()> {
    let mut unknown = false;
    for p in carried_proofs(op) {
        if !matches!(
            p.evidence,
            FraudEvidence::UnauthorizedVaultSpend {
                challenge_update: Some(_),
                ..
            }
        ) {
            continue;
        }
        match spend_window
            .and_then(|f| f(&p))
            .and_then(|w| lapse_window_end(&p, w))
        {
            None => unknown = true,
            Some(end) if height < end => {
                return Ok(Some(format!(
                "a removal signed at {height} carries a lapsed spend proof whose window ends at {end}"
            )))
            }
            Some(_) => {}
        }
    }
    if unknown {
        Err(())
    } else {
        Ok(None)
    }
}

/// The proofs the `QuorumRemoval` `op` carries that are judged with it: a `NonConformingUpdate`
/// or an `Equivocation` on the record's own ledger whose updates each follow an update of
/// `prefix`, the chain the record extends. That chain is fixed by the record's `previous_hash`,
/// so the verdict is a function of what the record's signers signed. `Ok(Some(why))` when one
/// of them does not verify there (§5 check 1 fails); `Err(())` when one could not be judged yet.
/// A proof of any other kind is not judged here. Mirrors cl-deposits' `carried-proof-fault`.
fn carried_proof_fault(
    op: &crate::messages::LedgerOperation,
    ledger_id: &[u8; 32],
    prefix: &[crate::types::SignedLedgerUpdate],
    root: Option<&crate::types::LedgerState>,
    authorizer: &impl crate::types::Authorizer,
    spend_window: SpendWindow<'_>,
) -> Result<Option<String>, ()> {
    use crate::tlv::TlvDecode;
    let bound = OperatorIndex::all(prefix, u64::MAX).bound_hashes_rooted(ledger_id, root);
    let id = hex::encode(ledger_id);
    let mut unknown = false;
    for p in carried_proofs(op) {
        let texts: Vec<&String> = match &p.evidence {
            FraudEvidence::NonConformingUpdate {
                fault_update_hex, ..
            } => vec![fault_update_hex],
            FraudEvidence::Equivocation {
                update_a_hex,
                update_b_hex,
                ..
            } => vec![update_a_hex, update_b_hex],
            _ => continue,
        };
        if p.ledger_id != id {
            continue;
        }
        let follows = texts.iter().all(|t| {
            hex::decode(t)
                .ok()
                .and_then(|b| crate::types::SignedLedgerUpdate::tlv_decode(&b).ok())
                .is_some_and(|u| u.sequence_number > 0 && bound.contains(&u.previous_hash))
        });
        if !follows {
            continue;
        }
        let verdict = match &p.evidence {
            FraudEvidence::Equivocation { .. } => {
                verify_equivocation_rooted_plain(&p, prefix, root, &[])
            }
            _ => non_conforming_update_rooted(&p, prefix, root, authorizer, spend_window),
        };
        match verdict {
            Ok(()) => {}
            // what this program cannot evaluate, it convicts nobody on (DEP-16 §Errors)
            Err(e) if is_no_verdict(&e) || e.contains(UNJUDGED_FAULT) => unknown = true,
            Err(e) => {
                return Ok(Some(format!(
                    "a {:?} proof the removal carries does not verify: {e}",
                    p.proof_type
                )))
            }
        }
    }
    if unknown {
        Err(())
    } else {
        Ok(None)
    }
}

/// The verdict on a `NonConformingUpdate` (or, for a key that cosigned it, a
/// `NonConformingCosignature`) whose `fault` is the record `op`, a `QuorumRemoval` or an
/// `OperatorSeat`, that follows `anchor` on a one-vault ledger: `state` is that ledger after
/// `anchor`. DEP-23 §5, §8.4, §10. It is proven only by what a verifier judges from the chain
/// the record extends and the record's own bytes; what rests on anything else has no verdict
/// here, and convicts nobody. Mirrors cl-deposits' `verify-recorded-fault`; vector
/// `tests/vectors/record_faults.json`.
#[allow(clippy::too_many_arguments)]
fn verify_recorded_fault(
    state: &crate::types::LedgerState,
    anchor: &crate::types::SignedLedgerUpdate,
    fault: &crate::types::SignedLedgerUpdate,
    op: &crate::messages::LedgerOperation,
    history: &[crate::types::SignedLedgerUpdate],
    root: Option<&crate::types::LedgerState>,
    authorizer: &impl crate::types::Authorizer,
    spend_window: SpendWindow<'_>,
) -> Result<(), String> {
    // DEP-23 §4: a record short of its signatures is a draft, and nobody is accused of one
    if record_is_draft(state, op, fault) {
        return Err(DRAFT_NO_PROOF.into());
    }
    // DEP-02 §Sequence: a skip or a rewind, by the update it chains onto alone
    if anchor.sequence_number + 1 != fault.sequence_number {
        return Ok(());
    }
    if header_violation(
        Some(anchor),
        fault,
        signed_header_applies(Some(state), fault),
    )
    .is_some()
    {
        return Ok(());
    }
    if let Err(e) = state.clone().apply_update_in_place(fault) {
        return match &e {
            crate::DepositsError::ProtocolViolation { violation_type, .. }
                if RECORD_RULES.contains(&violation_type.as_str()) =>
            {
                Ok(())
            }
            _ => Err(format!(
                "no verdict: the record is refused, by no rule that convicts its signers ({e})"
            )),
        };
    }
    if !matches!(op, crate::messages::LedgerOperation::QuorumRemoval { .. }) {
        return Err("the record applies cleanly: conforming".into());
    }
    // §5 check 1, as far as this ledger and the record say it
    let early = removal_lapse_fault(op, fault.block_height, spend_window);
    if let Ok(Some(_)) = early {
        return Ok(());
    }
    let prefix: Vec<crate::types::SignedLedgerUpdate> = history
        .iter()
        .filter(|u| u.sequence_number < fault.sequence_number)
        .cloned()
        .collect();
    let carried = carried_proof_fault(op, &fault.ledger_id, &prefix, root, authorizer, spend_window);
    match (early, carried) {
        (_, Ok(Some(_))) => Ok(()),
        (Err(()), _) | (_, Err(())) => Err(format!(
            "{NO_VERDICT}a proof the removal carries cannot be judged here yet"
        )),
        _ => Err(
            "the record applies cleanly, and nothing it carries is judged false here: no verdict"
                .into(),
        ),
    }
}

/// Find an update by `operator` in `history` that a `NonConformingUpdate`
/// proof would ground: its sequence and why. For a node looking for a fault
/// itself (the confiscation resolver), where calling
/// [`verify_non_conforming_update`] once per update would replay the whole
/// history per update.
///
/// Linear: one index, a hash-only scan for signed updates that link to none
/// of the signed updates before them, then one forward replay along the chain
/// ending at the newest signed update that reaches genesis, checking each
/// update on it (and any signed sibling linking into it) against the state
/// before it, by the same judgment as the verifier ([`judge_in_place`]). Whatever it finds is
/// confirmed with [`verify_non_conforming_update`] before it is returned.
/// Structural faults are preferred, newest first; otherwise the first rule
/// break in sequence order.
pub fn find_non_conforming_update(
    history: &[crate::types::SignedLedgerUpdate],
    operator: &bitcoin::secp256k1::PublicKey,
    authorizer: &impl crate::types::Authorizer,
) -> Option<(u64, String)> {
    use crate::tlv::TlvEncode;

    let confirm = |u: &crate::types::SignedLedgerUpdate| -> bool {
        let proof = FraudProof {
            proof_type: FraudProofType::NonConformingUpdate,
            accused: hex::encode(operator.serialize()),
            ledger_id: hex::encode(u.ledger_id),
            evidence: FraudEvidence::NonConformingUpdate {
                fault_sequence: u.sequence_number,
                fault_update_hex: hex::encode(u.tlv_encode()),
            },
        };
        verify_non_conforming_update(&proof, history, authorizer).is_ok()
    };

    let index = OperatorIndex::searching(history, operator);
    let genesis = index.at_seq(0).next()?;
    let ledger_id = genesis.ledger_id;
    let signed = |u: &&crate::types::SignedLedgerUpdate| u.verify_operator_signature().is_ok();

    // Structural: a signed update that follows an update of this ledger at
    // other than the previous sequence. Hash-only filter first; signatures
    // only on what's left. (An update following nothing in the history can't
    // be bound to this ledger: see verify_non_conforming_update.)
    let mut breaks: Vec<&crate::types::SignedLedgerUpdate> = history
        .iter()
        .filter(|u| {
            same_x(&u.operator_id, operator)
                && u.sequence_number >= 1
                && index
                    .by_hash
                    .get(&u.previous_hash)
                    .is_some_and(|p| p.sequence_number + 1 != u.sequence_number)
        })
        .collect();
    breaks.sort_by_key(|u| std::cmp::Reverse(u.sequence_number));
    if let Some(u) = breaks.into_iter().filter(signed).find(|u| confirm(u)) {
        return Some((
            u.sequence_number,
            "follows an update of this ledger at another sequence".into(),
        ));
    }

    // Rule breaks along the operator's chain.
    first_rule_break(
        &index,
        &ledger_id,
        operator,
        authorizer,
        |_| true,
        |u| confirm(u),
    )
    .map(|(u, reason)| (u.sequence_number, reason))
}

/// The first update by `operator`, in sequence order, on the chain ending at the newest
/// signed update of its that reaches `ledger_id`'s genesis (or a
/// signed sibling linking into that chain) that is `eligible`, that the
/// state before it refuses or flags with a violation that
/// [`proves_non_conformance`], and that `confirm` accepts. One forward
/// replay: each chain update is judged in place, as a verifier judges it
/// ([`judge_in_place`]), with a copy of the few entries of the state before it that it is
/// judged by; siblings, which are rare, on a clone of the state.
/// The caller's `confirm` runs the full verifier on a candidate.
fn first_rule_break<'a>(
    index: &OperatorIndex<'a>,
    ledger_id: &[u8; 32],
    operator: &bitcoin::secp256k1::PublicKey,
    authorizer: &impl crate::types::Authorizer,
    eligible: impl Fn(&crate::types::SignedLedgerUpdate) -> bool,
    confirm: impl Fn(&crate::types::SignedLedgerUpdate) -> bool,
) -> Option<(&'a crate::types::SignedLedgerUpdate, String)> {
    let eligible =
        |u: &crate::types::SignedLedgerUpdate| same_x(&u.operator_id, operator) && eligible(u);
    let signed = |u: &&crate::types::SignedLedgerUpdate| u.verify_operator_signature().is_ok();
    let mut tips: Vec<&crate::types::SignedLedgerUpdate> = index
        .by_hash
        .values()
        .copied()
        .filter(|u| same_x(&u.operator_id, operator))
        .collect();
    tips.sort_by_key(|u| std::cmp::Reverse(u.sequence_number));
    let chain = tips
        .into_iter()
        .filter(signed)
        .find_map(|t| index.chain_to_genesis(t, ledger_id).ok())?;

    let mut state = replay_canonical(&chain[..1]).ok()?;
    if let Some(reason) = header_violation(None, chain[0], signed_header_applies(None, chain[0])) {
        if eligible(chain[0]) && confirm(chain[0]) {
            return Some((chain[0], reason));
        }
    }
    for seq in 1..chain.len() {
        let pred_hash = chain[seq - 1].chain_hash();
        for s in index
            .at_seq(seq as u64)
            .filter(|s| s.previous_hash == pred_hash && s.chain_hash() != chain[seq].chain_hash())
        {
            if eligible(s) && signed(&s) {
                if let Ok(Some(reason)) =
                    fault_rejection(&state, Some(chain[seq - 1]), s, authorizer)
                {
                    if confirm(s) {
                        return Some((s, reason));
                    }
                }
            }
        }
        let u = chain[seq];
        // Refused, or not decoded, it ends the search: the chain can't be replayed past it.
        match judge_in_place(&mut state, Some(chain[seq - 1]), u, authorizer).ok()? {
            Judged::Conforms | Judged::Unjudged(_) => {}
            // a draft is not an update: nothing follows it, and it is nobody's fault
            Judged::Draft => return None,
            Judged::Breaks(reason) => {
                if eligible(u) && confirm(u) {
                    return Some((u, reason));
                }
            }
            Judged::Refused(reason) => {
                return (eligible(u) && confirm(u)).then_some((u, reason));
            }
        }
    }
    None
}

/// How far `chain` (a ledger's updates from its `LedgerOpen`, each following the one before, whoever
/// operated it) stands: the last sequence up to which every update from sequence `from` on conforms
/// to the rules a [`NonConformingUpdate`](FraudEvidence::NonConformingUpdate) proof judges, and
/// passes `accepts` against the state before it. Below `from` when the one there fails, or the
/// chain does not replay that far.
pub fn conforming_through(
    chain: &[crate::types::SignedLedgerUpdate],
    from: u64,
    authorizer: &impl crate::types::Authorizer,
    accepts: impl Fn(
        &crate::types::LedgerState,
        &crate::messages::LedgerOperation,
        &crate::types::SignedLedgerUpdate,
    ) -> Result<(), String>,
) -> u64 {
    use crate::tlv::TlvDecode;
    let below = from.saturating_sub(1);
    let Some(open) = chain.first() else {
        return below;
    };
    let Ok(mut state) = replay_canonical(&[open]) else {
        return below;
    };
    let mut good = if from == 0 { 0 } else { below };
    for w in chain.windows(2) {
        let (pred, u) = (&w[0], &w[1]);
        if u.sequence_number < from {
            if state.apply_update_in_place(u).is_err() {
                return good;
            }
            continue;
        }
        let Ok(op) = crate::messages::LedgerOperation::tlv_decode(&u.message) else {
            return good;
        };
        if accepts(&state, &op, u).is_err()
            || !matches!(
                judge_in_place(&mut state, Some(pred), u, authorizer),
                Ok(Judged::Conforms | Judged::Unjudged(_))
            )
        {
            return good;
        }
        good = u.sequence_number;
    }
    good
}

/// Find a sequence at which `operator` signed two different updates of the
/// ledger `history` belongs to (the one its genesis opens), both bound to it
/// by what they sign: an `Equivocation` proof's grounds. One index and one
/// forward pass; a candidate pair is confirmed with [`verify_equivocation`].
pub fn find_equivocation(
    history: &[crate::types::SignedLedgerUpdate],
    operator: &bitcoin::secp256k1::PublicKey,
) -> Option<u64> {
    use crate::tlv::TlvEncode;

    let index = OperatorIndex::searching(history, operator);
    let genesis = index
        .at_seq(0)
        .find(|g| update_opens_ledger(g, &g.ledger_id))?;
    let ledger_id = genesis.ledger_id;
    let bound = index.bound_hashes(&ledger_id);
    for seq in index.seqs() {
        let mut distinct: Vec<&crate::types::SignedLedgerUpdate> = Vec::new();
        for u in index.at_seq(seq) {
            if same_x(&u.operator_id, operator)
                && update_binds_to_ledger(u, &ledger_id, &bound)
                && !distinct
                    .iter()
                    .any(|d| d.operator_digest() == u.operator_digest())
                && u.verify_operator_signature().is_ok()
            {
                distinct.push(u);
            }
        }
        if let [a, b, ..] = distinct[..] {
            let proof = FraudProof {
                proof_type: FraudProofType::Equivocation,
                accused: hex::encode(operator.serialize()),
                ledger_id: hex::encode(ledger_id),
                evidence: FraudEvidence::Equivocation {
                    sequence: seq,
                    update_a_hex: hex::encode(a.tlv_encode()),
                    update_b_hex: hex::encode(b.tlv_encode()),
                },
            };
            if verify_equivocation(&proof, history).is_ok() {
                return Some(seq);
            }
        }
    }
    None
}

/// Find a quorum-cosigned update by `operator` in `history` that a
/// `NonConformingCosignature` proof accusing `operator` would ground: its
/// sequence, the governing `QuorumBegin`'s sequence, and why. The resolver's
/// counterpart to [`find_non_conforming_update`], and linear for the same
/// reason: one index, one forward replay (`first_rule_break`), and the
/// candidate confirmed with [`verify_non_conforming_cosignature`].
pub fn find_non_conforming_cosignature(
    history: &[crate::types::SignedLedgerUpdate],
    operator: &bitcoin::secp256k1::PublicKey,
    authorizer: &impl crate::types::Authorizer,
) -> Option<(u64, u64, String)> {
    use crate::messages::LedgerOperation;
    use crate::tlv::{TlvDecode, TlvEncode};

    let index = OperatorIndex::searching(history, operator);
    let ledger_id = index.at_seq(0).next()?.ledger_id;
    // QuorumBegin sequences by the operator. The governing one for a fault at
    // N is the latest at or before N; the verifier checks it is on the
    // fault's own chain.
    let mut qb_seqs: Vec<u64> = history
        .iter()
        .filter(|u| same_x(&u.operator_id, operator))
        .filter(|u| {
            matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::QuorumBegin { .. })
            )
        })
        .map(|u| u.sequence_number)
        .collect();
    qb_seqs.sort_unstable();
    qb_seqs.dedup();
    let governing =
        |seq: u64| -> Option<u64> { qb_seqs.iter().rev().find(|&&q| q <= seq).copied() };
    let proof_for = |u: &crate::types::SignedLedgerUpdate, qb: u64| FraudProof {
        proof_type: FraudProofType::NonConformingCosignature,
        accused: hex::encode(operator.serialize()),
        ledger_id: hex::encode(ledger_id),
        evidence: FraudEvidence::NonConformingCosignature {
            fault_ledger_id: hex::encode(ledger_id),
            fault_sequence: u.sequence_number,
            governing_quorumbegin_seq: qb,
            fault_update_hex: hex::encode(u.tlv_encode()),
        },
    };

    let (u, reason) = first_rule_break(
        &index,
        &ledger_id,
        operator,
        authorizer,
        |u| !u.cosignatures.is_empty() && governing(u.sequence_number).is_some(),
        |u| {
            governing(u.sequence_number).is_some_and(|qb| {
                verify_non_conforming_cosignature(&proof_for(u, qb), history, authorizer).is_ok()
            })
        },
    )?;
    Some((u.sequence_number, governing(u.sequence_number)?, reason))
}

/// The governing `QuorumBegin` for `fault`: the latest one at or before its
/// sequence, among `history` (the fault ledger's updates before it, any
/// order) and `fault` itself.
pub fn governing_quorum_begin_seq(
    history: &[crate::types::SignedLedgerUpdate],
    fault: &crate::types::SignedLedgerUpdate,
) -> Option<u64> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    std::iter::once(fault)
        .chain(history.iter())
        .filter(|u| u.sequence_number <= fault.sequence_number)
        .filter(|u| {
            matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::QuorumBegin { .. })
            )
        })
        .map(|u| u.sequence_number)
        .max()
}

/// Contagion (DEP-19 §5–6): everyone who signed a non-conforming update is
/// slashable on every other ledger it operates, by that ledger's own quorum.
/// The accused "MUST appear on the update as `operator_id` or in
/// `cosignatures`": the operator loses its other ledgers as a colluding
/// cosigner does, so running several ledgers puts its whole collateral at
/// stake, not just the attacked ledger's.
///
/// One self-evident `NonConformingCosignature` broadcast per (signer of
/// `fault`, ledger `operated_by` returns for it): `accused` the signer,
/// `ledger_id` its ledger, the evidence the fault on its own ledger. The
/// signers are the operator (if its signature on `fault` verifies) and each
/// cosigner whose cosignature verifies (one the operator merely listed is
/// not its signature); never `own_key`. The fault ledger itself is never a
/// target: it is judged by its own `NonConformingUpdate` dispute, from
/// before the fault. Duplicate signers and duplicate target ledgers yield
/// one proof each. Mirrors cl-deposits' `broadcast-cosigner-contagion`.
pub fn contagion_proofs(
    fault: &crate::types::SignedLedgerUpdate,
    governing_quorumbegin_seq: u64,
    operated_by: &dyn Fn(&bitcoin::secp256k1::PublicKey) -> Vec<String>,
    own_key: Option<&bitcoin::secp256k1::PublicKey>,
) -> Vec<FraudBroadcast> {
    use crate::tlv::TlvEncode;
    let fault_ledger_id = hex::encode(fault.ledger_id);
    let fault_update_hex = hex::encode(fault.tlv_encode());
    let mut signers: Vec<bitcoin::secp256k1::PublicKey> = Vec::new();
    if fault.verify_operator_signature().is_ok() {
        signers.push(fault.operator_id);
    }
    for entry in &fault.cosignatures {
        let pk = entry.cosigner_pubkey;
        if signers.contains(&pk) {
            continue;
        }
        let mut only_theirs = fault.clone();
        only_theirs.cosignatures = vec![entry.clone()];
        if only_theirs.verify_cosign_signatures(&[pk], 1).is_ok() {
            signers.push(pk);
        }
    }
    let mut out = Vec::new();
    for pk in signers {
        if Some(&pk) == own_key {
            continue;
        }
        let mut seen = std::collections::HashSet::new();
        for target in operated_by(&pk) {
            if target.eq_ignore_ascii_case(&fault_ledger_id) || !seen.insert(target.clone()) {
                continue;
            }
            out.push(FraudBroadcast {
                proof: FraudProof {
                    proof_type: FraudProofType::NonConformingCosignature,
                    accused: hex::encode(pk.serialize()),
                    ledger_id: target,
                    evidence: FraudEvidence::NonConformingCosignature {
                        fault_ledger_id: fault_ledger_id.clone(),
                        fault_sequence: fault.sequence_number,
                        governing_quorumbegin_seq,
                        fault_update_hex: fault_update_hex.clone(),
                    },
                },
                embedding: None,
                causal_chain: Vec::new(),
            });
        }
    }
    out
}

/// Build a `DisputeDereliction` fraud broadcast (DEP-19 §6 / DEP-11
/// §Dispute Participation): `member_pubkey`, seated by `quorum_begin`, saw the
/// fraud `original` disclosed by `disclosure` (a co-member's `DisputeEnter`
/// citing it) — it cosigned `visibility` of that ledger at or after the anchor —
/// and stayed active on `member_ledger_id` (update `member_active_sequence`)
/// past its own window without disputing. Presented on `member_ledger_id`.
/// Self-evident: no embedding. Mirrors cl-deposits'
/// `make-dispute-dereliction-proof`, which hashes identically.
pub fn make_dispute_dereliction_proof(
    member_pubkey: &bitcoin::secp256k1::PublicKey,
    member_ledger_id: &[u8; 32],
    original: &FraudProof,
    disclosure: &crate::types::SignedLedgerUpdate,
    quorum_begin: &crate::types::SignedLedgerUpdate,
    visibility: &crate::types::SignedLedgerUpdate,
    member_active_sequence: u64,
    link_sequence: Option<u64>,
    record_path: &[crate::types::SignedLedgerUpdate],
) -> FraudBroadcast {
    let member_pubkey_hex = hex::encode(member_pubkey.serialize());
    let member_ledger_id_hex = hex::encode(member_ledger_id);
    FraudBroadcast {
        proof: FraudProof {
            proof_type: FraudProofType::DisputeDereliction,
            accused: member_pubkey_hex.clone(),
            ledger_id: member_ledger_id_hex.clone(),
            evidence: FraudEvidence::DisputeDereliction {
                original_proof: Box::new(original.clone()),
                original_fraud_hash: hex::encode(original.proof_hash()),
                disclosure_update: hex::encode(crate::tlv::TlvEncode::tlv_encode(disclosure)),
                quorum_begin_update: hex::encode(crate::tlv::TlvEncode::tlv_encode(quorum_begin)),
                visibility_update: hex::encode(crate::tlv::TlvEncode::tlv_encode(visibility)),
                member_ledger_id: member_ledger_id_hex,
                member_active_sequence,
                member_pubkey: member_pubkey_hex,
                link_sequence,
                record_path: record_path
                    .iter()
                    .map(|u| hex::encode(crate::tlv::TlvEncode::tlv_encode(u)))
                    .collect(),
            },
        },
        embedding: None,
        causal_chain: Vec::new(),
    }
}

/// Verify a `WinnerCollateralDeviation` claim.
///
/// The accusation: the lottery winner broadcast a claim TX whose shape
/// deviates from the `replacement_collateral` they declared in their
/// `DisputeArmed`. Concretely, one of:
///   - claim TX is single-input (lottery only), skipping the declared
///     replacement input
///   - claim TX has a second input but at a different outpoint than
///     declared
///   - claim TX has the right declared input but routes value away from
///     the new vault (output 0 doesn't match `target_reserves`, or the
///     output value is short of `lottery + declared_amount − reasonable_fee`)
///
/// The verifier needs:
///   1. The claim TX (caller fetches via Esplora)
///   2. A `BlockOracle` to confirm the claim TX's anchor block
///
/// Returns `Ok(())` if the claim TX deviates (= fraud is proven), or
/// `Err(...)` describing why no deviation was demonstrated.
///
/// `claim` is whose claim the transaction is and the commitment its leaf holds for that key
/// (`deposits_core::tapscript_reserves::claim_claimant_commitment` of input 0's witness). The arm
/// is the declaration this claim answers to only if it is the arm the claim's lottery was built
/// from, which the commitment shows (DEP-03 §Claim transaction): an honest winner's older arm, of
/// another round or another ledger's dispute, declares another pledge and proves nothing beside
/// this claim. A sole participant's leaf holds no commitment, so this evidence cannot tie its
/// claim to an arm and convicts no one. The claim is read from the verifier's own chain, in the
/// block the proof names; a chain that did not answer is no verdict ([`is_no_verdict`]).
pub fn verify_winner_collateral_deviation(
    proof: &FraudProof,
    claim_tx: &bitcoin::Transaction,
    claim: Option<(bitcoin::secp256k1::XOnlyPublicKey, Option<[u8; 20]>)>,
    lottery_amount_sats: u64,
    block_oracle: &dyn BlockOracle,
) -> Result<(), String> {
    #[cfg(feature = "twins")]
    let outermost = crate::twins::enter();
    let plain = verify_winner_collateral_deviation_plain(proof, claim_tx, claim, lottery_amount_sats, block_oracle);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        crate::twins::again("verify_winner_collateral_deviation", Some(proof), false, &crate::twins::verdict(&plain), &|p, m| {
            let _ = (&p, &m);
            let got = verify_winner_collateral_deviation_plain(p.unwrap_or(proof), claim_tx, claim, lottery_amount_sats, block_oracle);
            crate::twins::verdict(&got)
        });
    }
    plain
}

#[allow(clippy::too_many_arguments)]
fn verify_winner_collateral_deviation_plain(
    proof: &FraudProof,
    claim_tx: &bitcoin::Transaction,
    claim: Option<(bitcoin::secp256k1::XOnlyPublicKey, Option<[u8; 20]>)>,
    lottery_amount_sats: u64,
    block_oracle: &dyn BlockOracle,
) -> Result<(), String> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;

    let FraudEvidence::WinnerCollateralDeviation {
        winner_armed_update_hex,
        claim_txid,
        claim_block_hash,
    } = &proof.evidence
    else {
        return Err("verify_winner_collateral_deviation: wrong evidence type".into());
    };

    // (1) claim_tx's txid matches the claimed value (binds the proof to
    //     the on-chain TX).
    let actual_txid = claim_tx.compute_txid().to_string();
    if actual_txid != *claim_txid {
        return Err(format!(
            "claim TX txid mismatch: proof claims {}, supplied tx is {}",
            claim_txid, actual_txid
        ));
    }

    // (2) the claim is in the named block of the verifier's own chain: a claim the winner
    //     signed and never confirmed, or replaced, deviated from nothing.
    let txid_bytes: [u8; 32] = *claim_tx.compute_txid().as_ref();
    match block_oracle.output_in_block(&txid_bytes, 0, claim_block_hash) {
        ChainOutput::Paid { .. } => {}
        ChainOutput::Absent => return Err("the claim is not in the block the proof names".into()),
        ChainOutput::NoBlock(_) => {
            return Err(format!(
                "claim_block_hash {} not in verifier's confirmed chain",
                hex::encode(&claim_block_hash[..8])
            ))
        }
        ChainOutput::Unread(e) => {
            return Err(format!("{NO_VERDICT}the claim's block was not read ({e})"))
        }
    }

    // (3) decode the winner's signed armed update and extract their
    //     declared replacement_collateral + target_reserves.
    let armed_bytes = hex::decode(winner_armed_update_hex)
        .map_err(|e| format!("winner_armed_update_hex: {}", e))?;
    let armed = crate::types::SignedLedgerUpdate::tlv_decode(&armed_bytes)
        .map_err(|e| format!("winner_armed_update decode: {}", e))?;
    // The accused made both: its signature is on the arm, and the claim is its own. Anyone can
    // write an arm in its name, or set its real one beside another winner's claim.
    if !accused_is(&proof.accused, &armed.operator_id) {
        return Err("the accused did not sign the arm".into());
    }
    armed
        .verify_operator_signature()
        .map_err(|e| format!("winner_armed_update: {}", e))?;
    let claim_commitment = match claim {
        Some((key, c)) if key == armed.operator_id.x_only_public_key().0 => c,
        _ => return Err("the claim is not the accused's".into()),
    };
    let armed_op = LedgerOperation::tlv_decode(&armed.message)
        .map_err(|e| format!("winner_armed_update operation decode: {}", e))?;
    let (target_reserves, declared) = match armed_op {
        LedgerOperation::DisputeArmed {
            target_reserves,
            replacement_collateral,
            commitment_hash,
            ..
        } => {
            // The arm this claim's lottery was built from, and no other of the accused's.
            match claim_commitment {
                Some(c) if c == commitment_hash => {}
                Some(_) => {
                    return Err("the arm is not the one the claim's lottery was built from".into())
                }
                None => {
                    return Err(
                        "a sole participant's claim holds no commitment: this evidence ties it \
                         to no arm"
                            .into(),
                    )
                }
            }
            (target_reserves, replacement_collateral)
        }
        _ => {
            return Err("winner_armed_update operation is not DisputeArmed".into());
        }
    };
    let declared = declared.ok_or_else(|| {
        "winner declared no replacement_collateral — there's nothing for \
         the claim TX to deviate from"
            .to_string()
    })?;

    // (4) inspect claim TX inputs. The claim TX must consume the declared
    //     outpoint as one of its inputs. If it doesn't, that's deviation.
    let declared_outpoint_present = claim_tx.input.iter().any(|txin| {
        let prev_txid_bytes: [u8; 32] = *txin.previous_output.txid.as_ref();
        prev_txid_bytes == declared.txid && txin.previous_output.vout == declared.vout
    });
    if !declared_outpoint_present {
        return Ok(()); // deviation: declared input missing
    }

    // (5) inspect claim TX outputs. Output 0 must route to the declared
    //     `target_reserves` address.
    let target_addr: bitcoin::Address<bitcoin::address::NetworkUnchecked> = target_reserves
        .parse()
        .map_err(|e| format!("target_reserves not a valid address: {}", e))?;
    // Compare scriptPubKey-byte-for-byte against output 0. We compare via
    // assume_checked() to skip network validation — the verifier's chain
    // tells us the network indirectly via BlockOracle, and the same script
    // bytes encode the same output regardless.
    let target_script = target_addr.assume_checked().script_pubkey();
    let output_0 = claim_tx
        .output
        .first()
        .ok_or_else(|| "claim TX has no outputs".to_string())?;
    if output_0.script_pubkey != target_script {
        return Ok(()); // deviation: output 0 routes elsewhere
    }

    // (6) the output value should reflect both the lottery amount and
    //     the declared replacement amount, minus a reasonable fee budget.
    //     If output 0 is materially short, value was siphoned away.
    //
    //     We're generous on the fee budget here (10_000 sats covers any
    //     realistic claim TX vsize) — the goal is to catch *material*
    //     deviation, not nitpick fee surplus.
    let max_fee_budget_sats: u64 = 10_000;
    let expected_min = lottery_amount_sats
        .saturating_add(declared.amount)
        .saturating_sub(max_fee_budget_sats);
    let output_0_sats = output_0.value.to_sat();
    if output_0_sats < expected_min {
        return Ok(()); // deviation: value siphoned
    }

    // No deviation observed.
    Err(
        "claim TX matches the declared replacement_collateral and target_reserves; \
         no deviation found"
            .into(),
    )
}

/// DEP-06 §Recorded offers: the cosign digests of the offers that convicted an operator before
/// operators signed their offers (regtest, 2026-12). Their disputes, confiscations and residue are
/// history and are judged as they were; no other unsigned offer is evidence. Shared vector:
/// `recorded_offers.json`.
pub const RECORDED_UNSIGNED_OFFERS: [&str; 10] = [
    "f35c645c52cba39a13138a11ed2dc6abe19d66773a782a9a7bac8ab1ea6db31b",
    "af828903ae5003480cfd083ab7db87acbdd76de8691b0dfb5de97c120ca0511c",
    "1ec5fdb192c75fb3f280ae9f84587af028ba3cd49d4052de7a38d8d42e274501",
    "caeb8e6e19f59f3e29060b17f521af67db9f8916b16d89c81459d196edd60e8e",
    "94d1cf865af4ca20acc618f6890a9da574c24e3d4503d135b3ab5e76eed43d1a",
    "626476dcebadf9294a441d72fb4190b5ad0cd95d23713968c157feaebd31bb9f",
    "577cee55219b89f14d03f9509c09fc5aff6c9ad0f47009997b4ecf7c743b47cf",
    "39f6b27957b3964021e156ecf91380f2aa31e9ec15d5ae89c7ffb0bf2de48229",
    "e2b04bdd8990b571fc66208be2e86a1beca06ed0157dbb033b3ddf1bcbbff5b5",
    "6f7769b49abf28c9aeb6175b455af11c3d1f17bbd90ea530f3c6fbee4e409104",
];

/// The offer `proof`'s evidence carries is the accused operator's, by its signature, and the stated
/// cosigner's, by its own, over one set of terms (DEP-10). The least the operator signed to credit,
/// in sats. An unsigned offer passes only when it is one of [`RECORDED_UNSIGNED_OFFERS`], or
/// `on_record`: where a record is read, not judged.
pub fn check_offer_signatures(proof: &FraudProof, on_record: bool) -> Result<u64, String> {
    use crate::signature_utils::schnorr_verifies;
    use bitcoin::secp256k1::PublicKey;
    use std::str::FromStr;
    let FraudEvidence::UncreditedOnchain {
        offer_id,
        deposit_id,
        funding_address,
        accused_operator_pubkey,
        deadline_block,
        cosigner_pubkey,
        cosigner_ledger_hash,
        cosign_signature,
        min_sats,
        max_sats,
        operator_signature,
        ..
    } = &proof.evidence
    else {
        return Err("not offer evidence".into());
    };
    let key = |k: &str| match PublicKey::from_str(k) {
        Ok(key) if k.len() == 66 => Ok(key),
        _ => Err(format!("offer key {k}: expected a compressed public key")),
    };
    let operator = key(accused_operator_pubkey)?;
    let offer_id = parse_hex32(offer_id, "offer_id")?;
    let cosigner_ledger_hash = parse_hex32(cosigner_ledger_hash, "cosigner_ledger_hash")?;
    let deposit: [u8; 16] = hex::decode(deposit_id)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("deposit_id: expected 16 hex bytes")?;
    let (digest, least, recorded) = match operator_signature {
        None => {
            let digest = crate::signature_utils::offer_cosign_signing_message(
                &proof.ledger_id,
                &offer_id,
                &deposit,
                &operator,
                funding_address,
                *deadline_block,
                &cosigner_ledger_hash,
            );
            let recorded = RECORDED_UNSIGNED_OFFERS.contains(&hex::encode(digest).as_str());
            (digest, 0, recorded)
        }
        Some(sig) => {
            let (Some(min), Some(max)) = (*min_sats, *max_sats) else {
                return Err("a signed offer names its minimum and maximum".into());
            };
            let terms = crate::signature_utils::offer_digest(
                &proof.ledger_id,
                &offer_id,
                &deposit,
                funding_address,
                *deadline_block,
                min,
                max,
            );
            let sig: [u8; 64] = hex::decode(sig)
                .ok()
                .and_then(|b| b.try_into().ok())
                .filter(|sig: &[u8; 64]| schnorr_verifies(&operator, &terms, sig))
                .ok_or("the operator's signature on the offer does not verify")?;
            let digest = crate::signature_utils::signed_offer_cosign_digest(
                &terms,
                &operator,
                &sig,
                &cosigner_ledger_hash,
            );
            (digest, min, true)
        }
    };
    let cosig = hex::decode(cosign_signature).unwrap_or_default();
    if !schnorr_verifies(&key(cosigner_pubkey)?, &digest, &cosig) {
        return Err("offer cosignature does not verify".into());
    }
    if !recorded && !on_record {
        return Err("the operator did not sign the offer".into());
    }
    Ok(least)
}

/// Verify an `UncreditedOnchainPayment` claim with offer evidence: the sats the payment is owed,
/// read from the verifier's chain, or why it is not proven ([`is_no_verdict`] when it cannot be
/// judged yet). See [`judge_uncredited_onchain`].
pub fn verify_uncredited_onchain(
    proof: &FraudProof,
    accused_history: &[crate::types::SignedLedgerUpdate],
    block_oracle: &dyn BlockOracle,
) -> Result<u64, String> {
    #[cfg(feature = "twins")]
    let outermost = crate::twins::enter();
    let plain = verify_uncredited_onchain_plain(proof, accused_history, block_oracle);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        crate::twins::again("verify_uncredited_onchain", Some(proof), true, &crate::twins::verdict(&plain), &|p, m| {
            let _ = (&p, &m);
            let got = verify_uncredited_onchain_plain(p.unwrap_or(proof), &crate::twins::updates(accused_history, m), block_oracle);
            crate::twins::verdict(&got)
        });
    }
    plain
}

#[allow(clippy::too_many_arguments)]
fn verify_uncredited_onchain_plain(
    proof: &FraudProof,
    accused_history: &[crate::types::SignedLedgerUpdate],
    block_oracle: &dyn BlockOracle,
) -> Result<u64, String> {
    judge_uncredited_onchain(proof, accused_history, block_oracle).map_err(|e| e.to_string())
}

/// The accusation: the operator signed a funding offer and a quorum member cosigned it, a transaction
/// paid the offer's address, no less than its minimum, by its deadline, and the operator signed an update its ledger's governing
/// `service_response_blocks` later without having credited it.
///
/// Every party to it is checked, since the proof can come from anyone (DEP-06 §The cosigner,
/// §The payment): the operator signed the offer ([`check_offer_signatures`]), the cosigner sat in a quorum of the accused's by the time of the payment, and
/// the output is in the named block of the verifier's own chain, paying the offer's address the
/// stated amount. `accused_history` is the ledger's own chain from sequence 0.
pub fn judge_uncredited_onchain(
    proof: &FraudProof,
    accused_history: &[crate::types::SignedLedgerUpdate],
    block_oracle: &dyn BlockOracle,
) -> Result<u64, Unproven> {
    #[cfg(feature = "twins")]
    let outermost = crate::twins::enter();
    let plain = judge_uncredited_onchain_plain(proof, accused_history, block_oracle);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        crate::twins::again("judge_uncredited_onchain", Some(proof), true, &crate::twins::verdict(&plain), &|p, m| {
            let _ = (&p, &m);
            let got = judge_uncredited_onchain_plain(p.unwrap_or(proof), &crate::twins::updates(accused_history, m), block_oracle);
            crate::twins::verdict(&got)
        });
    }
    plain
}

#[allow(clippy::too_many_arguments)]
fn judge_uncredited_onchain_plain(
    proof: &FraudProof,
    accused_history: &[crate::types::SignedLedgerUpdate],
    block_oracle: &dyn BlockOracle,
) -> Result<u64, Unproven> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    use bitcoin::secp256k1::PublicKey;
    use std::str::FromStr;

    let FraudEvidence::UncreditedOnchain {
        deposit_id,
        descriptor,
        funding_address,
        accused_operator_pubkey,
        deadline_block,
        cosigner_pubkey,
        txid,
        vout,
        amount_sats,
        confirmed_at_block_hash,
        // Never read (DEP-06): a carried value let anyone lower it and frame an honest operator.
        required_confirmations: _,
        proof_sequence,
        ..
    } = &proof.evidence
    else {
        return Err("verify_uncredited_onchain: wrong evidence type".into());
    };

    let txid_bytes = parse_hex32(txid, "txid")?;
    let accused_op_pk = PublicKey::from_str(accused_operator_pubkey)
        .map_err(|e| format!("invalid accused_operator_pubkey: {}", e))?;
    let cosigner_pk = PublicKey::from_str(cosigner_pubkey)
        .map_err(|e| format!("invalid cosigner_pubkey: {}", e))?;
    let script = offer_address_script(funding_address)?;

    // (0) the offer: the accused's, its descriptor the deposit's, its signatures valid.
    if !accused_is(&proof.accused, &accused_op_pk) {
        return Err("the offer is not the accused's".into());
    }
    let deposit_id_bytes: [u8; 16] = hex::decode(deposit_id)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("deposit_id: expected 16 hex bytes")?;
    if crate::types::compute_deposit_id(descriptor) != deposit_id_bytes {
        return Err("descriptor does not hash to the offer's deposit_id".into());
    }
    let least = check_offer_signatures(proof, false)?;

    // (1) the proof update exists; it is dated by its signed block_height (DEP-02).
    let proof_update = accused_history
        .iter()
        .find(|u| u.sequence_number == *proof_sequence)
        .ok_or_else(|| format!("proof_sequence {} not in accused history", proof_sequence))?;

    // (2) who cosigned, before anything is asked of the chain.
    check_cosigner(accused_history, proof, &cosigner_pk, proof_update, None)?;

    // (3) no OnchainCredit for this (txid, vout) at seq <= proof_sequence, batched ones included.
    if let Some(seq) =
        onchain_credit_seq(accused_history, &txid_bytes, *vout).filter(|seq| seq <= proof_sequence)
    {
        return Err(format!(
            "OnchainCredit found at seq {} — operator did credit, not fraud",
            seq
        )
        .into());
    }

    // (4) the payment, from our own chain, and the ledger's own terms (governing
    //     service_response_blocks at proof_sequence) after the block it confirmed in, or the
    //     time a credit takes when they are shorter.
    let terms = ledger_credit_terms(accused_history, *proof_sequence, funding_address);
    let (confirmed, paid_script, sats) = chain_payment(
        block_oracle,
        &txid_bytes,
        *vout,
        confirmed_at_block_hash,
        proof_update.block_height.saturating_sub(terms),
    )?;
    if paid_script != script {
        return Err("the payment does not pay the offer's address".into());
    }
    if sats != *amount_sats {
        return Err(
            format!("the payment is {sats} sats, not the {amount_sats} the proof states").into(),
        );
    }
    if sats < least {
        return Err(
            format!("the payment is {sats} sats, below the offer's minimum {least}").into(),
        );
    }
    if confirmed > *deadline_block {
        return Err(format!(
            "the payment confirmed at {confirmed}, after the offer's deadline {deadline_block}"
        )
        .into());
    }
    // Signed, as cl-deposits': a subtraction that stops at 0 read a payment confirmed after the
    // proof update as "0 blocks later", and under terms of 0 that convicted (offer_evidence.json).
    let elapsed = i64::from(proof_update.block_height) - i64::from(confirmed);
    if elapsed < i64::from(terms) {
        return Err(format!(
            "proof_sequence block {} only {} blocks past funding block {}; the ledger's terms need {}",
            proof_update.block_height, elapsed, confirmed, terms
        )
        .into());
    }

    // (5) the cosigner was seated by the time of the payment: no offer precedes its signer.
    check_cosigner(
        accused_history,
        proof,
        &cosigner_pk,
        proof_update,
        Some(confirmed),
    )?;
    Ok(sats)
}

/// DEP-20 §8.3: the newest `QuorumBegin` in `source_history` (ascending) that migrated, and the
/// `DormancyNotice` before it carrying the accept: (qb update, notice update).
pub fn latest_migration(
    source_history: &[crate::types::SignedLedgerUpdate],
) -> Option<(
    crate::types::SignedLedgerUpdate,
    crate::types::SignedLedgerUpdate,
)> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    let mut qb = None;
    for u in source_history.iter().rev() {
        // Only a QuorumBegin (12) or a DormancyNotice (102) can match: read the discriminant (the
        // first TLV record, tag 0 length 1, in every canonical encoding) before decoding the rest.
        if !matches!(u.message.get(..3), Some([0, 1, 12]) | Some([0, 1, 102])) {
            continue;
        }
        match (LedgerOperation::tlv_decode(&u.message), &qb) {
            (
                Ok(LedgerOperation::QuorumBegin {
                    migration_manifest, ..
                }),
                None,
            ) if !migration_manifest.is_empty() => qb = Some(u.clone()),
            (
                Ok(LedgerOperation::DormancyNotice {
                    dormancy_accept: Some(_),
                    ..
                }),
                Some(q),
            ) => return Some((q.clone(), u.clone())),
            _ => {}
        }
    }
    None
}

/// DEP-05: the service deadline when no member of the governing quorum declared one.
pub const DEFAULT_SERVICE_RESPONSE_BLOCKS: u32 = 72;

/// The receiver's own terms at `at_seq`: the largest `service_response_blocks` its members
/// declared (QuorumAddMember) among the members of the QuorumBegin governing `at_seq`; the default
/// if none. Never a value carried by a proof.
pub fn governing_service_response_blocks(
    history: &[crate::types::SignedLedgerUpdate],
    at_seq: u64,
) -> u32 {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    let mut declared: std::collections::HashMap<bitcoin::secp256k1::PublicKey, u32> =
        std::collections::HashMap::new();
    let mut members: Vec<bitcoin::secp256k1::PublicKey> = Vec::new();
    for u in history.iter().filter(|u| u.sequence_number <= at_seq) {
        match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::QuorumAddMember {
                quorum_member,
                service_response_blocks: Some(v),
                ..
            }) => {
                declared.insert(quorum_member, v);
            }
            Ok(LedgerOperation::QuorumBegin { quorum_members, .. }) => {
                members = quorum_members.iter().map(|m| m.pubkey).collect();
            }
            _ => {}
        }
    }
    members
        .iter()
        .filter_map(|m| declared.get(m).copied())
        .max()
        .unwrap_or(DEFAULT_SERVICE_RESPONSE_BLOCKS)
}

/// Whether `proof` is of a migration its receiver did not credit.
pub fn is_migration_proof(proof: &FraudProof) -> bool {
    matches!(proof.evidence, FraudEvidence::UncreditedMigration { .. })
}

/// The blocks whoever judges `proof` leaves the accused, whose `history` this is, to answer it, from
/// when it could first judge it (cl-deposits docs/RULINGS.md 16): for migration evidence the
/// accused's own `service_response_blocks` at the accept, for any other none.
pub fn answer_window(proof: &FraudProof, history: &[crate::types::SignedLedgerUpdate]) -> u32 {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    let FraudEvidence::UncreditedMigration {
        source_notice_update,
        ..
    } = &proof.evidence
    else {
        return 0;
    };
    let dec = |b: &[u8]| crate::types::SignedLedgerUpdate::tlv_decode(b).ok();
    let accept = hex::decode(source_notice_update)
        .ok()
        .and_then(|b| dec(&b))
        .and_then(|n| LedgerOperation::tlv_decode(&n.message).ok())
        .and_then(|op| match op {
            LedgerOperation::DormancyNotice {
                dormancy_accept, ..
            } => dec(&dormancy_accept?),
            _ => None,
        });
    accept.map_or(DEFAULT_SERVICE_RESPONSE_BLOCKS, |a| {
        governing_service_response_blocks(history, a.sequence_number)
    })
}

/// `history` resolves the migration with a `MigrationCredit` (DEP-20 §8.3) naming a source
/// QuorumBegin of the same rotation (`txid`) and `migration_vout` (`vout`) at or before
/// `upto_seq`; the fold credits exactly the migrated entries.
pub fn migration_credited(
    _migrated: &[crate::messages::ManifestEntry],
    history: &[crate::types::SignedLedgerUpdate],
    upto_seq: u64,
    txid: [u8; 32],
    vout: u32,
) -> bool {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    history
        .iter()
        .filter(|u| u.sequence_number <= upto_seq)
        .any(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::MigrationCredit {
                source_qb_update, ..
            }) => crate::types::SignedLedgerUpdate::tlv_decode(&source_qb_update)
                .ok()
                .and_then(|q| LedgerOperation::tlv_decode(&q.message).ok())
                .is_some_and(|op| {
                    matches!(op, LedgerOperation::QuorumBegin { new_outpoint_txid, migration_vout, .. }
                        if new_outpoint_txid == txid && migration_vout == Some(vout))
                }),
            _ => false,
        })
}

/// DEP-20 §8.3 producer: an `UncreditedOnchainPayment` (migration evidence) against the receiver
/// of `source_history`'s latest migration, if `receiver_history` (ascending) has an update signed
/// its own `service_response_blocks` or more after `confirmed_height` (the rotation's block) while
/// some migrated entry is uncredited. Mirrors cl-deposits' `uncredited-migration-proof`.
pub fn uncredited_migration_proof(
    source_history: &[crate::types::SignedLedgerUpdate],
    receiver_history: &[crate::types::SignedLedgerUpdate],
    confirmed_block_hash: [u8; 32],
    confirmed_height: u32,
) -> Option<FraudProof> {
    use crate::messages::LedgerOperation;
    use crate::tlv::{TlvDecode, TlvEncode};
    let (qu, nu) = latest_migration(source_history)?;
    let Ok(LedgerOperation::QuorumBegin {
        migration_manifest,
        migration_vout: Some(vout),
        new_outpoint_txid,
        ..
    }) = LedgerOperation::tlv_decode(&qu.message)
    else {
        return None;
    };
    let Ok(LedgerOperation::DormancyNotice {
        dormancy_accept: Some(accept),
        ..
    }) = LedgerOperation::tlv_decode(&nu.message)
    else {
        return None;
    };
    let au = crate::types::SignedLedgerUpdate::tlv_decode(&accept).ok()?;
    let srb = governing_service_response_blocks(receiver_history, au.sequence_number);
    let pu = receiver_history
        .iter()
        .rfind(|u| u.block_height >= confirmed_height.saturating_add(srb))?;
    if migration_credited(
        &migration_manifest,
        receiver_history,
        pu.sequence_number,
        new_outpoint_txid,
        vout,
    ) {
        return None;
    }
    Some(FraudProof {
        proof_type: FraudProofType::UncreditedOnchainPayment,
        accused: hex::encode(au.operator_id.serialize()),
        ledger_id: hex::encode(au.ledger_id),
        evidence: FraudEvidence::UncreditedMigration {
            source_notice_update: hex::encode(nu.tlv_encode()),
            source_qb_update: hex::encode(qu.tlv_encode()),
            proof_update: hex::encode(pu.tlv_encode()),
            confirmed_at_block_hash: confirmed_block_hash,
            source_chain: Vec::new(),
        },
    })
}

/// DEP-06: a MigrationCredit after `after_seq`, at or before `upto_seq`, resolving the migration
/// `txid`:`vout`.
fn residue_credited(
    history: &[crate::types::SignedLedgerUpdate],
    after_seq: u64,
    upto_seq: u64,
    txid: [u8; 32],
    vout: u32,
) -> bool {
    let window: Vec<crate::types::SignedLedgerUpdate> = history
        .iter()
        .filter(|u| u.sequence_number > after_seq)
        .cloned()
        .collect();
    migration_credited(&[], &window, upto_seq, txid, vout)
}

/// Shared by the producer and verifier of `UnhonouredObligation`: the ledger replayed before the
/// acquire, and the source evidence checked against it (the migration dangled at the custody
/// change). Returns (evidence, prefix).
fn obligation_context(
    history: &[crate::types::SignedLedgerUpdate],
    acquire: &crate::types::SignedLedgerUpdate,
    notice_bytes: &[u8],
    qb_bytes: &[u8],
) -> Result<
    (
        crate::types::MigrationEvidence,
        crate::types::AcceptState,
        Vec<crate::types::SignedLedgerUpdate>,
    ),
    String,
> {
    let mut prefix: Vec<crate::types::SignedLedgerUpdate> = history
        .iter()
        .filter(|u| u.sequence_number < acquire.sequence_number)
        .cloned()
        .collect();
    prefix.sort_by_key(|u| u.sequence_number);
    let refs: Vec<&crate::types::SignedLedgerUpdate> = prefix.iter().collect();
    let l = replay_canonical(&refs)?;
    let a = l
        .dormancy_accept
        .clone()
        .ok_or("no accept before the custody change")?;
    let ev = crate::types::migration_evidence(&l.ledger_id, notice_bytes, qb_bytes)?;
    if !(ev.to_us
        && ev.manifest_hash == a.manifest_hash
        && !a.resolved
        && ev.qb_update.block_height < a.expires)
    {
        return Err("the migration was not dangling at the custody change".into());
    }
    Ok((ev, a, prefix))
}

/// What an obligation's evidence owes: the entries, and the payment (txid, vout) or migration
/// outpoint used to find a credit after the acquire.
struct Owed {
    entries: Vec<crate::messages::ManifestEntry>,
    txid: [u8; 32],
    vout: u32,
    payment: bool,
    prefix: Vec<crate::types::SignedLedgerUpdate>,
}

/// The obligation an UnhonouredObligation names: a migration (`notice`, `qb` TLV) or a payment
/// (`uncredited_proof` JSON, verified against the history before the acquire when `oracle`).
fn obligation_owed(
    history: &[crate::types::SignedLedgerUpdate],
    acquire: &crate::types::SignedLedgerUpdate,
    notice: &[u8],
    qb: &[u8],
    uncredited_proof: &str,
    oracle: Option<(&dyn BlockOracle, &dyn LedgerProvider)>,
) -> Result<Owed, String> {
    if !uncredited_proof.is_empty() {
        let proof: FraudProof =
            serde_json::from_str(uncredited_proof).map_err(|e| format!("uncredited_proof: {e}"))?;
        let FraudEvidence::UncreditedOnchain {
            deposit_id,
            descriptor,
            txid,
            vout,
            amount_sats,
            ..
        } = &proof.evidence
        else {
            return Err("not offer evidence".into());
        };
        let mut sats = *amount_sats;
        if proof.ledger_id != hex::encode(acquire.ledger_id) {
            return Err("not offer evidence against this ledger".into());
        }
        let mut prefix: Vec<crate::types::SignedLedgerUpdate> = history
            .iter()
            .filter(|u| u.sequence_number < acquire.sequence_number)
            .cloned()
            .collect();
        prefix.sort_by_key(|u| u.sequence_number);
        if let Some((o, _)) = oracle {
            sats = verify_uncredited_onchain(&proof, &prefix, o).map_err(|e| {
                format!("the payment proof does not verify before the custody change: {e}")
            })?;
        }
        let dep: [u8; 16] = hex::decode(deposit_id)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("deposit_id: expected 16 hex bytes")?;
        return Ok(Owed {
            entries: vec![crate::messages::ManifestEntry {
                deposit_id: dep,
                amount: sats.saturating_mul(1000),
                fees: Default::default(),
                descriptor: descriptor.clone(),
            }],
            txid: parse_hex32(txid, "txid")?,
            vout: *vout,
            payment: true,
            prefix,
        });
    }
    let (ev, accept, prefix) = obligation_context(history, acquire, notice, qb)?;
    // The producer's own pass reads no chain: what it makes is verified before it goes out.
    if let Some((o, l)) = oracle {
        migration_fault(
            &accept,
            &ev,
            &|vout| migration_output(o, &ev, vout),
            &|qb| l.vault_script(qb),
        )
        .map_err(|e| match e {
            Unproven::Invalid(e) => format!("the migration was not owed: {e}"),
            e => e.to_string(),
        })?;
    }
    Ok(Owed {
        entries: ev.migrated,
        txid: ev.txid,
        vout: ev.vout,
        payment: false,
        prefix,
    })
}

/// A migration is owed at a custody change only if the confiscation swept its output (DEP-06 "the
/// dangling set"), which is also what proves there was one: the source's signature alone would let
/// it bill the new operator for a rotation it never made. A payment is proven by its own evidence.
fn obligation_dangled(owed: &Owed, confiscation_tx: &bitcoin::Transaction) -> bool {
    use bitcoin::hashes::Hash;
    owed.payment
        || confiscation_tx.input.iter().any(|i| {
            i.previous_output.txid.to_byte_array() == owed.txid
                && i.previous_output.vout == owed.vout
        })
}

/// A credit of the obligation after `after_seq`, at or before `upto_seq`: an OnchainCredit of the
/// payment, whole (the winner's reserves were held to it, so it has no want of room to plead, as an
/// operator paid more than it offered has, DEP-10 §Completion), or a MigrationCredit resolving the
/// migration.
fn obligation_credited(
    history: &[crate::types::SignedLedgerUpdate],
    owed: &Owed,
    after_seq: u64,
    upto_seq: u64,
) -> bool {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    if !owed.payment {
        return residue_credited(history, after_seq, upto_seq, owed.txid, owed.vout);
    }
    fn hit(op: &LedgerOperation, txid: [u8; 32], vout: u32, least: u64) -> bool {
        match op {
            LedgerOperation::OnchainCredit {
                txid: t,
                vout: v,
                amount,
                ..
            } => credits_txid(t, &txid) && *v == vout && *amount >= least,
            LedgerOperation::Batch(inner) => inner.iter().any(|o| hit(o, txid, vout, least)),
            _ => false,
        }
    }
    let whole = owed.entries.iter().map(|e| e.amount).sum();
    history
        .iter()
        .filter(|u| u.sequence_number > after_seq && u.sequence_number <= upto_seq)
        .filter_map(|u| LedgerOperation::tlv_decode(&u.message).ok())
        .any(|op| hit(&op, owed.txid, owed.vout, whole))
}

/// The chain an operator signed through `tip`: `tip`, then each update whose chain hash is the
/// previous one's `previous_hash`, back to sequence 0, oldest first. `pool` holds the candidates
/// (a replica's history, and updates of the ledger fetched from the relay); `None` when a link is
/// missing. A proof 11's history is the chain that ends at its `proof_update`: the base up to the
/// fork point, then the winner's fork, which a member that lost the lottery does not follow
/// (DEP-06, regtest 2026-10-14).
pub fn chain_through(
    pool: &[crate::types::SignedLedgerUpdate],
    tip: &crate::types::SignedLedgerUpdate,
) -> Option<Vec<crate::types::SignedLedgerUpdate>> {
    let by_hash: std::collections::HashMap<[u8; 32], &crate::types::SignedLedgerUpdate> =
        pool.iter().map(|u| (u.chain_hash(), u)).collect();
    let mut out = vec![tip.clone()];
    let mut cur = tip;
    while cur.sequence_number > 0 {
        let prev = by_hash.get(&cur.previous_hash)?;
        if prev.sequence_number + 1 != cur.sequence_number {
            return None;
        }
        out.push((*prev).clone());
        cur = prev;
    }
    out.reverse();
    Some(out)
}

/// DEP-06 §Residue: the block a new operator's residue is due at. Nothing is credited before its
/// `QuorumBegin`, so one whose quorum took most of the time keeps half of it from there.
/// Vector: `winner_residue.json`, `due`.
pub fn residue_due(
    acquire_height: u32,
    service_response_blocks: u32,
    quorum_begin_height: u32,
) -> u32 {
    acquire_height
        .saturating_add(service_response_blocks)
        .max(quorum_begin_height.saturating_add(service_response_blocks.div_ceil(2)))
}

/// The first `QuorumBegin` after the `DisputeAcquire` at `acquired`.
pub fn acquirer_quorum_begin(
    history: &[crate::types::SignedLedgerUpdate],
    acquired: u64,
) -> Option<&crate::types::SignedLedgerUpdate> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    history
        .iter()
        .filter(|u| u.sequence_number > acquired)
        .filter(|u| {
            matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::QuorumBegin { .. })
            )
        })
        .min_by_key(|u| u.sequence_number)
}

/// The payment an `ObligationRecord` carries, as proof JSON.
fn recorded_payment(u: &crate::types::SignedLedgerUpdate) -> Option<Vec<u8>> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    match LedgerOperation::tlv_decode(&u.message) {
        Ok(LedgerOperation::ObligationRecord {
            uncredited_proof, ..
        }) => uncredited_proof,
        _ => None,
    }
}

/// The `QuorumBegin` whose vault was confiscated before the custody change at `acquired`: its
/// sequence and the quorum it seated.
fn confiscated_quorum(
    history: &[crate::types::SignedLedgerUpdate],
    acquired: u64,
) -> Option<(u64, Vec<bitcoin::secp256k1::PublicKey>)> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    history
        .iter()
        .filter(|u| u.sequence_number < acquired)
        .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::QuorumBegin { quorum_members, .. }) => Some((
                u.sequence_number,
                quorum_members.iter().map(|m| m.pubkey).collect(),
            )),
            _ => None,
        })
        .max_by_key(|(seq, _)| *seq)
}

/// The uncredited payments, as proof JSON, any member of the confiscated vault's quorum has
/// recorded among `forks`, other forks of the ledger. One not among [`recorded_payments`] is no duty
/// of the winner's: it is told of it.
pub fn noted_payments(
    history: &[crate::types::SignedLedgerUpdate],
    acquired: u64,
    forks: &[crate::types::SignedLedgerUpdate],
) -> Vec<Vec<u8>> {
    let members = confiscated_quorum(history, acquired).map_or(Vec::new(), |(_, m)| m);
    forks
        .iter()
        .filter(|u| members.iter().any(|m| same_x(m, &u.operator_id)))
        .filter_map(|u| recorded_payment(u).map(|json| (u, json)))
        .filter(|(u, _)| u.verify_operator_signature().is_ok())
        .map(|(_, json)| json)
        .collect()
}

/// The uncredited payments on record for the custody change at `acquired`, as proof JSON
/// (DEP-06 §Residue; ruled 2026-12-16): on the custodian's own chain since the `QuorumBegin` whose
/// vault was confiscated, then beneath the arms the claimed lottery drew among, from `forks`, every
/// update of the ledger's other forks, whole. `counted` is what the claim's leaf names
/// (`tapscript_reserves::claim_members`), each key with its commitment.
///
/// A record is beneath an arm when `previous_hash` leads from the arm back to it, all in its
/// author's signed updates, and on to a `DisputeEnter` of the dispute over that vault; an arm that
/// leads to none has nothing beneath it. Where one key signed several arms of one commitment the
/// chain cannot say which was drawn, and only what is beneath each of them counts: the signer alone
/// can bring that about, and a second fork adds nothing to what the winner had to read.
pub fn recorded_payments(
    history: &[crate::types::SignedLedgerUpdate],
    acquired: u64,
    forks: &[crate::types::SignedLedgerUpdate],
    counted: &[(bitcoin::XOnlyPublicKey, [u8; 20])],
) -> Vec<Vec<u8>> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    use crate::types::SignedLedgerUpdate;
    let (vault, members) =
        confiscated_quorum(history, acquired).map_or((None, Vec::new()), |(s, m)| (Some(s), m));
    let mut out: Vec<Vec<u8>> = history
        .iter()
        .filter(|u| u.sequence_number < acquired && vault.is_none_or(|v| u.sequence_number > v))
        .filter_map(recorded_payment)
        .collect();
    for (key, commitment) in counted {
        let own: std::collections::HashMap<[u8; 32], &SignedLedgerUpdate> = forks
            .iter()
            .filter(|u| members.iter().any(|m| same_x(m, &u.operator_id)))
            .filter(|u| u.operator_id.x_only_public_key().0 == *key)
            .map(|u| (u.chain_hash(), u))
            .collect();
        let mut beneath: Option<Vec<Vec<u8>>> = None;
        for arm in own.values() {
            match LedgerOperation::tlv_decode(&arm.message) {
                Ok(LedgerOperation::DisputeArmed {
                    commitment_hash, ..
                }) if commitment_hash == *commitment && arm.verify_operator_signature().is_ok() => {
                }
                _ => continue,
            }
            let (mut at, mut chain, mut entered) = (Some(*arm), Vec::new(), None);
            while let Some(u) = at.filter(|u| u.verify_operator_signature().is_ok()) {
                if let Ok(LedgerOperation::DisputeEnter {
                    last_valid_sequence,
                    ..
                }) = LedgerOperation::tlv_decode(&u.message)
                {
                    entered = Some(last_valid_sequence);
                    break;
                }
                chain.extend(recorded_payment(u));
                at = own.get(&u.previous_hash).copied();
            }
            match entered {
                None => chain.clear(),
                Some(at) if vault.is_none_or(|v| at >= v) && at < acquired => {}
                // an arm of another dispute
                Some(_) => continue,
            }
            beneath = Some(match beneath {
                None => chain,
                Some(b) => b.into_iter().filter(|j| chain.contains(j)).collect(),
            });
        }
        out.extend(beneath.unwrap_or_default());
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|j| seen.insert(j.clone()));
    out
}

/// DEP-06 producer: an `UnhonouredObligation` against the new operator (`acquire`'s custodian)
/// whose `history` (ascending) has an update past the residue's deadline ([`residue_due`]) without
/// crediting it — of a dangling migration (`notice`, `qb`) or a proven-uncredited payment
/// (`uncredited_proof`, its JSON; one of `records`, [`recorded_payments`]) — that
/// `confiscation_tx` did not pay.
/// Mirrors cl-deposits' `unhonoured-obligation-proof`.
pub fn unhonoured_obligation_proof(
    history: &[crate::types::SignedLedgerUpdate],
    acquire: &crate::types::SignedLedgerUpdate,
    confiscation_tx: &bitcoin::Transaction,
    notice: Option<&crate::types::SignedLedgerUpdate>,
    qb: Option<&crate::types::SignedLedgerUpdate>,
    uncredited_proof: Option<&str>,
    records: &[Vec<u8>],
) -> Option<FraudProof> {
    use crate::messages::LedgerOperation;
    use crate::tlv::{TlvDecode, TlvEncode};
    let notice_b = notice.map(|u| u.tlv_encode()).unwrap_or_default();
    let qb_b = qb.map(|u| u.tlv_encode()).unwrap_or_default();
    let up = uncredited_proof.unwrap_or("");
    let owed = obligation_owed(history, acquire, &notice_b, &qb_b, up, None).ok()?;
    if !obligation_dangled(&owed, confiscation_tx)
        || crate::types::unpaid_entries(&owed.entries, confiscation_tx).is_empty()
    {
        return None;
    }
    if owed.payment {
        // byte for byte, as in [`verify_unhonoured_obligation`]
        if !records.iter().any(|r| r == up.as_bytes()) {
            return None;
        }
    }
    let srb = governing_service_response_blocks(history, acquire.sequence_number);
    let begun = acquirer_quorum_begin(history, acquire.sequence_number)?;
    let due = residue_due(acquire.block_height, srb, begun.block_height);
    let pu = history
        .iter()
        .rfind(|u| u.sequence_number > begun.sequence_number && u.block_height >= due)?;
    if obligation_credited(history, &owed, acquire.sequence_number, pu.sequence_number) {
        return None;
    }
    let Ok(LedgerOperation::DisputeAcquire { new_custodian, .. }) =
        LedgerOperation::tlv_decode(&acquire.message)
    else {
        return None;
    };
    Some(FraudProof {
        proof_type: FraudProofType::UnhonouredObligation,
        accused: hex::encode(new_custodian.serialize()),
        ledger_id: hex::encode(acquire.ledger_id),
        evidence: FraudEvidence::UnhonouredObligation {
            source_notice_update: hex::encode(&notice_b),
            source_qb_update: hex::encode(&qb_b),
            uncredited_proof: up.to_string(),
            acquire_update: hex::encode(acquire.tlv_encode()),
            confiscation_tx: bitcoin::consensus::encode::serialize_hex(confiscation_tx),
            proof_update: hex::encode(pu.tlv_encode()),
        },
    })
}

/// Verify an `UnhonouredObligation` (DEP-06 §Confiscation obligations): the accused took custody
/// (a DisputeAcquire naming the confiscation), a dangling migration's residue was not paid by
/// that confiscation, and the accused began a quorum and signed `proof_update` past the residue's
/// deadline ([`residue_due`]) without crediting it. A payment must be on record
/// ([`recorded_payments`], which `records` answers for the custody change, or why it cannot yet): one
/// proven later is nothing the accused could have known of.
pub fn verify_unhonoured_obligation(
    proof: &FraudProof,
    history: &[crate::types::SignedLedgerUpdate],
    records: &dyn Fn(&crate::types::SignedLedgerUpdate) -> Result<Vec<Vec<u8>>, String>,
    block_oracle: &dyn BlockOracle,
    ledgers: &dyn LedgerProvider,
) -> Result<(), String> {
    #[cfg(feature = "twins")]
    let outermost = crate::twins::enter();
    let plain = verify_unhonoured_obligation_plain(proof, history, records, block_oracle, ledgers);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        crate::twins::again("verify_unhonoured_obligation", Some(proof), true, &crate::twins::verdict(&plain), &|p, m| {
            let _ = (&p, &m);
            let got = verify_unhonoured_obligation_plain(p.unwrap_or(proof), &crate::twins::updates(history, m), records, block_oracle, &crate::twins::Copies { inner: ledgers, mode: m });
            crate::twins::verdict(&got)
        });
    }
    plain
}

#[allow(clippy::too_many_arguments)]
fn verify_unhonoured_obligation_plain(
    proof: &FraudProof,
    history: &[crate::types::SignedLedgerUpdate],
    records: &dyn Fn(&crate::types::SignedLedgerUpdate) -> Result<Vec<Vec<u8>>, String>,
    block_oracle: &dyn BlockOracle,
    ledgers: &dyn LedgerProvider,
) -> Result<(), String> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    use crate::types::SignedLedgerUpdate;
    let FraudEvidence::UnhonouredObligation {
        source_notice_update,
        source_qb_update,
        uncredited_proof,
        acquire_update,
        confiscation_tx,
        proof_update,
    } = &proof.evidence
    else {
        return Err("verify_unhonoured_obligation: wrong evidence type".into());
    };
    let dec = |h: &str, what: &str| -> Result<SignedLedgerUpdate, String> {
        SignedLedgerUpdate::tlv_decode(&hex::decode(h).map_err(|e| format!("{what}: {e}"))?)
            .map_err(|e| format!("{what}: {e:?}"))
    };
    let au = dec(acquire_update, "acquire_update")?;
    let pu = dec(proof_update, "proof_update")?;
    let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(
        &hex::decode(confiscation_tx).map_err(|e| format!("confiscation_tx: {e}"))?,
    )
    .map_err(|e| format!("confiscation_tx: {e}"))?;
    let in_history = |u: &SignedLedgerUpdate| {
        history
            .iter()
            .any(|h| h.sequence_number == u.sequence_number && h.chain_hash() == u.chain_hash())
    };
    let Ok(LedgerOperation::DisputeAcquire {
        new_custodian,
        confiscation_txid,
        ..
    }) = LedgerOperation::tlv_decode(&au.message)
    else {
        return Err(
            "acquire_update is not the accused's custody change naming this confiscation".into(),
        );
    };
    use bitcoin::hashes::Hash;
    if !in_history(&au)
        || !accused_is(&proof.accused, &new_custodian)
        || confiscation_txid != Some(tx.compute_txid().to_byte_array())
    {
        return Err(
            "acquire_update is not the accused's custody change naming this confiscation".into(),
        );
    }
    let owed = obligation_owed(
        history,
        &au,
        &hex::decode(source_notice_update).map_err(|e| e.to_string())?,
        &hex::decode(source_qb_update).map_err(|e| e.to_string())?,
        uncredited_proof,
        Some((block_oracle, ledgers)),
    )?;
    let prefix = &owed.prefix;
    let vault = prefix
        .iter()
        .rev()
        .find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::QuorumBegin {
                new_outpoint_txid,
                new_outpoint_vout,
                ..
            }) => Some((new_outpoint_txid, new_outpoint_vout)),
            _ => None,
        });
    let in0 = tx.input.first().ok_or("confiscation_tx has no input")?;
    if vault
        != Some((
            in0.previous_output.txid.to_byte_array(),
            in0.previous_output.vout,
        ))
    {
        return Err("confiscation_tx does not spend the ledger's vault".into());
    }
    if !obligation_dangled(&owed, &tx) {
        return Err("the confiscation did not sweep the migration output: it was not owed".into());
    }
    if crate::types::unpaid_entries(&owed.entries, &tx).is_empty() {
        return Err("the confiscation paid every entry: no residue".into());
    }
    if pu.verify_operator_signature().is_err()
        || !accused_is(&proof.accused, &pu.operator_id)
        || pu.ledger_id != au.ledger_id
        || !in_history(&pu)
    {
        return Err("proof_update is not the accused's update in its history".into());
    }
    // DEP-02: both dated by their signed heights.
    let (ah, ph) = (au.block_height, pu.block_height);
    let srb = governing_service_response_blocks(history, au.sequence_number);
    if i64::from(ph) - i64::from(ah) < i64::from(srb) {
        return Err(format!(
            "the proof update is fewer than {srb} blocks after the custody change"
        ));
    }
    let begun = acquirer_quorum_begin(history, au.sequence_number)
        .filter(|b| b.sequence_number < pu.sequence_number)
        .ok_or("the accused has begun no quorum before the proof update: no residue is due yet")?;
    if ph < residue_due(ah, srb, begun.block_height) {
        return Err(format!(
            "the proof update is fewer than {} blocks after the accused's QuorumBegin",
            srb.div_ceil(2)
        ));
    }
    if obligation_credited(history, &owed, au.sequence_number, pu.sequence_number) {
        return Err("the residue was credited: not fraud".into());
    }
    let holds = |r: &[Vec<u8>]| r.iter().any(|r| r == uncredited_proof.as_bytes());
    if owed.payment
        && !holds(&recorded_payments(history, au.sequence_number, &[], &[]))
        && !holds(&records(&au).map_err(|e| format!("{NO_VERDICT}{e}"))?)
    {
        // Byte for byte: the record is what the accused had to judge, and one of the same payment
        // under an offer nobody signed, or with another amount, showed it nothing owed. A fork that carries the record may yet reach us
        return Err(format!(
            "{NO_VERDICT}the payment is on no record before the custody change that we hold"
        ));
    }
    Ok(())
}

/// DEP-06 ObligationRecord (payment form), self-contained: `json` is an
/// `UncreditedOnchainPayment` proof with offer evidence against `ledger_id`, its descriptor
/// hashing to its deposit_id, signed by the operator it names and by one of `members`. One that
/// carries no operator's signature is read, as recorded forks hold some, and adds nothing: what is
/// owed is judged by [`verify_uncredited_onchain`].
pub fn check_uncredited_record(
    ledger_id: &[u8; 32],
    members: &[bitcoin::secp256k1::PublicKey],
    json: &[u8],
) -> Result<FraudProof, String> {
    use bitcoin::secp256k1::PublicKey;
    use std::str::FromStr;
    let proof: FraudProof =
        serde_json::from_slice(json).map_err(|e| format!("uncredited_proof: {e}"))?;
    let FraudEvidence::UncreditedOnchain {
        deposit_id,
        descriptor,
        cosigner_pubkey,
        ..
    } = &proof.evidence
    else {
        return Err("not an UncreditedOnchainPayment with offer evidence".into());
    };
    if !matches!(proof.proof_type, FraudProofType::UncreditedOnchainPayment)
        || proof.ledger_id != hex::encode(ledger_id)
    {
        return Err("the proof is against another ledger".into());
    }
    let dep: [u8; 16] = hex::decode(deposit_id)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("deposit_id: expected 16 hex bytes")?;
    if crate::types::compute_deposit_id(descriptor) != dep {
        return Err("descriptor does not hash to the offer's deposit_id".into());
    }
    let cosigner = PublicKey::from_str(cosigner_pubkey).map_err(|e| e.to_string())?;
    if !members.contains(&cosigner) {
        return Err("the offer's cosigner is not a member of the ledger's quorum".into());
    }
    check_offer_signatures(&proof, true)?;
    Ok(proof)
}

/// DEP-06 §Migration evidence, the one rule of who builds, cosigns or judges what rests on a
/// source's notice and `QuorumBegin` (`ev`, already bound to one another): the height at which they
/// migrated to `accept`, or why they did not. Anyone can sign such a pair on a ledger of its own, so
/// nothing in it counts but what the accept and the chain bear out:
/// - the source is the one the accept names, the notice's manifest the one it hashes, the migrated
///   entries are of that manifest, each deposit once, within the accepted total, before it expired;
/// - the output (`read`, by its number) pays the accept's address exactly the entries and the
///   premium;
/// - the same transaction pays the vault the `QuorumBegin` declares under its signer's own key
///   (`vault_script`): without it a real migration's output could be signed for again, by anyone,
///   with other amounts.
///
/// Mirrors cl-deposits' `fr:migration-fault`; vector `migration_evidence.json`.
pub fn migration_fault(
    accept: &crate::types::AcceptState,
    ev: &crate::types::MigrationEvidence,
    read: &dyn Fn(u32) -> Result<(u32, Vec<u8>, u64), Unproven>,
    vault_script: &dyn Fn(&crate::types::SignedLedgerUpdate) -> Result<Vec<u8>, Unproven>,
) -> Result<u32, Unproven> {
    use bitcoin::hashes::{sha256, Hash};
    if ev.migrated.is_empty() || !ev.has_vout {
        return Err("the source's QuorumBegin migrates nothing".into());
    }
    if accept.source.is_some_and(|s| s != ev.qb_update.ledger_id) {
        return Err("the updates are not of the source ledger the accept names".into());
    }
    let digest = sha256::Hash::hash(&crate::messages::encode_manifest(&ev.offered)).to_byte_array();
    if ev.offered.is_empty()
        || ev.manifest_hash != accept.manifest_hash
        || digest != accept.manifest_hash
    {
        return Err("the notice does not carry the manifest the accept is for".into());
    }
    if !ev.migrated.iter().all(|m| {
        ev.offered
            .iter()
            .any(|o| o.deposit_id == m.deposit_id && o.descriptor == m.descriptor)
    }) {
        return Err("the QuorumBegin migrates deposits the accepted manifest does not list".into());
    }
    if ev
        .migrated
        .windows(2)
        .any(|w| w[0].deposit_id >= w[1].deposit_id)
    {
        return Err("the migrated deposits are not in ascending order".into());
    }
    let owed = ev
        .migrated
        .iter()
        .fold(ev.premium.unwrap_or(0), |a, m| a.saturating_add(m.amount));
    if owed > accept.total {
        return Err("the migration exceeds the accepted total".into());
    }
    if ev.qb_update.block_height >= accept.expires {
        return Err("the accept had expired when the source rotated".into());
    }
    let vault = vault_script(&ev.qb_update)?;
    let (height, script, sats) = read(ev.vout)?;
    if script != accept.spk {
        return Err(
            "the rotation's migration output does not pay the accept's exit_address".into(),
        );
    }
    if sats != owed / 1000 {
        return Err(format!(
            "the rotation's migration output is {sats} sats, not the {} of its entries and premium",
            owed / 1000
        )
        .into());
    }
    match read(ev.vault_vout) {
        Ok((_, script, _)) if script == vault => Ok(height),
        Err(Unproven::NoVerdict(e)) => Err(Unproven::NoVerdict(e)),
        _ => Err("the transaction does not pay the vault the source's QuorumBegin declares".into()),
    }
}

/// [`migration_fault`]'s reading of `ev`'s transaction in whichever block holds it.
pub fn migration_output(
    oracle: &dyn BlockOracle,
    ev: &crate::types::MigrationEvidence,
    vout: u32,
) -> Result<(u32, Vec<u8>, u64), Unproven> {
    match oracle.output_confirmed(&ev.txid, vout) {
        ChainOutput::Paid {
            height,
            script,
            sats,
        } => Ok((height, script, sats)),
        ChainOutput::Absent | ChainOutput::NoBlock(_) => {
            Err("the migration output is not confirmed".into())
        }
        ChainOutput::Unread(e) => Err(Unproven::NoVerdict(format!(
            "the migration output {}:{vout} was not read: {e}",
            hex::encode(ev.txid)
        ))),
    }
}

/// The most hex of a source ledger's chain a proof we make carries: a relay takes events up to
/// 70 kB, and a proof it refuses convicts nobody.
const CARRIED_CHAIN_HEX: usize = 40_000;

impl FraudProof {
    /// This migration proof with `chain`, its source ledger's updates, beside it, for judges whose
    /// relays withhold that ledger; unchanged when they are too long.
    pub fn with_source_chain(mut self, chain: &[crate::types::SignedLedgerUpdate]) -> Self {
        use crate::tlv::TlvEncode;
        let hexes: Vec<String> = chain.iter().map(|u| hex::encode(u.tlv_encode())).collect();
        if let FraudEvidence::UncreditedMigration { source_chain, .. } = &mut self.evidence {
            if hexes.iter().map(String::len).sum::<usize>() <= CARRIED_CHAIN_HEX {
                *source_chain = hexes;
            }
        }
        self
    }
}

/// The most updates of a source ledger's chain a proof may carry.
pub const MAX_SOURCE_CHAIN: usize = 10_000;

/// Where `updates` stand on `chains`, each a ledger's verified chain: on one of them, or off it (a
/// chain that reaches past them holds another in the place of one), or not told, none reaching
/// that far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnChain {
    On,
    Off,
    Unknown,
}

pub fn on_source_chain(
    chains: &[Vec<crate::types::SignedLedgerUpdate>],
    updates: &[&crate::types::SignedLedgerUpdate],
) -> OnChain {
    let at = |c: &[crate::types::SignedLedgerUpdate], u: &crate::types::SignedLedgerUpdate| {
        c.iter()
            .find(|x| x.sequence_number == u.sequence_number)
            .map(|x| x.chain_hash() == u.chain_hash())
    };
    if chains
        .iter()
        .any(|c| updates.iter().all(|u| at(c, u) == Some(true)))
    {
        OnChain::On
    } else if chains
        .iter()
        .any(|c| updates.iter().all(|u| at(c, u).is_some()))
    {
        OnChain::Off
    } else {
        OnChain::Unknown
    }
}

/// Verify an `UncreditedOnchainPayment` claim with DEP-20 §8.3 migration evidence.
///
/// The accused (receiver) has a `DormancyAccept` on its ledger, which the source's notice carries;
/// the source's `QuorumBegin` consumed that notice and migrated entries of the accepted manifest to
/// the accused, as the verifier's own chain bears out ([`migration_fault`]); both are on the source
/// ledger's verified chain, the ledger the accept names; and the accused signed `proof_update` (in
/// its history) at least its own `service_response_blocks` after the payment, with no
/// `MigrationCredit` of it, then or since ([`LedgerProvider::answers_through`]).
pub fn verify_uncredited_migration(
    proof: &FraudProof,
    accused_history: &[crate::types::SignedLedgerUpdate],
    block_oracle: &dyn BlockOracle,
    ledgers: &dyn LedgerProvider,
) -> Result<(), String> {
    #[cfg(feature = "twins")]
    let outermost = crate::twins::enter();
    let plain = verify_uncredited_migration_plain(proof, accused_history, block_oracle, ledgers);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        crate::twins::again("verify_uncredited_migration", Some(proof), true, &crate::twins::verdict(&plain), &|p, m| {
            let _ = (&p, &m);
            let got = verify_uncredited_migration_plain(p.unwrap_or(proof), &crate::twins::updates(accused_history, m), block_oracle, &crate::twins::Copies { inner: ledgers, mode: m });
            crate::twins::verdict(&got)
        });
    }
    plain
}

#[allow(clippy::too_many_arguments)]
fn verify_uncredited_migration_plain(
    proof: &FraudProof,
    accused_history: &[crate::types::SignedLedgerUpdate],
    block_oracle: &dyn BlockOracle,
    ledgers: &dyn LedgerProvider,
) -> Result<(), String> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    use crate::types::SignedLedgerUpdate;
    let FraudEvidence::UncreditedMigration {
        source_notice_update,
        source_qb_update,
        proof_update,
        confirmed_at_block_hash,
        source_chain,
    } = &proof.evidence
    else {
        return Err("verify_uncredited_migration: wrong evidence type".into());
    };
    let bytes = |h: &str, what: &str| hex::decode(h).map_err(|e| format!("{what}: {e}"));
    let id: [u8; 32] = bytes(&proof.ledger_id, "ledger_id")?
        .try_into()
        .map_err(|_| "ledger_id is not 32 bytes")?;
    let ours = |u: &SignedLedgerUpdate| {
        accused_history
            .iter()
            .any(|h| h.sequence_number == u.sequence_number && h.chain_hash() == u.chain_hash())
    };
    let ev = crate::types::migration_evidence(
        &id,
        &bytes(source_notice_update, "source notice")?,
        &bytes(source_qb_update, "source QuorumBegin")?,
    )?;
    let au = &ev.accept_update;
    let accept = LedgerOperation::tlv_decode(&au.message)
        .ok()
        .and_then(|op| crate::types::AcceptState::of(&op))
        .filter(|_| {
            au.verify_operator_signature().is_ok()
                && accused_is(&proof.accused, &au.operator_id)
        })
        .ok_or("the notice carries no DormancyAccept of the accused's")?;
    if !ours(au) {
        return Err("the accept is not in the accused's history".into());
    }
    // cl-deposits docs/RULINGS.md 15: any ledger could stand for its source.
    if accept.source.is_none() {
        return Err("the accept names no source ledger: it is evidence against nobody".into());
    }
    if !ev.to_us {
        return Err("the source QuorumBegin migrates nothing to the accused".into());
    }
    // The proof update: the accused's signature, its ledger, and in its history (an update
    // that is not is equivocation, a separate proof). Its signed header dates it (DEP-02).
    let pu = SignedLedgerUpdate::tlv_decode(&bytes(proof_update, "proof update")?)
        .map_err(|e| format!("proof update: {e:?}"))?;
    pu.verify_operator_signature()
        .map_err(|e| format!("proof update: {e}"))?;
    if !same_x(&pu.operator_id, &au.operator_id) || pu.ledger_id != au.ledger_id {
        return Err("the proof update is not the accused's signed update on its ledger".into());
    }
    if !ours(&pu) {
        return Err("the proof update is not in the accused's history".into());
    }
    if migration_credited(
        &ev.migrated,
        accused_history,
        pu.sequence_number.max(ledgers.answers_through()),
        ev.txid,
        ev.vout,
    ) {
        return Err("every migrated deposit was credited — not fraud".into());
    }
    let ph = pu.block_height;
    // The deadline is the accused's own terms at the accept, never a carried value.
    let srb = governing_service_response_blocks(accused_history, au.sequence_number);
    let confirmed = migration_fault(
        &accept,
        &ev,
        &|vout| {
            chain_payment(
                block_oracle,
                &ev.txid,
                vout,
                confirmed_at_block_hash,
                ph.saturating_sub(srb),
            )
        },
        &|qb| ledgers.vault_script(qb),
    )
    .map_err(|e| e.to_string())?;
    if i64::from(ph) - i64::from(confirmed) < i64::from(srb) {
        return Err(format!(
            "the proof update is fewer than {srb} blocks (the accused's terms) after {confirmed}"
        ));
    }
    let carried: Vec<SignedLedgerUpdate> = if source_chain.len() <= MAX_SOURCE_CHAIN {
        source_chain
            .iter()
            .map(|h| {
                SignedLedgerUpdate::tlv_decode(&bytes(h, "source_chain")?)
                    .map_err(|e| format!("source_chain: {e:?}"))
            })
            .collect::<Result<_, String>>()?
    } else {
        Vec::new()
    };
    let source = ev.qb_update.ledger_id;
    match on_source_chain(
        &ledgers.source_chains(&source, &carried),
        &[&ev.notice_update, &ev.qb_update],
    ) {
        OnChain::On => Ok(()),
        OnChain::Off => {
            Err("the notice and QuorumBegin are not on the source ledger's chain".into())
        }
        OnChain::Unknown => Err(Unproven::NoVerdict(format!(
            "the source ledger {}'s chain is not read as far as seq {}",
            hex::encode(source),
            ev.qb_update.sequence_number
        ))
        .to_string()),
    }
}

// ============================================================================
// The Broadcast (proof + causal chain, constructed after embedding)
// ============================================================================

/// A fraud proof broadcast containing the proof and the causal chain
/// proving it was embedded before being revealed.
///
/// Broadcast as a Kind 9101 Nostr event. Verifiers walk the chain
/// without needing to search for anything.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FraudBroadcast {
    /// The fraud proof (hashable evidence).
    pub proof: FraudProof,
    /// Where the proof hash was embedded. Required for proof types that
    /// [`FraudProofType::requires_embedding`]; optional, and ignored by
    /// verification, for self-evident types. Absent (or `null`) on the
    /// wire when `None`; the reference omits the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedding: Option<ProofEmbedding>,
    /// Causal chain from the embedding to the accused operator's ledger.
    /// Each link is a co-signed update that entangles one ledger into another.
    /// Empty if embedded directly on the operator's ledger.
    /// One entry if embedded on a quorum member's ledger (the co-signature
    /// on the operator's ledger that includes the member's hash).
    /// Multiple entries for longer paths through the web.
    /// Defaults to empty when absent (self-evident proofs have none).
    #[serde(default)]
    pub causal_chain: Vec<CausalLink>,
}

/// Where the proof hash was embedded in a ledger.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProofEmbedding {
    /// The ledger the hash was embedded in.
    pub ledger_id: String,
    /// Sequence number of the update containing the hash.
    pub sequence: u64,
    /// The content_hash of that update.
    pub update_hash: String,
    /// Which field contains the proof hash (e.g., "transfer_nonce").
    pub field: String,
}

impl ProofEmbedding {
    /// Verify the claimed `proof_hash` is bound into the update at this
    /// embedding's `(ledger_id, sequence)`. Returns true iff the update
    /// is present in `history` at the claimed sequence and its operation
    /// embeds the hash in a field supported by
    /// [`LedgerOperation::embedded_hash`].
    ///
    /// `history` is the caller-provided update list for this embedding's
    /// `ledger_id` — extracted by the caller so this remains a pure
    /// function with no dependency on a ledger registry.
    pub fn verify_in_history(
        &self,
        history: &[crate::types::SignedLedgerUpdate],
        proof_hash: &[u8; 32],
    ) -> bool {
        use crate::messages::LedgerOperation;
        use crate::tlv::TlvDecode;
        history.iter().any(|u| {
            if u.sequence_number != self.sequence {
                return false;
            }
            LedgerOperation::tlv_decode(&u.message)
                .ok()
                .and_then(|op| op.embedded_hash().copied())
                .map(|h| h == *proof_hash)
                .unwrap_or(false)
        })
    }
}

/// A single link in the causal chain.
///
/// Each link is a co-signed update on one ledger that includes
/// `member_ledger_hash` from another ledger, proving temporal ordering.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CausalLink {
    /// The ledger this co-signed update is on.
    pub ledger_id: String,
    /// Sequence number.
    pub sequence: u64,
    /// The content_hash of this update.
    pub update_hash: String,
    /// The member_ledger_hash included in the co-signature.
    /// This hash is from the previous link's ledger (or the embedding ledger).
    pub member_ledger_hash: String,
    /// Which ledger the member_ledger_hash came from.
    pub source_ledger_id: String,
}

/// Provider for ledger histories, supplied by the verifying daemon (or
/// a test mock). Lookups return `None` for unknown ledger IDs.
pub trait LedgerProvider {
    fn ledger_history(&self, ledger_id: &str) -> Option<Vec<crate::types::SignedLedgerUpdate>>;
    /// What the verifier holds beside `ledger_id`'s chain that its operator signed there: the
    /// updates of the `Equivocation`s it has verified (DEP-06 §Acting on a proof, *Two updates
    /// at one sequence*). An `Equivocation` whose update follows one of them is bound to the
    /// ledger ([`verify_equivocation_beside`]).
    fn ledger_beside(&self, _ledger_id: &str) -> Vec<crate::types::SignedLedgerUpdate> {
        Vec::new()
    }
    /// Updates of every fork of `ledger_id` the verifier holds (disputants'
    /// branches). Used where a member's own dispute action matters (DEP-19 §6).
    fn ledger_forks(&self, _ledger_id: &str) -> Vec<crate::types::SignedLedgerUpdate> {
        Vec::new()
    }
    /// The arms the lottery that `acquire`'s claim settled drew among, each key with its commitment
    /// (`tapscript_reserves::claim_members`), from the claim on the verifier's chain; or why it
    /// cannot say yet.
    fn claimed_members(
        &self,
        _acquire: &crate::types::SignedLedgerUpdate,
    ) -> Result<Vec<(bitcoin::XOnlyPublicKey, [u8; 20])>, String> {
        Err("this verifier reads no claim".into())
    }
    /// The verifier's own verified checkpoint of `ledger_id`: a state it replayed from genesis
    /// (never one a peer supplied), whose `chain_tip_hash` binds. The chain-binding verifiers
    /// (Equivocation, NonConformingUpdate, NonConformingCosignature, and a dereliction's
    /// original proof) bind and replay through it when `ledger_history` is pruned below the
    /// genesis. `None`: bind from genesis only.
    fn ledger_checkpoint(&self, _ledger_id: &str) -> Option<crate::types::LedgerState> {
        None
    }
    /// The verified chains (DEP-02 §A reader without a replica) of the source ledger a migration
    /// proof names: what `carried`, the updates the proof brought of it, proves, and the
    /// verifier's own reading. None: no verdict on such a proof.
    fn source_chains(
        &self,
        _ledger_id: &[u8; 32],
        _carried: &[crate::types::SignedLedgerUpdate],
    ) -> Vec<Vec<crate::types::SignedLedgerUpdate>> {
        Vec::new()
    }
    /// The last sequence at which a `MigrationCredit` answers a migration proof (cl-deposits
    /// docs/RULINGS.md 16): any, except that a `DisputeEnter` is judged on the chain it forked from.
    /// What is signed after it answers nothing, or the accused and a majority could undo a dispute
    /// that was right when it was entered.
    fn answers_through(&self) -> u64 {
        u64::MAX
    }
    /// The script of the vault `quorum_begin` declares under its signer's key (DEP-03; built in
    /// deposits-core, `vault_spend::quorum_begin_vault_script`).
    fn vault_script(
        &self,
        _quorum_begin: &crate::types::SignedLedgerUpdate,
    ) -> Result<Vec<u8>, Unproven> {
        Err(Unproven::NoVerdict(
            "this verifier builds no vault script".into(),
        ))
    }
}

impl<F> LedgerProvider for F
where
    F: Fn(&str) -> Option<Vec<crate::types::SignedLedgerUpdate>>,
{
    fn ledger_history(&self, ledger_id: &str) -> Option<Vec<crate::types::SignedLedgerUpdate>> {
        self(ledger_id)
    }
}

/// Top-level fraud-broadcast verifier. Composes:
///   1. Structural sanity (`verify_chain_structure`).
///   2. Embedding presence in the claimed ledger history.
///   3. Causal-link presence at the claimed (ledger, sequence,
///      member_ledger_hash) on each link's ledger.
///   4. Per-type evidence verification (the actual fraud claim).
///
/// Steps 1-3 run only for proof types that
/// [`FraudProofType::requires_embedding`]. A self-evident proof is its own
/// cryptographic evidence of non-conformity, so its embedding (absent, a
/// placeholder, or real) and causal chain are ignored; step 4 always runs.
///
/// Returns `Ok(())` if every applicable layer passes — the broadcast
/// represents real, attributable fraud. Returns the first failure
/// otherwise.
pub fn verify_fraud_broadcast(
    broadcast: &FraudBroadcast,
    ledgers: &dyn LedgerProvider,
    block_oracle: &dyn BlockOracle,
    authorizer: &impl crate::types::Authorizer,
) -> Result<(), String> {
    if broadcast.proof.requires_embedding() {
        verify_embedding_and_causal_chain(broadcast, ledgers)?;
    }
    verify_fraud_evidence(&broadcast.proof, ledgers, block_oracle, authorizer)
}

/// Steps 1-3 of [`verify_fraud_broadcast`]: the broadcast's embedding is
/// present, sits at the claimed sequence of the claimed ledger, and every
/// causal link is present on its ledger.
fn verify_embedding_and_causal_chain(
    broadcast: &FraudBroadcast,
    ledgers: &dyn LedgerProvider,
) -> Result<(), String> {
    // (1) structural (also rejects a missing embedding)
    broadcast.verify_chain_structure()?;
    let embedding = broadcast.embedding.as_ref().ok_or_else(|| {
        format!(
            "{:?} requires an embedding (DEP-06)",
            broadcast.proof.proof_type
        )
    })?;

    let proof_hash = broadcast.proof.proof_hash();

    // (2) embedding in claimed ledger
    let embed_history = ledgers
        .ledger_history(&embedding.ledger_id)
        .ok_or_else(|| {
            format!(
                "embedding ledger {} not available to verifier",
                &embedding.ledger_id[..16.min(embedding.ledger_id.len())]
            )
        })?;
    if !embedding.verify_in_history(&embed_history, &proof_hash) {
        return Err(format!(
            "proof_hash {} not embedded at seq {} on ledger {}",
            hex::encode(&proof_hash[..8]),
            embedding.sequence,
            &embedding.ledger_id[..16.min(embedding.ledger_id.len())]
        ));
    }

    // (3) every causal-chain link is present in its ledger.
    for link in &broadcast.causal_chain {
        let history = ledgers.ledger_history(&link.ledger_id).ok_or_else(|| {
            format!(
                "link ledger {} not available to verifier",
                &link.ledger_id[..16.min(link.ledger_id.len())]
            )
        })?;
        let link_ok = history.iter().any(|u| {
            u.sequence_number == link.sequence
                && u.cosignatures.iter().any(|c| {
                    hex::encode(c.member_ledger_hash) == link.member_ledger_hash
                        && u.cosignature_verifies(c)
                })
        });
        if !link_ok {
            return Err(format!(
                "causal link not found at seq {} on ledger {}",
                link.sequence,
                &link.ledger_id[..16.min(link.ledger_id.len())]
            ));
        }
    }
    Ok(())
}

/// Step 4 of [`verify_fraud_broadcast`]: the per-type evidence check, which
/// runs for every proof type, self-evident or not.
pub fn verify_fraud_evidence(
    proof: &FraudProof,
    ledgers: &dyn LedgerProvider,
    block_oracle: &dyn BlockOracle,
    authorizer: &impl crate::types::Authorizer,
) -> Result<(), String> {
    #[cfg(feature = "twins")]
    let outermost = crate::twins::enter();
    let plain = verify_fraud_evidence_plain(proof, ledgers, block_oracle, authorizer);
    #[cfg(feature = "twins")]
    if outermost.is_some() {
        crate::twins::again("verify_fraud_evidence", Some(proof), true, &crate::twins::verdict(&plain), &|p, m| {
            let _ = (&p, &m);
            let got = verify_fraud_evidence_plain(p.unwrap_or(proof), &crate::twins::Copies { inner: ledgers, mode: m }, block_oracle, authorizer);
            crate::twins::verdict(&got)
        });
    }
    plain
}

#[allow(clippy::too_many_arguments)]
fn verify_fraud_evidence_plain(
    proof: &FraudProof,
    ledgers: &dyn LedgerProvider,
    block_oracle: &dyn BlockOracle,
    authorizer: &impl crate::types::Authorizer,
) -> Result<(), String> {
    match proof.proof_type {
        FraudProofType::StaleCosignature => {
            let FraudEvidence::StaleCosign {
                member_ledger_id, ..
            } = &proof.evidence
            else {
                return Err("StaleCosignature: wrong evidence type".into());
            };
            let accused_history = ledgers.ledger_history(&proof.ledger_id).ok_or_else(|| {
                format!(
                    "accused ledger {} not available",
                    &proof.ledger_id[..16.min(proof.ledger_id.len())]
                )
            })?;
            let member_history = ledgers.ledger_history(member_ledger_id).ok_or_else(|| {
                format!(
                    "member ledger {} not available",
                    &member_ledger_id[..16.min(member_ledger_id.len())]
                )
            })?;
            verify_stale_cosignature(proof, &accused_history, &member_history)?;
        }
        FraudProofType::UncreditedLightningPayment => {
            let accused_history = ledgers.ledger_history(&proof.ledger_id).ok_or_else(|| {
                format!(
                    "accused ledger {} not available",
                    &proof.ledger_id[..16.min(proof.ledger_id.len())]
                )
            })?;
            verify_uncredited_lightning(proof, &accused_history)?;
        }
        FraudProofType::DisputeDereliction => {
            let FraudEvidence::DisputeDereliction {
                member_ledger_id,
                original_proof,
                ..
            } = &proof.evidence
            else {
                return Err("DisputeDereliction: wrong evidence type".into());
            };
            let member_history = ledgers.ledger_history(&proof.ledger_id).ok_or_else(|| {
                format!(
                    "member ledger {} not available",
                    &proof.ledger_id[..16.min(proof.ledger_id.len())]
                )
            })?;
            let mut defrauded = ledgers
                .ledger_history(&original_proof.ledger_id)
                .unwrap_or_default();
            defrauded.extend(ledgers.ledger_forks(&original_proof.ledger_id));
            let declared = ledgers.ledger_history(member_ledger_id).unwrap_or_default();
            crate::fraud_one_vault::verify_dispute_dereliction(
                proof,
                &member_history,
                &declared,
                &defrauded,
                Some(&|original: &FraudProof| match verify_fraud_evidence(
                    original,
                    ledgers,
                    block_oracle,
                    authorizer,
                ) {
                    Ok(()) => crate::fraud_one_vault::Verdict::Proven,
                    Err(e) => crate::fraud_one_vault::Verdict::Invalid(e),
                }),
                // the spent ledger's window, from our copy of it: none without one
                Some(&|original: &FraudProof| match &original.evidence {
                    FraudEvidence::UnauthorizedVaultSpend {
                        spent_ledger_id,
                        governing_quorumbegin_seq,
                        ..
                    } => ledgers.ledger_history(spent_ledger_id).map(|mut spent| {
                        spent.sort_by_key(|u| u.sequence_number);
                        governing_service_response_blocks(&spent, *governing_quorumbegin_seq)
                    }),
                    _ => None,
                }),
            )
            .into_result()?;
        }
        FraudProofType::VaultSignatureRefusal => {
            // Whether a move of the vault confirmed is the verifier's chain's to say: without
            // that view there is no verdict, and none is given here.
            let mut history = ledgers.ledger_history(&proof.ledger_id).unwrap_or_default();
            history.extend(ledgers.ledger_forks(&proof.ledger_id));
            crate::fraud_one_vault::verify_vault_signature_refusal(
                proof,
                &history,
                crate::fraud_one_vault::RefusalView::default(),
            )
            .into_result()?;
        }
        FraudProofType::UncreditedOnchainPayment => {
            let accused_history = ledgers.ledger_history(&proof.ledger_id).ok_or_else(|| {
                format!(
                    "accused ledger {} not available",
                    &proof.ledger_id[..16.min(proof.ledger_id.len())]
                )
            })?;
            if matches!(proof.evidence, FraudEvidence::UncreditedMigration { .. }) {
                verify_uncredited_migration(proof, &accused_history, block_oracle, ledgers)?;
            } else {
                verify_uncredited_onchain(proof, &accused_history, block_oracle)?;
            }
        }
        FraudProofType::NonConformingUpdate => {
            // The accused operator BIP-340-signed an update on their own ledger
            // that doesn't chain onto the canonical tip, or chains but is
            // refused by the state machine or conformance on the replayed
            // canonical state. Fails closed if the update applies cleanly or
            // the predecessor's state can't be established.
            let accused_history = ledgers.ledger_history(&proof.ledger_id).ok_or_else(|| {
                format!(
                    "accused ledger {} not available",
                    &proof.ledger_id[..16.min(proof.ledger_id.len())]
                )
            })?;
            let root = ledgers.ledger_checkpoint(&proof.ledger_id);
            verify_non_conforming_update_with(
                proof,
                &accused_history,
                root.as_ref(),
                authorizer,
                // DEP-23 §5 check 1: the spent ledger's window, from our copy of it
                Some(&|carried: &FraudProof| match &carried.evidence {
                    FraudEvidence::UnauthorizedVaultSpend {
                        spent_ledger_id,
                        governing_quorumbegin_seq,
                        ..
                    } => ledgers.ledger_history(spent_ledger_id).and_then(|mut spent| {
                        spent.sort_by_key(|u| u.sequence_number);
                        // a copy that does not start at the ledger's open may miss what its
                        // members declared: it tells no window, and there is no verdict
                        spent.first().is_some_and(|u| u.sequence_number == 0).then(|| {
                            governing_service_response_blocks(&spent, *governing_quorumbegin_seq)
                        })
                    }),
                    _ => None,
                }),
            )?;
        }
        FraudProofType::UnhonouredObligation => {
            let accused_history = ledgers.ledger_history(&proof.ledger_id).ok_or_else(|| {
                format!(
                    "accused ledger {} not available",
                    &proof.ledger_id[..16.min(proof.ledger_id.len())]
                )
            })?;
            let records = |acquire: &crate::types::SignedLedgerUpdate| {
                Ok(recorded_payments(
                    &accused_history,
                    acquire.sequence_number,
                    &ledgers.ledger_forks(&proof.ledger_id),
                    &ledgers.claimed_members(acquire)?,
                ))
            };
            verify_unhonoured_obligation(proof, &accused_history, &records, block_oracle, ledgers)?;
        }
        FraudProofType::QuorumExpired => {
            let accused_history = ledgers.ledger_history(&proof.ledger_id).ok_or_else(|| {
                format!(
                    "accused ledger {} not available",
                    &proof.ledger_id[..16.min(proof.ledger_id.len())]
                )
            })?;
            verify_quorum_expired(proof, &accused_history, block_oracle)?;
        }
        FraudProofType::WinnerCollateralDeviation => {
            // Verifying a deviation requires the on-chain claim TX (not
            // available at this layer). The daemon-side wrapper fetches
            // the TX via Esplora and calls `verify_winner_collateral_deviation`
            // directly. Top-level broadcast verification accepts at this
            // layer, so every caller that acts on a WinnerCollateralDeviation
            // broadcast must run that on-chain step too: the type is
            // self-evident, so no embedding check stands in for it.
        }
        FraudProofType::Equivocation => {
            // Both updates are inline; the accused ledger's history binds
            // them to it (ledger_id is not signed).
            let accused_history = ledgers.ledger_history(&proof.ledger_id).ok_or_else(|| {
                format!(
                    "accused ledger {} not available",
                    &proof.ledger_id[..16.min(proof.ledger_id.len())]
                )
            })?;
            let root = ledgers.ledger_checkpoint(&proof.ledger_id);
            verify_equivocation_beside(
                proof,
                &accused_history,
                root.as_ref(),
                &ledgers.ledger_beside(&proof.ledger_id),
            )?;
        }
        FraudProofType::UnauthorizedVaultSpend => {
            // The reserves tapscript tree is built in deposits-core, so the
            // witness check runs there (`deposits_core::vault_spend`); this
            // layer settles what needs only the chain and the ledger set.
            // Every caller acting on the proof must run that step too.
            let FraudEvidence::UnauthorizedVaultSpend {
                spent_ledger_id,
                spend_block_hash,
                ..
            } = &proof.evidence
            else {
                return Err("UnauthorizedVaultSpend: wrong evidence type".into());
            };
            ledgers.ledger_history(spent_ledger_id).ok_or_else(|| {
                format!(
                    "spent ledger {} not available",
                    &spent_ledger_id[..16.min(spent_ledger_id.len())]
                )
            })?;
            block_oracle
                .confirms(spend_block_hash)
                .ok_or("UnauthorizedVaultSpend: spend block not in our chain")?;
        }
        FraudProofType::NonConformingCosignature => {
            let FraudEvidence::NonConformingCosignature {
                fault_ledger_id, ..
            } = &proof.evidence
            else {
                return Err("NonConformingCosignature: wrong evidence type".into());
            };
            let fault_history = ledgers.ledger_history(fault_ledger_id).ok_or_else(|| {
                format!(
                    "fault ledger {} not available",
                    &fault_ledger_id[..16.min(fault_ledger_id.len())]
                )
            })?;
            // Conformance runs with the caller's `authorizer`: a node passes
            // the dep-16 descriptor verifier, so a forged witness is proof
            // and an honest one is not. Never `DenyAll`: it refuses every
            // withdrawal's witness, so any honest cosigned withdrawal
            // "proved" fraud.
            let root = ledgers.ledger_checkpoint(fault_ledger_id);
            verify_non_conforming_cosignature_rooted(
                proof,
                &fault_history,
                root.as_ref(),
                authorizer,
            )?;
        }
    }

    Ok(())
}

impl FraudBroadcast {
    /// [`FraudProof::history_needs`], plus the embedding's update for a type
    /// that requires one.
    pub fn history_needs(&self) -> Vec<(String, u64)> {
        let mut needs = self.proof.history_needs();
        if self.proof.requires_embedding() {
            if let Some(e) = &self.embedding {
                needs.push((e.ledger_id.clone(), e.sequence));
            }
        }
        needs
    }

    /// Verify the causal chain integrity.
    ///
    /// Checks that each link's `member_ledger_hash` could follow from the
    /// previous link (or embedding). Does NOT verify signatures — that
    /// requires fetching the actual updates from relays.
    ///
    /// A self-evident proof type ([`FraudProofType::is_self_evident`]) needs
    /// no embedding or chain, so it passes whatever they hold. An
    /// embedding-required type without an embedding fails.
    pub fn verify_chain_structure(&self) -> Result<(), String> {
        if !self.proof.requires_embedding() {
            return Ok(());
        }
        let Some(embedding) = self.embedding.as_ref() else {
            return Err(format!(
                "{:?} requires an embedding (DEP-06)",
                self.proof.proof_type
            ));
        };

        // If direct embedding on the accused ledger, chain should be empty
        if embedding.ledger_id == self.proof.ledger_id {
            if !self.causal_chain.is_empty() {
                return Err("Direct embedding should have empty causal chain".to_string());
            }
            return Ok(());
        }

        // Chain must connect embedding ledger to accused ledger
        if self.causal_chain.is_empty() {
            return Err("Indirect embedding requires at least one causal link".to_string());
        }

        // First link must reference the embedding ledger
        let first = &self.causal_chain[0];
        if first.source_ledger_id != embedding.ledger_id {
            return Err(format!(
                "First causal link source {} doesn't match embedding ledger {}",
                first.source_ledger_id, embedding.ledger_id
            ));
        }

        // Each subsequent link must chain from the previous
        for i in 1..self.causal_chain.len() {
            let prev = &self.causal_chain[i - 1];
            let curr = &self.causal_chain[i];
            if curr.source_ledger_id != prev.ledger_id {
                return Err(format!(
                    "Causal link {} source {} doesn't match previous link ledger {}",
                    i, curr.source_ledger_id, prev.ledger_id
                ));
            }
        }

        // Last link must be on the accused operator's ledger
        let last = &self.causal_chain.last().unwrap();
        if last.ledger_id != self.proof.ledger_id {
            return Err(format!(
                "Last causal link ledger {} doesn't reach accused ledger {}",
                last.ledger_id, self.proof.ledger_id
            ));
        }

        Ok(())
    }
}

// ============================================================================
// Helpers
// ============================================================================

impl FraudProofType {
    pub fn discriminant(&self) -> u8 {
        match self {
            Self::UncreditedOnchainPayment => 1,
            Self::UncreditedLightningPayment => 2,
            Self::StaleCosignature => 3,
            Self::DisputeDereliction => 4,
            Self::NonConformingUpdate => 5,
            Self::QuorumExpired => 6,
            Self::WinnerCollateralDeviation => 7,
            Self::Equivocation => 8,
            Self::NonConformingCosignature => 9,
            Self::UnauthorizedVaultSpend => 10,
            Self::VaultSignatureRefusal => 12,
            Self::UnhonouredObligation => 11,
        }
    }
}

impl FraudEvidence {
    /// Canonical bytes for hashing — key fields that uniquely identify this evidence.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::UnhonouredObligation {
                source_notice_update,
                source_qb_update,
                uncredited_proof,
                acquire_update,
                confiscation_tx,
                proof_update,
            } => {
                for p in [
                    source_notice_update,
                    source_qb_update,
                    uncredited_proof,
                    acquire_update,
                    confiscation_tx,
                    proof_update,
                ] {
                    out.extend_from_slice(p.as_bytes());
                }
            }
            Self::UncreditedMigration {
                source_notice_update,
                source_qb_update,
                proof_update,
                confirmed_at_block_hash,
                source_chain: _,
            } => {
                out.extend_from_slice(source_notice_update.as_bytes());
                out.extend_from_slice(source_qb_update.as_bytes());
                out.extend_from_slice(proof_update.as_bytes());
                out.extend_from_slice(confirmed_at_block_hash);
            }
            Self::UncreditedOnchain {
                offer_id,
                deposit_id,
                deadline_block,
                txid,
                vout,
                amount_sats,
                confirmed_at_block_hash,
                min_sats,
                max_sats,
                operator_signature,
                ..
            } => {
                out.extend_from_slice(offer_id.as_bytes());
                out.extend_from_slice(deposit_id.as_bytes());
                out.extend_from_slice(&deadline_block.to_le_bytes());
                out.extend_from_slice(txid.as_bytes());
                out.extend_from_slice(&vout.to_le_bytes());
                out.extend_from_slice(&amount_sats.to_le_bytes());
                out.extend_from_slice(confirmed_at_block_hash);
                for sats in [min_sats, max_sats].into_iter().flatten() {
                    out.extend_from_slice(&sats.to_le_bytes());
                }
                if let Some(sig) = operator_signature {
                    out.extend_from_slice(sig.as_bytes());
                }
            }
            Self::UncreditedLightning {
                payment_hash,
                deposit_id,
                amount_msat,
                preimage,
                ..
            } => {
                out.extend_from_slice(payment_hash.as_bytes());
                out.extend_from_slice(deposit_id);
                out.extend_from_slice(&amount_msat.to_le_bytes());
                out.extend_from_slice(preimage.as_bytes());
            }
            Self::StaleCosign {
                stale_update_hash,
                declared_member_hash,
                member_later_hash,
                ..
            } => {
                out.extend_from_slice(stale_update_hash.as_bytes());
                out.extend_from_slice(declared_member_hash.as_bytes());
                out.extend_from_slice(member_later_hash.as_bytes());
            }
            Self::DisputeDereliction {
                original_fraud_hash,
                disclosure_update,
                quorum_begin_update,
                visibility_update,
                member_ledger_id,
                member_pubkey,
                member_active_sequence,
                link_sequence,
                record_path,
                ..
            } => {
                out.extend_from_slice(original_fraud_hash.as_bytes());
                out.extend_from_slice(disclosure_update.as_bytes());
                out.extend_from_slice(quorum_begin_update.as_bytes());
                out.extend_from_slice(visibility_update.as_bytes());
                out.extend_from_slice(member_ledger_id.as_bytes());
                out.extend_from_slice(member_pubkey.as_bytes());
                out.extend_from_slice(&member_active_sequence.to_le_bytes());
                out.extend_from_slice(&link_sequence.unwrap_or(0).to_le_bytes());
                for u in record_path {
                    out.extend_from_slice(u.as_bytes());
                }
            }
            Self::VaultSignatureRefusal {
                record_update,
                visibility_update,
                active_update,
                causal_path,
            } => {
                out.extend_from_slice(record_update.as_bytes());
                out.extend_from_slice(visibility_update.as_bytes());
                out.extend_from_slice(active_update.as_bytes());
                for u in causal_path {
                    out.extend_from_slice(u.as_bytes());
                }
            }
            Self::NonConforming {
                sequence,
                update_b64,
                violation,
                ..
            } => {
                out.extend_from_slice(&sequence.to_le_bytes());
                out.extend_from_slice(update_b64.as_bytes());
                out.extend_from_slice(violation.as_bytes());
            }
            Self::QuorumExpired {
                anchor_block_hash,
                quorum_expiry,
            } => {
                out.extend_from_slice(anchor_block_hash);
                out.extend_from_slice(&quorum_expiry.to_le_bytes());
            }
            Self::WinnerCollateralDeviation {
                winner_armed_update_hex,
                claim_txid,
                claim_block_hash,
            } => {
                out.extend_from_slice(winner_armed_update_hex.as_bytes());
                out.extend_from_slice(claim_txid.as_bytes());
                out.extend_from_slice(claim_block_hash);
            }
            Self::Equivocation {
                sequence,
                update_a_hex,
                update_b_hex,
            } => {
                out.extend_from_slice(&sequence.to_le_bytes());
                // Hash the two updates in sort order so the proof_hash
                // is stable regardless of which update the prover
                // happened to put first.
                let (lo, hi) = if update_a_hex <= update_b_hex {
                    (update_a_hex, update_b_hex)
                } else {
                    (update_b_hex, update_a_hex)
                };
                out.extend_from_slice(lo.as_bytes());
                out.extend_from_slice(hi.as_bytes());
            }
            Self::NonConformingCosignature {
                fault_ledger_id,
                fault_sequence,
                governing_quorumbegin_seq,
                fault_update_hex,
            } => {
                out.extend_from_slice(fault_ledger_id.as_bytes());
                out.extend_from_slice(&fault_sequence.to_le_bytes());
                out.extend_from_slice(&governing_quorumbegin_seq.to_le_bytes());
                out.extend_from_slice(fault_update_hex.as_bytes());
            }
            Self::NonConformingUpdate {
                fault_sequence,
                fault_update_hex,
            } => {
                out.extend_from_slice(&fault_sequence.to_le_bytes());
                out.extend_from_slice(fault_update_hex.as_bytes());
            }
            Self::UnauthorizedVaultSpend {
                spent_ledger_id,
                governing_quorumbegin_seq,
                spend_tx_hex,
                spend_block_hash,
                challenge_update,
                lapse_block_hash,
                ..
            } => {
                out.extend_from_slice(spent_ledger_id.as_bytes());
                out.extend_from_slice(&governing_quorumbegin_seq.to_le_bytes());
                out.extend_from_slice(spend_tx_hex.as_bytes());
                out.extend_from_slice(spend_block_hash);
                // DEP-06: the lapsed form appends the challenge and the block ending its window
                if let (Some(c), Some(b)) = (challenge_update, lapse_block_hash) {
                    out.extend_from_slice(c.as_bytes());
                    out.extend_from_slice(b);
                }
            }
        }
        out
    }
}

/// Nostr event kind for fraud proof broadcasts.
pub const KIND_FRAUD_PROOF: u16 = 9101;

#[cfg(test)]
mod tests {
    use super::*;

    fn make_proof() -> FraudProof {
        FraudProof {
            proof_type: FraudProofType::UncreditedOnchainPayment,
            accused: "02".to_string() + &"ab".repeat(32),
            ledger_id: "aa".repeat(32),
            evidence: FraudEvidence::UncreditedOnchain {
                offer_id: "bb".repeat(16),
                deposit_id: hex::encode(crate::types::compute_deposit_id("test-descriptor")),
                descriptor: "test-descriptor".to_string(),
                funding_address: "bcrt1qtest".to_string(),
                accused_operator_pubkey: "02".to_string() + &"ab".repeat(32),
                deadline_block: 600,
                cosigner_pubkey: "02".to_string() + &"cc".repeat(32),
                cosigner_ledger_hash: "00".repeat(32),
                cosign_signature: "dd".repeat(32),
                txid: "ee".repeat(32),
                vout: 0,
                amount_sats: 100_000,
                confirmed_at_block_hash: [0xAA; 32],
                required_confirmations: 6,
                proof_sequence: 42,
                min_sats: None,
                max_sats: None,
                operator_signature: None,
            },
        }
    }

    #[test]
    fn proof_hash_is_deterministic() {
        let proof = make_proof();
        let h1 = proof.proof_hash();
        let h2 = proof.proof_hash();
        assert_eq!(h1, h2);
        assert_ne!(h1, [0u8; 32]);
    }

    #[test]
    fn different_evidence_different_hash() {
        let mut p1 = make_proof();
        let p2 = make_proof();
        if let FraudEvidence::UncreditedOnchain {
            ref mut amount_sats,
            ..
        } = p1.evidence
        {
            *amount_sats = 200_000;
        }
        assert_ne!(p1.proof_hash(), p2.proof_hash());
    }

    #[test]
    fn direct_embedding_empty_chain_valid() {
        let proof = make_proof();
        let broadcast = FraudBroadcast {
            embedding: Some(ProofEmbedding {
                ledger_id: proof.ledger_id.clone(), // same as accused
                sequence: 50,
                update_hash: "ff".repeat(32),
                field: "transfer_nonce".to_string(),
            }),
            causal_chain: vec![],
            proof,
        };
        assert!(broadcast.verify_chain_structure().is_ok());
    }

    #[test]
    fn one_hop_chain_valid() {
        let proof = make_proof();
        let member_ledger = "11".repeat(32);
        let broadcast = FraudBroadcast {
            embedding: Some(ProofEmbedding {
                ledger_id: member_ledger.clone(), // embedded on member's ledger
                sequence: 10,
                update_hash: "22".repeat(32),
                field: "transfer_nonce".to_string(),
            }),
            causal_chain: vec![CausalLink {
                ledger_id: proof.ledger_id.clone(), // operator's ledger
                sequence: 55,
                update_hash: "33".repeat(32),
                member_ledger_hash: "44".repeat(32),
                source_ledger_id: member_ledger.clone(), // from member's ledger
            }],
            proof,
        };
        assert!(broadcast.verify_chain_structure().is_ok());
    }

    #[test]
    fn indirect_embedding_missing_chain_rejected() {
        // An embedding-required type (DEP-06: a lightning payment; an offer proof dates itself).
        let mut proof = make_proof();
        proof.proof_type = FraudProofType::UncreditedLightningPayment;
        let broadcast = FraudBroadcast {
            embedding: Some(ProofEmbedding {
                ledger_id: "11".repeat(32), // different from accused
                sequence: 10,
                update_hash: "22".repeat(32),
                field: "transfer_nonce".to_string(),
            }),
            causal_chain: vec![],
            proof,
        };
        assert!(broadcast.verify_chain_structure().is_err());
    }

    #[test]
    fn chain_not_reaching_accused_rejected() {
        // An embedding-required type (DEP-06: a lightning payment; an offer proof dates itself).
        let mut proof = make_proof();
        proof.proof_type = FraudProofType::UncreditedLightningPayment;
        let broadcast = FraudBroadcast {
            embedding: Some(ProofEmbedding {
                ledger_id: "11".repeat(32),
                sequence: 10,
                update_hash: "22".repeat(32),
                field: "transfer_nonce".to_string(),
            }),
            causal_chain: vec![CausalLink {
                ledger_id: "99".repeat(32), // wrong — doesn't reach accused
                sequence: 55,
                update_hash: "33".repeat(32),
                member_ledger_hash: "44".repeat(32),
                source_ledger_id: "11".repeat(32),
            }],
            proof,
        };
        assert!(broadcast.verify_chain_structure().is_err());
    }

    #[test]
    fn two_hop_chain_valid() {
        let proof = make_proof();
        let ledger_a = "11".repeat(32);
        let ledger_b = "22".repeat(32);
        let broadcast = FraudBroadcast {
            embedding: Some(ProofEmbedding {
                ledger_id: ledger_a.clone(),
                sequence: 10,
                update_hash: "ff".repeat(32),
                field: "transfer_nonce".to_string(),
            }),
            causal_chain: vec![
                // ledger_b co-signed update includes ledger_a's hash
                CausalLink {
                    ledger_id: ledger_b.clone(),
                    sequence: 20,
                    update_hash: "ee".repeat(32),
                    member_ledger_hash: "dd".repeat(32),
                    source_ledger_id: ledger_a.clone(),
                },
                // operator's ledger co-signed update includes ledger_b's hash
                CausalLink {
                    ledger_id: proof.ledger_id.clone(),
                    sequence: 30,
                    update_hash: "cc".repeat(32),
                    member_ledger_hash: "bb".repeat(32),
                    source_ledger_id: ledger_b.clone(),
                },
            ],
            proof,
        };
        assert!(broadcast.verify_chain_structure().is_ok());
    }
}

/// The x-only keys whose signatures in `tx`'s tapscript witnesses verify, in each input's leaf (keys
/// in script order, signatures in reverse stack order, as a CHECKSIG/CHECKSIGADD leaf takes them),
/// over the script-path sighash with `prevouts` (each input's `sats:script_pubkey_hex`, as an
/// `UnauthorizedVaultSpend` carries them). A txid commits to no witness: anyone can fill a key's
/// empty slot in a copy of the spend, and only the signature says the key signed it.
pub fn witness_signer_keys(
    tx: &bitcoin::Transaction,
    prevouts: &[String],
) -> Vec<bitcoin::secp256k1::XOnlyPublicKey> {
    use bitcoin::hashes::Hash;
    use bitcoin::secp256k1::{schnorr::Signature, Message, Secp256k1, XOnlyPublicKey};
    use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
    use bitcoin::taproot::{LeafVersion, TapLeafHash};
    let prevouts: Option<Vec<bitcoin::TxOut>> = prevouts
        .iter()
        .map(|s| {
            let (sats, spk) = s.split_once(':')?;
            Some(bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(sats.parse().ok()?),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(hex::decode(spk).ok()?),
            })
        })
        .collect();
    let mut out = Vec::new();
    let Some(prevouts) = prevouts.filter(|p| p.len() == tx.input.len()) else {
        return out;
    };
    let secp = Secp256k1::verification_only();
    for (idx, input) in tx.input.iter().enumerate() {
        let stack: Vec<&[u8]> = input.witness.iter().collect();
        let n = stack.len();
        if n < 3 {
            continue;
        }
        let leaf = bitcoin::Script::from_bytes(stack[n - 2]);
        let keys: Vec<XOnlyPublicKey> = leaf
            .instructions()
            .filter_map(|i| match i {
                Ok(bitcoin::script::Instruction::PushBytes(b)) if b.len() == 32 => {
                    XOnlyPublicKey::from_slice(b.as_bytes()).ok()
                }
                _ => None,
            })
            .collect();
        let Ok(sighash) = SighashCache::new(tx).taproot_script_spend_signature_hash(
            idx,
            &Prevouts::All(&prevouts),
            TapLeafHash::from_script(leaf, LeafVersion::TapScript),
            TapSighashType::Default,
        ) else {
            continue;
        };
        let msg = Message::from_digest(sighash.to_byte_array());
        for (k, sig) in keys.iter().zip(stack[..n - 2].iter().rev()) {
            // 64 bytes: the default hash type, the only one a vault's signers use
            if sig.len() == 64
                && Signature::from_slice(sig)
                    .is_ok_and(|s| secp.verify_schnorr(&s, &msg, k).is_ok())
            {
                out.push(*k);
            }
        }
    }
    out
}
