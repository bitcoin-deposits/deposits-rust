// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Signed ledger updates, audit types, and TLV encoding implementations.

use bitcoin::secp256k1::PublicKey;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use super::core::*;
use super::serde_helpers::*;

use crate::tlv::{TlvBuilder, TlvDecode, TlvEncode, TlvReader, TlvResult};

// ============================================================================
// Signed Ledger Update
// ============================================================================

/// A single cosignature entry from a quorum member.
/// Each entry binds the member's signature to the update content and their own ledger tip.
/// Entries are stored sorted by cosigner_pubkey for deterministic hashing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosignEntry {
    /// The quorum member who co-signed.
    #[serde(with = "serde_pubkey")]
    pub cosigner_pubkey: PublicKey,
    /// BIP-340 signature over
    /// `tagged_hash("deposits/cosign/v2", cosign_data || member_ledger_hash)`.
    #[serde(with = "serde_64")]
    pub cosign_signature: [u8; 64],
    /// Hash of the cosigner's own ledger at time of signing (causal ordering).
    #[serde(with = "serde_32")]
    pub member_ledger_hash: [u8; 32],
}

/// A signed update to the ledger state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedLedgerUpdate {
    /// The ledger operation (serialized DepositsMessage).
    pub message: Vec<u8>,
    /// Type of the message (for quick filtering without deserializing).
    pub message_type: u16,
    /// Operator's public key (for signature verification).
    #[serde(with = "serde_pubkey")]
    pub operator_id: PublicKey,
    /// Unique ledger identifier: SHA256(genesis_operator || reserves_id || genesis_block).
    #[serde(with = "serde_32")]
    pub ledger_id: [u8; 32],
    /// Deterministic sequence number (starts at 0 for LedgerOpened).
    pub sequence_number: u64,
    /// Hash of previous ledger state (creates cryptographic chain).
    #[serde(with = "serde_32")]
    pub previous_hash: [u8; 32],
    /// `current_hash` of this update (DEP-02 §Hash Chain). Derived, never on the wire.
    #[serde(with = "serde_32")]
    pub content_hash: [u8; 32],
    /// Block height when this update was created (0 = absent).
    #[serde(default)]
    pub block_height: u32,
    /// Block hash at the time this update was created (all zero = absent).
    #[serde(default, with = "serde_32")]
    pub block_hash: [u8; 32],
    /// Operator's final signature covering the content and every co-signature.
    #[serde(with = "serde_64")]
    pub operator_signature: [u8; 64],
    /// Majority cosignatures (post-QuorumBegin). Sorted by cosigner_pubkey.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cosignatures: Vec<CosignEntry>,
}

/// The most cosignatures an update can carry and count: a cosigner outside the vault's keys
/// refuses it (DEP-05 §"Only the quorum's"), and the largest vault has 7 members and 4 standbys
/// (DEP-23 §3).
pub const MAX_COSIGNATURES: usize = 11;

/// DEP-02 §Co-signing tag.
pub const COSIGN_TAG: &[u8] = b"deposits/cosign/v2";
/// DEP-02 §Operator tag.
pub const OPERATOR_UPDATE_TAG: &[u8] = b"deposits/operator-update/v2";
/// DEP-02 §Hash Chain tag for `current_hash`.
pub const UPDATE_TAG: &[u8] = b"deposits/update/v2";

/// `tagged_hash(tag, data) = SHA256(SHA256(tag) || SHA256(tag) || data)`, over the
/// concatenation of `parts`.
fn tagged_hash(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    use bitcoin::hashes::{sha256, Hash, HashEngine};
    let tag_hash = sha256::Hash::hash(tag);
    let mut e = sha256::HashEngine::default();
    e.input(tag_hash.as_byte_array());
    e.input(tag_hash.as_byte_array());
    for p in parts {
        e.input(p);
    }
    sha256::Hash::from_engine(e).to_byte_array()
}

/// The fields of an update that everyone signs (DEP-02 §Signing):
///
/// ```text
/// cosign_data = sequence_number (8 LE) || ledger_id (32) || block_height (4 LE)
///            || block_hash (32) || previous_hash (32) || len(message) (4 LE) || message
/// ```
///
/// This is the one definition of the layout. Anything that builds, parses or
/// hashes `cosign_data` goes through here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CosignData<'a> {
    pub sequence_number: u64,
    pub ledger_id: [u8; 32],
    pub block_height: u32,
    pub block_hash: [u8; 32],
    pub previous_hash: [u8; 32],
    pub message: &'a [u8],
}

impl<'a> CosignData<'a> {
    /// Length of everything before `message`.
    pub const HEADER_LEN: usize = 8 + 32 + 4 + 32 + 32 + 4;

    /// Serialize to the signed byte layout.
    pub fn encode(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(Self::HEADER_LEN + self.message.len());
        data.extend_from_slice(&self.sequence_number.to_le_bytes());
        data.extend_from_slice(&self.ledger_id);
        data.extend_from_slice(&self.block_height.to_le_bytes());
        data.extend_from_slice(&self.block_hash);
        data.extend_from_slice(&self.previous_hash);
        data.extend_from_slice(&(self.message.len() as u32).to_le_bytes());
        data.extend_from_slice(self.message);
        data
    }

    /// Parse the signed byte layout. The length must be exactly
    /// `HEADER_LEN + len(message)`: no truncation, no trailing bytes.
    pub fn parse(data: &'a [u8]) -> Result<Self, String> {
        if data.len() < Self::HEADER_LEN {
            return Err(format!(
                "cosign_data too short: {} bytes, header is {}",
                data.len(),
                Self::HEADER_LEN
            ));
        }
        let arr32 = |off: usize| -> [u8; 32] { data[off..off + 32].try_into().unwrap() };
        let msg_len = u32::from_le_bytes(data[108..112].try_into().unwrap()) as usize;
        if data.len() - Self::HEADER_LEN != msg_len {
            return Err(format!(
                "cosign_data length mismatch: message length {} but {} bytes follow the header",
                msg_len,
                data.len() - Self::HEADER_LEN
            ));
        }
        Ok(Self {
            sequence_number: u64::from_le_bytes(data[0..8].try_into().unwrap()),
            ledger_id: arr32(8),
            block_height: u32::from_le_bytes(data[40..44].try_into().unwrap()),
            block_hash: arr32(44),
            previous_hash: arr32(76),
            message: &data[Self::HEADER_LEN..],
        })
    }
}

impl SignedLedgerUpdate {
    /// Return cosignature entries sorted by cosigner_pubkey, for use anywhere
    /// a byte-canonical view is required (hashing, signing, wire encoding).
    ///
    /// The hash and signing paths must always iterate this view — never
    /// `&self.cosignatures` directly — otherwise a writer that leaves the
    /// Vec unsorted produces a different-but-otherwise-valid content_hash
    /// for the same logical content. That's signature malleability.
    fn sorted_cosignatures(&self) -> Vec<&CosignEntry> {
        let mut refs: Vec<&CosignEntry> = self.cosignatures.iter().collect();
        refs.sort_by(|a, b| {
            a.cosigner_pubkey
                .serialize()
                .cmp(&b.cosigner_pubkey.serialize())
        });
        refs
    }

    /// `n (2 LE)`: the number of cosignature entries.
    fn cosig_count_le(&self) -> [u8; 2] {
        (self.cosignatures.len() as u16).to_le_bytes()
    }

    /// Compute `current_hash` (DEP-02 §Hash Chain):
    ///
    /// ```text
    /// tagged_hash("deposits/update/v2", cosign_data || n (2 LE)
    ///     || for each entry sorted by pubkey: member_ledger_hash || cosign_signature)
    /// ```
    pub fn compute_hash(&self) -> [u8; 32] {
        let mut data = self.cosign_data();
        data.extend_from_slice(&self.cosig_count_le());
        for entry in self.sorted_cosignatures() {
            data.extend_from_slice(&entry.member_ledger_hash);
            data.extend_from_slice(&entry.cosign_signature);
        }
        tagged_hash(UPDATE_TAG, &[&data])
    }

    /// Compute the chain hash: the value used as previous_hash for the next update.
    ///
    /// `SHA256(content_hash || operator_signature)`
    ///
    /// This folds the operator's signature into the chain without circularity.
    /// The next update's previous_hash = this update's chain_hash().
    pub fn chain_hash(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();
        hasher.update(self.content_hash);
        hasher.update(self.operator_signature);

        let result = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result);
        hash
    }

    /// Verify content_hash matches the computed value.
    pub fn verify_hash(&self) -> bool {
        self.compute_hash() == self.content_hash
    }

    /// Get the ledger ID as a hex string.
    pub fn ledger_id_hex(&self) -> String {
        hex::encode(self.ledger_id)
    }

    // ========================================================================
    // Signature Methods
    // ========================================================================

    /// The signed header and message of this update, as a [`CosignData`] view.
    pub fn cosign_fields(&self) -> CosignData<'_> {
        CosignData {
            sequence_number: self.sequence_number,
            ledger_id: self.ledger_id,
            block_height: self.block_height,
            block_hash: self.block_hash,
            previous_hash: self.previous_hash,
            message: &self.message,
        }
    }

    /// `cosign_data` (DEP-02 §Signing): every field except the signatures.
    pub fn cosign_data(&self) -> Vec<u8> {
        self.cosign_fields().encode()
    }

    /// The bytes under the operator's tag:
    /// `cosign_data || n (2 LE) || cosign_signature for each entry sorted by pubkey`.
    pub fn operator_signing_data(&self) -> Vec<u8> {
        let mut data = self.cosign_data();
        data.extend_from_slice(&self.cosig_count_le());
        for entry in self.sorted_cosignatures() {
            data.extend_from_slice(&entry.cosign_signature);
        }
        data
    }

    /// The digest a cosigner signs, given raw `cosign_data` bytes:
    /// `tagged_hash("deposits/cosign/v2", cosign_data || member_ledger_hash)`.
    pub fn cosign_digest_for_data(cosign_data: &[u8], member_ledger_hash: &[u8; 32]) -> [u8; 32] {
        tagged_hash(COSIGN_TAG, &[cosign_data, member_ledger_hash])
    }

    /// The digest a cosigner signs for this update.
    pub fn cosign_digest(&self, member_ledger_hash: &[u8; 32]) -> [u8; 32] {
        Self::cosign_digest_for_data(&self.cosign_data(), member_ledger_hash)
    }

    /// [`Self::cosign_digest`] for any number of cosigners, hashing the header and the message
    /// once. They were hashed for each, and an update anyone can sign may carry a message of
    /// megabytes beside thousands of cosignatures.
    pub fn cosign_digests(&self) -> impl Fn(&[u8; 32]) -> [u8; 32] {
        use bitcoin::hashes::{sha256, Hash, HashEngine};
        let tag = sha256::Hash::hash(COSIGN_TAG);
        let mut prefix = sha256::HashEngine::default();
        prefix.input(tag.as_byte_array());
        prefix.input(tag.as_byte_array());
        prefix.input(&self.cosign_data());
        move |member_ledger_hash| {
            let mut e = prefix.clone();
            e.input(member_ledger_hash);
            sha256::Hash::from_engine(e).to_byte_array()
        }
    }

    /// The digest the operator signs:
    /// `tagged_hash("deposits/operator-update/v2", operator_signing_data())`.
    pub fn operator_digest(&self) -> [u8; 32] {
        tagged_hash(OPERATOR_UPDATE_TAG, &[&self.operator_signing_data()])
    }

    /// Verify the operator's signature over [`Self::operator_digest`].
    pub fn verify_operator_signature(&self) -> Result<(), String> {
        use bitcoin::secp256k1::{schnorr::Signature, Message};
        let secp = crate::signature_utils::verifier();
        let sig = Signature::from_slice(&self.operator_signature)
            .map_err(|e| format!("Invalid operator signature format: {}", e))?;
        let msg = Message::from_digest(self.operator_digest());
        let (xonly, _parity) = self.operator_id.x_only_public_key();
        secp.verify_schnorr(&sig, &msg, &xonly)
            .map_err(|e| format!("Operator signature verification failed: {}", e))
    }

    /// Whether this update is its `operator_id`'s, whole: the hash is its own, the operator's
    /// signature verifies, and so does every cosignature it carries. Anyone can publish under a
    /// ledger's tag, so nothing is read from an update before this. The cosignatures belong to it
    /// because the operator signs their signatures but not their `member_ledger_hash`: a copy
    /// altered there has another `chain_hash`, and would stand beside the genuine update.
    ///
    /// Who may author an update of a ledger, and how many must cosign it, depend on the ledger:
    /// see `deposits_core::acceptance`.
    pub fn verify_authentic(&self) -> Result<(), String> {
        let at = |e: String| format!("seq {}: {e}", self.sequence_number);
        // No quorum need be known to say so, and nothing is hashed or verified for it: anyone can
        // sign an update of their own with tens of thousands.
        if self.cosignatures.len() > MAX_COSIGNATURES {
            return Err(at(format!(
                "{} cosignatures: some are by no member",
                self.cosignatures.len()
            )));
        }
        if !self.verify_hash() {
            return Err(at("content_hash is not the update's hash".into()));
        }
        self.verify_operator_signature().map_err(at)?;
        let signers: Vec<PublicKey> = self.cosignatures.iter().map(|c| c.cosigner_pubkey).collect();
        if signers.is_empty() {
            return Ok(());
        }
        self.verify_cosign_signatures(&signers, signers.len())
            .map_err(at)
    }

    /// Decode an update someone published, if it is authentic ([`Self::verify_authentic`]).
    pub fn decode_authentic(bytes: &[u8]) -> Result<Self, String> {
        let update = <Self as crate::tlv::TlvDecode>::tlv_decode(bytes).map_err(|e| e.to_string())?;
        update.verify_authentic()?;
        Ok(update)
    }

    /// Verify majority cosignatures.
    ///
    /// Checks that each entry's signature is valid, each pubkey is in the quorum,
    /// no duplicate pubkeys, and the count meets the threshold.
    pub fn verify_cosign_signatures(
        &self,
        quorum_members: &[PublicKey],
        threshold: usize,
    ) -> Result<(), String> {
        use bitcoin::secp256k1::{schnorr::Signature, Message};

        if self.cosignatures.is_empty() {
            return Err("No cosignatures present".to_string());
        }
        if self.cosignatures.len() < threshold {
            return Err(format!(
                "Insufficient cosignatures: {} of {} required",
                self.cosignatures.len(),
                threshold
            ));
        }

        let secp = crate::signature_utils::verifier();
        let digest_of = self.cosign_digests();
        let members: std::collections::HashSet<&PublicKey> = quorum_members.iter().collect();

        let mut seen = std::collections::HashSet::new();
        for entry in &self.cosignatures {
            // One party once, whatever its key's parity byte (DEP-02): with both forms let in, what
            // a reader held depended on whether it had restored the keys
            let pk_bytes = entry.cosigner_pubkey.serialize();
            if !seen.insert(entry.cosigner_pubkey.x_only_public_key().0) {
                return Err(format!(
                    "Duplicate cosigner: {}",
                    hex::encode(&pk_bytes[..8])
                ));
            }

            // Check member is in quorum
            if !members.contains(&entry.cosigner_pubkey) {
                return Err(format!(
                    "Cosigner {} not in quorum",
                    hex::encode(&pk_bytes[..8])
                ));
            }

            let sig = Signature::from_slice(&entry.cosign_signature).map_err(|e| {
                format!(
                    "Invalid cosig format from {}: {}",
                    hex::encode(&pk_bytes[..8]),
                    e
                )
            })?;
            let (xonly, _) = entry.cosigner_pubkey.x_only_public_key();
            let digest = digest_of(&entry.member_ledger_hash);
            secp.verify_schnorr(&sig, &Message::from_digest(digest), &xonly)
                .map_err(|e| {
                    format!(
                        "Cosig verification failed for {}: {}",
                        hex::encode(&pk_bytes[..8]),
                        e
                    )
                })?;
        }

        Ok(())
    }

    /// Whether `entry`, one of this update's cosignatures, is its cosigner's own: it verifies over
    /// this update and the `member_ledger_hash` the entry carries. The operator's signature says
    /// nothing about that: it covers the cosignatures' bytes, but neither the `member_ledger_hash`
    /// nor the pubkey beside them, so anyone can alter those in a copy it still signs (DEP-06
    /// §What a signature covers).
    pub fn cosignature_verifies(&self, entry: &CosignEntry) -> bool {
        self.cosignature_checker()(entry)
    }

    /// Whether a cosignature of this update that passes `test` verifies.
    pub fn cosigned_by(&self, test: impl Fn(&CosignEntry) -> bool) -> bool {
        let mut these = self.cosignatures.iter().filter(|c| test(c)).peekable();
        these.peek().is_some() && these.any(self.cosignature_checker())
    }

    /// [`Self::cosignature_verifies`] for any number of this update's cosignatures.
    pub fn cosignature_checker(&self) -> impl Fn(&CosignEntry) -> bool {
        use bitcoin::secp256k1::{schnorr::Signature, Message};
        let secp = crate::signature_utils::verifier();
        let digest_of = self.cosign_digests();
        move |entry| {
            Signature::from_slice(&entry.cosign_signature).is_ok_and(|sig| {
                secp.verify_schnorr(
                    &sig,
                    &Message::from_digest(digest_of(&entry.member_ledger_hash)),
                    &entry.cosigner_pubkey.x_only_public_key().0,
                )
                .is_ok()
            })
        }
    }

    /// Check if this update has cosignatures and an operator signature.
    pub fn is_fully_signed(&self) -> bool {
        self.has_cosign_signature() && self.has_operator_signature()
    }

    /// Check if co-signer(s) have signed.
    pub fn has_cosign_signature(&self) -> bool {
        !self.cosignatures.is_empty()
    }

    /// Check if operator has signed (non-zero signature).
    pub fn has_operator_signature(&self) -> bool {
        self.operator_signature != [0u8; 64]
    }
}

// ============================================================================
// Deposit Info (API Response)
// ============================================================================

/// Deposit information for API responses.
///
/// Spendable funds are always computed as `balance - locked_balance`; they
/// are not stored separately because `locked_balance` is a subset of `balance`,
/// not an additional quantity.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DepositInfo {
    /// Deposit identifier (hex).
    pub deposit_id: String,
    /// Miniscript descriptor.
    pub descriptor: String,
    /// Total obligation owed on this deposit (millisatoshis).
    pub balance: u64,
    /// Portion of `balance` earmarked for in-flight operations (millisatoshis).
    /// Subset of `balance`, not a separate bucket.
    pub locked_balance: u64,
    /// Number of active invoices.
    pub invoice_count: usize,
    /// Fee structure.
    pub fees: FeeStructure,
}

impl From<&Deposit> for DepositInfo {
    fn from(d: &Deposit) -> Self {
        Self {
            deposit_id: hex::encode(d.deposit_id),
            descriptor: d.descriptor.clone(),
            balance: d.balance,
            locked_balance: d.locked_balance,
            invoice_count: d.invoices.len(),
            fees: d.fees.clone(),
        }
    }
}

// ============================================================================
// Quorum Message Types
// ============================================================================

/// Request to join a ledger's quorum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumJoinRequestMsg {
    /// Requester's public key.
    #[serde(with = "serde_pubkey")]
    pub requester_pubkey: PublicKey,
    /// Operator of the ledger.
    #[serde(with = "serde_pubkey")]
    pub operator_id: PublicKey,
    /// Reserves identifier (UTXO address for BDK, partner pubkey string for LDK).
    pub reserves_id: String,
    /// Protocol version.
    pub protocol_version: u16,
    /// Timestamp.
    pub timestamp: u64,
    /// Signature.
    #[serde(with = "serde_64")]
    pub signature: [u8; 64],
}

/// Response to a quorum join request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumJoinResponseMsg {
    /// Whether the request was accepted.
    pub accepted: bool,
    /// Current quorum members.
    #[serde(with = "serde_pubkey_vec")]
    pub members: Vec<PublicKey>,
    /// Voting threshold.
    pub threshold: u16,
    /// Last sequence number.
    pub last_sequence: u64,
    /// Current state hash.
    #[serde(with = "serde_32")]
    pub content_hash: [u8; 32],
    /// Rejection reason (if rejected).
    pub rejection_reason: Option<String>,
}

/// A vote in a quorum voting round.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumVoteMsg {
    /// Vote round ID.
    #[serde(with = "serde_32")]
    pub vote_round_id: [u8; 32],
    /// Voter's public key.
    #[serde(with = "serde_pubkey")]
    pub voter_pubkey: PublicKey,
    /// Vote value (true = conforming, false = non-conforming).
    pub vote: bool,
    /// Voter's sequence number.
    pub voter_sequence: u64,
    /// Voter's state hash.
    #[serde(with = "serde_32")]
    pub voter_state_hash: [u8; 32],
    /// Evidence (for non-conforming votes).
    pub evidence: Option<Vec<u8>>,
    /// Signature over the vote.
    #[serde(with = "serde_64")]
    pub signature: [u8; 64],
    /// Optional spend signature for recovery.
    #[serde(with = "serde_opt_64")]
    pub spend_signature: Option<[u8; 64]>,
}

// ============================================================================
// Ledger Update (Hash Chain Entry)
// ============================================================================

/// A single ledger update entry - the atomic unit of ledger state transition.
/// The ledger state is derived by applying updates in sequence from genesis.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerUpdate {
    /// Sequential update number (0 for first update, 1 for second, etc.)
    pub sequence_number: u64,
    /// The protocol message that represents this state transition (serialized)
    pub message: Vec<u8>,
    /// Hash of the previous update in the chain (0x0 for genesis/first update)
    #[serde(with = "serde_32")]
    pub previous_hash: [u8; 32],
    /// Hash of this update (computed from sequence_number, message, and previous_hash)
    #[serde(with = "serde_32")]
    pub consensus_hash: [u8; 32],
}

impl LedgerUpdate {
    /// Calculate the hash of this update based on its contents.
    pub fn calculate_hash(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();
        hasher.update(self.sequence_number.to_le_bytes());
        hasher.update(self.previous_hash);
        hasher.update(&self.message);

        let result = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result);
        hash
    }
}

// ============================================================================
// Invoice Info (API Response)
// ============================================================================

/// Invoice information for API responses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvoiceInfo {
    /// Invoice ID.
    pub id: String,
    /// Amount in satoshis.
    pub amount: u64,
    /// Expiration time (Unix timestamp).
    pub expires: u64,
    /// Payment hash.
    #[serde(with = "serde_32")]
    pub payment_hash: [u8; 32],
}

// ============================================================================
// Reserves Status (API Response)
// ============================================================================

/// Current reserves status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservesStatus {
    /// Current reserves amount.
    pub current_amount: u64,
    /// Required reserves amount (100% of deposits + max invoice).
    pub required_amount: u64,
    /// Excess reserves that can be removed.
    pub excess_amount: u64,
    /// Total of all deposit balances.
    pub total_deposit_balances: u64,
    /// Largest outstanding invoice amount.
    pub max_outstanding_invoice: u64,
    /// Number of deposits.
    pub deposit_count: usize,
    /// Total locked balances.
    pub total_locked_balances: u64,
}

// ============================================================================
// Signed Ledger Update Log (Audit Trail)
// ============================================================================

/// Cryptographically signed ledger update log for audit trail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedLedgerUpdateLog {
    /// Unique ledger identifier: SHA256(genesis_operator || reserves_id || genesis_block).
    #[serde(with = "serde_32")]
    pub ledger_id: [u8; 32],
    /// Chain of signed updates (ordered by sequence number).
    pub updates: Vec<SignedLedgerUpdate>,
    /// Next expected sequence number.
    pub next_sequence: u64,
    /// Buffer for out-of-order updates (keyed by sequence number).
    #[serde(default)]
    pub pending_updates: HashMap<u64, SignedLedgerUpdate>,
}

impl SignedLedgerUpdateLog {
    /// Create a new empty log.
    pub fn new(ledger_id: [u8; 32]) -> Self {
        Self {
            ledger_id,
            updates: Vec::new(),
            next_sequence: 0,
            pending_updates: HashMap::new(),
        }
    }

    /// Get the ledger ID as a hex string.
    pub fn ledger_id_hex(&self) -> String {
        hex::encode(self.ledger_id)
    }

    /// Add an update to the log with sequence and hash chain validation.
    ///
    /// Validates that:
    /// - The sequence number matches the expected next sequence
    /// - The previous hash matches the last update's current hash (or zeros if first)
    pub fn add_update(&mut self, update: SignedLedgerUpdate) -> Result<(), crate::DepositsError> {
        // Verify sequence number
        if update.sequence_number != self.next_sequence {
            return Err(crate::DepositsError::InvalidState(format!(
                "Sequence mismatch: expected {}, got {}",
                self.next_sequence, update.sequence_number
            )));
        }

        // Verify chain continuity. The chain links via `chain_hash()`,
        // not `content_hash` — see docstring on `SignedLedgerUpdate::chain_hash`
        // and the canonical setter in `ledger::commit_staged`.
        let expected_prev = if let Some(last) = self.updates.last() {
            last.chain_hash()
        } else {
            [0u8; 32]
        };
        if update.previous_hash != expected_prev {
            return Err(crate::DepositsError::InvalidState(format!(
                "Hash chain broken: expected {}, got {}",
                hex::encode(expected_prev),
                hex::encode(update.previous_hash)
            )));
        }

        // Add to log
        self.updates.push(update);
        self.next_sequence += 1;
        Ok(())
    }

    /// Verify the hash chain integrity of all updates.
    ///
    /// Checks that:
    /// - Sequence numbers are contiguous starting from 0
    /// - Each update's previous_hash matches the prior update's chain_hash
    ///   (which folds the operator signature into content_hash; see
    ///   `SignedLedgerUpdate::chain_hash`)
    pub fn verify_chain(&self) -> Result<(), crate::DepositsError> {
        let mut expected_prev = [0u8; 32];
        for (i, update) in self.updates.iter().enumerate() {
            if update.sequence_number != i as u64 {
                return Err(crate::DepositsError::InvalidState(format!(
                    "Sequence mismatch at index {}: expected {}, got {}",
                    i, i, update.sequence_number
                )));
            }
            if update.previous_hash != expected_prev {
                return Err(crate::DepositsError::InvalidState(format!(
                    "Hash chain broken at index {}",
                    i
                )));
            }
            expected_prev = update.chain_hash();
        }
        Ok(())
    }

    /// Get all updates with sequence numbers greater than the given value.
    pub fn get_updates_since(&self, since_sequence: u64) -> Vec<SignedLedgerUpdate> {
        self.updates
            .iter()
            .filter(|u| u.sequence_number > since_sequence)
            .cloned()
            .collect()
    }

    /// Get the tail (most recent) hash from the update chain.
    ///
    /// Returns zeros if there are no updates yet.
    pub fn tail_hash(&self) -> [u8; 32] {
        self.updates
            .last()
            .map(|u| u.content_hash)
            .unwrap_or([0u8; 32])
    }

    /// Get the number of updates in this log.
    pub fn len(&self) -> usize {
        self.updates.len()
    }

    /// Check if this log is empty.
    pub fn is_empty(&self) -> bool {
        self.updates.is_empty()
    }
}

// ============================================================================
// Audit Types
// ============================================================================

/// Result of a ledger audit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditResult {
    /// Detected violations.
    pub violations: Vec<Violation>,
    /// Cross-ledger inconsistencies.
    pub cross_ledger_violations: Vec<CrossLedgerViolation>,
    /// Overall compliance score (0-100).
    pub compliance_score: u8,
    /// Audit timestamp (Unix timestamp).
    pub audit_timestamp: u64,
}

/// Types of protocol violations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Violation {
    /// Insufficient reserves for operation.
    InsufficientReserves {
        required: u64,
        actual: u64,
        timestamp: u64,
    },
    /// Unauthorized operation without proper signatures.
    UnauthorizedOperation {
        operation_type: String,
        timestamp: u64,
    },
    /// Payment received but not credited to deposit.
    PaymentNotCredited {
        #[serde(with = "serde_32")]
        payment_hash: [u8; 32],
        amount: u64,
        timestamp: u64,
    },
    /// Invalid reserve calculation.
    InvalidReserveCalculation {
        expected: u64,
        actual: u64,
        timestamp: u64,
    },
    /// Fee assessment violation.
    InvalidFeeAssessment {
        #[serde(with = "serde_deposit_id")]
        deposit_id: DepositId,
        timestamp: u64,
    },
}

/// Cross-ledger violations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CrossLedgerViolation {
    /// Inconsistent operator behavior across ledgers.
    InconsistentBehavior {
        #[serde(with = "serde_32")]
        ledger1: [u8; 32],
        #[serde(with = "serde_32")]
        ledger2: [u8; 32],
        discrepancy: String,
    },
    /// Reserve manipulation across ledgers.
    ReserveManipulation {
        affected_ledgers: Vec<[u8; 32]>,
        details: String,
    },
}

// ============================================================================
// Ledger State Updates
// ============================================================================

/// Updates that can be applied to ledger state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LedgerStateUpdate {
    /// Add a new deposit.
    AddDeposit(Deposit),
    /// Remove a deposit.
    RemoveDeposit(#[serde(with = "serde_pubkey")] PublicKey),
    /// Update deposit balance.
    UpdateDepositBalance {
        #[serde(with = "serde_pubkey")]
        pubkey: PublicKey,
        new_balance: u64,
    },
    /// Update reserves amount.
    UpdateReserves(u64),
    /// Set pending invoice.
    SetPendingInvoice(Option<PendingInvoice>),
    /// Lock deposit balance for payment.
    LockDepositBalance {
        #[serde(with = "serde_pubkey")]
        pubkey: PublicKey,
        amount: u64,
    },
    /// Unlock deposit balance (payment failed).
    UnlockDepositBalance {
        #[serde(with = "serde_pubkey")]
        pubkey: PublicKey,
        amount: u64,
    },
    /// Add invoice to deposit.
    AddInvoiceToDeposit {
        #[serde(with = "serde_pubkey")]
        pubkey: PublicKey,
        invoice: Invoice,
    },
    /// Remove invoice from deposit.
    RemoveInvoiceFromDeposit {
        #[serde(with = "serde_pubkey")]
        pubkey: PublicKey,
        invoice_id: String,
    },
}

// ============================================================================
// TLV Encoding Implementations
// ============================================================================

// Field type constants for FeeStructure
mod fee_structure_fields {
    pub const ANNUALIZED_MSATS: u64 = 0;
    pub const ANNUALIZED_BPS: u64 = 2;
    pub const FREQUENCY_BLOCKS: u64 = 4;
}

impl TlvEncode for FeeStructure {
    fn tlv_encode(&self) -> Vec<u8> {
        TlvBuilder::new()
            .u64_field(
                fee_structure_fields::ANNUALIZED_MSATS,
                self.annualized_msats,
            )
            .u16_field(fee_structure_fields::ANNUALIZED_BPS, self.annualized_bps)
            .u32_field(
                fee_structure_fields::FREQUENCY_BLOCKS,
                self.frequency_blocks,
            )
            .build()
    }
}

impl TlvDecode for FeeStructure {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        let reader = TlvReader::new(data)?;
        Ok(Self {
            annualized_msats: reader.read_u64(fee_structure_fields::ANNUALIZED_MSATS)?,
            annualized_bps: reader.read_u16(fee_structure_fields::ANNUALIZED_BPS)?,
            frequency_blocks: reader.read_u32(fee_structure_fields::FREQUENCY_BLOCKS)?,
        })
    }
}

// Field type constants for TransferFeeSchedule
mod transfer_fee_fields {
    pub const FIXED_MSATS: u64 = 0;
    pub const RATE_BPS: u64 = 2;
}

impl TlvEncode for TransferFeeSchedule {
    fn tlv_encode(&self) -> Vec<u8> {
        TlvBuilder::new()
            .u64_field(transfer_fee_fields::FIXED_MSATS, self.fixed_msats)
            .u16_field(transfer_fee_fields::RATE_BPS, self.rate_bps)
            .build()
    }
}

impl TlvDecode for TransferFeeSchedule {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        let reader = TlvReader::new(data)?;
        Ok(Self {
            fixed_msats: reader.read_u64(transfer_fee_fields::FIXED_MSATS)?,
            rate_bps: reader.read_u16(transfer_fee_fields::RATE_BPS)?,
        })
    }
}

// Field type constants for Invoice
mod invoice_fields {
    pub const ID: u64 = 0;
    pub const PAYMENT_HASH: u64 = 2;
    pub const AMOUNT: u64 = 4;
    pub const EXPIRES: u64 = 6;
    pub const ASSIGNED_DEPOSIT: u64 = 8;
    pub const BOLT11: u64 = 10;
}

impl TlvEncode for Invoice {
    fn tlv_encode(&self) -> Vec<u8> {
        TlvBuilder::new()
            .string_field(invoice_fields::ID, &self.id)
            .bytes_field(invoice_fields::PAYMENT_HASH, &self.payment_hash)
            .u64_field(invoice_fields::AMOUNT, self.amount)
            .u64_field(invoice_fields::EXPIRES, self.expires)
            .deposit_id_field(invoice_fields::ASSIGNED_DEPOSIT, &self.assigned_deposit)
            .string_field(invoice_fields::BOLT11, &self.bolt11)
            .build()
    }
}

impl TlvDecode for Invoice {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        let reader = TlvReader::new(data)?;
        Ok(Self {
            id: reader.read_string(invoice_fields::ID)?,
            payment_hash: reader.read_bytes(invoice_fields::PAYMENT_HASH)?,
            amount: reader.read_u64(invoice_fields::AMOUNT)?,
            expires: reader.read_u64(invoice_fields::EXPIRES)?,
            assigned_deposit: reader.read_deposit_id(invoice_fields::ASSIGNED_DEPOSIT)?,
            bolt11: reader.read_string(invoice_fields::BOLT11)?,
        })
    }
}

// Field type constants for PendingInvoice
mod pending_invoice_fields {
    pub const AMOUNT: u64 = 0;
    pub const PAYMENT_HASH: u64 = 2;
    pub const EXPIRES: u64 = 4;
    pub const ASSIGNED_DEPOSIT: u64 = 6;
    pub const INVOICE_ID: u64 = 8;
    pub const BOLT11: u64 = 10;
}

impl TlvEncode for PendingInvoice {
    fn tlv_encode(&self) -> Vec<u8> {
        TlvBuilder::new()
            .u64_field(pending_invoice_fields::AMOUNT, self.amount)
            .bytes_field(pending_invoice_fields::PAYMENT_HASH, &self.payment_hash)
            .u64_field(pending_invoice_fields::EXPIRES, self.expires)
            .deposit_id_field(
                pending_invoice_fields::ASSIGNED_DEPOSIT,
                &self.assigned_deposit,
            )
            .string_field(pending_invoice_fields::INVOICE_ID, &self.invoice_id)
            .string_field(pending_invoice_fields::BOLT11, &self.bolt11)
            .build()
    }
}

impl TlvDecode for PendingInvoice {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        let reader = TlvReader::new(data)?;
        Ok(Self {
            amount: reader.read_u64(pending_invoice_fields::AMOUNT)?,
            payment_hash: reader.read_bytes(pending_invoice_fields::PAYMENT_HASH)?,
            expires: reader.read_u64(pending_invoice_fields::EXPIRES)?,
            assigned_deposit: reader.read_deposit_id(pending_invoice_fields::ASSIGNED_DEPOSIT)?,
            invoice_id: reader.read_string(pending_invoice_fields::INVOICE_ID)?,
            bolt11: reader.read_string(pending_invoice_fields::BOLT11)?,
        })
    }
}

// Field type constants for Deposit
mod deposit_fields {
    pub const DEPOSIT_ID: u64 = 0;
    pub const DESCRIPTOR: u64 = 1;
    pub const BALANCE: u64 = 2;
    pub const LOCKED_BALANCE: u64 = 4;
    pub const COLLATERAL_PLEDGE_AMOUNT: u64 = 12;
    pub const COLLATERAL_PLEDGE_EXPIRES: u64 = 14;
    pub const INVOICES: u64 = 6;
    pub const FEES: u64 = 8;
    pub const LAST_FEE_ASSESSMENT: u64 = 10;
    pub const TRANSFER_FEES: u64 = 16;
    pub const RECEIVE_REQUIRES_SIG: u64 = 22; // u8 (0 or 1)
    pub const FEE_CHANGE_AFTER: u64 = 24; // u32
    pub const FEE_CHANGE_NOTICE: u64 = 26; // u32
    pub const FEE_CHANGE_LIMIT_BPS: u64 = 28; // u16
    pub const OPENED_AT_BLOCK: u64 = 18; // u32
    pub const PENDING_FEE_CHANGE: u64 = 30; // nested
}

impl TlvEncode for Deposit {
    fn tlv_encode(&self) -> Vec<u8> {
        let mut builder = TlvBuilder::new()
            .deposit_id_field(deposit_fields::DEPOSIT_ID, &self.deposit_id)
            .string_field(deposit_fields::DESCRIPTOR, &self.descriptor)
            .u64_field(deposit_fields::BALANCE, self.balance)
            .u64_field(deposit_fields::LOCKED_BALANCE, self.locked_balance)
            .vec_field(deposit_fields::INVOICES, &self.invoices)
            .nested(deposit_fields::FEES, &self.fees)
            .u32_field(
                deposit_fields::LAST_FEE_ASSESSMENT,
                self.last_fee_assessment,
            )
            .nested(deposit_fields::TRANSFER_FEES, &self.transfer_fees)
            .u8_field(
                deposit_fields::RECEIVE_REQUIRES_SIG,
                if self.receive_requires_sig { 1 } else { 0 },
            )
            .u32_field(deposit_fields::OPENED_AT_BLOCK, self.opened_at_block);
        if let Some(v) = self.fee_change_after_blocks {
            builder = builder.u32_field(deposit_fields::FEE_CHANGE_AFTER, v);
        }
        if let Some(v) = self.fee_change_notice_blocks {
            builder = builder.u32_field(deposit_fields::FEE_CHANGE_NOTICE, v);
        }
        if let Some(v) = self.fee_change_limit_bps {
            builder = builder.u16_field(deposit_fields::FEE_CHANGE_LIMIT_BPS, v);
        }
        builder.build()
    }
}

impl TlvDecode for Deposit {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        let reader = TlvReader::new(data)?;
        Ok(Self {
            deposit_id: reader.read_deposit_id(deposit_fields::DEPOSIT_ID)?,
            descriptor: reader.read_string(deposit_fields::DESCRIPTOR)?,
            balance: reader.read_u64(deposit_fields::BALANCE)?,
            locked_balance: reader.read_u64(deposit_fields::LOCKED_BALANCE)?,
            invoices: reader.read_vec(deposit_fields::INVOICES)?,
            fees: reader.read_nested(deposit_fields::FEES)?,
            last_fee_assessment: reader.read_u32(deposit_fields::LAST_FEE_ASSESSMENT)?,
            transfer_fees: reader
                .read_nested_opt(deposit_fields::TRANSFER_FEES)?
                .unwrap_or_default(),
            receive_requires_sig: reader
                .read_u8(deposit_fields::RECEIVE_REQUIRES_SIG)
                .unwrap_or(0)
                != 0,
            fee_change_after_blocks: reader.read_u32_opt(deposit_fields::FEE_CHANGE_AFTER)?,
            fee_change_notice_blocks: reader.read_u32_opt(deposit_fields::FEE_CHANGE_NOTICE)?,
            fee_change_limit_bps: reader.read_u16_opt(deposit_fields::FEE_CHANGE_LIMIT_BPS)?,
            opened_at_block: reader
                .read_u32_opt(deposit_fields::OPENED_AT_BLOCK)?
                .unwrap_or(0),
            // DEP-20 §8: not in this TLV; the replay path recomputes it.
            last_signed_activity: 0,
            pending_fee_change: None, // transient state, not serialized in TLV
            // phase 5c: TLV doesn't yet carry seen_nonces — decoded value defaults to
            // empty. A freshly-decoded deposit accepts any (nonce, expiry) as its first
            // signed op. Phase 5c-followup may add a TLV field for the seen-nonces set
            // (with GC against current_height before serialization to bound size); for
            // now the protocol tracks them in-memory and persists via the snapshot path.
            seen_nonces: Default::default(),
        })
    }
}

// Field type constants for ReservesOutput
mod reserves_output_fields {
    pub const CHANNEL_ID: u64 = 0;
    pub const AMOUNT: u64 = 2;
    pub const SPEND_TO: u64 = 4;
}

impl TlvEncode for ReservesOutput {
    fn tlv_encode(&self) -> Vec<u8> {
        TlvBuilder::new()
            .bytes_field(reserves_output_fields::CHANNEL_ID, &self.channel_id)
            .u64_field(reserves_output_fields::AMOUNT, self.amount)
            .pubkey_field(reserves_output_fields::SPEND_TO, &self.spend_to)
            .build()
    }
}

impl TlvDecode for ReservesOutput {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        let reader = TlvReader::new(data)?;
        Ok(Self {
            channel_id: reader.read_bytes(reserves_output_fields::CHANNEL_ID)?,
            amount: reader.read_u64(reserves_output_fields::AMOUNT)?,
            spend_to: reader.read_pubkey(reserves_output_fields::SPEND_TO)?,
        })
    }
}

// Field type constants for SignedLedgerUpdate
//
// Layout: identity → chain → payload → context → signatures
//   tag=0  operator_id        (33B)
//   tag=2  ledger_id          (32B)
//   tag=4  sequence_number    (8B BE)
//   tag=6  previous_hash      (32B)
//   tag=8  message            (variable)
//   tag=10 block_height       (4B, omitted when 0)
//   tag=12 block_hash         (32B, omitted when all zero)
//   tag=14/16/18              retired single-cosig format; rejected on decode
//   tag=20 operator_signature (64B)
//   tag=22 cosignatures       (length-prefixed 129B entries)
mod signed_update_fields {
    pub const OPERATOR_ID: u64 = 0;
    pub const LEDGER_ID: u64 = 2;
    pub const SEQUENCE_NUMBER: u64 = 4;
    pub const PREVIOUS_HASH: u64 = 6;
    pub const MESSAGE: u64 = 8;
    pub const BLOCK_HEIGHT: u64 = 10;
    pub const BLOCK_HASH: u64 = 12;
    /// Retired: cosigner_pubkey, member_ledger_hash, cosign_signature.
    pub const RETIRED_SINGLE_COSIG: [u64; 3] = [14, 16, 18];
    pub const OPERATOR_SIGNATURE: u64 = 20;
    pub const COSIGNATURES: u64 = 22;
}

impl TlvEncode for SignedLedgerUpdate {
    fn tlv_encode(&self) -> Vec<u8> {
        let mut builder = TlvBuilder::new()
            .pubkey_field(signed_update_fields::OPERATOR_ID, &self.operator_id)
            .bytes_field(signed_update_fields::LEDGER_ID, &self.ledger_id)
            .u64_field(signed_update_fields::SEQUENCE_NUMBER, self.sequence_number)
            .bytes_field(signed_update_fields::PREVIOUS_HASH, &self.previous_hash)
            .bytes_field(signed_update_fields::MESSAGE, &self.message);
        // A zero block_height / block_hash is the absent value: omit it, so every
        // update has exactly one encoding (the decoder rejects an explicit zero).
        if self.block_height != 0 {
            builder = builder.u32_field(signed_update_fields::BLOCK_HEIGHT, self.block_height);
        }
        if self.block_hash != [0u8; 32] {
            builder = builder.bytes_field(signed_update_fields::BLOCK_HASH, &self.block_hash);
        }
        builder = builder.bytes_field(
            signed_update_fields::OPERATOR_SIGNATURE,
            &self.operator_signature,
        );
        if !self.cosignatures.is_empty() {
            // Length-prefixed entries, sorted by pubkey so the wire bytes are canonical.
            let mut cosig_bytes = Vec::new();
            for entry in self.sorted_cosignatures() {
                let entry_len: u16 = 129; // 33 + 64 + 32
                cosig_bytes.extend_from_slice(&entry_len.to_be_bytes());
                cosig_bytes.extend_from_slice(&entry.cosigner_pubkey.serialize());
                cosig_bytes.extend_from_slice(&entry.cosign_signature);
                cosig_bytes.extend_from_slice(&entry.member_ledger_hash);
            }
            builder = builder.bytes_field(signed_update_fields::COSIGNATURES, &cosig_bytes);
        }
        builder.build()
    }
}

impl TlvDecode for SignedLedgerUpdate {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        use crate::tlv::TlvError;
        let reader = TlvReader::new(data)?;
        for tag in signed_update_fields::RETIRED_SINGLE_COSIG {
            if reader.read_raw_opt(tag).is_some() {
                return Err(TlvError::InvalidFieldValue {
                    field_type: tag,
                    reason: "retired single-cosignature field".to_string(),
                });
            }
        }
        // Nobody signs an unknown record: an odd one is skipped, an even one refused (DEP-02).
        if let Some(t) = reader
            .types()
            .find(|t| t % 2 == 0 && *t > signed_update_fields::COSIGNATURES)
        {
            return Err(TlvError::InvalidFieldValue {
                field_type: t,
                reason: "an even type an update does not have".into(),
            });
        }
        let message = reader.read_raw(signed_update_fields::MESSAGE)?.to_vec();
        // Derive message_type from the operation discriminant in message bytes
        let message_type = crate::messages::LedgerOperation::message_type_from_bytes(&message);
        let cosignatures = if let Ok(raw) = reader.read_raw(signed_update_fields::COSIGNATURES) {
            let mut entries = Vec::new();
            let mut off = 0;
            while off < raw.len() {
                // whole entries and nothing else: the rest was dropped without a word, so a copy
                // cut short read as the update with fewer cosignatures
                let whole = raw.len() - off >= 2 + 129 && raw[off..off + 2] == 129u16.to_be_bytes();
                if !whole {
                    return Err(TlvError::InvalidFieldValue {
                        field_type: signed_update_fields::COSIGNATURES,
                        reason: "not a list of 129-byte entries".into(),
                    });
                }
                let entry_len = 129;
                off += 2;
                let pk = PublicKey::from_slice(&raw[off..off + 33]).map_err(|e| {
                    TlvError::InvalidFieldValue {
                        field_type: signed_update_fields::COSIGNATURES,
                        reason: format!("cosig pubkey: {}", e),
                    }
                })?;
                let mut sig = [0u8; 64];
                sig.copy_from_slice(&raw[off + 33..off + 97]);
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&raw[off + 97..off + 129]);
                entries.push(CosignEntry {
                    cosigner_pubkey: pk,
                    cosign_signature: sig,
                    member_ledger_hash: hash,
                });
                off += entry_len;
            }
            // Canonicalize storage: even if the wire bytes arrived out of
            // order (from a buggy or malicious sender), keep the in-memory
            // Vec sorted by pubkey so any downstream consumer that iterates
            // `.cosignatures` directly still sees the canonical order.
            entries.sort_by(|a, b| {
                a.cosigner_pubkey
                    .serialize()
                    .cmp(&b.cosigner_pubkey.serialize())
            });
            entries
        } else {
            Vec::new()
        };

        let block_height = match reader.read_u32_opt(signed_update_fields::BLOCK_HEIGHT)? {
            Some(0) => {
                return Err(TlvError::InvalidFieldValue {
                    field_type: signed_update_fields::BLOCK_HEIGHT,
                    reason: "explicit zero block_height (omit it instead)".to_string(),
                })
            }
            Some(h) => h,
            None => 0,
        };
        let block_hash = match reader.read_bytes_opt::<32>(signed_update_fields::BLOCK_HASH)? {
            Some(h) if h == [0u8; 32] => {
                return Err(TlvError::InvalidFieldValue {
                    field_type: signed_update_fields::BLOCK_HASH,
                    reason: "explicit all-zero block_hash (omit it instead)".to_string(),
                })
            }
            Some(h) => h,
            None => [0u8; 32],
        };

        // Nothing can follow it, and whoever asks for the one after it would count past the end: it
        // is refused here, once, and no reader has to think of it (DEP-02, `sequence_bounds.json`).
        let sequence_number = reader.read_u64(signed_update_fields::SEQUENCE_NUMBER)?;
        if sequence_number == u64::MAX {
            return Err(TlvError::InvalidFieldValue {
                field_type: signed_update_fields::SEQUENCE_NUMBER,
                reason: "sequence_number 2^64 - 1 is no sequence".to_string(),
            });
        }

        let mut update = Self {
            message,
            message_type,
            operator_id: reader.read_pubkey(signed_update_fields::OPERATOR_ID)?,
            ledger_id: reader.read_bytes(signed_update_fields::LEDGER_ID)?,
            sequence_number,
            previous_hash: reader.read_bytes(signed_update_fields::PREVIOUS_HASH)?,
            content_hash: [0u8; 32],
            block_height,
            block_hash,
            operator_signature: reader.read_bytes(signed_update_fields::OPERATOR_SIGNATURE)?,
            cosignatures,
        };
        // Derive content_hash from content (not stored on wire)
        update.content_hash = update.compute_hash();
        Ok(update)
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn test_pubkey() -> PublicKey {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[1u8; 32]).unwrap();
        PublicKey::from_secret_key(&secp, &sk)
    }

    #[test]
    fn test_fee_calculation() {
        let fees = FeeStructure::new(52560, 100, 144); // 1 sat/block fixed, 1% annual

        // One year of blocks
        let fee = fees.calculate_fee(1_000_000, 52560);
        // Should be ~52560 (fixed) + ~10000 (1% of 1M)
        assert!(fee > 60000 && fee < 65000);
    }

    #[test]
    fn test_deposit_operations() {
        let pk = test_pubkey();
        let mut deposit = Deposit::from_pubkey(&pk, None);

        // Credit
        deposit.credit(100_000);
        assert_eq!(deposit.balance, 100_000);

        // Lock
        deposit.lock(30_000).unwrap();
        assert_eq!(deposit.locked_balance, 30_000);
        assert_eq!(deposit.available_balance(), 70_000);

        // Can't lock more than available
        assert!(deposit.lock(80_000).is_err());

        // Unlock
        deposit.unlock(30_000);
        assert_eq!(deposit.locked_balance, 0);

        // Debit
        deposit.debit(50_000).unwrap();
        assert_eq!(deposit.balance, 50_000);
    }

    #[test]
    fn test_ledger_state() {
        let op = test_pubkey();
        let partner = test_pubkey();
        let mut state = super::super::ledger_state::LedgerState::new(op, partner.to_string(), 0);

        assert_eq!(state.total_deposit_balance(), 0);
        assert_eq!(state.reserves_amount, 0);
        assert!(state.has_sufficient_reserves()); // No deposits means 0 reserves is sufficient

        // Add reserves
        state.reserves_amount = 100_000;
        assert_eq!(state.reserves_amount, 100_000);
    }

    #[test]
    fn test_signed_update_hash() {
        let pk = test_pubkey();
        let update = SignedLedgerUpdate {
            message: vec![1, 2, 3],
            message_type: 1,
            operator_id: pk,
            ledger_id: [0x12; 32],
            sequence_number: 1,
            previous_hash: [0u8; 32],
            content_hash: [0u8; 32],
            block_height: 0,
            block_hash: [0u8; 32],
            operator_signature: [0u8; 64],
            cosignatures: Vec::new(),
        };

        let hash = update.compute_hash();
        assert_ne!(hash, [0u8; 32]); // Hash should be computed
    }

    #[test]
    fn test_signed_update_signature_methods() {
        let pk = test_pubkey();
        let mut update = SignedLedgerUpdate {
            message: vec![1, 2, 3],
            message_type: 1,
            operator_id: pk,
            ledger_id: [0x12; 32],
            sequence_number: 1,
            previous_hash: [0u8; 32],
            content_hash: [0u8; 32],
            block_height: 0,
            block_hash: [0u8; 32],
            operator_signature: [0u8; 64],
            cosignatures: Vec::new(),
        };

        // Test signing data generation
        let cosign_data = update.cosign_data();
        assert_eq!(cosign_data.len(), CosignData::HEADER_LEN + 3);
        assert_eq!(
            CosignData::parse(&cosign_data).unwrap(),
            update.cosign_fields()
        );

        // Operator data appends n (2 LE) and one signature per entry.
        assert_eq!(update.operator_signing_data().len(), cosign_data.len() + 2);

        // Test signature status checks
        assert!(!update.is_fully_signed());
        assert!(!update.has_cosign_signature());
        assert!(!update.has_operator_signature());

        update.cosignatures.push(CosignEntry {
            cosigner_pubkey: pk,
            cosign_signature: [0xaa; 64],
            member_ledger_hash: [0u8; 32],
        });
        assert_eq!(
            update.operator_signing_data().len(),
            cosign_data.len() + 2 + 64
        );
        assert!(update.has_cosign_signature());
        assert!(!update.is_fully_signed());

        update.operator_signature = [0xbb; 64];
        assert!(update.has_operator_signature());
        assert!(update.is_fully_signed());
    }

    #[test]
    fn test_serde_roundtrip() {
        let fees = FeeStructure::new(1000, 50, 144);
        let json = serde_json::to_string(&fees).unwrap();
        let decoded: FeeStructure = serde_json::from_str(&json).unwrap();
        assert_eq!(fees, decoded);
    }

    // TLV roundtrip tests
    #[test]
    fn test_fee_structure_tlv_roundtrip() {
        let original = FeeStructure::new(1000, 50, 144);
        let encoded = original.tlv_encode();
        let decoded = FeeStructure::tlv_decode(&encoded).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_invoice_tlv_roundtrip() {
        let pk = test_pubkey();
        let descriptor = format!("pk({})", hex::encode(pk.serialize()));
        let deposit_id = compute_deposit_id(&descriptor);
        let original = Invoice {
            id: "test-invoice-123".to_string(),
            payment_hash: [0xab; 32],
            amount: 100_000,
            expires: 1700000000,
            assigned_deposit: deposit_id,
            bolt11: "lnbc100n1...".to_string(),
        };
        let encoded = original.tlv_encode();
        let decoded = Invoice::tlv_decode(&encoded).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_pending_invoice_tlv_roundtrip() {
        let pk = test_pubkey();
        let descriptor = format!("pk({})", hex::encode(pk.serialize()));
        let deposit_id = compute_deposit_id(&descriptor);
        let original = PendingInvoice {
            amount: 50_000,
            payment_hash: [0xcd; 32],
            expires: 1700001000,
            assigned_deposit: deposit_id,
            invoice_id: "pending-456".to_string(),
            bolt11: "lnbc1...".to_string(),
        };
        let encoded = original.tlv_encode();
        let decoded = PendingInvoice::tlv_decode(&encoded).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_deposit_tlv_roundtrip() {
        let pk = test_pubkey();
        let descriptor = format!("pk({})", hex::encode(pk.serialize()));
        let deposit_id = compute_deposit_id(&descriptor);
        let original = Deposit {
            deposit_id,
            descriptor,
            balance: 1_000_000,
            locked_balance: 50_000,
            invoices: vec![Invoice {
                id: "inv1".to_string(),
                payment_hash: [0x11; 32],
                amount: 10_000,
                expires: 1700000000,
                assigned_deposit: deposit_id,
                bolt11: "lnbc10n1...".to_string(),
            }],
            fees: FeeStructure::new(100, 25, 2016),
            last_fee_assessment: 800_000,
            transfer_fees: TransferFeeSchedule::default(),
            receive_requires_sig: false,
            fee_change_after_blocks: Some(52560),
            fee_change_notice_blocks: Some(2016),
            fee_change_limit_bps: Some(1000),
            opened_at_block: 100,
            last_signed_activity: 0,
            pending_fee_change: None,
            seen_nonces: Default::default(),
        };
        let encoded = original.tlv_encode();
        let decoded = Deposit::tlv_decode(&encoded).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_reserves_output_tlv_roundtrip() {
        let pk = test_pubkey();
        let original = ReservesOutput {
            channel_id: [0x42; 32],
            amount: 5_000_000,
            spend_to: pk,
        };
        let encoded = original.tlv_encode();
        let decoded = ReservesOutput::tlv_decode(&encoded).unwrap();
        assert_eq!(original, decoded);
    }

    // ========================================================================
    // Dispute State Tests
    // ========================================================================

    #[test]
    fn test_dispute_state_allows_operations() {
        // Normal state
        assert!(DisputeState::Normal.allows_operations());
        assert!(DisputeState::Normal.allows_operation(10)); // Some random op
        assert!(!DisputeState::Normal.allows_operation(55)); // DisputeAcquire
        assert!(!DisputeState::Normal.allows_operation(56)); // DisputeYield
        assert!(!DisputeState::Normal.allows_operation(57)); // DisputeArmed

        // Disputed state - QuorumAddMember(43), DisputeArmed(57), ObligationRecord(106)
        assert!(DisputeState::Disputed.allows_operations());
        assert!(DisputeState::Disputed.allows_operation(43)); // QuorumAddMember
        assert!(DisputeState::Disputed.allows_operation(57)); // DisputeArmed
        assert!(!DisputeState::Disputed.allows_operation(10)); // Random op blocked
        assert!(!DisputeState::Disputed.allows_operation(55)); // DisputeAcquire
        assert!(DisputeState::Disputed.allows_operation(56)); // DisputeYield, un-armed (DEP-05)
        assert!(DisputeState::Disputed.allows_operation(106)); // ObligationRecord (before arming)
        assert!(!DisputeState::Armed.allows_operation(106)); // ...and not after

        // Armed state - QuorumAddMember(43), DisputeAcquire(55), DisputeYield(56), DisputeArmed(57) re-arm
        assert!(DisputeState::Armed.allows_operations());
        assert!(DisputeState::Armed.allows_operation(43)); // QuorumAddMember (late participants)
        assert!(DisputeState::Armed.allows_operation(55)); // DisputeAcquire
        assert!(DisputeState::Armed.allows_operation(56)); // DisputeYield
        assert!(DisputeState::Armed.allows_operation(57)); // DisputeArmed collateral-upgrade re-arm
        assert!(!DisputeState::Armed.allows_operation(10)); // Random op blocked

        // Tombstoned - nothing allowed
        assert!(!DisputeState::Tombstoned.allows_operations());
        assert!(!DisputeState::Tombstoned.allows_operation(55));
        assert!(!DisputeState::Tombstoned.allows_operation(56));
    }

    #[test]
    fn test_entropy_selection_deterministic() {
        let entropy_hash = [0x42u8; 32];

        let secp = bitcoin::secp256k1::Secp256k1::new();
        let pk1 = PublicKey::from_secret_key(
            &secp,
            &bitcoin::secp256k1::SecretKey::from_slice(&[1u8; 32]).unwrap(),
        );
        let pk2 = PublicKey::from_secret_key(
            &secp,
            &bitcoin::secp256k1::SecretKey::from_slice(&[2u8; 32]).unwrap(),
        );
        let pk3 = PublicKey::from_secret_key(
            &secp,
            &bitcoin::secp256k1::SecretKey::from_slice(&[3u8; 32]).unwrap(),
        );

        let candidates = vec![pk1, pk2, pk3];

        // Selection should be deterministic
        let winner1 = select_entropy_winner(&entropy_hash, &candidates);
        let winner2 = select_entropy_winner(&entropy_hash, &candidates);
        assert_eq!(winner1, winner2);

        // Order shouldn't matter
        let reversed = vec![pk3, pk2, pk1];
        let winner3 = select_entropy_winner(&entropy_hash, &reversed);
        assert_eq!(winner1, winner3);
    }

    #[test]
    fn test_entropy_selection_different_hashes() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let pk1 = PublicKey::from_secret_key(
            &secp,
            &bitcoin::secp256k1::SecretKey::from_slice(&[1u8; 32]).unwrap(),
        );
        let pk2 = PublicKey::from_secret_key(
            &secp,
            &bitcoin::secp256k1::SecretKey::from_slice(&[2u8; 32]).unwrap(),
        );

        let candidates = vec![pk1, pk2];

        // Different entropy hashes should (usually) produce different winners
        let hash1 = [0x01u8; 32];
        let hash2 = [0x02u8; 32];

        // Note: It's possible both produce the same winner, but unlikely
        // Just verify both return Some
        assert!(select_entropy_winner(&hash1, &candidates).is_some());
        assert!(select_entropy_winner(&hash2, &candidates).is_some());
    }

    #[test]
    fn test_is_entropy_winner() {
        let entropy_hash = [0x42u8; 32];

        let secp = bitcoin::secp256k1::Secp256k1::new();
        let pk1 = PublicKey::from_secret_key(
            &secp,
            &bitcoin::secp256k1::SecretKey::from_slice(&[1u8; 32]).unwrap(),
        );
        let pk2 = PublicKey::from_secret_key(
            &secp,
            &bitcoin::secp256k1::SecretKey::from_slice(&[2u8; 32]).unwrap(),
        );

        let candidates = vec![pk1, pk2];
        let winner = select_entropy_winner(&entropy_hash, &candidates).unwrap();

        // Winner should report as winner
        assert!(is_entropy_winner(&entropy_hash, &winner, &candidates));

        // Loser should not report as winner
        let loser = if winner == pk1 { pk2 } else { pk1 };
        assert!(!is_entropy_winner(&entropy_hash, &loser, &candidates));
    }

    #[test]
    fn test_entropy_selection_empty() {
        let entropy_hash = [0x42u8; 32];
        let candidates: Vec<PublicKey> = vec![];

        assert!(select_entropy_winner(&entropy_hash, &candidates).is_none());
    }

    /// One event carries a message of 1.5 MB and thousands of cosignatures, signed by anyone.
    /// The message was hashed again for each of them.
    #[test]
    fn many_cosignatures_cost_one_hash_of_the_message() {
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
        let secp = Secp256k1::new();
        let kp = |i: u32| {
            let mut b = [1u8; 32];
            b[..4].copy_from_slice(&i.to_be_bytes());
            Keypair::from_seckey_slice(&secp, &b).unwrap()
        };
        let mut u = SignedLedgerUpdate {
            message: vec![7; 1_500_000],
            message_type: 0,
            operator_id: kp(0).public_key(),
            ledger_id: [1; 32],
            sequence_number: 1,
            previous_hash: [2; 32],
            content_hash: [0; 32],
            block_height: 5,
            block_hash: [3; 32],
            operator_signature: [0; 64],
            cosignatures: Vec::new(),
        };
        let digest = Message::from_digest(u.cosign_digest(&[5; 32]));
        u.cosignatures = (1..=300)
            .map(|i| CosignEntry {
                cosigner_pubkey: kp(i).public_key(),
                cosign_signature: secp.sign_schnorr_no_aux_rand(&digest, &kp(i)).serialize(),
                member_ledger_hash: [5; 32],
            })
            .collect();
        u.operator_signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(u.operator_digest()), &kp(0))
            .serialize();
        u.content_hash = u.compute_hash();
        let one = std::time::Instant::now();
        u.cosign_digest(&[5; 32]);
        let (one, all) = (one.elapsed(), std::time::Instant::now());
        let signers: Vec<_> = u.cosignatures.iter().map(|c| c.cosigner_pubkey).collect();
        u.verify_cosign_signatures(&signers, 300).unwrap();
        let all = all.elapsed();
        assert!(all < one * 60, "one hash {one:?}, all {all:?}");
        u.cosignatures[299].member_ledger_hash = [6; 32];
        assert!(!u.cosignature_verifies(&u.cosignatures[299]));
        assert!(u.verify_cosign_signatures(&signers, 300).is_err());
    }
}
