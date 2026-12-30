use super::*;

// ============================================================================
// Main Message Enum
// ============================================================================

/// V2 Protocol Messages - 14 types total
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DepositsMessage {
    LedgerUpdate(LedgerUpdateMsg),
    LedgerUpdateResponse(LedgerUpdateResponseMsg),
    Handshake(HandshakeMsg),
    HandshakeResponse(HandshakeResponseMsg),
    Sync(SyncMsg),
    SyncResponse(SyncResponseMsg),
    Coordination(CoordinationMsg),
    CoordinationResponse(CoordinationResponseMsg),
    /// Reserves add output - peer message to add reserves to commitment (not a ledger operation)
    ReservesAddOutput(crate::wire_messages::ReservesAddOutputMsg),
    /// Reserves remove output - peer message to remove reserves from commitment (not a ledger operation)
    ReservesRemoveOutput(crate::wire_messages::ReservesRemoveOutputMsg),
}

impl DepositsMessage {
    pub fn message_type(&self) -> u16 {
        match self {
            Self::LedgerUpdate(_) => LEDGER_UPDATE,
            Self::LedgerUpdateResponse(_) => LEDGER_UPDATE_RESPONSE,
            Self::Handshake(_) => HANDSHAKE,
            Self::HandshakeResponse(_) => HANDSHAKE_RESPONSE,
            Self::Sync(_) => SYNC,
            Self::SyncResponse(_) => SYNC_RESPONSE,
            Self::Coordination(_) => COORDINATION,
            Self::CoordinationResponse(_) => COORDINATION_RESPONSE,
            Self::ReservesAddOutput(_) => RESERVES_ADD_OUTPUT,
            Self::ReservesRemoveOutput(_) => RESERVES_REMOVE_OUTPUT,
        }
    }

    pub fn variant_name(&self) -> &'static str {
        match self {
            Self::LedgerUpdate(_) => "LedgerUpdate",
            Self::LedgerUpdateResponse(_) => "LedgerUpdateResponse",
            Self::Handshake(_) => "Handshake",
            Self::HandshakeResponse(_) => "HandshakeResponse",
            Self::Sync(_) => "Sync",
            Self::SyncResponse(_) => "SyncResponse",
            Self::Coordination(_) => "Coordination",
            Self::CoordinationResponse(_) => "CoordinationResponse",
            Self::ReservesAddOutput(_) => "ReservesAddOutput",
            Self::ReservesRemoveOutput(_) => "ReservesRemoveOutput",
        }
    }

    /// Get the reserves_id if present in the message
    pub fn reserves_id(&self) -> Option<String> {
        match self {
            Self::LedgerUpdate(m) => Some(m.reserves_id.clone()),
            Self::LedgerUpdateResponse(m) => Some(m.reserves_id.clone()),
            Self::Handshake(m) => Some(m.reserves_id.clone()),
            Self::HandshakeResponse(m) => Some(m.reserves_id.clone()),
            Self::Sync(_) => None,         // Uses ledger_id now
            Self::SyncResponse(_) => None, // Uses ledger_id now
            Self::Coordination(m) => m.reserves_id(),
            Self::CoordinationResponse(m) => m.reserves_id(),
            Self::ReservesAddOutput(m) => Some(m.reserves_id.clone()),
            Self::ReservesRemoveOutput(m) => Some(m.reserves_id.clone()),
        }
    }

    /// Extract the LedgerOperation from this message, if it contains one.
    /// Returns Some(operation) for LedgerUpdate messages, None otherwise.
    pub fn to_operation(&self) -> Option<LedgerOperation> {
        match self {
            Self::LedgerUpdate(m) => Some(m.operation.clone()),
            _ => None,
        }
    }

    /// Encode message to bytes (type prefix + payload)
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.message_type().to_be_bytes());
        self.write_payload(&mut bytes)
            .expect("encoding to vec should not fail");
        bytes
    }

    /// Decode message from bytes
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() < 2 {
            return Err(CodecError::TooShort);
        }
        let message_type = u16::from_be_bytes([bytes[0], bytes[1]]);
        let mut reader = &bytes[2..];
        Self::read_payload(message_type, &mut reader)
    }
}

// ============================================================================
// Ledger Update Messages (0x8001 / 0x8003)
// ============================================================================

/// All ledger-modifying operations in a single message type
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerUpdateMsg {
    /// Operator's public key
    pub operator_id: PublicKey,
    /// Reserves identifier (UTXO address for BDK, partner pubkey string for LDK)
    pub reserves_id: String,
    /// The operation to perform
    pub operation: LedgerOperation,
    /// Sequence number in the ledger chain
    pub sequence_number: u64,
    /// Hash of the previous ledger state
    pub previous_hash: [u8; 32],
    /// Hash after applying this operation
    pub content_hash: [u8; 32],
    /// Operator's signature over the update
    pub operator_signature: [u8; 64],
}

/// Response to a ledger update (replaces ACK + porcupine dance)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerUpdateResponseMsg {
    /// Operator's public key
    pub operator_id: PublicKey,
    /// Reserves identifier (UTXO address for BDK, partner pubkey string for LDK)
    pub reserves_id: String,
    /// Hash of the request being responded to
    pub request_hash: [u8; 32],
    /// Whether the update was accepted
    pub accepted: bool,
    /// Error message if rejected
    pub error: Option<String>,
    /// Co-signer's signature if accepted
    pub cosign_signature: Option<[u8; 64]>,
    /// Confirmed sequence number
    pub confirmed_sequence: u64,
    /// Confirmed ledger hash
    pub confirmed_hash: [u8; 32],
}

/// A single quorum member's identity at the moment of `QuorumBegin`.
///
/// Records both the member's signing pubkey (which appears in
/// `cosignatures` when this member co-signs an update) and the
/// member's own ledger ID — the ledger that holds their collateral
/// and whose tip hash they commit in `member_ledger_hash` when
/// cosigning. Without the ledger_id pairing, fraud-proof verifiers
/// (and the explorer) had to derive it from prior `QuorumAddMember`
/// operations on the operator's history.
/// DEP-20 §8.3 / DEP-02 type 316 entry: a deposit migrated with its terms and descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestEntry {
    pub deposit_id: crate::types::DepositId,
    pub amount: u64,
    pub fees: crate::types::FeeStructure,
    pub descriptor: String,
}

/// DEP-02 type 316 encoding: repeated deposit_id(16) ‖ amount(8) ‖ annualized_msats(8) ‖
/// annualized_bps(2) ‖ frequency_blocks(4) ‖ u16 len ‖ descriptor.
pub fn encode_manifest(entries: &[ManifestEntry]) -> Vec<u8> {
    let mut b = Vec::new();
    for e in entries {
        b.extend_from_slice(&e.deposit_id);
        b.extend_from_slice(&e.amount.to_be_bytes());
        b.extend_from_slice(&e.fees.annualized_msats.to_be_bytes());
        b.extend_from_slice(&e.fees.annualized_bps.to_be_bytes());
        b.extend_from_slice(&e.fees.frequency_blocks.to_be_bytes());
        b.extend_from_slice(&(e.descriptor.len() as u16).to_be_bytes());
        b.extend_from_slice(e.descriptor.as_bytes());
    }
    b
}

pub fn decode_manifest(b: &[u8]) -> Result<Vec<ManifestEntry>, String> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < b.len() {
        if p + 40 > b.len() {
            return Err("truncated manifest".into());
        }
        let len = u16::from_be_bytes([b[p + 38], b[p + 39]]) as usize;
        if p + 40 + len > b.len() {
            return Err("truncated manifest descriptor".into());
        }
        out.push(ManifestEntry {
            deposit_id: b[p..p + 16].try_into().unwrap(),
            amount: u64::from_be_bytes(b[p + 16..p + 24].try_into().unwrap()),
            fees: crate::types::FeeStructure {
                annualized_msats: u64::from_be_bytes(b[p + 24..p + 32].try_into().unwrap()),
                annualized_bps: u16::from_be_bytes(b[p + 32..p + 34].try_into().unwrap()),
                frequency_blocks: u32::from_be_bytes(b[p + 34..p + 38].try_into().unwrap()),
            },
            descriptor: String::from_utf8(b[p + 40..p + 40 + len].to_vec())
                .map_err(|e| e.to_string())?,
        });
        p += 40 + len;
    }
    Ok(out)
}

/// DEP-20 §3 / DEP-02 type 280 entry: `deposit_id(16) ‖ amount_msats(8) ‖ vout(4)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitOutput {
    pub deposit_id: crate::types::DepositId,
    pub amount: u64,
    pub vout: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumMemberRef {
    pub pubkey: PublicKey,
    /// 64-char hex ledger_id of the member's own ledger. Empty when
    /// constructed from older callers that didn't have it on hand —
    /// new construction sites should populate it from the matching
    /// `QuorumAddMember.member_ledger_id`.
    pub member_ledger_id: String,
}

/// A disputant's pledged replacement collateral, declared in `DisputeArmed`.
///
/// At confiscation cosign time, every cosigner verifies the declared UTXO
/// exists and is unspent at their tip, holds at least `amount` sats, and
/// satisfies `amount ≥ obligations × collateral_ratio + claim_fee_estimate`.
/// If the disputant wins the lottery, their claim TX MUST consume this UTXO
/// as Input 1 and route at least `amount` to the new vault output —
/// deviation is a `WinnerCollateralDeviation` fraud proof. See
/// DEP-03 §"Replacement collateral declaration".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplacementCollateral {
    /// Outpoint txid (Bitcoin-internal byte order — same convention as
    /// `QuorumBegin.new_outpoint_txid`).
    pub txid: [u8; 32],
    /// Outpoint vout.
    pub vout: u32,
    /// Sats pledged from this UTXO toward the new reserves vault.
    /// MUST be ≤ the on-chain UTXO value.
    pub amount: u64,
}

impl QuorumMemberRef {
    /// Wrap a pubkey when the caller doesn't have a ledger_id at hand
    /// (recovery flows, tests, etc.). The on-wire encoding still
    /// emits an entry; consumers that depend on the ledger_id should
    /// fall back to QuorumAddMember-history derivation when this is
    /// the empty string.
    pub fn pubkey_only(pubkey: PublicKey) -> Self {
        Self {
            pubkey,
            member_ledger_id: String::new(),
        }
    }

    pub fn new(pubkey: PublicKey, member_ledger_id: impl Into<String>) -> Self {
        Self {
            pubkey,
            member_ledger_id: member_ledger_id.into(),
        }
    }
}

/// Post-operation absolute balance declaration (DEP-02 §Balance Commitments).
///
/// The operator's signed, quorum-verified assertion of a deposit's complete
/// fund state *after* the operation applies: `balance` and `locked_balance`
/// in millisatoshis. Carried by every balance-touching operation as a single
/// optional field so the pair can never appear split; on the wire it encodes
/// as two flat odd TLV tags (223/225, or 227/229 for TransferComplete's
/// destination), so legacy encodings are byte-identical when absent.
///
/// NOT part of the dep-16 depositor preimage — the wallet signs exactly what
/// it signs today; verification belongs to the cosigners that replay state.
/// Conformance: present-but-wrong is `BalanceCommitmentMismatch` under every
/// ruleset; missing is `MissingBalanceCommitment` under `balance-commit-v4`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BalanceCommitment {
    /// Deposit's `balance` (msats) after this operation applies.
    pub balance_after: u64,
    /// Deposit's `locked_balance` (msats) after this operation applies.
    pub locked_after: u64,
}

/// All possible ledger operations (29 variants)
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LedgerOperation {
    // ========== Ledger Establishment (1) ==========
    /// Open/establish a new ledger (first operation, sequence 0)
    LedgerOpen {
        /// Operator's node ID
        operator_id: PublicKey,
        /// Reserves identifier (UTXO address for BDK, partner pubkey string for LDK)
        reserves_id: String,
        /// Block height when this ledger was opened (used in ledger_id computation)
        genesis_block: u32,
        /// Initial reserves amount in millisatoshis (from on-chain UTXO balance)
        reserves_amount: u64,
        /// Collateral amount in millisatoshis (security bond portion of UTXO)
        collateral_amount: u64,
        /// DEP-18: the ruleset in force before the first `QuorumBegin` (TLV 286). `None`: no
        /// active ruleset until then, and gated rules are dormant.
        protocol_version: Option<String>,
    },

    // ========== Reserves Operations (1) ==========
    // Note: ReservesAdd/Remove/UpdateSpendTo are peer messages, not ledger operations.
    // The initial reserves state is set via LedgerOpen.
    // Reserves amount is updated at QuorumBegin (formerly ReservesRotate).
    /// Establish/refresh the quorum and rotate reserves UTXO into a new multisig
    ///
    /// Records the rotation of reserves from P2WSH to P2TR with tiered spending:
    /// - Immediate: quorum_threshold-of-quorum_size multisig
    /// - After quorum_expiry: operator can spend alone
    ///
    /// The quorum member pubkeys are derived from QuorumAddMember operations on this ledger.
    QuorumBegin {
        /// New reserves identifier (the new Taproot address)
        reserves_id: String,
        /// Transaction that spent the old reserves UTXO
        spending_txid: [u8; 32],
        /// New reserves UTXO txid
        new_outpoint_txid: [u8; 32],
        /// New reserves UTXO vout
        new_outpoint_vout: u32,
        /// Amount in millisatoshis (should match previous reserves)
        amount: u64,
        /// Block height when the quorum expires (shortest member's membership_until).
        /// A new QuorumBegin MUST be appended before this block (see DEP-11).
        /// The reserves tapscript uses this for tiered spending:
        ///   - Full quorum (k-of-n): no timelock
        ///   - Degraded quorum (k-1 of n): available before quorum_expiry (rotation window)
        ///   - Operator solo: available well after quorum_expiry (last resort)
        quorum_expiry: u32,
        /// Ledger hash committed in the Taproot script
        ledger_hash: [u8; 32],
        /// Quorum members frozen at this rotation. Each entry pairs the
        /// member's signing pubkey with the ledger_id of the member's own
        /// ledger (where their collateral lives). The pubkey is what shows
        /// up in `cosignatures.cosigner_pubkey`; the ledger_id lets
        /// verifiers / explorer pull the ledger that backs the member
        /// without re-deriving from prior `QuorumAddMember` history.
        quorum_members: Vec<QuorumMemberRef>,
        /// Collateral amount in millisatoshis (security bond portion of UTXO).
        collateral_amount: u64,
        /// Protocol ruleset name this quorum is committing to.
        /// Receivers look this up via `deposits_core::ruleset::lookup`
        /// to get the validators, tier-config factory, fraud-types
        /// supported, etc. Absent on QuorumBegins predating the
        /// versioned-ruleset rollout — those are governed by the
        /// `legacy` ruleset (matches what's currently on chain).
        /// New producers MUST populate this to opt into a specific
        /// ruleset's behaviour.
        protocol_version: Option<String>,
        /// DEP-20 §3 exit cutoff (TLV 278): requests appended at or before it are due.
        exit_cutoff_height: Option<u32>,
        /// DEP-20 §3 settled exits (TLV 280), in due order; entry i pays rotation output i+1.
        exit_outputs: Vec<ExitOutput>,
        /// DEP-20 §4 splice-in (TLV 282): txid (internal order) and vout, spent as input 1.
        splice_in_outpoint: Option<([u8; 32], u32)>,
        /// DEP-20 §4 (TLV 284): the splice outpoint's value × 1000.
        splice_in_amount: Option<u64>,
        /// DEP-03/DEP-20 §8 (TLV 292): reference feerate (sat/vB) governing the next rotation.
        reference_feerate: Option<u32>,
        /// DEP-20 §8.2 (TLV 336): dormant deposits paid out in full, after the exits.
        dormancy_outputs: Vec<ExitOutput>,
        /// DEP-20 §8.3 (TLV 316): deposits migrated to the receiver.
        migration_manifest: Vec<ManifestEntry>,
        /// DEP-20 §8.3 (TLV 288): the receiver's operator key.
        migration_receiver: Option<PublicKey>,
        /// DEP-20 §8.3 (TLV 290): the migration output's vout.
        migration_vout: Option<u32>,
        /// DEP-20 §8.3 (TLV 344): SHA256 of the consumed DormancyNotice's operation encoding.
        consumed_notice: Option<[u8; 32]>,
        /// DEP-03 §Fee ladder (TLV 358): the txids of every rung of the rotation, rung 0 first
        /// (rung 0's is `new_outpoint_txid`). Empty: one rung, `new_outpoint_txid`. The new vault
        /// is output 0 of whichever rung confirms.
        rotation_rungs: Vec<[u8; 32]>,
        /// DEP-05 §Operation expiry window (TLV 375, odd, optional): the most blocks past the
        /// carrying update's height a depositor-signed operation's `expiry` may reach under this
        /// quorum. Absent: no window (any expiry), as before the field existed.
        max_op_expiry_blocks: Option<u32>,
        /// DEP-23 §2 (TLV 434): the standbys, in the order they fill emptied member seats.
        /// `quorum_member_ledger_ids` (276) runs over the members and then these.
        quorum_standbys: Vec<QuorumMemberRef>,
        /// DEP-23 §6 (TLV 421): the script an absent operator's stake returns to. Absent: the
        /// operator's key.
        collateral_return: Option<Vec<u8>>,
    },

    // ========== Settlement (DEP-20) ==========
    /// DEP-20 §3: a depositor's request to be paid on chain at the next rotation.
    ExitRequest {
        deposit_id: DepositId,
        /// msats; locked until settled, cancelled or expired.
        amount: u64,
        /// scriptPubKey the rotation pays.
        exit_address: Vec<u8>,
        expires_at_height: Option<u32>,
        nonce: u64,
        expiry: u32,
        witness: DescriptorWitness,
        /// Its unknown odd records. Skipped in reading, but the operation's id is the hash of its
        /// bytes (DEP-20 §3, §8.3), and these are among them.
        skipped: Vec<(u64, Vec<u8>)>,
    },
    /// DEP-20 §8.1: a dormancy bucket settles at the first rotation at or after `rotation_height`.
    DormancyNotice {
        rotation_height: u32,
        migration_receiver: Option<PublicKey>,
        manifest_hash: Option<[u8; 32]>,
        /// DEP-20 §8.3 (TLV 316): the offered manifest.
        migration_manifest: Vec<ManifestEntry>,
        /// DEP-20 §8.3 (TLV 338): the receiver's signed DormancyAccept update, TLV bytes.
        dormancy_accept: Option<Vec<u8>>,
        /// DEP-20 §8.3 (TLV 340): premium paid to the receiver, whole sats.
        premium: Option<u64>,
        /// DEP-20 §8.3 (TLV 342, L4): the receiver's signed QuorumBegin governing the accept.
        receiver_quorum_begin: Option<Vec<u8>>,
        /// Its unknown odd records. Skipped in reading, but the operation's id is the hash of its
        /// bytes (DEP-20 §3, §8.3), and these are among them.
        skipped: Vec<(u64, Vec<u8>)>,
    },
    /// DEP-20 §8.3: the receiver resolves its accept with positive evidence — the source's
    /// signed notice and the QuorumBegin that consumed it; the fold credits exactly what migrated.
    MigrationCredit {
        source_notice_update: Vec<u8>,
        source_qb_update: Vec<u8>,
        /// DEP-06 (TLV 350): after a custody change, the confiscation — only what it did not
        /// pay is credited.
        confiscation_tx: Option<Vec<u8>>,
    },
    /// DEP-06 §Confiscation obligations: on a disputing fork, before arming, the source's signed
    /// notice and consuming QuorumBegin of a migration dangling on the disputed ledger.
    ObligationRecord {
        /// Migration form: the source's notice and consuming QuorumBegin.
        source_notice_update: Option<Vec<u8>>,
        source_qb_update: Option<Vec<u8>>,
        /// Payment form (TLV 356): an UncreditedOnchainPayment proof with offer evidence (JSON).
        uncredited_proof: Option<Vec<u8>>,
    },
    /// DEP-20 §8.3: the receiver accepts a dormancy migration (appended to its own ledger).
    DormancyAccept {
        premium_deposit: Option<DepositId>,
        exit_address: Vec<u8>,
        expires_at_height: u32,
        manifest_hash: [u8; 32],
        offer_event_id: [u8; 32],
        accepted_total: u64,
        /// DEP-20 §8.3 (TLV 354): the source ledger, so members can find its notice.
        source_ledger_id: Option<[u8; 32]>,
    },
    /// DEP-20 §3: withdraw a pending ExitRequest (named by SHA256 of its operation).
    ExitCancel {
        deposit_id: DepositId,
        exit_request_id: [u8; 32],
        nonce: u64,
        expiry: u32,
        witness: DescriptorWitness,
    },

    // ========== Deposit Operations (6) ==========
    /// Open a new deposit
    DepositOpen {
        /// Unique identifier (hash of descriptor)
        deposit_id: DepositId,
        /// Miniscript descriptor controlling this deposit
        descriptor: String,
        fees: Option<FeeStructure>,
        /// Per-transfer fee schedule (fixed + proportional)
        transfer_fees: Option<TransferFeeSchedule>,
        payment_hash: Option<[u8; 32]>,
        invoice: Option<String>,
        cosigner_guarantee_signature: Option<[u8; 64]>,
        /// If true, incoming funds (transfers, offers, invoices) require a
        /// signature from the deposit key. Prevents unsolicited crediting.
        receive_requires_sig: bool,
        /// Blocks after deposit open before fees can be changed (relative).
        fee_change_after_blocks: Option<u32>,
        /// Blocks of notice required before a fee change takes effect.
        fee_change_notice_blocks: Option<u32>,
        /// Maximum fee change per adjustment in basis points of current fee (default 1000 = 10%).
        fee_change_limit_bps: Option<u16>,
        /// Post-op balance declaration (DEP-02 §Balance Commitments); odd
        /// TLV tags 223/225, absent on legacy ops.
        commitment: Option<BalanceCommitment>,
    },
    /// Close a deposit
    DepositClose {
        deposit_id: DepositId,
        /// Post-op balance declaration (DEP-02 §Balance Commitments); odd
        /// TLV tags 223/225, absent on legacy ops. (0, 0) after drain.
        commitment: Option<BalanceCommitment>,
    },
    /// Announce a fee change. Takes effect after the notice period.
    /// The new fees must be within fee_change_limit_bps of the current fees.
    FeeChange {
        deposit_id: DepositId,
        new_fees: FeeStructure,
        /// Block height at which this change takes effect.
        /// Must be >= current_block + fee_change_notice_blocks.
        effective_block: u32,
    },
    /// Rotate the deposit's spending key/descriptor
    /// The deposit_id stays the same (derived from original descriptor)
    /// but the current descriptor changes to new_descriptor.
    /// Requires witness proving authorization from the current descriptor.
    DepositKeyRotate {
        deposit_id: DepositId,
        new_descriptor: String,
        /// Per-deposit monotonic nonce — must be strictly greater than the deposit's
        /// `last_op_nonce`. Plumbed into the dep-16 operation preimage (phase 3).
        nonce: u64,
        /// Block height after which a signature over this operation is invalid.
        expiry: u32,
        /// Witness satisfying the CURRENT descriptor (proves ownership)
        witness: DescriptorWitness,
    },
    // ========== Invoice Operations (4) ==========
    /// Credit a received invoice payment to a deposit.
    ///
    /// `wallet_authorization` distinguishes two receive regimes:
    ///
    /// - `None` (deterrence): the operator commits unilaterally. If they
    ///   received the payment (preimage proof) but never credited, that's
    ///   a slashable `Uncredited Lightning` fraud proof. Wallets that were
    ///   offline during the receive window land here by default.
    ///
    /// - `Some(sig)` (settlement-atomic): a BIP-340 signature by the
    ///   depositor's authorization key over the canonical credit preimage
    ///   `domain_tag || deposit_id || payment_hash || amount`. The wallet
    ///   pre-authorized this credit; the operator can only commit when
    ///   they have both the preimage AND the wallet's authorization in
    ///   hand, so the credit is atomic with respect to the wallet's
    ///   consent. Verifiers REJECT the credit if the signature doesn't
    ///   match — this is not advisory, it's a hard validity rule.
    ///
    /// Operators advertise which path they support via the
    /// `invoice_receive` row of the Kind-39100 guarantee matrix (DEP-04
    /// §"Guarantee Matrix"). Wallets that need settlement-atomic MUST
    /// filter operator candidates by capability and pre-cosign before
    /// the payment arrives. See DEP-07 §"Tiered receive" for the full flow.
    InvoiceCredit {
        payment_hash: [u8; 32],
        deposit_id: DepositId,
        amount: u64,
        invoice_id: String,
        sequence_number: u64,
        /// Optional wallet pre-authorization; see the variant docstring.
        wallet_authorization: Option<[u8; 64]>,
        /// Post-op balance declaration (DEP-02 §Balance Commitments); odd
        /// TLV tags 223/225, absent on legacy ops.
        commitment: Option<BalanceCommitment>,
    },
    /// Lock funds for an outgoing invoice payment
    InvoiceLock {
        deposit_id: DepositId,
        amount: u64,
        payment_id: [u8; 32],
        sequence_number: u64,
        /// Per-deposit monotonic nonce — must be strictly greater than the deposit's
        /// `last_op_nonce`. Plumbed into the dep-16 operation preimage; binds the witness
        /// signature against replay across deposit operations (phase 3).
        nonce: u64,
        /// Block height after which a signature over this operation is invalid. Plumbed into
        /// the dep-16 operation preimage; protocol rejects on apply if `current_height > expiry`.
        expiry: u32,
        /// Fund-lock timeout: block height at which the operator may release the
        /// locked funds (InvoiceFail) if the payment never resolves. This is the
        /// node's operational deadline, NOT the dep-17 signature `expiry` above —
        /// the depositor does not sign it, so it's omitted from the dep-16
        /// preimage. The node sets it to a self-interested minimum and cosigners
        /// cap it at `max_transfer_timeout_blocks` (see conformance), bounding how
        /// long a depositor's funds can stay locked. Optional on the wire (odd TLV
        /// tag) so pre-timeout ledgers/peers stay compatible; `None` = legacy lock
        /// with no enforced release deadline.
        timeout_height: Option<u32>,
        /// Operator's fee budget for paying this invoice, in msats, on TOP of
        /// `amount`. Covers the LN routing reserve plus the operator's service
        /// margin (keep-the-spread: the operator retains `fee − actual_routing`
        /// on success). The depositor signs it into the dep-16 operation
        /// preimage so the operator cannot inflate it. Optional (odd TLV tag):
        /// `None` = legacy amount-only lock, preimage byte-identical to
        /// pre-fee ledgers; `Some(f)` binds `f` into the signed preimage.
        fee: Option<u64>,
        /// Witness satisfying the deposit descriptor
        witness: DescriptorWitness,
        /// Post-op balance declaration (DEP-02 §Balance Commitments); odd
        /// TLV tags 223/225, absent on legacy ops.
        commitment: Option<BalanceCommitment>,
    },
    /// Fail a pending invoice payment. Carries no amount — the released amount
    /// is read from the open lock (`open_invoice_locks[payment_id]`) at apply
    /// time, mirroring TransferFail/OnchainFail which reference their pending
    /// entry by id.
    InvoiceFail {
        deposit_id: DepositId,
        payment_id: [u8; 32],
        sequence_number: u64,
        /// Post-op balance declaration (DEP-02 §Balance Commitments); odd
        /// TLV tags 223/225, absent on legacy ops.
        commitment: Option<BalanceCommitment>,
    },
    /// Fulfill a pending invoice payment
    InvoiceFulfill {
        deposit_id: DepositId,
        amount: u64,
        payment_id: [u8; 32],
        sequence_number: u64,
        /// Witness satisfying the deposit descriptor
        witness: DescriptorWitness,
        preimage: [u8; 32],
        /// Post-op balance declaration (DEP-02 §Balance Commitments); odd
        /// TLV tags 223/225, absent on legacy ops.
        commitment: Option<BalanceCommitment>,
    },

    // ========== Onchain Operations ==========
    /// Credit received on-chain funds to a deposit (incoming, fast)
    OnchainCredit {
        txid: [u8; 32],
        vout: u32,
        deposit_id: DepositId,
        amount: u64,
        funding_address: String,
        /// Post-op balance declaration (DEP-02 §Balance Commitments); odd
        /// TLV tags 223/225, absent on legacy ops.
        commitment: Option<BalanceCommitment>,
    },
    /// Lock funds for an on-chain withdrawal (outgoing, debits balance)
    OnchainLock {
        deposit_id: DepositId,
        amount: u64,
        fee_sats: u64,
        destination_address: String,
        withdrawal_id: [u8; 32],
        /// Per-deposit monotonic nonce — must be strictly greater than the deposit's
        /// `last_op_nonce`. Plumbed into the dep-16 operation preimage (phase 3).
        nonce: u64,
        /// Block height after which a signature over this operation is invalid.
        expiry: u32,
        witness: DescriptorWitness,
        /// Post-op balance declaration (DEP-02 §Balance Commitments); odd
        /// TLV tags 223/225, absent on legacy ops.
        commitment: Option<BalanceCommitment>,
    },
    /// Fail a pending on-chain withdrawal (returns funds to deposit)
    OnchainFail {
        deposit_id: DepositId,
        withdrawal_id: [u8; 32],
        /// Post-op balance declaration (DEP-02 §Balance Commitments); odd
        /// TLV tags 223/225, absent on legacy ops.
        commitment: Option<BalanceCommitment>,
    },
    /// Fulfill an on-chain withdrawal (confirmed on-chain)
    OnchainFulfill {
        deposit_id: DepositId,
        withdrawal_id: [u8; 32],
        amount: u64,
        txid: [u8; 32],
        destination_address: String,
        /// Post-op balance declaration (DEP-02 §Balance Commitments); odd
        /// TLV tags 223/225, absent on legacy ops.
        commitment: Option<BalanceCommitment>,
    },

    // ========== Transfer Operations (3) ==========
    /// Lock funds for a conditional transfer between deposits
    /// The transfer completes if completion_script is satisfied, or times out after timeout_height
    TransferLock {
        /// 32-byte transfer-identity nonce (random, distinguishes transfers within the
        /// destination's incoming flow). Distinct from `nonce` below, which is the per-deposit
        /// monotonic counter dep-16 binds into the operation preimage.
        transfer_nonce: [u8; 32],
        source_deposit_id: DepositId,
        destination_deposit_id: DepositId,
        amount: u64,
        fee: u64,
        completion_script: String,
        timeout_height: u32,
        transfer_id: [u8; 32],
        /// Per-deposit monotonic nonce — must be strictly greater than the source deposit's
        /// `last_op_nonce`. Plumbed into the dep-16 operation preimage (phase 3).
        nonce: u64,
        /// Block height after which a signature over this operation is invalid.
        expiry: u32,
        witness: DescriptorWitness,
        /// Post-op balance declaration (DEP-02 §Balance Commitments); odd
        /// TLV tags 223/225, absent on legacy ops.
        commitment: Option<BalanceCommitment>,
    },
    /// Complete a transfer by satisfying the completion_script
    TransferComplete {
        transfer_id: [u8; 32],
        script_witness: DescriptorWitness,
        /// DEP-23 §11 rule 3 (TLV 12, the `TransferLock`'s `fee` field): what the operator
        /// collects of the fee the lock declared, at most that. Absent: all of it. Only
        /// under `one-vault-v10`.
        fee: Option<u64>,
        /// Post-op balance declaration (DEP-02 §Balance Commitments); odd
        /// TLV tags 223/225, absent on legacy ops.
        commitment: Option<BalanceCommitment>,
        /// Destination deposit's post-op declaration (DEP-02); odd TLV
        /// tags 227/229, absent on legacy ops.
        dest_commitment: Option<BalanceCommitment>,
    },
    /// Fail a transfer and return funds to source.
    /// Reason 1 = timeout (deadline reached without completion).
    /// Reason 0 is reserved/invalid.
    TransferFail {
        transfer_id: [u8; 32],
        block_hash: [u8; 32],
        /// Failure reason: 1 = timeout. 0 is reserved.
        reason: u8,
        /// Post-op balance declaration (DEP-02 §Balance Commitments); odd
        /// TLV tags 223/225, absent on legacy ops.
        commitment: Option<BalanceCommitment>,
    },

    // ========== Quorum Membership (2) ==========
    /// Add a quorum member to the VoterSet.
    /// Fee limits are the member's terms — minimum fees they require.
    /// DepositOpen fees must meet or exceed the strictest quorum member minimums.
    /// This protects members from inheriting low-fee obligations after custody transfer.
    QuorumAddMember {
        quorum_member: PublicKey,
        quorum_member_signature: [u8; 64],
        /// The ledger ID where this member will lock collateral
        member_ledger_id: String,
        /// Minimum annualized fee rate (basis points) the member requires
        min_fee_bps: Option<u16>,
        /// Minimum annualized fixed fee (msats/year) the member requires
        min_fee_fixed: Option<u64>,
        /// Maximum fee collection period (blocks) the member allows
        max_fee_period: Option<u32>,
        /// Block height until which this member commits to serving.
        membership_until: Option<u32>,
        /// Per-quorum timing: blocks before member must respond to fraud evidence
        dispute_response_blocks: Option<u32>,
        /// Per-quorum timing: blocks after DisputeEnter to arm for lottery
        dispute_arm_blocks: Option<u32>,
        /// Per-quorum timing: blocks before unprocessed request = censorship
        service_response_blocks: Option<u32>,
        /// Per-quorum timing: max timeout_height distance for TransferLock
        max_transfer_timeout_blocks: Option<u32>,
        /// Maximum descriptor size (bytes) member will accept on deposits
        max_descriptor_bytes: Option<u32>,
        /// Basis points of collected fees flowing to this member as
        /// co-signing compensation. `None` means the member waived
        /// compensation. See `DEFAULT_COMPENSATION_BPS` (300 = 3%).
        compensation_bps: Option<u16>,
        /// Deposit on the operator's ledger where compensation is paid.
        /// Must already exist when the operation is appended.
        compensation_deposit_id: Option<DepositId>,
        /// Payout cadence in blocks. See `DEFAULT_COMPENSATION_FREQUENCY_BLOCKS`.
        compensation_frequency_blocks: Option<u32>,
        /// DEP-05 §"Collateral floor": the smallest collateral share of the vault
        /// (basis points) this member accepts; the strictest member applies, and
        /// never below `MIN_COLLATERAL_BPS_FLOOR`.
        min_collateral_bps: Option<u16>,
        /// DEP-20 §8 (TLV 318): blocks without signed activity before a deposit is dormant.
        dormancy_blocks: Option<u32>,
        /// DEP-20 §8 (TLV 332): least notice before the rotation that settles a bucket.
        dormancy_notice_blocks: Option<u32>,
        /// Canonical TLV-encoded `QuorumMemberResponse` returned by the
        /// member during consent. When present, validators decode it,
        /// verify `member_signature` against
        /// `quorum_member_response_digest(member_response)` under the
        /// `member_pubkey` recorded inside the blob, and require every
        /// loose field on this operation to match the blob exactly.
        /// Absent on legacy events (pre-Q1 wire).
        member_response: Option<Vec<u8>>,
        /// BIP-340 signature by the member over
        /// `quorum_member_response_digest(member_response)`. Always
        /// `Some` whenever `member_response` is `Some`.
        member_signature: Option<[u8; 64]>,
        /// DEP-23 §2 (TLV 420): 0 member, 1 standby. Absent: member.
        role: Option<u8>,
        /// DEP-23 §8.2 (TLV 422): the most collateral this key will bring as successor.
        succession_max_msats: Option<u64>,
    },
    /// Remove a quorum member from the VoterSet
    QuorumRemoveMember {
        quorum_member: PublicKey,
        operator_signature: [u8; 64],
    },
    /// Record that we have joined another operator's quorum as a monitoring member.
    /// This is appended to the consenting party's own ledger when they grant consent.
    /// Creates a two-sided auditable trail alongside QuorumAddMember on the operator's ledger.
    /// Uses ratchet semantics: can only extend membership duration.
    QuorumJoin {
        /// The operator whose quorum we're joining
        operator_id: PublicKey,
        /// The ledger_id (64-char hex hash) of the ledger we're monitoring
        ledger_id: String,
        /// Block height when our membership commitment expires
        membership_expires: u32,
    },

    /// DEP-06 §Spend challenge (disc 47): appended to the challenger's own ledger, a public
    /// notice that an anchored spend of another ledger's vault has no answer the challenger can
    /// find. It starts no dispute; it becomes proof only when it lapses unanswered.
    QuorumChallenge {
        /// The ledger whose vault was spent (TLV 360).
        challenged_ledger_id: [u8; 32],
        /// The spend, internal byte order (TLV 362).
        challenged_txid: [u8; 32],
        /// The spend's anchor `H` (TLV 364).
        challenged_anchor: [u8; 32],
    },

    /// DEP-23 §5 (disc 120): a removal, recorded by a vault key. It removes convicted keys, or the
    /// operator (`vacate_reason`), or both, and names the vault DEP-23 §6 builds for the keys
    /// left. The vault fields are `QuorumBegin`'s.
    QuorumRemoval {
        reserves_id: String,
        spending_txid: [u8; 32],
        new_outpoint_txid: [u8; 32],
        new_outpoint_vout: u32,
        /// `reserves_amount_msats` (TLV 2).
        amount: u64,
        ledger_hash: [u8; 32],
        /// The members left, standbys having filled the emptied seats (TLV 6, 276).
        quorum_members: Vec<QuorumMemberRef>,
        /// The standbys left (TLV 434; their ledger ids follow the members' in 276).
        quorum_standbys: Vec<QuorumMemberRef>,
        collateral_amount: u64,
        splice_in_outpoint: Option<([u8; 32], u32)>,
        splice_in_amount: Option<u64>,
        rotation_rungs: Vec<[u8; 32]>,
        /// The vault keys removed (TLV 424); may be empty.
        removed_keys: Vec<PublicKey>,
        /// A JSON array of DEP-06 proofs (TLV 426).
        removal_proofs: Option<String>,
        /// 1 fraud, 2 inactive, 3 expired, 4 resigned (TLV 428). Absent: the operator stays.
        vacate_reason: Option<u8>,
        vacate_height: Option<u32>,
        /// Reason 1: the payments proven received and never credited (TLV 432).
        uncredited: Vec<(DepositId, u64)>,
    },

    /// DEP-23 §8.4 (disc 121): the drawn key takes the seat of a vacant ledger.
    OperatorSeat {
        /// The content hash of the `QuorumRemoval` that vacated the ledger (TLV 438).
        removal_hash: [u8; 32],
        /// The deciding block's hash, header byte order (TLV 440).
        deciding_block_hash: [u8; 32],
        /// `D_r` (TLV 442).
        deciding_block_height: u32,
    },

    /// Off-chain consensus-version upgrade (DEP-18). A cosigned ledger op that
    /// moves the ledger's `active_ruleset_name` to a target ruleset in the SAME
    /// reserves-cascade family — an op-rules-only change (e.g. enabling the
    /// DEP-07 fee cap via `fee-cap-v3`). No reserves move, no membership change,
    /// no on-chain transaction. A target that changes the reserves family is
    /// rejected by conformance and must use `QuorumBegin` instead.
    QuorumUpgrade {
        /// Target protocol-ruleset name to activate for this ledger.
        new_protocol_version: String,
    },

    // ========== Maintenance (1) ==========
    /// Collect maintenance fees from a deposit
    FeeCollect {
        deposit_id: DepositId,
        amount: u64,
        block_height: u32,
        /// Post-op balance declaration (DEP-02 §Balance Commitments); odd
        /// TLV tags 223/225, absent on legacy ops.
        commitment: Option<BalanceCommitment>,
    },

    // ========== Custody Dispute and Recovery (4) ==========
    /// Open a custody dispute. Can ONLY be signed by a quorum member (verified
    /// against the quorum at the fork point).
    ///
    /// Effects:
    /// - Disbands the quorum (all memberships voided)
    /// - Voids all collateral attestations
    /// - The signer becomes the "parent pubkey" for this branch
    /// - Transitions ledger to DISPUTED state
    ///
    /// Signature rule: This is the ONE EXCEPTION to the rule that updates must be
    /// signed by the same pubkey as the previous update. DisputeEnter can be
    /// signed by any pubkey that was a quorum member at the fork point.
    DisputeEnter {
        /// Sequence number of the last valid update before the dispute.
        last_valid_sequence: u64,
        /// Human-readable description of why the dispute was opened.
        reason: String,
        /// QuorumExpired evidence: a confirmed block whose height proves
        /// the operator missed `quorum_expiry`. Receivers verify via a
        /// block oracle that `anchor_block_hash` lives at
        /// `anchor_block_height` in the canonical chain, and that
        /// `anchor_block_height > ledger.quorum_expiry`. Absent on
        /// legacy DisputeEnter ops and on disputes triggered by other
        /// fraud types (those carry their evidence elsewhere — kind:9101
        /// FraudBroadcast — though those still need to land too).
        anchor_block_hash: Option<[u8; 32]>,
        /// Companion to `anchor_block_hash`. Both Some or both None.
        anchor_block_height: Option<u32>,
        /// The proof hash of the fraud proof this dispute acts on (DEP-19 §6). It
        /// discloses the proof on the defrauded ledger and anchors when it was known:
        /// a co-member's dereliction is measured from it. Absent on expiry disputes.
        fraud_proof_hash: Option<[u8; 32]>,
        /// The broadcast proof `fraud_proof_hash` names, in the DEP-06 JSON form (DEP-02 TLV 345,
        /// odd). Under `grounded-arms-v7` it is the arm's grounds: carried on the fork, so the
        /// eligibility cut judges them without a lookup (DEP-03 §Grounded arms).
        fraud_proof: Option<String>,
    },

    /// Signal readiness for custody competition. This is a PRE-COMMITMENT that
    /// locks in the candidate for entropy-based selection.
    ///
    /// Effects:
    /// - Locks in the current quorum - no more changes allowed
    /// - Registers this candidate for entropy-based selection
    /// - Only candidates with DisputeArmed before the entropy block are eligible
    ///
    /// Validation:
    /// - Must be in DISPUTED state
    /// - Must have at least N quorum members added
    /// - Must have collateral attestations from quorum members
    DisputeArmed {
        /// Block height when this candidate is ready (used for eligibility cutoff).
        armed_block: u32,
        /// HASH160 of secret preimage (32 bytes) for lottery entropy.
        commitment_hash: [u8; 20],
        /// Bitcoin address where winner wants reserves sent.
        target_reserves: String,
        /// Replacement collateral the disputant pledges to commit to the new
        /// vault if they win. `None` on legacy events; new producers MUST
        /// populate it. See DEP-03 §"Replacement collateral declaration".
        replacement_collateral: Option<ReplacementCollateral>,
        /// DEP-06 Phase 4 (strict-lottery-v8, TLV 366): the re-arm round this arm is
        /// for. `None` is round 1 (and is how round 1 is written).
        rearm_round: Option<u32>,
    },

    /// Acquire custody after winning the on-chain lottery.
    ///
    /// Effects:
    /// - Records the on-chain claim TX that proved control of the
    ///   lottery output
    /// - Transitions ledger back to NORMAL state
    /// - This candidate is now the operator
    ///
    /// Validation:
    /// - Must be in READY state
    /// - The lottery script on-chain enforces that only the
    ///   `(sum mod N)`-th candidate (per revealed preimages) can spend
    ///   the lottery output. The state machine trusts the Bitcoin
    ///   layer to enforce that selection and just records the
    ///   resulting `claim_txid`. A separate component with on-chain
    ///   access (regtest or wallet sync) is responsible for verifying
    ///   that `claim_txid` actually spends the expected lottery output.
    DisputeAcquire {
        /// The new custodian (the lottery winner's pubkey).
        new_custodian: PublicKey,
        /// Transaction ID of the on-chain claim TX. Witnessed-by spend
        /// of the Tapscript lottery leaf, proving the script's
        /// `(sum mod N)`-th-candidate selection.
        claim_txid: [u8; 32],
        /// New reserves address (where the lottery output's value now
        /// resides — the winner's `target_reserves` from `DisputeArmed`).
        new_reserves_address: String,
        /// DEP-06 (TLV 352): the confiscation this custody change follows; its residue is owed.
        confiscation_txid: Option<[u8; 32]>,
    },

    /// Yield custody claim after not being selected. Tombstones this branch.
    ///
    /// Effects:
    /// - Terminates this branch permanently
    /// - No further updates allowed on this branch
    ///
    /// Validation:
    /// - Must be in READY state
    /// - Must NOT be the entropy-selected winner
    ///
    /// Note: This is NOT "invalid" - it's simply a terminated branch.
    ///
    /// DEP-06 "What a yield must say" (`yield-evidence-v9`, TLVs 367/369/371, odd and TLV-only):
    /// exactly one reason under that ruleset, none required under an earlier one.
    DisputeYield {
        /// The txid (wire bytes) of another participant's binding claim the yielder lost to.
        lost_to: Option<[u8; 32]>,
        /// The `content_hash` of the `QuorumBegin` that re-established the quorum after the
        /// dispute's fork point.
        reestablished: Option<[u8; 32]>,
        /// The txid (wire bytes) of the confiscation or re-arm spend whose lottery the yielder
        /// armed for and is not in.
        excluded_by: Option<[u8; 32]>,
        /// The `content_hash` of the yielder's own later `DisputeEnter` on the same ledger that
        /// supersedes this un-armed fork (ruled 2026-11-24).
        superseded_by: Option<[u8; 32]>,
    },

    // ========== Delivery (1) ==========
    /// Embed a wallet's request hash for certified delivery (see DEP-12).
    /// Appended by a quorum member to their own ledger when a wallet escalates
    /// an unprocessed request. Starts the service_response_blocks clock.
    DeliveryEmbed {
        /// SHA256 of the wallet's signed request payload
        request_hash: [u8; 32],
        /// Ledger ID where the request should be processed
        target_ledger_id: [u8; 32],
        /// Operator pubkey of the target ledger
        target_operator: PublicKey,
    },

    // ========== Lifecycle (1) ==========
    /// Close the ledger
    LedgerClose,

    // ========== Batch ==========
    /// Apply a sequence of inner operations as one signed update.
    ///
    /// Transactional: applies each inner op in order; if any fails
    /// validation or state-application, the entire batch is rejected and
    /// the ledger is left unchanged. Reduces the per-operation cosignature
    /// + relay overhead the agent-commerce workload generates.
    ///
    /// Constraints (enforced at admission):
    /// - Non-empty: zero inner ops is rejected.
    /// - Bounded: at most `MAX_BATCH_OPS` (=64) inner ops.
    /// - Flat: nested `Batch` inside `Batch` is rejected (prevents
    ///   recursion and bounds total complexity).
    ///
    /// Every inner operation is judged exactly as if it stood alone, in order, against
    /// the state the ones before it left (`LedgerState::check_conformance`), and only
    /// [`LedgerOperation::batchable`] operations may ride in one.
    ///
    /// See DEP-02 §"Batch" for the full rules and fraud-proof semantics
    /// (fraud scanners recurse into Batch contents).
    Batch(Vec<LedgerOperation>),
}

/// Maximum inner operations in a single [`LedgerOperation::Batch`]. The
/// cap exists to bound both per-update validation cost and the
/// fraud-proof scanner's recursion depth — even though Batch nesting is
/// forbidden, a single deep batch could still pathologically inflate
/// scan time.
pub const MAX_BATCH_OPS: usize = 64;

/// Why `ops` may not be the contents of a [`LedgerOperation::Batch`] (DEP-02 §Batch), or
/// `None`: non-empty, at most [`MAX_BATCH_OPS`], and every one an operation a batch may carry.
pub fn batch_refusal(ops: &[LedgerOperation]) -> Option<String> {
    if ops.is_empty() {
        return Some("Batch MUST contain at least one inner operation".to_string());
    }
    if ops.len() > MAX_BATCH_OPS {
        return Some(format!(
            "Batch contains {} inner operations; MAX_BATCH_OPS = {}",
            ops.len(),
            MAX_BATCH_OPS
        ));
    }
    ops.iter().find(|o| !o.batchable()).map(|o| {
        format!(
            "operation {} may not be carried in a Batch",
            o.discriminant()
        )
    })
}

impl LedgerOperation {
    /// A `DisputeYield` carrying no reason (valid only under a ruleset before
    /// `yield-evidence-v9`).
    pub fn dispute_yield() -> Self {
        Self::DisputeYield {
            lost_to: None,
            reestablished: None,
            excluded_by: None,
            superseded_by: None,
        }
    }

    /// How many reasons a `DisputeYield` carries (DEP-06 "What a yield must say"); `None` for
    /// any other operation.
    pub fn yield_reason_count(&self) -> Option<usize> {
        match self {
            Self::DisputeYield {
                lost_to,
                reestablished,
                excluded_by,
                superseded_by,
            } => Some(
                [lost_to, reestablished, excluded_by, superseded_by]
                    .iter()
                    .filter(|r| r.is_some())
                    .count(),
            ),
            _ => None,
        }
    }

    /// Return the 32-byte hash this operation embeds in its causally-
    /// significant fields, if any. Used by fraud-proof verification to
    /// confirm a `proof_hash` is bound into a specific update.
    ///
    /// Supported sources:
    /// - [`TransferLock::nonce`] — the canonical "wallet-controlled
    ///   embed" path; the wallet picks the nonce and the operator
    ///   cosigns it into the ledger.
    /// - [`DeliveryEmbed::request_hash`] — the operator records a
    ///   wallet's signed request payload by hash; same effect but a
    ///   first-class entanglement op (no transfer required).
    ///
    /// Other op types return `None` and cannot serve as embedding
    /// sources today.
    pub fn embedded_hash(&self) -> Option<&[u8; 32]> {
        match self {
            Self::TransferLock { transfer_nonce, .. } => Some(transfer_nonce),
            Self::DeliveryEmbed { request_hash, .. } => Some(request_hash),
            _ => None,
        }
    }

    /// Whether a `Batch` may carry this operation (DEP-02 §Batch). Every check that reads an
    /// update's operation outside the state machine and conformance has to look inside a
    /// batch for each operation listed here ([`Self::leaves`]); the list holds only those
    /// for which every such check does.
    pub fn batchable(&self) -> bool {
        matches!(
            self,
            Self::DepositOpen { .. }
                | Self::InvoiceCredit { .. }
                | Self::InvoiceLock { .. }
                | Self::InvoiceFulfill { .. }
        )
    }

    /// The operations this one stands for: a `Batch`'s inner operations, else itself. What a
    /// check keyed on an operation's type iterates, so that a batch hides nothing from it.
    pub fn leaves(&self) -> &[LedgerOperation] {
        match self {
            Self::Batch(ops) => ops,
            other => std::slice::from_ref(other),
        }
    }

    /// Get the operation type as a discriminant byte
    pub fn discriminant(&self) -> u8 {
        match self {
            Self::LedgerOpen { .. } => 1, // First operation
            Self::QuorumBegin { .. } => 12,
            Self::DepositOpen { .. } => 20,
            Self::DepositClose { .. } => 21,
            Self::FeeChange { .. } => 22,
            Self::DepositKeyRotate { .. } => 23,
            Self::ExitRequest { .. } => 100,
            Self::ExitCancel { .. } => 101,
            Self::DormancyNotice { .. } => 102,
            Self::DormancyAccept { .. } => 103,
            Self::MigrationCredit { .. } => 105,
            Self::ObligationRecord { .. } => 106,
            Self::InvoiceCredit { .. } => 30,
            Self::InvoiceLock { .. } => 31,
            Self::InvoiceFail { .. } => 32,
            Self::InvoiceFulfill { .. } => 33,
            Self::OnchainCredit { .. } => 35,
            Self::OnchainLock { .. } => 36,
            Self::OnchainFail { .. } => 37,
            Self::OnchainFulfill { .. } => 38,
            Self::TransferLock { .. } => 70,
            Self::TransferComplete { .. } => 71,
            Self::TransferFail { .. } => 72,
            Self::QuorumAddMember { .. } => 43,
            Self::QuorumRemoveMember { .. } => 44,
            Self::QuorumJoin { .. } => 46,
            Self::QuorumChallenge { .. } => 47,
            // 48 is the previous design's QuorumChallengeAnswer: not on this line, and not reused
            Self::QuorumRemoval { .. } => 120,
            Self::OperatorSeat { .. } => 121,
            Self::QuorumUpgrade { .. } => 45,
            Self::FeeCollect { .. } => 50,
            // Custody dispute operations
            Self::DisputeEnter { .. } => 54, // Opens dispute, transitions to DISPUTED
            Self::DisputeAcquire { .. } => 55, // Winner acquires custody
            Self::DisputeYield { .. } => 56,        // Loser yields, branch tombstoned
            Self::DisputeArmed { .. } => 57, // Pre-commitment, transitions to READY
            Self::DeliveryEmbed { .. } => 80,
            Self::LedgerClose => 60,
            Self::Batch(_) => 90,
        }
    }

    /// Get the wire message type constant for this operation.
    /// Derived from the discriminant — this is the canonical mapping.
    pub fn message_type(&self) -> u16 {
        match self {
            Self::LedgerOpen { .. } => consts::LEDGER_OPEN_REQUEST,
            Self::QuorumBegin { .. } => consts::QUORUM_BEGIN,
            Self::DepositOpen { .. } => consts::DEPOSIT_OPEN,
            Self::DepositClose { .. } => consts::DEPOSIT_CLOSE,
            Self::FeeChange { .. } => consts::FEE_CHANGE,
            Self::DepositKeyRotate { .. } => consts::DEPOSIT_KEY_ROTATE,
            Self::InvoiceCredit { .. } => consts::RECEIVING_CREDIT_PAYMENT,
            Self::InvoiceLock { .. } => consts::SENDING_LOCK_PAYMENT,
            Self::InvoiceFail { .. } => consts::SENDING_FAIL_PAYMENT,
            Self::InvoiceFulfill { .. } => consts::SENDING_FULFILL_PAYMENT,
            Self::OnchainCredit { .. } => consts::ONCHAIN_CREDIT,
            Self::OnchainLock { .. } => consts::ONCHAIN_LOCK,
            Self::OnchainFail { .. } => consts::ONCHAIN_FAIL,
            Self::OnchainFulfill { .. } => consts::ONCHAIN_FULFILL,
            Self::TransferLock { .. } => consts::TRANSFER_LOCK,
            Self::TransferComplete { .. } => consts::TRANSFER_COMPLETE,
            Self::TransferFail { .. } => consts::TRANSFER_FAIL,
            Self::QuorumAddMember { .. } => consts::QUORUM_ADD_MEMBER,
            Self::QuorumRemoveMember { .. } => consts::QUORUM_REMOVE_MEMBER,
            Self::QuorumJoin { .. } => consts::QUORUM_JOIN,
            Self::QuorumUpgrade { .. } => consts::QUORUM_UPGRADE,
            Self::FeeCollect { .. } => consts::MAINTENANCE_FEE_COLLECT,
            Self::DisputeEnter { .. } => consts::LEDGER_UPDATE,
            Self::DisputeAcquire { .. } => consts::LEDGER_UPDATE,
            Self::DisputeYield { .. } => consts::LEDGER_UPDATE,
            Self::DisputeArmed { .. } => consts::LEDGER_UPDATE,
            Self::DeliveryEmbed { .. } => consts::LEDGER_UPDATE,
            Self::QuorumChallenge { .. } => consts::LEDGER_UPDATE,
            Self::QuorumRemoval { .. } | Self::OperatorSeat { .. } => consts::LEDGER_UPDATE,
            Self::ExitRequest { .. }
            | Self::ExitCancel { .. }
            | Self::DormancyNotice { .. }
            | Self::DormancyAccept { .. }
            | Self::MigrationCredit { .. }
            | Self::ObligationRecord { .. } => consts::LEDGER_UPDATE,
            Self::LedgerClose => consts::LEDGER_CLOSE,
            Self::Batch(_) => consts::BATCH,
        }
    }

    /// Derive the message_type u16 from TLV-encoded message bytes
    /// by reading the discriminant from the first TLV field.
    pub fn message_type_from_bytes(message: &[u8]) -> u16 {
        // The discriminant is the first TLV field (tag=0).
        // TLV format: varint(tag) varint(len) bytes...
        // For tag=0: 0x00, then varint(1), then the u8 discriminant
        if message.len() >= 3 && message[0] == 0 && message[1] == 1 {
            Self::message_type_from_discriminant(message[2])
        } else {
            0
        }
    }

    /// Map a discriminant byte to the wire message type constant.
    pub fn message_type_from_discriminant(disc: u8) -> u16 {
        match disc {
            1 => consts::LEDGER_OPEN_REQUEST,
            12 => consts::QUORUM_BEGIN,
            20 => consts::DEPOSIT_OPEN,
            21 => consts::DEPOSIT_CLOSE,
            22 => consts::FEE_CHANGE,
            23 => consts::DEPOSIT_KEY_ROTATE,
            30 => consts::RECEIVING_CREDIT_PAYMENT,
            31 => consts::SENDING_LOCK_PAYMENT,
            32 => consts::SENDING_FAIL_PAYMENT,
            33 => consts::SENDING_FULFILL_PAYMENT,
            35 => consts::ONCHAIN_CREDIT,
            36 => consts::ONCHAIN_LOCK,
            37 => consts::ONCHAIN_FAIL,
            38 => consts::ONCHAIN_FULFILL,
            43 => consts::QUORUM_ADD_MEMBER,
            44 => consts::QUORUM_REMOVE_MEMBER,
            46 => consts::QUORUM_JOIN,
            45 => consts::QUORUM_UPGRADE,
            50 => consts::MAINTENANCE_FEE_COLLECT,
            47 | 54 | 55 | 56 | 57 | 80 | 100 | 101 | 102 | 103 | 105 | 106 | 120 | 121 => {
                consts::LEDGER_UPDATE
            }
            60 => consts::LEDGER_CLOSE,
            70 => consts::TRANSFER_LOCK,
            71 => consts::TRANSFER_COMPLETE,
            72 => consts::TRANSFER_FAIL,
            _ => 0,
        }
    }

    /// Return deposit IDs affected by this operation (for Nostr event tagging).
    pub fn affected_deposit_ids(&self) -> Vec<&crate::types::DepositId> {
        match self {
            Self::DepositOpen { deposit_id, .. }
            | Self::DepositClose { deposit_id, .. }
            | Self::FeeChange { deposit_id, .. }
            | Self::DepositKeyRotate { deposit_id, .. }
            | Self::ExitRequest { deposit_id, .. }
            | Self::ExitCancel { deposit_id, .. }
            | Self::InvoiceCredit { deposit_id, .. }
            | Self::InvoiceLock { deposit_id, .. }
            | Self::InvoiceFail { deposit_id, .. }
            | Self::InvoiceFulfill { deposit_id, .. }
            | Self::OnchainCredit { deposit_id, .. }
            | Self::OnchainLock { deposit_id, .. }
            | Self::OnchainFail { deposit_id, .. }
            | Self::OnchainFulfill { deposit_id, .. }
            | Self::FeeCollect { deposit_id, .. } => vec![deposit_id],

            Self::TransferLock {
                source_deposit_id,
                destination_deposit_id,
                ..
            } => {
                vec![source_deposit_id, destination_deposit_id]
            }

            Self::Batch(ops) => ops.iter().flat_map(|o| o.affected_deposit_ids()).collect(),

            // These don't reference deposits
            _ => vec![],
        }
    }
}

// ============================================================================
// Binary Codec (no LDK dependencies)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    TooShort,
    InvalidMessageType(u16),
    InvalidDiscriminant(u8),
    InvalidData(String),
    Io(String),
}

impl std::fmt::Display for CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort => write!(f, "buffer too short"),
            Self::InvalidMessageType(t) => write!(f, "invalid message type: 0x{:04X}", t),
            Self::InvalidDiscriminant(d) => write!(f, "invalid discriminant: {}", d),
            Self::InvalidData(s) => write!(f, "invalid data: {}", s),
            Self::Io(s) => write!(f, "IO error: {}", s),
        }
    }
}

impl std::error::Error for CodecError {}

impl From<io::Error> for CodecError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// Binary codec trait for V2 messages
pub trait BinaryCodec: Sized {
    fn write_to<W: Write>(&self, writer: &mut W) -> Result<(), CodecError>;
    fn read_from<R: Read>(reader: &mut R) -> Result<Self, CodecError>;
}

// Helper functions for binary encoding
pub(super) fn write_u8<W: Write>(w: &mut W, v: u8) -> Result<(), CodecError> {
    w.write_all(&[v])?;
    Ok(())
}

pub(super) fn write_u16<W: Write>(w: &mut W, v: u16) -> Result<(), CodecError> {
    w.write_all(&v.to_be_bytes())?;
    Ok(())
}

pub(super) fn write_u32<W: Write>(w: &mut W, v: u32) -> Result<(), CodecError> {
    w.write_all(&v.to_be_bytes())?;
    Ok(())
}

pub(super) fn write_u64<W: Write>(w: &mut W, v: u64) -> Result<(), CodecError> {
    w.write_all(&v.to_be_bytes())?;
    Ok(())
}

pub(super) fn write_bool<W: Write>(w: &mut W, v: bool) -> Result<(), CodecError> {
    write_u8(w, if v { 1 } else { 0 })
}

pub(super) fn write_bytes<W: Write>(w: &mut W, v: &[u8]) -> Result<(), CodecError> {
    write_u32(w, v.len() as u32)?;
    w.write_all(v)?;
    Ok(())
}

pub(super) fn write_string<W: Write>(w: &mut W, v: &str) -> Result<(), CodecError> {
    write_bytes(w, v.as_bytes())
}

pub(super) fn write_pubkey<W: Write>(w: &mut W, pk: &PublicKey) -> Result<(), CodecError> {
    w.write_all(&pk.serialize())?;
    Ok(())
}

pub(super) fn write_16<W: Write>(w: &mut W, v: &[u8; 16]) -> Result<(), CodecError> {
    w.write_all(v)?;
    Ok(())
}

pub(super) fn write_20<W: Write>(w: &mut W, v: &[u8; 20]) -> Result<(), CodecError> {
    w.write_all(v)?;
    Ok(())
}

pub(super) fn write_32<W: Write>(w: &mut W, v: &[u8; 32]) -> Result<(), CodecError> {
    w.write_all(v)?;
    Ok(())
}

pub(super) fn write_64<W: Write>(w: &mut W, v: &[u8; 64]) -> Result<(), CodecError> {
    w.write_all(v)?;
    Ok(())
}

pub(super) fn write_option<W: Write, T, F>(w: &mut W, v: &Option<T>, f: F) -> Result<(), CodecError>
where
    F: FnOnce(&mut W, &T) -> Result<(), CodecError>,
{
    match v {
        Some(val) => {
            write_bool(w, true)?;
            f(w, val)?;
        }
        None => write_bool(w, false)?,
    }
    Ok(())
}

pub(super) fn write_vec<W: Write, T, F>(w: &mut W, v: &[T], f: F) -> Result<(), CodecError>
where
    F: Fn(&mut W, &T) -> Result<(), CodecError>,
{
    write_u32(w, v.len() as u32)?;
    for item in v {
        f(w, item)?;
    }
    Ok(())
}

pub(super) fn read_u8<R: Read>(r: &mut R) -> Result<u8, CodecError> {
    let mut buf = [0u8; 1];
    r.read_exact(&mut buf)?;
    Ok(buf[0])
}

pub(super) fn read_u16<R: Read>(r: &mut R) -> Result<u16, CodecError> {
    let mut buf = [0u8; 2];
    r.read_exact(&mut buf)?;
    Ok(u16::from_be_bytes(buf))
}

pub(super) fn read_u32<R: Read>(r: &mut R) -> Result<u32, CodecError> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)?;
    Ok(u32::from_be_bytes(buf))
}

pub(super) fn read_u64<R: Read>(r: &mut R) -> Result<u64, CodecError> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)?;
    Ok(u64::from_be_bytes(buf))
}

pub(super) fn read_bool<R: Read>(r: &mut R) -> Result<bool, CodecError> {
    Ok(read_u8(r)? != 0)
}

/// `len` bytes, set aside as they come: a declared length is a stranger's word.
fn read_len<R: Read>(r: &mut R, len: usize) -> Result<Vec<u8>, CodecError> {
    let mut buf = Vec::new();
    r.take(len as u64).read_to_end(&mut buf)?;
    if buf.len() < len {
        return Err(CodecError::TooShort);
    }
    Ok(buf)
}

pub(super) fn read_bytes<R: Read>(r: &mut R) -> Result<Vec<u8>, CodecError> {
    let len = read_u32(r)? as usize;
    read_len(r, len)
}

pub(super) fn read_string<R: Read>(r: &mut R) -> Result<String, CodecError> {
    let bytes = read_bytes(r)?;
    String::from_utf8(bytes).map_err(|e| CodecError::InvalidData(e.to_string()))
}

pub(super) fn read_pubkey<R: Read>(r: &mut R) -> Result<PublicKey, CodecError> {
    let mut buf = [0u8; 33];
    r.read_exact(&mut buf)?;
    PublicKey::from_slice(&buf).map_err(|e| CodecError::InvalidData(e.to_string()))
}

pub(super) fn read_16<R: Read>(r: &mut R) -> Result<[u8; 16], CodecError> {
    let mut buf = [0u8; 16];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

pub(super) fn read_20<R: Read>(r: &mut R) -> Result<[u8; 20], CodecError> {
    let mut buf = [0u8; 20];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

pub(super) fn read_32<R: Read>(r: &mut R) -> Result<[u8; 32], CodecError> {
    let mut buf = [0u8; 32];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

pub(super) fn read_33<R: Read>(r: &mut R) -> Result<[u8; 33], CodecError> {
    let mut buf = [0u8; 33];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

pub(super) fn read_64<R: Read>(r: &mut R) -> Result<[u8; 64], CodecError> {
    let mut buf = [0u8; 64];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

pub(super) fn read_option<R: Read, T, F>(r: &mut R, f: F) -> Result<Option<T>, CodecError>
where
    F: FnOnce(&mut R) -> Result<T, CodecError>,
{
    if read_bool(r)? {
        Ok(Some(f(r)?))
    } else {
        Ok(None)
    }
}

pub(super) fn read_vec<R: Read, T, F>(r: &mut R, f: F) -> Result<Vec<T>, CodecError>
where
    F: Fn(&mut R) -> Result<T, CodecError>,
{
    let len = read_u32(r)? as usize;
    // Not `with_capacity(len)`: that is what the sender says follows. 2^32 updates, in a direct
    // message anyone can send, were over a terabyte and aborted the process.
    let mut result = Vec::new();
    for _ in 0..len {
        result.push(f(r)?);
    }
    Ok(result)
}

// FeeStructure codec
impl BinaryCodec for FeeStructure {
    fn write_to<W: Write>(&self, w: &mut W) -> Result<(), CodecError> {
        write_u64(w, self.annualized_msats)?;
        write_u16(w, self.annualized_bps)?;
        write_u32(w, self.frequency_blocks)?;
        Ok(())
    }

    fn read_from<R: Read>(r: &mut R) -> Result<Self, CodecError> {
        Ok(Self {
            annualized_msats: read_u64(r)?,
            annualized_bps: read_u16(r)?,
            frequency_blocks: read_u32(r)?,
        })
    }
}

// LedgerOperation codec
impl BinaryCodec for LedgerOperation {
    fn write_to<W: Write>(&self, w: &mut W) -> Result<(), CodecError> {
        write_u8(w, self.discriminant())?;
        match self {
            Self::LedgerOpen {
                operator_id,
                reserves_id,
                genesis_block,
                reserves_amount,
                collateral_amount,
                protocol_version: _,
            } => {
                write_pubkey(w, operator_id)?;
                write_string(w, reserves_id)?;
                write_u32(w, *genesis_block)?;
                write_u32(w, 0)?; // reserved (was collateral_enforcement_block)
                write_u64(w, *reserves_amount)?;
                write_u64(w, *collateral_amount)?;
            }
            Self::QuorumBegin {
                exit_cutoff_height: _,
                exit_outputs: _,
                splice_in_outpoint: _,
                splice_in_amount: _,
                reference_feerate: _,
                dormancy_outputs: _,
                migration_manifest: _,
                migration_receiver: _,
                migration_vout: _,
                consumed_notice: _,
                rotation_rungs: _,
                max_op_expiry_blocks: _,
                reserves_id,
                spending_txid,
                new_outpoint_txid,
                new_outpoint_vout,
                amount,
                quorum_expiry,
                ledger_hash,
                quorum_members,
                collateral_amount,
                protocol_version: _,
                ..
            } => {
                write_string(w, reserves_id)?;
                write_32(w, spending_txid)?;
                write_32(w, new_outpoint_txid)?;
                write_u32(w, *new_outpoint_vout)?;
                write_u64(w, *amount)?;
                write_u8(w, quorum_members.len() as u8)?;
                write_u8(w, quorum_members.len() as u8)?;
                write_u32(w, *quorum_expiry)?;
                write_32(w, ledger_hash)?;
                write_u64(w, *collateral_amount)?;
                // Legacy BinaryEncode for QuorumBegin doesn't actually
                // emit member identities (it only writes the count
                // twice — historical bug). The TLV codec is the real
                // wire format; this branch is only used by old test
                // shims. The ledger_id pairing and protocol_version
                // ride exclusively on the TLV side.
            }
            // Legacy encoding - deposit operations now use deposit_id/descriptor, but we encode
            // the deposit_id bytes as a placeholder for legacy compatibility
            Self::DepositOpen {
                deposit_id,
                fees,
                payment_hash,
                invoice,
                cosigner_guarantee_signature,
                ..
            } => {
                // Write deposit_id padded to 33 bytes (legacy pubkey size)
                let mut legacy_bytes = [0u8; 33];
                legacy_bytes[0] = 0x02; // Valid compressed pubkey prefix
                legacy_bytes[1..17].copy_from_slice(deposit_id);
                w.write_all(&legacy_bytes)?;
                write_option(w, fees, |w, f| f.write_to(w))?;
                write_option(w, payment_hash, |w, h| write_32(w, h))?;
                write_option(w, invoice, |w, s| write_string(w, s))?;
                write_option(w, cosigner_guarantee_signature, |w, s| write_64(w, s))?;
            }
            Self::DepositClose { deposit_id, .. } => {
                let mut legacy_bytes = [0u8; 33];
                legacy_bytes[0] = 0x02;
                legacy_bytes[1..17].copy_from_slice(deposit_id);
                w.write_all(&legacy_bytes)?;
            }
            Self::FeeChange {
                deposit_id,
                new_fees,
                ..
            } => {
                let mut legacy_bytes = [0u8; 33];
                legacy_bytes[0] = 0x02;
                legacy_bytes[1..17].copy_from_slice(deposit_id);
                w.write_all(&legacy_bytes)?;
                new_fees.write_to(w)?;
            }
            Self::DepositKeyRotate {
                deposit_id,
                new_descriptor,
                witness,
                ..
            } => {
                let mut legacy_bytes = [0u8; 33];
                legacy_bytes[0] = 0x02;
                legacy_bytes[1..17].copy_from_slice(deposit_id);
                w.write_all(&legacy_bytes)?;
                write_string(w, new_descriptor)?;
                // Write first stack element (signature) as 64 bytes or zeros
                let sig_bytes: [u8; 64] = witness
                    .stack
                    .first()
                    .and_then(|s| {
                        if s.len() >= 64 {
                            s[..64].try_into().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or([0u8; 64]);
                w.write_all(&sig_bytes)?;
            }
            Self::InvoiceCredit {
                payment_hash,
                deposit_id,
                amount,
                invoice_id,
                sequence_number,
                // `wallet_authorization` is settlement-atomic metadata; it
                // doesn't fit the legacy fixed-shape encoder. The TLV codec
                // (tlv_codec.rs) carries it; legacy consumers see the same
                // shape they always did.
                ..
            } => {
                write_32(w, payment_hash)?;
                let mut legacy_bytes = [0u8; 33];
                legacy_bytes[0] = 0x02;
                legacy_bytes[1..17].copy_from_slice(deposit_id);
                w.write_all(&legacy_bytes)?;
                write_u64(w, *amount)?;
                write_string(w, invoice_id)?;
                write_u64(w, *sequence_number)?;
            }
            Self::InvoiceLock {
                deposit_id,
                amount,
                payment_id,
                sequence_number,
                witness,
                ..
            } => {
                let mut legacy_bytes = [0u8; 33];
                legacy_bytes[0] = 0x02;
                legacy_bytes[1..17].copy_from_slice(deposit_id);
                w.write_all(&legacy_bytes)?;
                write_u64(w, *amount)?;
                write_32(w, payment_id)?;
                write_u64(w, *sequence_number)?;
                // Write first stack element (signature) as 64 bytes or zeros
                let sig_bytes: [u8; 64] = witness
                    .stack
                    .first()
                    .and_then(|s| {
                        if s.len() >= 64 {
                            s[..64].try_into().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or([0u8; 64]);
                w.write_all(&sig_bytes)?;
            }
            Self::InvoiceFail {
                deposit_id,
                payment_id,
                sequence_number,
                ..
            } => {
                let mut legacy_bytes = [0u8; 33];
                legacy_bytes[0] = 0x02;
                legacy_bytes[1..17].copy_from_slice(deposit_id);
                w.write_all(&legacy_bytes)?;
                write_32(w, payment_id)?;
                write_u64(w, *sequence_number)?;
            }
            Self::InvoiceFulfill {
                deposit_id,
                amount,
                payment_id,
                sequence_number,
                witness,
                preimage,
                ..
            } => {
                let mut legacy_bytes = [0u8; 33];
                legacy_bytes[0] = 0x02;
                legacy_bytes[1..17].copy_from_slice(deposit_id);
                w.write_all(&legacy_bytes)?;
                write_u64(w, *amount)?;
                write_32(w, payment_id)?;
                write_u64(w, *sequence_number)?;
                let sig_bytes: [u8; 64] = witness
                    .stack
                    .first()
                    .and_then(|s| {
                        if s.len() >= 64 {
                            s[..64].try_into().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or([0u8; 64]);
                w.write_all(&sig_bytes)?;
                write_32(w, preimage)?;
            }
            Self::OnchainCredit {
                txid,
                vout,
                deposit_id,
                amount,
                funding_address,
                ..
            } => {
                write_32(w, txid)?;
                write_u32(w, *vout)?;
                let mut legacy_bytes = [0u8; 33];
                legacy_bytes[0] = 0x02;
                legacy_bytes[1..17].copy_from_slice(deposit_id);
                w.write_all(&legacy_bytes)?;
                write_u64(w, *amount)?;
                write_string(w, funding_address)?;
            }
            Self::OnchainLock {
                deposit_id,
                amount,
                fee_sats,
                destination_address,
                withdrawal_id,
                witness,
                ..
            } => {
                let mut legacy_bytes = [0u8; 33];
                legacy_bytes[0] = 0x02;
                legacy_bytes[1..17].copy_from_slice(deposit_id);
                w.write_all(&legacy_bytes)?;
                write_u64(w, *amount)?;
                write_u64(w, *fee_sats)?;
                write_string(w, destination_address)?;
                write_32(w, withdrawal_id)?;
                // Write first stack element (signature) as 64 bytes or zeros
                let sig_bytes: [u8; 64] = witness
                    .stack
                    .first()
                    .and_then(|s| {
                        if s.len() >= 64 {
                            s[..64].try_into().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or([0u8; 64]);
                w.write_all(&sig_bytes)?;
            }
            Self::OnchainFail {
                deposit_id,
                withdrawal_id,
                ..
            } => {
                let mut legacy_bytes = [0u8; 33];
                legacy_bytes[0] = 0x02;
                legacy_bytes[1..17].copy_from_slice(deposit_id);
                w.write_all(&legacy_bytes)?;
                write_32(w, withdrawal_id)?;
            }
            Self::OnchainFulfill {
                deposit_id,
                withdrawal_id,
                amount,
                txid,
                destination_address,
                ..
            } => {
                let mut legacy_bytes = [0u8; 33];
                legacy_bytes[0] = 0x02;
                legacy_bytes[1..17].copy_from_slice(deposit_id);
                w.write_all(&legacy_bytes)?;
                write_32(w, withdrawal_id)?;
                write_u64(w, *amount)?;
                write_32(w, txid)?;
                write_string(w, destination_address)?;
            }
            Self::TransferLock {
                transfer_nonce,
                source_deposit_id,
                destination_deposit_id,
                amount,
                fee,
                completion_script,
                timeout_height,
                transfer_id,
                witness,
                // Per-deposit nonce / expiry aren't written by this legacy format; the
                // wire-format-of-record is TLV (see tlv_codec.rs).
                ..
            } => {
                write_32(w, transfer_nonce)?;
                let mut src_bytes = [0u8; 33];
                src_bytes[0] = 0x02;
                src_bytes[1..17].copy_from_slice(source_deposit_id);
                w.write_all(&src_bytes)?;
                let mut dst_bytes = [0u8; 33];
                dst_bytes[0] = 0x02;
                dst_bytes[1..17].copy_from_slice(destination_deposit_id);
                w.write_all(&dst_bytes)?;
                write_u64(w, *amount)?;
                write_u64(w, *fee)?;
                write_string(w, completion_script)?;
                write_u32(w, *timeout_height)?;
                write_32(w, transfer_id)?;
                let sig_bytes: [u8; 64] = witness
                    .stack
                    .first()
                    .and_then(|s| {
                        if s.len() >= 64 {
                            s[..64].try_into().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or([0u8; 64]);
                w.write_all(&sig_bytes)?;
            }
            Self::TransferComplete {
                transfer_id,
                script_witness,
                ..
            } => {
                write_32(w, transfer_id)?;
                // Write witness stack length and elements
                write_u16(w, script_witness.stack.len() as u16)?;
                for element in &script_witness.stack {
                    write_u16(w, element.len() as u16)?;
                    w.write_all(element)?;
                }
            }
            Self::TransferFail {
                transfer_id,
                block_hash,
                reason,
                ..
            } => {
                write_32(w, transfer_id)?;
                write_32(w, block_hash)?;
                write_u8(w, *reason)?;
            }
            Self::QuorumAddMember {
                quorum_member,
                quorum_member_signature,
                member_ledger_id,
                ..
            } => {
                write_pubkey(w, quorum_member)?;
                write_64(w, quorum_member_signature)?;
                write_string(w, member_ledger_id)?;
            }
            Self::QuorumRemoveMember {
                quorum_member,
                operator_signature,
            } => {
                write_pubkey(w, quorum_member)?;
                write_64(w, operator_signature)?;
            }
            Self::QuorumJoin {
                operator_id,
                ledger_id,
                membership_expires,
            } => {
                write_pubkey(w, operator_id)?;
                write_string(w, ledger_id)?;
                write_u32(w, *membership_expires)?;
            }
            Self::QuorumUpgrade {
                new_protocol_version,
            } => {
                write_string(w, new_protocol_version)?;
            }
            Self::FeeCollect {
                deposit_id,
                amount,
                block_height,
                ..
            } => {
                let mut legacy_bytes = [0u8; 33];
                legacy_bytes[0] = 0x02;
                legacy_bytes[1..17].copy_from_slice(deposit_id);
                w.write_all(&legacy_bytes)?;
                write_u64(w, *amount)?;
                write_u32(w, *block_height)?;
            }
            Self::DisputeEnter {
                last_valid_sequence,
                reason,
                anchor_block_hash: _,
                anchor_block_height: _,
                fraud_proof_hash: _,
                fraud_proof: _,
            } => {
                // Legacy binary format doesn't encode the optional
                // anchor fields — they're TLV-only. Replays through the
                // binary path lose them; the on-relay TLV form keeps them.
                write_u64(w, *last_valid_sequence)?;
                write_string(w, reason)?;
            }
            // rearm_round (TLV 366) is TLV-only, as the dispute anchor fields are.
            Self::DisputeArmed {
                armed_block,
                commitment_hash,
                target_reserves,
                replacement_collateral,
                ..
            } => {
                write_u32(w, *armed_block)?;
                write_20(w, commitment_hash)?;
                write_string(w, target_reserves)?;
                // Replacement collateral: u8 flag (0/1) + (txid|vout|amount)
                // when present. Old readers stop after target_reserves; new
                // readers detect EOF and treat the field as None.
                match replacement_collateral {
                    Some(rc) => {
                        write_u8(w, 1)?;
                        write_32(w, &rc.txid)?;
                        write_u32(w, rc.vout)?;
                        write_u64(w, rc.amount)?;
                    }
                    None => {
                        write_u8(w, 0)?;
                    }
                }
            }
            Self::DisputeAcquire {
                new_custodian,
                claim_txid,
                new_reserves_address,
                ..
            } => {
                write_pubkey(w, new_custodian)?;
                write_32(w, claim_txid)?;
                write_string(w, new_reserves_address)?;
            }
            Self::ExitRequest { .. }
            | Self::ExitCancel { .. }
            | Self::DormancyNotice { .. }
            | Self::DormancyAccept { .. }
            | Self::MigrationCredit { .. }
            | Self::ObligationRecord { .. } => {
                return Err(CodecError::InvalidData(
                    "DEP-20 exits have no legacy encoding; use TLV".into(),
                ));
            }
            Self::QuorumChallenge { .. } => {
                return Err(CodecError::InvalidData(
                    "QuorumChallenge (DEP-06) has no legacy encoding; use TLV".into(),
                ));
            }
            Self::QuorumRemoval { .. } | Self::OperatorSeat { .. } => {
                return Err(CodecError::InvalidData(
                    "DEP-23 records have no legacy encoding; use TLV".into(),
                ));
            }
            Self::DeliveryEmbed {
                request_hash,
                target_ledger_id,
                target_operator,
            } => {
                write_32(w, request_hash)?;
                write_32(w, target_ledger_id)?;
                write_pubkey(w, target_operator)?;
            }
            // The reasons are TLV-only, as the dispute anchor fields are.
            Self::DisputeYield { .. } => {}
            Self::LedgerClose => {}
            Self::Batch(ops) => {
                // Legacy fixed-shape encoder: emit a u16 count followed by
                // each inner op's recursive write_to encoding, length-
                // prefixed so the decoder can frame them. The TLV codec
                // (tlv_codec.rs) is the canonical path; this legacy form
                // exists so the codec round-trip stays total.
                let len = ops.len();
                if len > u16::MAX as usize {
                    return Err(CodecError::InvalidData(
                        "Batch too large for legacy codec".to_string(),
                    ));
                }
                w.write_all(&(len as u16).to_be_bytes())?;
                for inner in ops {
                    let mut buf = Vec::new();
                    inner.write_to(&mut buf)?;
                    if buf.len() > u32::MAX as usize {
                        return Err(CodecError::InvalidData(
                            "inner op too large for legacy codec".to_string(),
                        ));
                    }
                    w.write_all(&(buf.len() as u32).to_be_bytes())?;
                    w.write_all(&buf)?;
                }
            }
        }
        Ok(())
    }

    fn read_from<R: Read>(r: &mut R) -> Result<Self, CodecError> {
        let discriminant = read_u8(r)?;
        match discriminant {
            // LedgerOpen (1)
            1 => {
                let operator_id = read_pubkey(r)?;
                let reserves_id = read_string(r)?;
                let genesis_block = read_u32(r)?;
                let _reserved = read_u32(r)?; // was collateral_enforcement_block
                                              // reserves_amount added later; default to 0 for legacy data
                let reserves_amount = read_u64(r).unwrap_or(0);
                let collateral_amount = read_u64(r).unwrap_or(0);
                Ok(Self::LedgerOpen {
                    operator_id,
                    reserves_id,
                    genesis_block,
                    reserves_amount,
                    collateral_amount,
                    protocol_version: None,
                })
            }
            // QuorumBegin (12) — formerly ReservesRotate
            12 => {
                let reserves_id = read_string(r)?;
                let spending_txid = read_32(r)?;
                let new_outpoint_txid = read_32(r)?;
                let new_outpoint_vout = read_u32(r)?;
                let amount = read_u64(r)?;
                let _threshold = read_u8(r)?; // legacy: skip
                let _size = read_u8(r)?; // legacy: skip
                let quorum_expiry = read_u32(r)?;
                let ledger_hash = read_32(r)?;
                let collateral_amount = read_u64(r).unwrap_or(0);
                Ok(Self::QuorumBegin {
                    exit_cutoff_height: None,
                    exit_outputs: Vec::new(),
                    splice_in_outpoint: None,
                    splice_in_amount: None,
                    reference_feerate: None,
                    dormancy_outputs: Vec::new(),
                    migration_manifest: Vec::new(),
                    migration_receiver: None,
                    migration_vout: None,
                    consumed_notice: None,
                    rotation_rungs: vec![],
                    max_op_expiry_blocks: None,
                    reserves_id,
                    spending_txid,
                    new_outpoint_txid,
                    new_outpoint_vout,
                    amount,
                    quorum_expiry,
                    ledger_hash,
                    quorum_members: Vec::new(),
                    collateral_amount,
                    // Bytewise codec is legacy-only, never used for
                    // protocol-version'd QuorumBegins. Always None;
                    // resolves to legacy ruleset on apply.
                    protocol_version: Some("cltv-offset-v2".to_string()),
                    collateral_return: None,
                    quorum_standbys: Vec::new(),
                })
            }
            // Deposit operations (20-25) - legacy decoding extracts deposit_id from embedded bytes
            20 => {
                let legacy_bytes = read_33(r)?;
                let mut deposit_id = [0u8; 16];
                deposit_id.copy_from_slice(&legacy_bytes[1..17]);
                Ok(Self::DepositOpen {
                    deposit_id,
                    descriptor: format!("legacy({})", hex::encode(deposit_id)),
                    fees: read_option(r, FeeStructure::read_from)?,
                    transfer_fees: None,
                    payment_hash: read_option(r, read_32)?,
                    invoice: read_option(r, read_string)?,
                    cosigner_guarantee_signature: read_option(r, read_64)?,
                    receive_requires_sig: false,
                    fee_change_after_blocks: None,
                    fee_change_notice_blocks: None,
                    fee_change_limit_bps: None,
                    commitment: None,
                })
            }
            21 => {
                let legacy_bytes = read_33(r)?;
                let mut deposit_id = [0u8; 16];
                deposit_id.copy_from_slice(&legacy_bytes[1..17]);
                Ok(Self::DepositClose {
                    deposit_id,
                    commitment: None,
                })
            }
            22 => {
                let legacy_bytes = read_33(r)?;
                let mut deposit_id = [0u8; 16];
                deposit_id.copy_from_slice(&legacy_bytes[1..17]);
                Ok(Self::FeeChange {
                    deposit_id,
                    new_fees: FeeStructure::read_from(r)?,
                    effective_block: 0,
                })
            }
            23 => {
                let legacy_bytes = read_33(r)?;
                let mut deposit_id = [0u8; 16];
                deposit_id.copy_from_slice(&legacy_bytes[1..17]);
                let new_descriptor = read_string(r)?;
                let sig_bytes = read_64(r)?;
                let witness = DescriptorWitness {
                    stack: vec![sig_bytes.to_vec()],
                };
                Ok(Self::DepositKeyRotate {
                    deposit_id,
                    new_descriptor,
                    // Legacy format doesn't carry nonce/expiry; populated with sentinels.
                    // The wire-format-of-record is TLV (see tlv_codec.rs); this read_from is
                    // a fallback for legacy bytes that predate the dep-16 fields.
                    nonce: 0,
                    expiry: u32::MAX,
                    witness,
                })
            }
            // Invoice operations (30-33)
            30 => {
                let payment_hash = read_32(r)?;
                let legacy_bytes = read_33(r)?;
                let mut deposit_id = [0u8; 16];
                deposit_id.copy_from_slice(&legacy_bytes[1..17]);
                Ok(Self::InvoiceCredit {
                    payment_hash,
                    deposit_id,
                    amount: read_u64(r)?,
                    invoice_id: read_string(r)?,
                    sequence_number: read_u64(r)?,
                    // Legacy decoder: `wallet_authorization` is TLV-only;
                    // a credit decoded via the legacy path has no atomic
                    // authorization (it's by definition pre-tiered).
                    wallet_authorization: None,
                    commitment: None,
                })
            }
            31 => {
                let legacy_bytes = read_33(r)?;
                let mut deposit_id = [0u8; 16];
                deposit_id.copy_from_slice(&legacy_bytes[1..17]);
                let amount = read_u64(r)?;
                let payment_id = read_32(r)?;
                let sequence_number = read_u64(r)?;
                let sig = read_64(r)?;
                Ok(Self::InvoiceLock {
                    deposit_id,
                    amount,
                    payment_id,
                    sequence_number,
                    nonce: 0,
                    expiry: u32::MAX,
                    timeout_height: None,
                    // Legacy fixed-layout format predates the fee field and is
                    // lossy by design (it also drops nonce/expiry/timeout); a
                    // lock decoded this way is amount-only.
                    fee: None,
                    witness: crate::types::DescriptorWitness {
                        stack: vec![sig.to_vec()],
                    },
                    commitment: None,
                })
            }
            32 => {
                let legacy_bytes = read_33(r)?;
                let mut deposit_id = [0u8; 16];
                deposit_id.copy_from_slice(&legacy_bytes[1..17]);
                Ok(Self::InvoiceFail {
                    deposit_id,
                    payment_id: read_32(r)?,
                    sequence_number: read_u64(r)?,
                    commitment: None,
                })
            }
            33 => {
                let legacy_bytes = read_33(r)?;
                let mut deposit_id = [0u8; 16];
                deposit_id.copy_from_slice(&legacy_bytes[1..17]);
                let amount = read_u64(r)?;
                let payment_id = read_32(r)?;
                let sequence_number = read_u64(r)?;
                let sig = read_64(r)?;
                let preimage = read_32(r)?;
                Ok(Self::InvoiceFulfill {
                    deposit_id,
                    amount,
                    payment_id,
                    sequence_number,
                    witness: crate::types::DescriptorWitness {
                        stack: vec![sig.to_vec()],
                    },
                    preimage,
                    commitment: None,
                })
            }
            // Onchain operations (35-38)
            35 => {
                let txid = read_32(r)?;
                let vout = read_u32(r)?;
                let legacy_bytes = read_33(r)?;
                let mut deposit_id = [0u8; 16];
                deposit_id.copy_from_slice(&legacy_bytes[1..17]);
                Ok(Self::OnchainCredit {
                    txid,
                    vout,
                    deposit_id,
                    amount: read_u64(r)?,
                    funding_address: read_string(r)?,
                    commitment: None,
                })
            }
            36 => {
                let legacy_bytes = read_33(r)?;
                let mut deposit_id = [0u8; 16];
                deposit_id.copy_from_slice(&legacy_bytes[1..17]);
                let amount = read_u64(r)?;
                let fee_sats = read_u64(r)?;
                let destination_address = read_string(r)?;
                let withdrawal_id = read_32(r)?;
                let sig_bytes = read_64(r)?;
                Ok(Self::OnchainLock {
                    deposit_id,
                    amount,
                    fee_sats,
                    destination_address,
                    withdrawal_id,
                    nonce: 0,
                    expiry: u32::MAX,
                    witness: DescriptorWitness {
                        stack: vec![sig_bytes.to_vec()],
                    },
                    commitment: None,
                })
            }
            37 => {
                let legacy_bytes = read_33(r)?;
                let mut deposit_id = [0u8; 16];
                deposit_id.copy_from_slice(&legacy_bytes[1..17]);
                Ok(Self::OnchainFail {
                    deposit_id,
                    withdrawal_id: read_32(r)?,
                    commitment: None,
                })
            }
            38 => {
                let legacy_bytes = read_33(r)?;
                let mut deposit_id = [0u8; 16];
                deposit_id.copy_from_slice(&legacy_bytes[1..17]);
                Ok(Self::OnchainFulfill {
                    deposit_id,
                    withdrawal_id: read_32(r)?,
                    amount: read_u64(r)?,
                    txid: read_32(r)?,
                    destination_address: read_string(r)?,
                    commitment: None,
                })
            }
            // Transfer operations (70-72)
            70 => {
                let transfer_nonce = read_32(r)?;
                let src_bytes = read_33(r)?;
                let mut source_deposit_id = [0u8; 16];
                source_deposit_id.copy_from_slice(&src_bytes[1..17]);
                let dst_bytes = read_33(r)?;
                let mut destination_deposit_id = [0u8; 16];
                destination_deposit_id.copy_from_slice(&dst_bytes[1..17]);
                let amount = read_u64(r)?;
                let fee = read_u64(r)?;
                let completion_script = read_string(r)?;
                let timeout_height = read_u32(r)?;
                let transfer_id = read_32(r)?;
                let sig_bytes = read_64(r)?;
                Ok(Self::TransferLock {
                    transfer_nonce,
                    source_deposit_id,
                    destination_deposit_id,
                    amount,
                    fee,
                    completion_script,
                    timeout_height,
                    transfer_id,
                    nonce: 0,
                    expiry: u32::MAX,
                    witness: DescriptorWitness {
                        stack: vec![sig_bytes.to_vec()],
                    },
                    commitment: None,
                })
            }
            71 => {
                let transfer_id = read_32(r)?;
                let stack_len = read_u16(r)? as usize;
                let mut stack = Vec::with_capacity(stack_len);
                for _ in 0..stack_len {
                    let elem_len = read_u16(r)? as usize;
                    let mut elem = vec![0u8; elem_len];
                    r.read_exact(&mut elem)?;
                    stack.push(elem);
                }
                Ok(Self::TransferComplete {
                    fee: None,
                    transfer_id,
                    script_witness: DescriptorWitness { stack },
                    commitment: None,
                    dest_commitment: None,
                })
            }
            72 => Ok(Self::TransferFail {
                transfer_id: read_32(r)?,
                block_hash: read_32(r)?,
                reason: read_u8(r).unwrap_or(1),
                commitment: None,
            }),
            43 => Ok(Self::QuorumAddMember {
                min_collateral_bps: None,
                dormancy_blocks: None,
                dormancy_notice_blocks: None,
                quorum_member: read_pubkey(r)?,
                quorum_member_signature: read_64(r)?,
                member_ledger_id: read_string(r)?,
                min_fee_bps: None,
                min_fee_fixed: None,
                max_fee_period: None,
                membership_until: None,
                dispute_response_blocks: None,
                dispute_arm_blocks: None,
                service_response_blocks: None,
                max_transfer_timeout_blocks: None,
                max_descriptor_bytes: None,
                compensation_bps: None,
                compensation_deposit_id: None,
                compensation_frequency_blocks: None,
                member_response: None,
                member_signature: None,
                role: None,
                succession_max_msats: None,
            }),
            44 => Ok(Self::QuorumRemoveMember {
                quorum_member: read_pubkey(r)?,
                operator_signature: read_64(r)?,
            }),
            46 => Ok(Self::QuorumJoin {
                operator_id: read_pubkey(r)?,
                ledger_id: read_string(r)?,
                membership_expires: read_u32(r)?,
            }),
            45 => Ok(Self::QuorumUpgrade {
                new_protocol_version: read_string(r)?,
            }),
            // Fee operations (50)
            50 => {
                let legacy_bytes = read_33(r)?;
                let mut deposit_id = [0u8; 16];
                deposit_id.copy_from_slice(&legacy_bytes[1..17]);
                Ok(Self::FeeCollect {
                    deposit_id,
                    amount: read_u64(r)?,
                    block_height: read_u32(r)?,
                    commitment: None,
                })
            }
            // DisputeEnter (54)
            54 => Ok(Self::DisputeEnter {
                last_valid_sequence: read_u64(r)?,
                reason: read_string(r)?,
                anchor_block_hash: None,
                anchor_block_height: None,
                fraud_proof_hash: None,
                fraud_proof: None,
            }),
            // DisputeAcquire (55)
            55 => Ok(Self::DisputeAcquire {
                new_custodian: read_pubkey(r)?,
                claim_txid: read_32(r)?,
                new_reserves_address: read_string(r)?,
                confiscation_txid: None,
            }),
            // DisputeYield (56)
            56 => Ok(Self::dispute_yield()),
            // DisputeArmed (57)
            57 => {
                let armed_block = read_u32(r)?;
                let commitment_hash = read_20(r)?;
                let target_reserves = read_string(r)?;
                // Replacement collateral: optional. Old events end after
                // target_reserves; if read_u8 returns EOF, treat as None.
                let replacement_collateral = match read_u8(r) {
                    Ok(0) => None,
                    Ok(1) => Some(ReplacementCollateral {
                        txid: read_32(r)?,
                        vout: read_u32(r)?,
                        amount: read_u64(r)?,
                    }),
                    Ok(v) => {
                        return Err(CodecError::InvalidData(format!(
                            "invalid replacement_collateral flag: {}",
                            v
                        )))
                    }
                    Err(_) => None,
                };
                Ok(Self::DisputeArmed {
                    armed_block,
                    commitment_hash,
                    target_reserves,
                    replacement_collateral,
                    rearm_round: None,
                })
            }
            // DeliveryEmbed (80)
            80 => Ok(Self::DeliveryEmbed {
                request_hash: read_32(r)?,
                target_ledger_id: read_32(r)?,
                target_operator: read_pubkey(r)?,
            }),
            // Close operations (60)
            60 => Ok(Self::LedgerClose),
            // Batch (90)
            90 => {
                let mut count_bytes = [0u8; 2];
                r.read_exact(&mut count_bytes)?;
                let count = u16::from_be_bytes(count_bytes) as usize;
                let mut ops = Vec::with_capacity(count);
                for _ in 0..count {
                    let mut len_bytes = [0u8; 4];
                    r.read_exact(&mut len_bytes)?;
                    let inner_len = u32::from_be_bytes(len_bytes) as usize;
                    let inner_buf = read_len(r, inner_len)?;
                    // A batch holds no batch; said before it is followed down (as the TLV codec).
                    if inner_buf.first() == Some(&90) {
                        return Err(CodecError::InvalidData("nested Batch is forbidden".into()));
                    }
                    let mut inner_cursor = &inner_buf[..];
                    ops.push(Self::read_from(&mut inner_cursor)?);
                }
                Ok(Self::Batch(ops))
            }
            _ => Err(CodecError::InvalidDiscriminant(discriminant)),
        }
    }
}

// LedgerUpdateMsg codec (for computing message hash in handlers)
impl BinaryCodec for LedgerUpdateMsg {
    fn write_to<W: Write>(&self, w: &mut W) -> Result<(), CodecError> {
        write_pubkey(w, &self.operator_id)?;
        write_string(w, &self.reserves_id)?;
        self.operation.write_to(w)?;
        write_u64(w, self.sequence_number)?;
        write_32(w, &self.previous_hash)?;
        write_32(w, &self.content_hash)?;
        write_64(w, &self.operator_signature)?;
        Ok(())
    }

    fn read_from<R: Read>(r: &mut R) -> Result<Self, CodecError> {
        Ok(Self {
            operator_id: read_pubkey(r)?,
            reserves_id: read_string(r)?,
            operation: LedgerOperation::read_from(r)?,
            sequence_number: read_u64(r)?,
            previous_hash: read_32(r)?,
            content_hash: read_32(r)?,
            operator_signature: read_64(r)?,
        })
    }
}

impl BinaryCodec for SignedLedgerUpdate {
    /// Carries the canonical TLV encoding (DEP-02), so there is one wire
    /// format for an update and it holds every cosignature.
    fn write_to<W: Write>(&self, w: &mut W) -> Result<(), CodecError> {
        use crate::tlv::TlvEncode;
        write_bytes(w, &self.tlv_encode())
    }

    fn read_from<R: Read>(r: &mut R) -> Result<Self, CodecError> {
        use crate::tlv::TlvDecode;
        let bytes = read_bytes(r)?;
        SignedLedgerUpdate::tlv_decode(&bytes)
            .map_err(|e| CodecError::InvalidData(format!("SignedLedgerUpdate: {}", e)))
    }
}
