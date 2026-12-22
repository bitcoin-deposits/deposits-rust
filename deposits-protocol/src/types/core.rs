// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Core type definitions for the Bitcoin Deposits Protocol.

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::PublicKey;
use serde::{Deserialize, Serialize};

use super::serde_helpers::*;

// ============================================================================
// Descriptor Witness
// ============================================================================

/// Witness data satisfying a miniscript descriptor.
///
/// Contains a stack of elements (signatures, preimages, etc.) that together
/// satisfy the spending conditions of a descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DescriptorWitness {
    /// Stack elements (signatures, preimages, etc.)
    /// Order matches witness stack order: index 0 is bottom of stack.
    ///
    /// On the wire each element may be a hex string or a byte array — the
    /// CLI emits byte arrays, hex-native JSON clients (the web wallet) emit
    /// hex. Serialization stays as byte arrays.
    #[serde(deserialize_with = "deserialize_witness_stack")]
    pub stack: Vec<Vec<u8>>,
}

impl DescriptorWitness {
    /// Create a new empty witness
    pub fn new() -> Self {
        Self { stack: Vec::new() }
    }

    /// Create a witness with a single signature (for single-key descriptors)
    pub fn from_signature(signature: &[u8; 64]) -> Self {
        Self {
            stack: vec![signature.to_vec()],
        }
    }

    /// Create a witness from multiple stack elements
    pub fn from_stack(stack: Vec<Vec<u8>>) -> Self {
        Self { stack }
    }

    /// Check if the witness is empty
    pub fn is_empty(&self) -> bool {
        self.stack.is_empty()
    }

    /// Get the number of stack elements
    pub fn len(&self) -> usize {
        self.stack.len()
    }
}

impl Default for DescriptorWitness {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Serde Default Helpers
// ============================================================================

/// Default pubkey for serde deserialization (generator point G).
/// Used when deserializing older ledgers that don't have parent_pubkey.
pub fn default_parent_pubkey() -> PublicKey {
    // Use generator point G as default pubkey (well-known, deterministic)
    let generator_bytes = [
        0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
        0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
        0xf8, 0x17, 0x98,
    ];
    PublicKey::from_slice(&generator_bytes).expect("Generator point is a valid pubkey")
}

// ============================================================================
// Fee Structure
// ============================================================================

/// Fee structure for a deposit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeStructure {
    /// Fixed annual fee in msats.
    pub annualized_msats: u64,
    /// Percentage fee in basis points (0.01% = 1 bps).
    pub annualized_bps: u16,
    /// How often fees are assessed (in blocks).
    pub frequency_blocks: u32,
}

/// Project-wide default custody fee for when an operator hasn't configured one:
/// **2%/yr plus a 120 sat/yr fixed component**. Zero defaults meant ledgers
/// advertised free custody, which is almost never intended. These are the single
/// source of truth shared by `FeeStructure::default()` (what a default-fee
/// deposit is charged), `LedgerAdvertisement::new` (what's advertised on the
/// explorer), and `OperatorPolicy`'s `effective_*` accessors (deposits-node), so
/// the advertised, charged, and floor defaults all agree. An operator can still
/// configure an explicit `0` to offer free custody.
pub const DEFAULT_ANNUAL_FEE_BPS: u16 = 200; // 2.00 %/yr
pub const DEFAULT_ANNUALIZED_FIXED_MSATS: u64 = 120_000; // 120 sat/yr
pub const DEFAULT_FEE_PERIOD_BLOCKS: u32 = 2016; // ~2 weeks

impl Default for FeeStructure {
    fn default() -> Self {
        Self {
            annualized_msats: DEFAULT_ANNUALIZED_FIXED_MSATS,
            annualized_bps: DEFAULT_ANNUAL_FEE_BPS,
            frequency_blocks: DEFAULT_FEE_PERIOD_BLOCKS,
        }
    }
}

impl FeeStructure {
    /// Create a new fee structure.
    pub fn new(annualized_msats: u64, annualized_bps: u16, frequency_blocks: u32) -> Self {
        Self {
            annualized_msats,
            annualized_bps,
            frequency_blocks,
        }
    }

    /// Calculate fee for a given balance and number of blocks elapsed.
    ///
    /// Intermediate products are computed in u128 to prevent silent u64
    /// wrap-around. Realistic inputs overflow u64 easily: e.g. a ~$1M
    /// balance (≈10¹⁶ msats) × 100% bps (10_000) × a few thousand blocks
    /// exceeds 2⁶⁴ before the divisor rescues it. The final quotient fits
    /// in u64 for any sane balance, but we saturate the downcast
    /// defensively so a pathological input returns `u64::MAX` rather than
    /// wrapping to a small number.
    pub fn calculate_fee(&self, balance: u64, blocks_elapsed: u32) -> u64 {
        // Blocks per year (approximately)
        const BLOCKS_PER_YEAR: u128 = 52560; // 365.25 * 144

        let blocks = blocks_elapsed as u128;

        // Fixed fee portion (pro-rated for blocks elapsed)
        let fixed_fee = (self.annualized_msats as u128 * blocks) / BLOCKS_PER_YEAR;

        // Percentage fee portion (pro-rated)
        let bps_fee =
            (balance as u128 * self.annualized_bps as u128 * blocks) / (BLOCKS_PER_YEAR * 10_000);

        let total = fixed_fee + bps_fee;
        u64::try_from(total).unwrap_or(u64::MAX)
    }
}

// ============================================================================
// Transfer Fee Schedule
// ============================================================================

/// Per-transfer fee schedule for a deposit.
///
/// Unlike `FeeStructure` (which defines periodic custody fees),
/// this defines the fee charged on each transfer out of the deposit.
/// Fee = `fixed_msats` + (`amount_msats` * `rate_bps` / 10_000).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferFeeSchedule {
    /// Fixed fee per transfer in msats.
    pub fixed_msats: u64,
    /// Proportional fee in basis points (1 bps = 0.01%).
    pub rate_bps: u16,
}

impl Default for TransferFeeSchedule {
    fn default() -> Self {
        Self {
            fixed_msats: 2,
            rate_bps: 20,
        }
    }
}

impl TransferFeeSchedule {
    pub fn new(fixed_msats: u64, rate_bps: u16) -> Self {
        Self {
            fixed_msats,
            rate_bps,
        }
    }

    /// Calculate the transfer fee for a given amount in msats.
    ///
    /// `amount_msats * rate_bps` can exceed u64 for large amounts — compute
    /// the proportional part in u128 and saturate the downcast.
    pub fn calculate_fee(&self, amount_msats: u64) -> u64 {
        let proportional = (amount_msats as u128 * self.rate_bps as u128) / 10_000;
        let proportional = u64::try_from(proportional).unwrap_or(u64::MAX);
        self.fixed_msats.saturating_add(proportional)
    }
}

// ============================================================================
// Invoice
// ============================================================================

/// An invoice associated with a deposit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invoice {
    /// Unique invoice identifier.
    pub id: String,
    /// Payment hash.
    #[serde(with = "serde_32")]
    pub payment_hash: [u8; 32],
    /// Invoice amount in millisatoshis.
    pub amount: u64,
    /// Expiration timestamp (Unix timestamp).
    pub expires: u64,
    /// Which deposit this invoice is assigned to.
    #[serde(with = "serde_deposit_id")]
    pub assigned_deposit: DepositId,
    /// BOLT11 invoice string.
    pub bolt11: String,
}

impl Invoice {
    /// Check if invoice is expired.
    pub fn is_expired(&self, current_time: u64) -> bool {
        current_time > self.expires
    }
}

// ============================================================================
// Pending Invoice
// ============================================================================

/// A pending invoice awaiting cosigning or payment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingInvoice {
    /// Invoice amount in millisatoshis.
    pub amount: u64,
    /// Payment hash.
    #[serde(with = "serde_32")]
    pub payment_hash: [u8; 32],
    /// Expiration timestamp (Unix timestamp).
    pub expires: u64,
    /// Deposit that will receive payment.
    #[serde(with = "serde_deposit_id")]
    pub assigned_deposit: DepositId,
    /// Invoice ID.
    pub invoice_id: String,
    /// BOLT11 invoice string.
    pub bolt11: String,
}

impl PendingInvoice {
    /// Check if pending invoice is expired.
    pub fn is_expired(&self, current_time: u64) -> bool {
        current_time > self.expires
    }
}

// ============================================================================
// Pending Transfer
// ============================================================================

/// A pending conditional transfer between deposits.
///
/// An outbound Lightning invoice lock awaiting payment completion.
/// Tracked in LedgerState.open_invoice_locks so the operator can
/// resolve stuck locks by checking LDK payment status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenInvoiceLock {
    /// The deposit that funds are locked from.
    #[serde(with = "serde_deposit_id")]
    pub deposit_id: DepositId,
    /// Amount locked (millisatoshis).
    pub amount: u64,
    /// Sequence number of the InvoiceLock operation.
    pub lock_sequence: u64,
    /// The depositor's authorization witness from the InvoiceLock op.
    /// Cached here so a later `InvoiceFulfill` (committed by the
    /// background `auto_complete_outbound_payments` task once LDK
    /// reports the payment settled) can re-attach it. The conformance
    /// verifier requires every InvoiceFulfill carry a witness that
    /// satisfies the deposit descriptor over the dep-17 operation
    /// preimage, and the only entity that can produce one is the
    /// depositor — so the operator has to keep it from lock time.
    /// `serde(default)` for backward compatibility with state files
    /// written before this field existed; those locks will fail their
    /// eventual fulfill conformance check (auto-task logs the failure).
    #[serde(default)]
    pub witness: DescriptorWitness,
    /// Block height at which the operator may release these funds (InvoiceFail)
    /// if the payment never resolves — the fund-lock timeout, set by the node and
    /// capped by cosigners (mirrors `PendingTransfer.timeout_height`). `None` for
    /// legacy locks created before this field existed; those have no enforced
    /// release deadline and are left alone by the auto-timeout task.
    #[serde(default)]
    pub timeout_height: Option<u32>,
    /// Operator fee budget locked alongside `amount` (msats). On fulfill the
    /// operator keeps it (routed to `fees_accumulated`, less the actual LN
    /// routing it paid off-ledger); on fail it's released back to the deposit.
    /// `serde(default)` = 0 for legacy locks created before the field existed
    /// (amount-only behavior, no spread retained).
    #[serde(default)]
    pub fee: u64,
}

/// Created by TransferLock, resolved by TransferComplete (funds to destination)
/// or TransferFail (funds returned to source).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingTransfer {
    /// Unique transfer identifier (hash of signing message).
    #[serde(with = "serde_32")]
    pub transfer_id: [u8; 32],
    /// Nonce used to prevent collisions.
    #[serde(with = "serde_32")]
    pub nonce: [u8; 32],
    /// Source deposit that funds are locked from.
    #[serde(with = "serde_deposit_id")]
    pub source_deposit_id: DepositId,
    /// Destination deposit that will receive funds on completion.
    #[serde(with = "serde_deposit_id")]
    pub destination_deposit_id: DepositId,
    /// Amount being transferred (excluding fee).
    pub amount: u64,
    /// Fee for the custodian.
    pub fee: u64,
    /// Miniscript descriptor that must be satisfied to complete.
    /// Usually "sha256(H)" for hash-locked transfers.
    pub completion_script: String,
    /// Absolute block height after which the transfer can be timed out.
    pub timeout_height: u32,
}

impl PendingTransfer {
    /// Total locked amount (amount + fee).
    pub fn total_locked(&self) -> u64 {
        self.amount.saturating_add(self.fee)
    }
}

/// A pending on-chain withdrawal awaiting confirmation or failure.
///
/// Created by OnchainLock, resolved by OnchainFulfill (funds actually left
/// the reserves) or OnchainFail (withdrawal abandoned, lock released).
/// Tracked in `LedgerState.pending_withdrawals` keyed by `withdrawal_id`
/// so OnchainFail/OnchainFulfill can look up the locked amount.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingWithdrawal {
    /// The deposit the funds are locked from.
    #[serde(with = "serde_deposit_id")]
    pub deposit_id: DepositId,
    /// Amount being withdrawn (satoshis or msats, matching op field).
    pub amount: u64,
    /// On-chain miner fee allocated for this withdrawal.
    pub fee_sats: u64,
    /// Destination Bitcoin address.
    pub destination_address: String,
}

// ============================================================================
// Deposit
// ============================================================================

/// A user deposit in the protocol.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deposit {
    /// Unique identifier (hash of descriptor).
    #[serde(with = "serde_deposit_id")]
    pub deposit_id: DepositId,
    /// Miniscript descriptor controlling this deposit.
    /// Examples:
    ///   "pk(02abc...)"                           - single key (current behavior)
    ///   "multi(2,pk1,pk2,pk3)"                   - 2-of-3 multisig
    ///   "and(pk(A),after(100))"                  - key + timelock
    ///   "or(pk(A),and(pk(B),sha256(H)))"         - key OR (key + hashlock)
    pub descriptor: String,
    /// Total obligation owed on this deposit, in millisatoshis.
    ///
    /// This is the authoritative figure counted toward the ledger's total
    /// obligations. It is not reduced when funds are locked for an in-flight
    /// operation — only on settlement (debit/fulfill).
    pub balance: u64,
    /// Portion of `balance` currently earmarked for in-flight operations
    /// (pending transfers, invoice locks), in millisatoshis.
    ///
    /// This is a subset of `balance`, not a separate bucket. Spendable funds
    /// are `available_balance() = balance - locked_balance`. Locking does not
    /// add to the ledger's total obligation because the funds are already
    /// counted in `balance`.
    pub locked_balance: u64,
    /// Outstanding unexpired invoices.
    pub invoices: Vec<Invoice>,
    /// Fee structure for this deposit.
    pub fees: FeeStructure,
    /// Block height of last fee assessment.
    pub last_fee_assessment: u32,
    /// Per-transfer fee schedule (fixed + proportional).
    #[serde(default)]
    pub transfer_fees: TransferFeeSchedule,
    /// If true, incoming funds require a signature from the deposit key.
    #[serde(default)]
    pub receive_requires_sig: bool,
    /// Blocks after deposit creation before fees can be changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_change_after_blocks: Option<u32>,
    /// Blocks of notice required before a fee change takes effect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_change_notice_blocks: Option<u32>,
    /// Maximum fee change per adjustment in bps of current fee (default 1000 = 10%).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_change_limit_bps: Option<u16>,
    /// Block height at which the deposit was opened (for fee_change_after_blocks).
    #[serde(default)]
    pub opened_at_block: u32,
    /// DEP-20 §8: height of the latest depositor-signed op spending from or authorising this
    /// deposit (initially its DepositOpen's).
    #[serde(default)]
    pub last_signed_activity: u32,
    /// Pending fee change: new fees and the block at which they take effect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_fee_change: Option<(FeeStructure, u32)>,
    /// Nonces this deposit has already accepted, paired with the expiry the signed op
    /// committed to. Replay protection: a signature-bearing op carrying a `nonce` already
    /// present in this set is rejected as a replay. The expiry component lets the protocol
    /// garbage-collect entries: once `current_height > expiry`, the original signature can
    /// no longer be applied anyway (ExpiryPassed catches it), so the nonce is safe to
    /// forget.
    ///
    /// Storage is bounded by O(ops × expiry-window): for a wallet that picks `expiry =
    /// current_height + 144`, ops within the most recent ~144 blocks stay tracked. A
    /// depositor-signed operation drops its deposit's expired entries as it is applied
    /// (`LedgerState::apply_in_place`, DEP-17 §nonce and expiry). Entries signed with
    /// expiry u32::MAX never expire and stay.
    #[serde(default)]
    pub seen_nonces: SeenNonces,
}

/// A deposit's accepted `(nonce, expiry)` pairs (DEP-17 §nonce and expiry).
///
/// Two persistent ordered sets over the same entries: by `(nonce, expiry)` for the replay
/// lookup, by `(expiry, nonce)` for dropping expired entries.  Both are `im` sets, so cloning
/// a deposit (every speculative apply does) shares them instead of copying, and a lookup,
/// an insert or a removal costs O(log n).
///
/// Serialises exactly as the `BTreeSet<(u64, u32)>` it replaced: a sequence of
/// `[nonce, expiry]` pairs in `(nonce, expiry)` order.  Equality is over the entries.
#[derive(Clone, Default)]
pub struct SeenNonces {
    by_nonce: im::OrdSet<(u64, u32)>,
    by_expiry: im::OrdSet<(u32, u64)>,
}

impl SeenNonces {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record `(nonce, expiry)`; false when it was already present.
    pub fn insert(&mut self, (nonce, expiry): (u64, u32)) -> bool {
        if self.by_nonce.insert((nonce, expiry)).is_some() {
            return false;
        }
        self.by_expiry.insert((expiry, nonce));
        true
    }

    /// Whether exactly `(nonce, expiry)` is recorded.
    pub fn contains(&self, entry: &(u64, u32)) -> bool {
        self.by_nonce.contains(entry)
    }

    /// The number of recorded entries.
    pub fn len(&self) -> usize {
        self.by_nonce.len()
    }

    /// Whether nothing is recorded.
    pub fn is_empty(&self) -> bool {
        self.by_nonce.is_empty()
    }

    /// The entries in `(nonce, expiry)` order.
    pub fn iter(&self) -> impl Iterator<Item = &(u64, u32)> {
        self.by_nonce.iter()
    }

    /// The entries carrying `nonce` whose expiry is at or above `height`: the accepted
    /// operations a new one with this nonce would replay (DEP-17 §nonce and expiry).
    pub fn live(&self, nonce: u64, height: u32) -> impl Iterator<Item = &(u64, u32)> {
        self.by_nonce.range((nonce, height)..=(nonce, u32::MAX))
    }

    /// Whether `nonce` is live at `height` (see [`live`](Self::live)).
    pub fn is_live(&self, nonce: u64, height: u32) -> bool {
        self.live(nonce, height).next().is_some()
    }

    /// Drop every entry whose expiry is below `height`; returns how many.  No operation
    /// judged at `height` or above can meet them: the replay rule reads only entries with
    /// expiry at or above the judged height.
    pub fn prune_expired(&mut self, height: u32) -> usize {
        let mut n = 0;
        while let Some(&(expiry, nonce)) = self.by_expiry.get_min() {
            if expiry >= height {
                break;
            }
            self.by_expiry.remove(&(expiry, nonce));
            self.by_nonce.remove(&(nonce, expiry));
            n += 1;
        }
        n
    }
}

impl PartialEq for SeenNonces {
    fn eq(&self, other: &Self) -> bool {
        self.by_nonce == other.by_nonce
    }
}
impl Eq for SeenNonces {}

impl std::fmt::Debug for SeenNonces {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.by_nonce.iter()).finish()
    }
}

impl FromIterator<(u64, u32)> for SeenNonces {
    fn from_iter<I: IntoIterator<Item = (u64, u32)>>(iter: I) -> Self {
        let mut s = Self::new();
        for e in iter {
            s.insert(e);
        }
        s
    }
}

impl Serialize for SeenNonces {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.by_nonce.iter())
    }
}

impl<'de> Deserialize<'de> for SeenNonces {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v: Vec<(u64, u32)> = Vec::deserialize(deserializer)?;
        Ok(v.into_iter().collect())
    }
}

impl Deposit {
    /// Create a new deposit with a miniscript descriptor.
    ///
    /// The deposit_id is automatically computed from the descriptor.
    pub fn new(descriptor: String, fees: Option<FeeStructure>) -> Self {
        let deposit_id = compute_deposit_id(&descriptor);
        Self {
            deposit_id,
            descriptor,
            balance: 0,
            locked_balance: 0,
            invoices: Vec::new(),
            fees: fees.unwrap_or_default(),
            last_fee_assessment: 0,
            transfer_fees: TransferFeeSchedule::default(),
            receive_requires_sig: false,
            fee_change_after_blocks: None,
            fee_change_notice_blocks: None,
            fee_change_limit_bps: None,
            opened_at_block: 0,
            last_signed_activity: 0,
            pending_fee_change: None,
            seen_nonces: SeenNonces::new(),
        }
    }

    /// Create a new deposit from a single public key.
    ///
    /// This is a convenience method that creates a pk() descriptor.
    pub fn from_pubkey(pubkey: &PublicKey, fees: Option<FeeStructure>) -> Self {
        let descriptor = format!("pk({})", hex::encode(pubkey.serialize()));
        Self::new(descriptor, fees)
    }

    /// Get the deposit_id as a hex string
    pub fn deposit_id_hex(&self) -> String {
        hex::encode(self.deposit_id)
    }

    /// Get available (unlocked) balance.
    pub fn available_balance(&self) -> u64 {
        self.balance.saturating_sub(self.locked_balance)
    }

    /// Credit the deposit with a payment.
    pub fn credit(&mut self, amount: u64) {
        self.balance = self.balance.saturating_add(amount);
    }

    /// Debit the deposit.
    pub fn debit(&mut self, amount: u64) -> Result<(), crate::DepositsError> {
        if self.available_balance() < amount {
            return Err(crate::DepositsError::InsufficientDepositBalance {
                available: self.available_balance(),
                required: amount,
            });
        }
        self.balance = self.balance.saturating_sub(amount);
        Ok(())
    }

    /// Lock funds for a pending payment.
    pub fn lock(&mut self, amount: u64) -> Result<(), crate::DepositsError> {
        if self.available_balance() < amount {
            return Err(crate::DepositsError::InsufficientDepositBalance {
                available: self.available_balance(),
                required: amount,
            });
        }
        self.locked_balance = self.locked_balance.saturating_add(amount);
        Ok(())
    }

    /// Unlock funds from a failed payment.
    pub fn unlock(&mut self, amount: u64) {
        self.locked_balance = self.locked_balance.saturating_sub(amount);
    }

    /// Fulfill a locked payment (debit the locked funds).
    pub fn fulfill(&mut self, amount: u64) {
        self.locked_balance = self.locked_balance.saturating_sub(amount);
        self.balance = self.balance.saturating_sub(amount);
    }

    /// Calculate fees due since last assessment.
    ///
    /// At most ONE assessment period is ever charged in a single collection. A
    /// deposit that sat dormant — opened-but-unfunded, or whose
    /// `last_fee_assessment` was never stamped (left at 0) and so appears to
    /// have been open since genesis — must not be billed years of backlog in one
    /// sweep. `FeeCollect` advances `last_fee_assessment` to the current block,
    /// so the un-assessed remainder is forgiven rather than carried forward.
    pub fn calculate_fees_due(&self, current_block: u32) -> u64 {
        if current_block <= self.last_fee_assessment {
            return 0;
        }
        let blocks_elapsed = current_block - self.last_fee_assessment;
        if blocks_elapsed < self.fees.frequency_blocks {
            return 0;
        }
        // Cap to a single period regardless of how long it has actually been.
        let assessed_blocks = blocks_elapsed.min(self.fees.frequency_blocks);
        self.fees.calculate_fee(self.balance, assessed_blocks)
    }

    /// Collect fees and update last assessment block.
    pub fn collect_fees(&mut self, current_block: u32) -> u64 {
        let fee = self.calculate_fees_due(current_block);
        if fee > 0 && fee <= self.balance {
            self.balance = self.balance.saturating_sub(fee);
            self.last_fee_assessment = current_block;
        }
        fee
    }
}

// ============================================================================
// Reserves Output
// ============================================================================

/// Reserves output backing deposits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservesOutput {
    /// Associated channel ID.
    #[serde(with = "serde_32")]
    pub channel_id: [u8; 32],
    /// Amount held in reserves (millisatoshis).
    pub amount: u64,
    /// Public key that can spend reserves after timelock.
    #[serde(with = "serde_pubkey")]
    pub spend_to: PublicKey,
}

impl ReservesOutput {
    /// Create a new reserves output.
    pub fn new(channel_id: [u8; 32], amount: u64, spend_to: PublicKey) -> Self {
        Self {
            channel_id,
            amount,
            spend_to,
        }
    }
}

impl Default for ReservesOutput {
    fn default() -> Self {
        // Use generator point G as default pubkey (well-known, deterministic)
        let generator_bytes = [
            0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce,
            0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81,
            0x5b, 0x16, 0xf8, 0x17, 0x98,
        ];
        Self {
            channel_id: [0u8; 32],
            amount: 0,
            spend_to: PublicKey::from_slice(&generator_bytes)
                .expect("Generator point is a valid pubkey"),
        }
    }
}

// ============================================================================
// Collateral Attestation
// ============================================================================

/// A record of joining another operator's quorum as a monitoring member.
///
/// When a node agrees to be a quorum member for another operator (via CollateralConsentResponse),
/// this record is added to the consenting node's own ledger. This creates a two-sided
/// auditable trail:
/// - The operator's ledger has: QuorumAddMember { quorum_member, signature }
/// - The quorum member's ledger has: QuorumJoin { operator_id, ledger_id, signature }
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumMembership {
    /// The operator whose quorum we joined.
    #[serde(with = "serde_pubkey")]
    pub operator_id: PublicKey,
    /// The ledger_id (64-char hex hash) of the ledger we're monitoring.
    pub ledger_id: String,
    /// Block height when our membership commitment expires.
    /// After this block, we are no longer obligated to monitor this ledger.
    pub membership_expires: u32,
    /// Sequence number when we joined (for audit trail).
    pub joined_at_sequence: u64,
}

/// A quorum member with their associated ledger for collateral binding.
///
/// When adding a quorum member, we explicitly record which ledger they will
/// use to provide collateral backing. This creates a verifiable link between
/// the quorum membership and the collateral source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumMember {
    /// The quorum member's public key.
    #[serde(with = "serde_pubkey")]
    pub pubkey: PublicKey,
    /// The ledger ID where this member will lock collateral.
    pub ledger_id: String,
    /// Minimum annualized fee rate (basis points) this member requires.
    /// DepositOpen fees below this should be rejected during co-signing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_fee_bps: Option<u16>,
    /// Minimum annualized fixed fee (msats/year) this member requires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_fee_fixed: Option<u64>,
    /// Maximum fee collection period (blocks) this member allows.
    /// Longer periods mean less frequent fee collection (worse for the member).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fee_period: Option<u32>,
    /// Block height until which the member commits to serving.
    /// Membership duration is limited to the shortest commitment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership_until: Option<u32>,
    /// Blocks before a member must respond to embedded fraud evidence (default 144 ~1 day)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispute_response_blocks: Option<u32>,
    /// Blocks after DisputeEnter during which members must arm for lottery (default 144 ~1 day)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispute_arm_blocks: Option<u32>,
    /// Blocks before unprocessed signed request becomes provable censorship (default 72 ~12hrs)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_response_blocks: Option<u32>,
    /// Maximum timeout_height distance for TransferLock (default 1008 ~1 week)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_transfer_timeout_blocks: Option<u32>,
    /// Maximum serialized descriptor size (bytes) member will accept on deposits
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_descriptor_bytes: Option<u32>,
    /// Basis points of *collected* fees that flow to this member as
    /// compensation for co-signing. Defaults to `DEFAULT_COMPENSATION_BPS`
    /// (~3%). For a Q=7 quorum with every member at the default, the operator
    /// distributes ~21% of fee revenue to cosigners.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compensation_bps: Option<u16>,
    /// Deposit on the operator's ledger where compensation lands. Identified
    /// by 16-byte DepositId; the deposit must already exist (the member opens
    /// it, or the operator opens it on the member's behalf, before this
    /// QuorumAddMember is appended).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compensation_deposit_id: Option<DepositId>,
    /// Cadence at which accrued compensation is paid out, in blocks.
    /// Defaults to `DEFAULT_COMPENSATION_FREQUENCY_BLOCKS` (2016 ≈ 2 weeks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compensation_frequency_blocks: Option<u32>,
    /// DEP-05 collateral floor this member requires (basis points of the vault).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_collateral_bps: Option<u16>,
    /// DEP-20 §8 dormancy parameters this member declared (the largest applies).
    #[serde(default)]
    pub dormancy_blocks: Option<u32>,
    #[serde(default)]
    pub dormancy_notice_blocks: Option<u32>,
    /// Rulesets this member declared support for in their signed
    /// `QuorumMemberResponse`. Operators read this at `quorum begin` to
    /// confirm every pending member can validate under the chosen
    /// `protocol_version`. Empty when populated from a legacy
    /// `QuorumAddMember` that lacks a member-response blob — callers
    /// treat empty as "unknown" and fall back to assuming `legacy`-only
    /// support.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_rulesets: Vec<String>,
}

/// Default compensation rate for a quorum member: 3% (300 bips) of collected
/// fees. Recommended when the member doesn't care to negotiate a custom rate.
pub const DEFAULT_COMPENSATION_BPS: u16 = 300;

/// DEP-05 §"Collateral floor": no quorum may let collateral fall below 20% of the
/// vault (R ≤ 0.8, docs/TRUST-MODEL.md §2h); a member may require more.
pub const MIN_COLLATERAL_BPS_FLOOR: u16 = 2_000;

/// The collateral floor a quorum's members impose: the strictest member's
/// `min_collateral_bps`, never below `MIN_COLLATERAL_BPS_FLOOR`.
pub fn collateral_floor_bps<'a>(members: impl IntoIterator<Item = &'a QuorumMember>) -> u16 {
    members
        .into_iter()
        .filter_map(|m| m.min_collateral_bps)
        .fold(MIN_COLLATERAL_BPS_FLOOR, u16::max)
}

/// Whether `collateral` is at least `floor_bps` of `reserves + collateral`.
pub fn collateral_meets_floor(reserves: u64, collateral: u64, floor_bps: u16) -> bool {
    (collateral as u128) * 10_000 >= (floor_bps as u128) * (reserves as u128 + collateral as u128)
}

/// DEP-05 §"Quorum expiry": the latest `quorum_expiry` a QuorumBegin may
/// carry, the shortest `membership_until` among the members it seats.
/// Members that declared no commitment impose none; `None` if no member did.
pub fn quorum_expiry_ceiling<'a>(
    members: impl IntoIterator<Item = &'a QuorumMember>,
) -> Option<u32> {
    members.into_iter().filter_map(|m| m.membership_until).min()
}

/// The `quorum_expiry` an operator proposes: its own window
/// (`current_block + window_blocks`), shortened to the members' ceiling.
pub fn planned_quorum_expiry<'a>(
    members: impl IntoIterator<Item = &'a QuorumMember>,
    current_block: u32,
    window_blocks: u32,
) -> u32 {
    let own = current_block.saturating_add(window_blocks);
    quorum_expiry_ceiling(members).map_or(own, |c| c.min(own))
}

/// DEP-05 §"Born expired": a `QuorumBegin` whose `quorum_expiry` is at or below its
/// own `block_height` seats a quorum past expiry from its first update. A height of 0
/// (an unsigned header) judges nothing.
pub fn quorum_born_expired(quorum_expiry: u32, block_height: u32) -> bool {
    block_height > 0 && quorum_expiry <= block_height
}

/// DEP-05: `expiry` is a valid `quorum_expiry` for a `QuorumBegin` seating `members`
/// at `block_height`: within the shortest commitment, and not born expired.
pub fn quorum_expiry_ok<'a>(
    members: impl IntoIterator<Item = &'a QuorumMember>,
    expiry: u32,
    block_height: u32,
) -> bool {
    quorum_expiry_ceiling(members).is_none_or(|c| expiry <= c)
        && !quorum_born_expired(expiry, block_height)
}

/// The `DisputeEnter` reasons that name a freezing ground (DEP-06 proof types, snake_case).
pub const PUNITIVE_DISPUTE_REASONS: &[&str] = &[
    "uncredited_onchain_payment",
    "uncredited_lightning_payment",
    "stale_cosignature",
    "dispute_dereliction",
    "non_conforming_update",
    "winner_collateral_deviation",
    "equivocation",
    "non_conforming_cosignature",
    "unauthorized_vault_spend",
    "unhonoured_obligation",
];

/// DEP-05 §"The ground of a dispute": whether a `DisputeEnter` is a `quorum_expired` dispute.
/// Its reason decides when it names a ground. A generic reason (`auto_dispute`, `fraud`, written
/// before reasons named grounds) is read from the record: the ground is the expiry when the
/// `DisputeEnter` carries an expiry anchor, or cites no fraud proof and was entered past the
/// `quorum_expiry` of the `QuorumBegin` governing at its fork point. Vector `dispute_ground.json`.
pub fn dispute_is_expiry(
    reason: &str,
    has_anchor: bool,
    cites_proof: bool,
    enter_block_height: u32,
    governing_quorum_expiry: Option<u32>,
) -> bool {
    let r = reason.replace('-', "_");
    if r == "quorum_expired" {
        return true;
    }
    if PUNITIVE_DISPUTE_REASONS.contains(&r.as_str()) {
        return false;
    }
    has_anchor || (!cites_proof && governing_quorum_expiry.is_some_and(|e| enter_block_height > e))
}

/// DEP-05 §"When a quorum_expired dispute ends": a `QuorumBegin` after the
/// dispute's fork point (re-establishment) ends it, unless its confiscation
/// already confirmed. Judged from the ledger, never the chain tip: the
/// re-established quorum may itself have expired since, which is a new ground
/// for a new dispute. Vector `expiry_dispute_ends.json`.
pub fn expiry_dispute_ended(
    last_valid_sequence: u64,
    latest_quorum_begin_sequence: u64,
    confiscation_confirmed: bool,
) -> bool {
    !confiscation_confirmed && latest_quorum_begin_sequence > last_valid_sequence
}

/// DEP-05: a `quorum_expired` `DisputeEnter` is armed on only while its
/// ground stands: its anchor is past the expiry of the `QuorumBegin`
/// governing at its fork point, and no `QuorumBegin` since has re-established
/// the quorum.
pub fn arm_on_expiry_dispute(
    anchor_block_height: u32,
    governing_quorum_expiry: u32,
    last_valid_sequence: u64,
    latest_quorum_begin_sequence: u64,
) -> bool {
    anchor_block_height > governing_quorum_expiry
        && !expiry_dispute_ended(last_valid_sequence, latest_quorum_begin_sequence, false)
}

/// [`expiry_dispute_ended`] under the ruleset at the dispute's fork point. Under
/// `strict-lottery-v8` ([`ruleset_expiry_ends_on_spend`]) the re-establishment must also have its
/// spend of the vault confirmed (`rotation_spend_confirmed`); before v8 a recorded `QuorumBegin`
/// is enough. Vector `expiry_dispute_ends.json` (its `ruleset` cases).
pub fn expiry_dispute_ended_under(
    ruleset_at_fork: &str,
    last_valid_sequence: u64,
    latest_quorum_begin_sequence: u64,
    confiscation_confirmed: bool,
    rotation_spend_confirmed: bool,
) -> bool {
    expiry_dispute_ended(last_valid_sequence, latest_quorum_begin_sequence, confiscation_confirmed)
        && (!crate::types::ruleset_expiry_ends_on_spend(ruleset_at_fork) || rotation_spend_confirmed)
}

/// [`arm_on_expiry_dispute`] under the ruleset at the dispute's fork point (see
/// [`expiry_dispute_ended_under`]).
pub fn arm_on_expiry_dispute_under(
    ruleset_at_fork: &str,
    anchor_block_height: u32,
    governing_quorum_expiry: u32,
    last_valid_sequence: u64,
    latest_quorum_begin_sequence: u64,
    rotation_spend_confirmed: bool,
) -> bool {
    anchor_block_height > governing_quorum_expiry
        && !expiry_dispute_ended_under(
            ruleset_at_fork,
            last_valid_sequence,
            latest_quorum_begin_sequence,
            false,
            rotation_spend_confirmed,
        )
}

/// DEP-05 §Cosignature Threshold, a rotation past expiry (ruled 2026-11-14:
/// "we can allow it, but we can't require members to sign"). Whether a member
/// signs an op of the given class at `block_height`: before `quorum_expiry`
/// always (the protocol's own checks still apply), at or past it only an
/// establishment op, and that only by the member's own policy. Refusing is
/// never a fault. Vector `post_expiry_rotation.json`.
pub fn member_cosigns_post_expiry(
    block_height: u32,
    quorum_expiry: Option<u32>,
    establishment: bool,
    cosign_post_expiry: bool,
) -> bool {
    match quorum_expiry {
        None => true,
        Some(e) if block_height < e => true,
        Some(_) => establishment && cosign_post_expiry,
    }
}

/// Whether a member signs the rungs of a rotation whose `QuorumBegin` is at
/// `qb_block_height`, judged against the spent vault's quorum expiry (the
/// state before the `QuorumBegin`), never the new quorum's. Rungs are
/// establishment: the same opt-out as the cosign, so a member that declined
/// can't carry the rotation over its threshold with its rung signature.
/// Vector `post_expiry_rotation.json` (its `rung_sign` cases).
pub fn rung_sign_policy_allows(
    qb_block_height: u32,
    old_quorum_expiry: Option<u32>,
    cosign_post_expiry: bool,
) -> bool {
    member_cosigns_post_expiry(qb_block_height, old_quorum_expiry, true, cosign_post_expiry)
}

/// What a member does with its own `quorum_expired` dispute (DEP-06 §Race):
/// `(yield, release_pledge)`. A re-establishment after the fork point ends it
/// whether or not the member armed: it yields, and its pledge lapses with no
/// lottery. A confiscation that confirmed first decided the race, and the
/// dispute runs on. `armed` never changes the answer. Vector
/// `post_expiry_rotation.json`.
pub fn expiry_dispute_outcome(
    _armed: bool,
    reestablished: bool,
    confiscation_confirmed: bool,
) -> (bool, bool) {
    let end = reestablished && !confiscation_confirmed;
    (end, end)
}

/// The member policy for [`member_cosigns_post_expiry`]: true (the default)
/// unless `DEPOSITS_REFUSE_POST_EXPIRY_ROTATION` is `1` or `true`.
pub fn cosign_post_expiry_policy() -> bool {
    !std::env::var("DEPOSITS_REFUSE_POST_EXPIRY_ROTATION")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// DEP-05 §Operation expiry window: what a client adds to the chain tip for a
/// depositor-signed operation's `expiry` when it has no reason to choose otherwise.
pub const DEFAULT_OP_EXPIRY_MARGIN: u32 = 144;

/// DEP-05 §Operation expiry window: the `max_op_expiry_blocks` an operator records in a
/// `QuorumBegin` unless configured otherwise (`DEPOSITS_MAX_OP_EXPIRY_BLOCKS`).
pub const DEFAULT_MAX_OP_EXPIRY_BLOCKS: u32 = 1008;

/// The `expiry` a client signs at chain tip `tip` under a quorum whose window is
/// `window`: tip + 144, never past the window (DEP-05 §Operation expiry window).
pub fn op_expiry_for(tip: u32, window: Option<u32>) -> u32 {
    let margin = window.map_or(DEFAULT_OP_EXPIRY_MARGIN, |w| {
        w.min(DEFAULT_OP_EXPIRY_MARGIN)
    });
    tip.saturating_add(margin)
}

/// The window an operator records in the `QuorumBegin`s it builds: `DEPOSITS_MAX_OP_EXPIRY_BLOCKS`,
/// else [`DEFAULT_MAX_OP_EXPIRY_BLOCKS`].
pub fn operator_max_op_expiry_blocks() -> u32 {
    std::env::var("DEPOSITS_MAX_OP_EXPIRY_BLOCKS")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(DEFAULT_MAX_OP_EXPIRY_BLOCKS)
}

/// Whether this node cosigns (and, as operator, builds) an operation whose expiry is past the
/// quorum's window, which DEP-05 permits but does not oblige: false (refuse, the default) unless
/// `DEPOSITS_COSIGN_BEYOND_EXPIRY_WINDOW` is `1` or `true`.
pub fn cosign_beyond_expiry_window_policy() -> bool {
    std::env::var("DEPOSITS_COSIGN_BEYOND_EXPIRY_WINDOW")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// DEP-05 §Operation expiry window: is a member obliged to cosign an otherwise valid
/// depositor-signed operation with this `expiry`, carried by an update at `height`, under a
/// quorum whose window is `window`?  Shared vector: `cosign_expiry_window.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CosignExpiry {
    /// `expiry <= height + window`, or the quorum recorded no window: the member MUST cosign.
    MustCosign,
    /// Past the window: the member MAY refuse. Cosigned anyway, the operation conforms.
    MayRefuse,
}

impl CosignExpiry {
    /// The vector's spelling.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MustCosign => "must-cosign",
            Self::MayRefuse => "may-refuse",
        }
    }
}

/// See [`CosignExpiry`].
pub fn cosign_expiry_verdict(window: Option<u32>, expiry: u32, height: u32) -> CosignExpiry {
    match window {
        Some(w) if u64::from(expiry) > u64::from(height) + u64::from(w) => CosignExpiry::MayRefuse,
        _ => CosignExpiry::MustCosign,
    }
}

/// Whether a quorum member cosigns an offer (`cosign_offer`) at `height`, its own chain tip, on a
/// ledger whose quorum expires at `quorum_expiry` (`None`, or 0: no quorum yet): below it, or with none
/// (DEP-10 §Not past the quorum's term). Past it no credit to the offer can be cosigned. The signer's
/// rule, never a judge's: an offer cosigned past it is still evidence. Shared vector:
/// `offer_past_expiry.json`.
pub fn offer_cosignable(quorum_expiry: Option<u32>, height: u32) -> bool {
    quorum_expiry.is_none_or(|e| e == 0 || height < e)
}

/// The `expiry` of a depositor-signed operation (the six DEP-17 §nonce and expiry covers).
pub fn signed_op_expiry(op: &crate::messages::LedgerOperation) -> Option<u32> {
    use crate::messages::LedgerOperation as O;
    match op {
        O::InvoiceLock { expiry, .. }
        | O::OnchainLock { expiry, .. }
        | O::TransferLock { expiry, .. }
        | O::DepositKeyRotate { expiry, .. }
        | O::ExitRequest { expiry, .. }
        | O::ExitCancel { expiry, .. } => Some(*expiry),
        _ => None,
    }
}

/// Why this node will not cosign or build `op` at `height` under `window`: past the quorum's
/// window and local policy refuses what DEP-05 does not oblige. `None`: no objection.
pub fn expiry_window_refusal(
    op: &crate::messages::LedgerOperation,
    window: Option<u32>,
    height: u32,
) -> Option<String> {
    // A Batch is refused when any operation it carries would be (DEP-02 §Batch).
    let expiry = op
        .leaves()
        .iter()
        .filter_map(signed_op_expiry)
        .find(|expiry| cosign_expiry_verdict(window, *expiry, height) == CosignExpiry::MayRefuse)?;
    if !cosign_beyond_expiry_window_policy() {
        return Some(format!(
            "operation expiry {} is past the quorum's window: height {} + max_op_expiry_blocks {}",
            expiry,
            height,
            window.unwrap_or(0)
        ));
    }
    None
}

/// DEP-09 §Transfer Timeout Limits: the cap when no seated member declared one.
pub const DEFAULT_MAX_TRANSFER_TIMEOUT_BLOCKS: u32 = 1008;

/// The quorum's cap on a lock's `timeout_height`, in blocks past the carrying update's
/// `block_height`: the least `max_transfer_timeout_blocks` a seated member declared, or 1008.
pub fn lock_timeout_cap(declared: impl IntoIterator<Item = Option<u32>>) -> u32 {
    declared
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(DEFAULT_MAX_TRANSFER_TIMEOUT_BLOCKS)
}

/// Why a member does not cosign (and an operator does not build) `op` in an update at `height`
/// under `cap`: a lock it carries (a `TransferLock`, an `InvoiceLock` that names a timeout; in a
/// `Batch`, any of them) would hold funds past `height + cap`. `None`: no objection. Policy,
/// never conformance: a lock the quorum cosigned anyway stands. A `height` of 0 (no chain view)
/// objects to nothing. Vector: `lock_timeout_cap.json`, shared with cl-deposits.
pub fn lock_timeout_refusal(
    op: &crate::messages::LedgerOperation,
    cap: u32,
    height: u32,
) -> Option<String> {
    use crate::messages::LedgerOperation as O;
    if height == 0 {
        return None;
    }
    let latest = op
        .leaves()
        .iter()
        .filter_map(|o| match o {
            O::InvoiceLock {
                timeout_height: Some(t),
                ..
            } => Some(*t),
            O::TransferLock { timeout_height, .. } => Some(*timeout_height),
            _ => None,
        })
        .max()?;
    let limit = height.saturating_add(cap);
    (latest > limit).then(|| {
        format!(
            "Lock timeout_height {} exceeds quorum max: block_height {} \
             + max_transfer_timeout_blocks {} = {}",
            latest, height, cap, limit
        )
    })
}

/// Default compensation payout cadence: 2016 blocks (~2 weeks). Mirrors the
/// default `frequency_blocks` on `FeeStructure`, so by default a member is
/// paid once per operator fee-collection cycle.
pub const DEFAULT_COMPENSATION_FREQUENCY_BLOCKS: u32 = 2016;

// ============================================================================
// Dispute State
// ============================================================================

/// State of a ledger with respect to custody disputes.
///
/// A ledger's dispute state follows this state machine:
/// ```text
/// NORMAL
///   │
///   │ DisputeEnter (from quorum member)
///   ▼
/// DISPUTED
///   │  - Quorum is disbanded
///   │  - Only QuorumAddMember allowed
///   │
///   │ DisputeArmed (pre-commitment)
///   ▼
/// ARMED
///   │  - No more quorum/collateral changes
///   │  - Candidate is locked in for entropy selection
///   │  - Only DisputeAcquire or DisputeYield allowed (DisputeYield also from DISPUTED)
///   │
///   ├─── DisputeAcquire ──► NORMAL (new operator, reserves spent)
///   │
///   └─── DisputeYield ───► TOMBSTONED (branch terminated)
/// ```
/// Quorum lifecycle state machine.
///
/// ```text
/// PreQuorum
///   │  - Operator-only signatures (no co-signing)
///   │  - QuorumAddMember populates pending member list
///   │
///   │ QuorumBegin (reserves rotation to Taproot)
///   ▼
/// Active
///   │  - Co-signatures required for all updates
///   │  - Full deposit operations allowed
///   │  - Must re-rotate before quorum_expiry
///   │
///   ├─── QuorumBegin ──► Active (re-rotation, expiry extended)
///   │
///   └─── expiry passes ──► Expired (non-conforming, ledger reassigned)
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum QuorumState {
    /// No quorum yet. Operator-only signatures (no co-signing required).
    #[default]
    PreQuorum,
    /// Quorum is active. Co-signatures required, full operations allowed.
    Active,
    /// Quorum expired without re-rotation. Chain is non-conforming.
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DisputeState {
    /// Normal operation - no active dispute
    #[default]
    Normal,
    /// Dispute has been opened. Quorum is disbanded, only QuorumAddMember
    /// operations are allowed (along with DisputeArmed to transition).
    Disputed,
    /// Candidate is armed and locked in for entropy selection.
    /// No more quorum/collateral changes allowed.
    Armed,
    /// Branch has been terminated (lost entropy selection or yielded).
    /// No further updates allowed.
    Tombstoned,
}

impl DisputeState {
    /// Check if operations can be appended in this state.
    pub fn allows_operations(&self) -> bool {
        !matches!(self, DisputeState::Tombstoned)
    }

    /// Check if this state allows the given operation type.
    ///
    /// Returns true if the operation is valid for this state, false otherwise.
    pub fn allows_operation(&self, operation_discriminant: u8) -> bool {
        match self {
            DisputeState::Normal => {
                // Normal state allows all operations except DisputeArmed, DisputeAcquire, DisputeYield
                // DisputeEnter is the only way to transition out
                !matches!(operation_discriminant, 55..=57) // DisputeArmed, DisputeAcquire, DisputeYield
            }
            DisputeState::Disputed => {
                // QuorumAddMember, DisputeArmed, ObligationRecord (DEP-06: recorded before
                // arming), and DisputeYield (56): DEP-05 §"When a quorum_expired dispute ends"
                // and DEP-06 §Race have an UN-ARMED disputant yield too ("whether or not it
                // armed"), as cl-deposits' ledger accepts. Refusing it left ref7's unarmed
                // expiry fork of 5effb9e8 (signet, opened 2026-11-14) standing for six days, and
                // it then absorbed ref7's punitive dispute on the same ledger (2026-11-20:
                // dereliction proof against ref7, published by cld4).
                matches!(operation_discriminant, 43 | 56 | 57 | 106)
            }
            DisputeState::Armed => {
                // DisputeAcquire (55), DisputeYield (56) — terminal
                // transitions. DisputeArmed (57) is also allowed as a
                // collateral-upgrade re-arm — `validate_operation`
                // enforces that the upgrade is `None → Some`, that
                // `commitment_hash` is unchanged from the prior arm,
                // and that `replacement_collateral` is now non-None.
                // Together those rules prevent (a) downgrading away an
                // existing UTXO commitment and (b) grinding for a
                // winning `commitment_hash` after the entropy block
                // lands.
                //
                // QuorumAddMember (43) is allowed so a disputant who
                // armed before they had discovered every quorum member
                // can keep adding them. The fork is the disputant's
                // own; adding a useless member is self-harm at worst,
                // never a hazard to other parties.
                matches!(operation_discriminant, 43 | 55 | 56 | 57)
            }
            DisputeState::Tombstoned => {
                // No operations allowed
                false
            }
        }
    }
}

/// Compute the entropy selection score for a candidate.
///
/// The score is computed as: SHA256(entropy_block_hash || candidate_pubkey)
/// Lower scores win (sorted ascending).
pub fn entropy_selection_score(entropy_block_hash: &[u8; 32], candidate: &PublicKey) -> [u8; 32] {
    use bitcoin::hashes::{sha256, Hash};

    let mut input = Vec::with_capacity(32 + 33);
    input.extend_from_slice(entropy_block_hash);
    input.extend_from_slice(&candidate.serialize());
    *sha256::Hash::hash(&input).as_byte_array()
}

/// Select the winner from a list of candidates using entropy-based selection.
///
/// Per the dispute protocol, the winner is determined by:
/// `winner = candidates.sort_by(|c| hash(entropy_block_hash || c.pubkey)).first()`
///
/// This ensures:
/// - No one can predict the winner before the entropy block
/// - Everyone can verify the winner after the entropy block
/// - The selection is deterministic
///
/// Returns None if candidates is empty.
pub fn select_entropy_winner(
    entropy_block_hash: &[u8; 32],
    candidates: &[PublicKey],
) -> Option<PublicKey> {
    if candidates.is_empty() {
        return None;
    }

    candidates
        .iter()
        .min_by_key(|c| entropy_selection_score(entropy_block_hash, c))
        .copied()
}

/// Check if a candidate is the entropy-selected winner.
///
/// Returns true if this candidate has the lowest score among all candidates.
pub fn is_entropy_winner(
    entropy_block_hash: &[u8; 32],
    candidate: &PublicKey,
    all_candidates: &[PublicKey],
) -> bool {
    select_entropy_winner(entropy_block_hash, all_candidates)
        .map(|winner| &winner == candidate)
        .unwrap_or(false)
}

// ============================================================================
// Commitment Extra Output
// ============================================================================

/// Extra output to be added to commitment transactions (for reserves).
/// This is a deposits-core equivalent of lightning::ln::chan_utils::CommitmentExtraOutput.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitmentExtraOutput {
    /// Amount in satoshis for this output.
    pub amount_satoshis: u64,
    /// Script pubkey for this output.
    pub script_pubkey: bitcoin::ScriptBuf,
}

// ============================================================================
// Channel ID
// ============================================================================

/// A 32-byte channel identifier.
/// This is a deposits-core equivalent of lightning::ln::types::ChannelId.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct ChannelId(pub [u8; 32]);

impl ChannelId {
    /// Create a new ChannelId from a 32-byte array.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Get the inner bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for ChannelId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<ChannelId> for [u8; 32] {
    fn from(id: ChannelId) -> Self {
        id.0
    }
}

impl std::fmt::Display for ChannelId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

// ============================================================================
// Deposit Offer (On-Chain Funding Commitment)
// ============================================================================

/// A signed offer to credit a deposit with on-chain funds.
///
/// This structure represents an operator's commitment to credit a deposit
/// with funds sent to a specific Bitcoin address, up to a maximum amount,
/// before a deadline block height. The offer is signed by the operator,
/// creating a verifiable commitment.
///
/// Used for on-chain deposit funding (without Lightning invoices).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositOffer {
    /// The operator making the offer.
    #[serde(with = "serde_pubkey")]
    pub operator_id: PublicKey,

    /// The ledger ID (64-char hex hash stable across custody transfers).
    pub ledger_id: String,

    /// The deposit_id (identifier for the deposit).
    #[serde(with = "serde_deposit_id")]
    pub deposit_id: DepositId,

    /// The descriptor controlling this deposit.
    pub descriptor: String,

    /// Bitcoin address to receive funds (bech32 or other address format).
    pub funding_address: String,

    /// Maximum amount in satoshis that will be credited.
    pub max_amount_sats: u64,

    /// Minimum amount in satoshis (to cover processing costs).
    pub min_amount_sats: u64,

    /// Deadline block height - offer expires after this block.
    pub deadline_block: u32,

    /// Block height when offer was created.
    pub created_at_block: u32,

    /// Unique offer ID, random.
    #[serde(with = "serde_32")]
    pub offer_id: [u8; 32],

    /// The operator's signature on [`DepositOffer::digest`] (DEP-10). An offer stored before
    /// 2026-12 holds one on other bytes, which nothing reads.
    #[serde(with = "serde_64")]
    pub operator_signature: [u8; 64],

    /// Fee structure for the deposit (established at offer creation).
    #[serde(default)]
    pub fees: Option<FeeStructure>,

    /// Per-transfer fee schedule (established at offer creation).
    #[serde(default)]
    pub transfer_fees: Option<TransferFeeSchedule>,
}

impl DepositOffer {
    /// What the operator signs of the offer (DEP-10).
    pub fn digest(&self) -> [u8; 32] {
        crate::signature_utils::offer_digest(
            &self.ledger_id,
            &self.offer_id,
            &self.deposit_id,
            &self.funding_address,
            self.deadline_block,
            self.min_amount_sats,
            self.max_amount_sats,
        )
    }

    /// What a quorum member signs of the offer, its own ledger's tip being `member_ledger_hash`
    /// (DEP-10).
    pub fn cosign_digest(&self, member_ledger_hash: &[u8; 32]) -> [u8; 32] {
        crate::signature_utils::signed_offer_cosign_digest(
            &self.digest(),
            &self.operator_id,
            &self.operator_signature,
            member_ledger_hash,
        )
    }

    /// Check if the offer has expired.
    pub fn is_expired(&self, current_block: u32) -> bool {
        current_block > self.deadline_block
    }

    /// Check if an amount is within the offer's limits.
    pub fn is_amount_valid(&self, amount_sats: u64) -> bool {
        amount_sats >= self.min_amount_sats && amount_sats <= self.max_amount_sats
    }
}

/// Status of a deposit offer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DepositOfferStatus {
    /// Offer is active and awaiting funding.
    Pending,
    /// Funds have been received and are awaiting confirmation.
    FundingReceived {
        /// Transaction ID of the funding transaction.
        txid: String,
        /// Amount received in satoshis.
        amount_sats: u64,
        /// Block height when payment was detected.
        detected_at_block: u32,
    },
    /// Funds have been confirmed and deposit credited.
    Completed {
        /// Transaction ID of the funding transaction.
        txid: String,
        /// Amount credited in satoshis.
        amount_sats: u64,
        /// Block height when confirmed.
        confirmed_at_block: u32,
    },
    /// Offer expired without funding.
    Expired {
        /// Block height when expired.
        expired_at_block: u32,
    },
    /// Offer was cancelled by the operator.
    Cancelled,
}

// ============================================================================
// On-Chain Withdrawal (Deposit -> Bitcoin Address)
// ============================================================================

/// A request to withdraw funds from a deposit to a Bitcoin address.
///
/// This is the on-chain equivalent of paying a Lightning invoice.
/// The flow is:
/// 1. Lock: Reserve funds in the deposit for the withdrawal
/// 2. Complete: Broadcast the transaction and record the txid as evidence
///
/// Unlike Lightning, there's no "fail" after broadcast - the transaction
/// either confirms or we wait. Cancellation is only possible before broadcast.
///
/// The transaction MUST include an OP_RETURN output with the withdrawal_id
/// to prove the operator executed this specific withdrawal request and didn't
/// just wait for a coincidental payment to the same address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnChainWithdrawal {
    /// Unique withdrawal ID (hash of withdrawal parameters + nonce).
    /// This MUST appear in an OP_RETURN output of the fulfilling transaction.
    #[serde(with = "serde_32")]
    pub withdrawal_id: [u8; 32],

    /// Random nonce to ensure withdrawal_id uniqueness.
    /// Generated by the depositor when creating the withdrawal request.
    #[serde(with = "serde_32")]
    pub nonce: [u8; 32],

    /// The deposit_id withdrawing funds.
    #[serde(with = "serde_deposit_id")]
    pub deposit_id: DepositId,

    /// Bitcoin address to send funds to.
    pub destination_address: String,

    /// Amount to withdraw in satoshis.
    pub amount_sats: u64,

    /// Fee to pay for the transaction in satoshis.
    pub fee_sats: u64,

    /// Block height when withdrawal was requested.
    pub requested_at_block: u32,

    /// Optional memo/description.
    pub memo: Option<String>,

    /// Witness satisfying the deposit descriptor to authorize withdrawal.
    pub depositor_witness: DescriptorWitness,
}

impl OnChainWithdrawal {
    /// Create the message to be signed for a withdrawal authorization.
    ///
    /// The nonce ensures each withdrawal request is unique, even if the
    /// same depositor requests the same amount to the same address twice.
    pub fn signing_message(
        nonce: &[u8; 32],
        deposit_id: &DepositId,
        destination_address: &str,
        amount_sats: u64,
        fee_sats: u64,
    ) -> String {
        format!(
            "WITHDRAWAL:{}:{}:{}:{}:{}",
            hex::encode(nonce),
            hex::encode(deposit_id),
            destination_address,
            amount_sats,
            fee_sats,
        )
    }

    /// Compute the withdrawal ID from the signing message.
    ///
    /// The withdrawal_id uniquely identifies this withdrawal request and
    /// MUST be included in an OP_RETURN output of the fulfilling transaction.
    pub fn compute_withdrawal_id(signing_message: &str) -> [u8; 32] {
        let hash = sha256::Hash::hash(signing_message.as_bytes());
        hash.to_byte_array()
    }

    /// Get the signing message for this withdrawal.
    pub fn get_signing_message(&self) -> String {
        Self::signing_message(
            &self.nonce,
            &self.deposit_id,
            &self.destination_address,
            self.amount_sats,
            self.fee_sats,
        )
    }

    /// Total amount debited from deposit (amount + fee).
    pub fn total_debit(&self) -> u64 {
        self.amount_sats.saturating_add(self.fee_sats)
    }

    /// Get the OP_RETURN data that must be included in the transaction.
    ///
    /// Format: "WDRL:" + withdrawal_id (first 28 bytes to fit in 80 byte OP_RETURN)
    /// This proves the transaction was made specifically for this withdrawal.
    /// Returns a 33-byte array: 5 bytes prefix + 28 bytes of withdrawal_id.
    pub fn op_return_data(&self) -> [u8; 33] {
        let mut data = [0u8; 33];
        data[0..5].copy_from_slice(b"WDRL:");
        data[5..33].copy_from_slice(&self.withdrawal_id[..28]); // 5 + 28 = 33 bytes
        data
    }

    /// Verify that a transaction contains the required OP_RETURN commitment.
    ///
    /// Returns true if the transaction has an OP_RETURN output containing
    /// the withdrawal_id, proving it was made for this specific withdrawal.
    pub fn verify_op_return(&self, op_return_data: &[u8]) -> bool {
        let expected = self.op_return_data();
        op_return_data == &expected[..]
    }
}

/// Status of an on-chain withdrawal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OnChainWithdrawalStatus {
    /// Withdrawal is pending - funds locked in deposit.
    Locked {
        /// Block height when locked.
        locked_at_block: u32,
        /// Nothing was ever signed for it. `false` in a file an older build wrote: that build left a
        /// withdrawal `Locked` while it paid it, so it may have been paid.
        #[serde(default)]
        unpaid: bool,
    },

    /// The payment is signed, and may have been broadcast. No other is ever made.
    Signed {
        /// Transaction ID.
        txid: String,
        /// The signed transaction, hex.
        tx: String,
        /// Block height when signed.
        signed_at_block: u32,
    },

    /// Transaction has been broadcast.
    Broadcast {
        /// Transaction ID.
        txid: String,
        /// Block height when broadcast.
        broadcast_at_block: u32,
        /// The signed transaction, hex, to broadcast again should it drop out of the pool.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tx: Option<String>,
    },

    /// Transaction has been confirmed - withdrawal complete.
    Completed {
        /// Transaction ID.
        txid: String,
        /// Block height when confirmed.
        confirmed_at_block: u32,
        /// Number of confirmations.
        confirmations: u32,
    },

    /// Withdrawal was cancelled before broadcast (funds unlocked).
    Cancelled {
        /// Block height when cancelled.
        cancelled_at_block: u32,
        /// Reason for cancellation.
        reason: String,
    },
}

/// Result of locking funds for an on-chain withdrawal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawalLockResult {
    /// The withdrawal request.
    pub withdrawal: OnChainWithdrawal,
    /// Previous deposit balance (millisatoshis).
    pub previous_balance_msats: u64,
    /// New deposit balance after lock (millisatoshis).
    pub new_balance_msats: u64,
    /// Amount locked (millisatoshis).
    pub locked_amount_msats: u64,
}

/// Result of completing an on-chain withdrawal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawalCompleteResult {
    /// The withdrawal ID.
    #[serde(with = "serde_32")]
    pub withdrawal_id: [u8; 32],
    /// Transaction ID of the broadcast transaction.
    pub txid: String,
    /// Amount withdrawn (satoshis).
    pub amount_sats: u64,
    /// Fee paid (satoshis).
    pub fee_sats: u64,
    /// Final deposit balance (millisatoshis).
    pub final_balance_msats: u64,
}

#[cfg(test)]
mod descriptor_witness_serde_tests {
    use super::DescriptorWitness;

    // The web wallet sends each stack element as a hex string; the CLI sends
    // byte arrays. Both must deserialize to the same DescriptorWitness — this
    // is the rebalance/pay_invoice "invalid type: string, expected a sequence"
    // regression.
    #[test]
    fn stack_accepts_hex_strings_and_byte_arrays() {
        let sig = [0xABu8; 64];
        let hex_json = format!(r#"{{"stack":["{}"]}}"#, hex::encode(sig));
        let from_hex: DescriptorWitness = serde_json::from_str(&hex_json).unwrap();
        assert_eq!(from_hex.stack, vec![sig.to_vec()]);

        // Byte-array form (what serde's default + the CLI produce).
        let bytes_json = serde_json::to_string(&from_hex).unwrap();
        let from_bytes: DescriptorWitness = serde_json::from_str(&bytes_json).unwrap();
        assert_eq!(from_hex, from_bytes);

        // Mixed/empty stack still works.
        let empty: DescriptorWitness = serde_json::from_str(r#"{"stack":[]}"#).unwrap();
        assert!(empty.stack.is_empty());
    }
}

#[cfg(test)]
mod fee_assessment_tests {
    use super::{Deposit, FeeStructure};

    /// A deposit whose `last_fee_assessment` was never stamped (left at 0) must
    /// not be billed years of backlog on its first collection — at most one
    /// period. This is the block-0 fee-explosion regression (a 5k-sat deposit
    /// was once swept ~4k because it appeared open since genesis).
    #[test]
    fn fees_capped_to_one_period_even_from_block_zero() {
        let fees = FeeStructure::default(); // 120k msat/yr fixed + 200 bps, 2016-blk period
        let mut d = Deposit::new("pk(test)".to_string(), Some(fees.clone()));
        d.balance = 5_000_000; // 5k sat
        d.last_fee_assessment = 0; // never stamped — looks open since genesis

        let current = 955_504; // ~18 years of blocks since 0
        let due = d.calculate_fees_due(current);

        // Exactly one period, NOT the full ~18-year accrual.
        let one_period = fees.calculate_fee(d.balance, fees.frequency_blocks);
        assert_eq!(due, one_period);

        // And dramatically less than the uncapped amount would have been.
        let uncapped = fees.calculate_fee(d.balance, current);
        assert!(uncapped > 3_000_000, "sanity: uncapped really is huge");
        assert!(due < 50_000, "capped fee is one small period, got {due}");
    }

    /// Normal cadence is unchanged: nothing due before a full period, exactly
    /// one period due at/after the boundary.
    #[test]
    fn fees_normal_cadence_unchanged() {
        let fees = FeeStructure::default();
        let mut d = Deposit::new("pk(test)".to_string(), Some(fees.clone()));
        d.balance = 1_000_000;
        d.last_fee_assessment = 900_000;

        // Just shy of one period → nothing due.
        assert_eq!(d.calculate_fees_due(900_000 + fees.frequency_blocks - 1), 0);
        // Exactly one period → one period's fee.
        let at_boundary = d.calculate_fees_due(900_000 + fees.frequency_blocks);
        assert_eq!(
            at_boundary,
            fees.calculate_fee(d.balance, fees.frequency_blocks)
        );
        assert!(at_boundary > 0);
    }
}

#[cfg(test)]
mod seen_nonces_tests {
    use super::SeenNonces;
    use std::collections::BTreeSet;

    /// Against the `BTreeSet` it replaced: the same entries, the same replay answers at every
    /// height, the same serialisation, and a prune that drops exactly the expired entries.
    #[test]
    fn matches_a_btreeset_reference() {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut s = SeenNonces::new();
        let mut r: BTreeSet<(u64, u32)> = BTreeSet::new();
        for _ in 0..20_000 {
            let n = next() % 500;
            let e = if next() % 10 == 0 {
                u32::MAX
            } else {
                (next() % 3000) as u32
            };
            assert_eq!(s.insert((n, e)), r.insert((n, e)));
        }
        assert_eq!(s.len(), r.len());
        assert!(s.iter().eq(r.iter()));
        assert_eq!(
            serde_json::to_string(&s).unwrap(),
            serde_json::to_string(&r).unwrap()
        );
        let back: SeenNonces = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back, s);
        for _ in 0..5_000 {
            let n = next() % 520;
            let h = (next() % 3200) as u32;
            let want = r.iter().filter(|(a, b)| *a == n && *b >= h).count();
            assert_eq!(s.live(n, h).count(), want);
            assert_eq!(s.is_live(n, h), want > 0);
        }
        let kept = s.clone();
        let dropped = s.prune_expired(1500);
        r.retain(|(_, e)| *e >= 1500);
        assert!(s.iter().eq(r.iter()));
        assert_eq!(kept.len() - s.len(), dropped);
        assert!(kept.len() > s.len(), "the clone is unaffected");
    }
}
