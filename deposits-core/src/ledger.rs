// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Hash-chained ledger operations for the Bitcoin Deposits Protocol.
//!
//! The ledger maintains a hash chain of all state transitions, ensuring
//! both parties have cryptographic proof of the ledger history.

use bitcoin::secp256k1::PublicKey;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

use crate::error::{DepositsError, DepositsResult};
use crate::messages::LedgerOperation;
use crate::types::{DisputeState, LedgerState, PendingInvoice, QuorumState, SignedLedgerUpdate};

/// An update that has been validated and serialized but NOT applied to the ledger.
/// The ledger state is unchanged until `commit_staged` is called.
/// This allows cosigning and operator signing to happen before any state mutation.
#[derive(Clone, Debug)]
pub struct StagedUpdate {
    /// The operation to be applied.
    pub operation: LedgerOperation,
    /// The fully-built (but initially unsigned) update.
    pub update: SignedLedgerUpdate,
}

/// Role of a node in a ledger relationship.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum LedgerRole {
    /// Operator: Creates deposits, proposes updates.
    Operator,
    /// Partner: Validates and cosigns updates.
    Partner,
    /// Auditor: Third-party observer that receives broadcasts but doesn't sign.
    /// Used for monitoring, compliance, or backup purposes.
    Auditor,
}

impl LedgerRole {
    /// Returns true if this role can propose new ledger updates.
    pub fn can_propose(&self) -> bool {
        matches!(self, LedgerRole::Operator)
    }

    /// Returns true if this role is required to cosign updates.
    pub fn must_cosign(&self) -> bool {
        matches!(self, LedgerRole::Partner)
    }

    /// Returns true if this role receives ledger broadcasts.
    pub fn receives_broadcasts(&self) -> bool {
        // All roles receive broadcasts
        true
    }
}

/// A single ledger update entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerUpdate {
    /// Sequential update number.
    pub sequence_number: u64,
    /// The operation being applied.
    pub operation: LedgerOperation,
    /// Hash of the previous update.
    pub previous_hash: [u8; 32],
    /// Hash of this update.
    pub content_hash: [u8; 32],
}

impl LedgerUpdate {
    /// Create a new ledger update.
    pub fn new(sequence_number: u64, operation: LedgerOperation, previous_hash: [u8; 32]) -> Self {
        let mut update = Self {
            sequence_number,
            operation,
            previous_hash,
            content_hash: [0u8; 32],
        };
        update.content_hash = update.compute_hash();
        update
    }

    /// Compute the hash of this update.
    pub fn compute_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.sequence_number.to_le_bytes());
        hasher.update(self.previous_hash);
        // Hash the operation discriminant and key fields
        hasher.update([self.operation.discriminant()]);

        let result = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result);
        hash
    }

    /// Verify the hash chain.
    pub fn verify_hash(&self) -> bool {
        self.compute_hash() == self.content_hash
    }
}

/// External protocol coordination state.
///
/// Separated from LedgerState to avoid cloning during immutable state transitions.
/// These fields are not part of the chain-deterministic state machine.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LedgerProtocolState {
    /// Pending invoice awaiting payment.
    pub pending_invoice: Option<PendingInvoice>,
    /// Pending out-of-order updates waiting for earlier updates to arrive.
    /// Key is the sequence number of the pending update.
    #[serde(default)]
    pub pending_updates: HashMap<u64, SignedLedgerUpdate>,
    /// The first update in our own log that its quorum did not cosign as DEP-05 §Lifecycle asks
    /// (`acceptance::cosigned`). No replica takes one now; a log written before that was checked
    /// keeps it, and the member vouches for nothing that stands on it. Found at load.
    #[serde(skip)]
    pub under_cosigned: Option<u64>,
}

/// An incoming update against a replica's tip ([`Ledger::classify_incoming_update`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncomingUpdate {
    /// Already at or below our tip: redelivery, or a conflicting copy.
    Past,
    /// The next sequence, following our tip.
    Next,
    /// The next sequence, following something other than our tip.
    Unlinked,
    /// Follows our tip but claims a later sequence: a provable skip.
    Skip,
    /// A later sequence that does not follow our tip: updates are missing.
    Gap,
}

/// Ledger state manager.
///
/// Maintains the hash-chained ledger state and provides methods
/// for applying validated operations.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Ledger {
    /// Chain-deterministic ledger state.
    pub state: LedgerState,
    /// External protocol coordination state (not part of hash chain).
    #[serde(default)]
    pub protocol: LedgerProtocolState,
    /// Our role in this ledger.
    pub role: LedgerRole,
    /// History of signed updates.
    pub history: Vec<SignedLedgerUpdate>,
    /// Nostr `created_at` (unix-seconds) recorded the first time each update
    /// (keyed by `content_hash`) went over the wire. Reused on re-broadcast so
    /// the same SignedLedgerUpdate yields the same event id and relays dedupe
    /// instead of fanning out a fresh duplicate. Transport metadata only — not
    /// part of the hash chain — so it's `skip`ped from the whole-struct serde
    /// and persisted separately via `LedgerLogRow::CreatedAt` jsonl rows.
    #[serde(skip, default)]
    pub created_at: std::collections::HashMap<[u8; 32], u64>,
    /// The state as it stood just before the latest `QuorumBegin` this replica applied, with
    /// that `QuorumBegin`'s sequence. A member asked to sign a rotation's rungs after applying
    /// its `QuorumBegin` checks them against this (DEP-03 §Rotation ordering): rebuilding it by
    /// replay needs the whole chain, which a capped in-memory history and a compacted log no
    /// longer hold on a long ledger. In memory only; after a restart, replay is the fallback.
    #[serde(skip, default)]
    pub pre_quorum_begin: Option<(u64, LedgerState)>,
    /// The on-chain credits of the updates [`Ledger::drop_history`] took out of `history`: the
    /// output and the address each names, and the first sequence that did. What was credited once
    /// must not be forgotten with the update: a payment claimed again after its credit had left
    /// memory was credited again, and its members cosigned it. In memory only; a restart reads
    /// the whole log and drops what does not fit again. About 150 bytes a credit.
    #[serde(skip, default)]
    pub credits_dropped: std::collections::BTreeMap<([u8; 32], u32, String), u64>,
    /// The invoices paid by the updates taken out of `history`, as [`Self::credits_dropped`]: the
    /// payment hash, the sequence, and the deposit it was paid from. About 100 bytes a payment.
    #[serde(skip, default)]
    pub payments_dropped: std::collections::HashMap<[u8; 32], (u64, crate::types::DepositId)>,
    /// The newest checkpoint: the state after `seq`, made by replaying the updates since the
    /// previous checkpoint from it, never copied from `state` (see [`Ledger::verify_checkpoint`]).
    /// Persisted beside the ledger log; in memory here.
    #[serde(skip, default)]
    pub verified_checkpoint: Option<VerifiedCheckpoint>,
}

/// A ledger state made by replay, at the update with `chain_hash`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VerifiedCheckpoint {
    pub seq: u64,
    pub chain_hash: [u8; 32],
    pub state: LedgerState,
    /// Taken from the live state, once, because no replayable base existed (a compacted log
    /// after an upgrade). Every later checkpoint replays forward from it.
    pub bootstrapped: bool,
}

/// What [`Ledger::verify_checkpoint`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum CheckpointOutcome {
    /// The tip is not a checkpoint sequence, or one is already taken there.
    NotDue,
    /// The replay agreed with the live state.
    Taken,
    /// No replayable base: the live state was taken as the first checkpoint.
    Bootstrapped(String),
    /// The replay disagreed with the live state, which has been replaced by the replay. Our
    /// own fault: nobody is accused.
    Mismatch,
    /// The segment could not be replayed (a gap, or an update that does not apply).
    Unavailable(String),
}

/// Updates between checkpoints.
pub const CHECKPOINT_EVERY: u64 = 1024;

/// DEP-02 §Block height and hash: the header an operator signs an update with after a
/// predecessor at (`height`, `hash`): never below it (a reorganisation that lowered our tip
/// leaves us at its height, with its hash), and always naming a block: `block_hash`, else (no
/// chain view) a stand-in. The hash is never judged against any chain.
pub fn signing_header_after(
    predecessor: Option<(u32, [u8; 32])>,
    block_height: u32,
    block_hash: [u8; 32],
) -> (u32, [u8; 32]) {
    use bitcoin::hashes::{sha256, Hash};
    let height = block_height.max(predecessor.map_or(0, |p| p.0));
    let hash = match predecessor {
        Some((h, ph)) if h == height && ph != [0u8; 32] => ph,
        _ if block_hash != [0u8; 32] && height == block_height => block_hash,
        _ => sha256::Hash::hash(format!("deposits: no chain view at height {height}").as_bytes())
            .to_byte_array(),
    };
    (height, hash)
}

/// The updates of `history` carrying sequence `seq`, found by binary search: a ledger's
/// history is held in sequence order (every append is `tip + 1`; a trimmed history drops a
/// prefix), so this is O(log H) where a scan was O(H) per call.
pub fn updates_at_seq(history: &[SignedLedgerUpdate], seq: u64) -> &[SignedLedgerUpdate] {
    let lo = history.partition_point(|u| u.sequence_number < seq);
    let hi = lo + history[lo..].partition_point(|u| u.sequence_number <= seq);
    &history[lo..hi]
}

/// The deposit a depositor-signed operation is signed for, with its DEP-17 nonce and expiry:
/// `deposit_id`, or `source_deposit_id` for a `TransferLock`. `None` for operations no
/// depositor signs.
pub fn signed_nonce(op: &LedgerOperation) -> Option<(crate::types::DepositId, u64, u32)> {
    match op {
        LedgerOperation::InvoiceLock {
            deposit_id,
            nonce,
            expiry,
            ..
        }
        | LedgerOperation::OnchainLock {
            deposit_id,
            nonce,
            expiry,
            ..
        }
        | LedgerOperation::DepositKeyRotate {
            deposit_id,
            nonce,
            expiry,
            ..
        }
        | LedgerOperation::ExitRequest {
            deposit_id,
            nonce,
            expiry,
            ..
        }
        | LedgerOperation::ExitCancel {
            deposit_id,
            nonce,
            expiry,
            ..
        } => Some((*deposit_id, *nonce, *expiry)),
        LedgerOperation::TransferLock {
            source_deposit_id,
            nonce,
            expiry,
            ..
        } => Some((*source_deposit_id, *nonce, *expiry)),
        _ => None,
    }
}

/// For how many blocks a deposit's completed transfer keeps it from locking to the same hash again:
/// the default cap on a lock's timeout (cl-deposits `+bought-blocks+`).
const BOUGHT_BLOCKS: u32 = 1008;

/// The payment hash an `InvoiceFulfill` paid, and the deposit.
fn invoice_paid(op: &LedgerOperation) -> Option<([u8; 32], crate::types::DepositId)> {
    match op {
        LedgerOperation::InvoiceFulfill {
            payment_id,
            deposit_id,
            ..
        } => Some((*payment_id, *deposit_id)),
        _ => None,
    }
}

impl Ledger {
    /// Whether this fork's dispute state takes `op`. DEP-06 Phase 4 (strict-lottery-v8): a
    /// DisputeArmed for a later re-arm round than the fork's last arm (`rearm_round`, TLV
    /// 366) is taken from Disputed, Armed or Tombstoned (a yield ends a round, not the
    /// dispute), and from Normal on a fork that armed before when the ruleset binds an
    /// acquire only on a confirmed claim (a later round means the claim never landed:
    /// 751e6951, signet soak 2026-11-11). Otherwise [`DisputeState::allows_operation`].
    /// Mirrors cl's fold; vector dispute_rearm.json.
    pub fn dispute_state_allows(&self, op: &LedgerOperation) -> bool {
        use deposits_protocol::DisputeState;
        if let LedgerOperation::DisputeArmed { rearm_round, .. } = op {
            let round = rearm_round.unwrap_or(1);
            if round > self.state.arm_round.unwrap_or(1) {
                return match self.state.dispute_state {
                    DisputeState::Disputed | DisputeState::Armed | DisputeState::Tombstoned => true,
                    DisputeState::Normal => {
                        self.state.arm_round.is_some()
                            && deposits_protocol::types::ruleset_acquire_on_confirm(
                                &self.state.active_ruleset_name,
                            )
                    }
                };
            }
        }
        // DEP-06 "What a yield must say" (`yield-evidence-v9`, judged at the fork point: the
        // fork's own ruleset): a yield carries exactly one reason. Earlier rulesets: as before.
        if let Some(n) = op.yield_reason_count() {
            if n != 1
                && deposits_protocol::types::ruleset_yield_evidence(&self.state.active_ruleset_name)
            {
                return false;
            }
        }
        // DEP-06 "A claim after the claimant's own yield" (ruled 2026-11-23, the advantage rule):
        // a yielded fork that armed takes its OWN disputant's acquire, structurally; whether it
        // moves custody is the binding judgment with the round bound (deposits-node
        // `acquire_binding::AcquireRef::min_round`). Another participant's acquire on it, or any
        // acquire on a fork that never armed, is refused as before. Regtest c8b9b7b1
        // (2026-11-21): ref7's round-2 claim confirmed after its own stray yield, and no acquire
        // was valid anywhere. Mirrors cl's fold; vector claim_after_yield.json.
        if let LedgerOperation::DisputeAcquire { new_custodian, .. } = op {
            if self.state.dispute_state == deposits_protocol::DisputeState::Tombstoned {
                return self.state.arm_round.is_some() && *new_custodian == self.state.parent_pubkey;
            }
        }
        self.state.dispute_state.allows_operation(op.discriminant())
    }

    /// DEP-17 §duplicate delivery: classify a depositor-signed `op` arriving at `height`.
    /// On `Duplicate`, also the accepted original and the sequence of the update that carries
    /// it. The deposit's seen nonces say whether a live operation shares `op`'s nonce; only
    /// then is the history read for those operations' sighashes.
    pub fn nonce_check(
        &self,
        op: &LedgerOperation,
        height: u32,
    ) -> (
        deposits_protocol::types::NonceVerdict,
        Option<(LedgerOperation, u64)>,
    ) {
        use crate::tlv::TlvDecode;
        let Some((deposit_id, nonce, expiry)) = signed_nonce(op) else {
            return (deposits_protocol::types::NonceVerdict::Accept, None);
        };
        let sighash = crate::dep16::operations::operation_sighash(op).unwrap_or([0; 32]);
        let live = self
            .state
            .deposits
            .get(&deposit_id)
            .map(|d| d.seen_nonces.live(nonce, height).count())
            .unwrap_or(0);
        let mut accepted: Vec<(u64, u32, [u8; 32])> = Vec::new();
        let mut original = None;
        if live > 0 {
            for u in self.history.iter().rev() {
                let Ok(a) = LedgerOperation::tlv_decode(&u.message) else {
                    continue;
                };
                let Some((d, n, e)) = signed_nonce(&a) else {
                    continue;
                };
                if d != deposit_id || n != nonce {
                    continue;
                }
                let Some(h) = crate::dep16::operations::operation_sighash(&a) else {
                    continue;
                };
                accepted.push((n, e, h));
                if original.is_none() && h == sighash {
                    original = Some((a, u.sequence_number));
                }
                if accepted.iter().filter(|(_, e, _)| *e >= height).count() >= live {
                    break;
                }
            }
        }
        let verdict =
            deposits_protocol::types::nonce_verdict(&accepted, nonce, expiry, &sighash, height);
        let original = if verdict == deposits_protocol::types::NonceVerdict::Duplicate {
            original
        } else {
            None
        };
        (verdict, original)
    }
    /// Create a new ledger as operator.
    pub fn new_as_operator(
        operator_key: PublicKey,
        reserves_key: String,
        genesis_block: u32,
    ) -> Self {
        Self {
            state: LedgerState::new(operator_key, reserves_key, genesis_block),
            protocol: LedgerProtocolState::default(),
            role: LedgerRole::Operator,
            history: Vec::new(),
            created_at: std::collections::HashMap::new(),
            pre_quorum_begin: None,
            credits_dropped: Default::default(),
            payments_dropped: Default::default(),
            verified_checkpoint: None,
        }
    }

    /// Create a new ledger as partner.
    pub fn new_as_partner(
        operator_key: PublicKey,
        reserves_key: String,
        genesis_block: u32,
    ) -> Self {
        Self {
            state: LedgerState::new(operator_key, reserves_key, genesis_block),
            protocol: LedgerProtocolState::default(),
            role: LedgerRole::Partner,
            history: Vec::new(),
            created_at: std::collections::HashMap::new(),
            pre_quorum_begin: None,
            credits_dropped: Default::default(),
            payments_dropped: Default::default(),
            verified_checkpoint: None,
        }
    }

    /// Create a new ledger with explicit role and optional quorum members.
    pub fn new(
        operator_key: PublicKey,
        reserves_key: String,
        role: LedgerRole,
        quorum_members: Vec<crate::types::QuorumMember>,
        genesis_block: u32,
    ) -> Self {
        let mut state = LedgerState::new(operator_key, reserves_key, genesis_block);
        state.quorum_members = quorum_members;
        Self {
            state,
            protocol: LedgerProtocolState::default(),
            role,
            history: Vec::new(),
            created_at: std::collections::HashMap::new(),
            pre_quorum_begin: None,
            credits_dropped: Default::default(),
            payments_dropped: Default::default(),
            verified_checkpoint: None,
        }
    }

    /// Get the current sequence number.
    pub fn sequence(&self) -> u64 {
        self.state.sequence
    }

    /// Get the current ledger hash.
    pub fn hash(&self) -> [u8; 32] {
        self.state.chain_tip_hash
    }

    /// Get total deposit balance (millisatoshis).
    pub fn total_deposit_balance(&self) -> u64 {
        self.state.total_deposit_balance()
    }

    /// Get reserves amount (millisatoshis).
    pub fn reserves_amount(&self) -> u64 {
        self.state.reserves_amount
    }

    /// Calculate required reserves for current deposits (millisatoshis).
    pub fn required_reserves(&self) -> u64 {
        // Both deposits and reserves are in millisatoshis
        self.total_deposit_balance()
    }

    /// Check if reserves are sufficient.
    pub fn has_sufficient_reserves(&self) -> bool {
        self.reserves_amount() >= self.required_reserves()
    }

    // ========================================================================
    // Signed Update Handling with Out-of-Order Support
    // ========================================================================

    /// Append a signed update to the ledger history.
    ///
    /// Handles out-of-order updates by queuing them in pending_updates.
    /// When an update fills a gap, flushes consecutive pending updates.
    ///
    /// Returns the number of updates added (1 for normal, 1+N for gap fill with N pending).
    pub fn append_signed_update(&mut self, update: SignedLedgerUpdate) -> usize {
        let seq = update.sequence_number;
        // By sequence, never by position: the history may have lost its front (a node keeps the
        // newest entries in memory), and its length then says nothing of the tip.
        let first = self.history.first().map_or(0, |u| u.sequence_number);
        let expected_seq = self.history.last().map_or(0, |u| u.sequence_number + 1);

        // Normal case: appending in order
        if seq == expected_seq {
            self.history.push(update);
            // Check if this fills a gap - flush any consecutive pending updates
            return 1 + self.flush_pending_updates();
        }

        // Already have this update (duplicate)
        if seq < expected_seq {
            // Update in place if this has better signatures
            let at = seq.checked_sub(first).map(|i| i as usize);
            if let Some(existing) = at
                .and_then(|i| self.history.get_mut(i))
                .filter(|u| u.sequence_number == seq)
            {
                // Preserve existing cosignatures if the new copy has none
                if !update.cosignatures.is_empty() || existing.cosignatures.is_empty() {
                    *existing = update;
                }
            }
            return 1;
        }

        // Out of order (seq > expected_seq) - queue for later
        self.protocol
            .pending_updates
            .insert(update.sequence_number, update);
        0
    }

    /// Flush pending updates that are now consecutive with history.
    ///
    /// Returns the number of updates flushed.
    fn flush_pending_updates(&mut self) -> usize {
        let mut flushed = 0;
        loop {
            let next_seq = self.history.last().map_or(0, |u| u.sequence_number + 1);
            if let Some(update) = self.protocol.pending_updates.remove(&next_seq) {
                self.history.push(update);
                flushed += 1;
            } else {
                break;
            }
        }
        flushed
    }

    /// Get the number of pending (out-of-order) updates.
    pub fn pending_count(&self) -> usize {
        self.protocol.pending_updates.len()
    }

    /// Check if there are gaps in the update history.
    pub fn has_gaps(&self) -> bool {
        !self.protocol.pending_updates.is_empty()
    }

    // ========================================================================
    // Signer Validation (Dispute Protocol)
    // ========================================================================

    /// Validate that an update is signed by an authorized pubkey.
    ///
    /// Per the dispute protocol:
    /// - Normal case: update must be signed by `parent_pubkey`
    /// - Exception: `DisputeEnter` can be signed by anyone who was in the quorum
    ///   at the fork point (stored in `quorum_at_fork`)
    ///
    /// This should be called BEFORE appending an incoming signed update.
    pub fn validate_update_signer(&self, update: &SignedLedgerUpdate) -> DepositsResult<()> {
        use crate::tlv::TlvDecode;

        let signer = &update.operator_id;

        // Decode the operation to check if it's DisputeEnter
        let operation = LedgerOperation::tlv_decode(&update.message).map_err(|e| {
            DepositsError::InvalidMessage {
                reason: format!("Failed to decode operation: {}", e),
            }
        })?;

        // DisputeEnter exception: can be signed by any quorum member at fork point
        if matches!(operation, LedgerOperation::DisputeEnter { .. }) {
            // For the first DisputeEnter (entering disputed state from normal),
            // the signer must be in the current quorum
            if self.state.dispute_state == DisputeState::Normal {
                if !self
                    .state
                    .disputing_quorum()
                    .iter()
                    .any(|m| m.pubkey == *signer)
                {
                    return Err(DepositsError::ProtocolViolation {
                        violation_type: "custody_dispute_unauthorized".to_string(),
                        details: format!("DisputeEnter signer {} is not a quorum member", signer),
                    });
                }
                // Valid - quorum member can open dispute
                return Ok(());
            }
            // If already disputed, this shouldn't happen (state validation prevents it)
        }

        // Normal case: must be signed by parent_pubkey
        if signer != &self.state.parent_pubkey {
            return Err(DepositsError::ProtocolViolation {
                violation_type: "invalid_signer".to_string(),
                details: format!(
                    "Update signed by {} but parent_pubkey is {}",
                    signer, self.state.parent_pubkey
                ),
            });
        }

        Ok(())
    }

    /// Validate an incoming signed update completely.
    ///
    /// This performs:
    /// 1. Signature verification
    /// 2. Signer authorization (dispute protocol rules)
    /// 3. Operation validation (dispute state rules)
    /// 4. Hash chain validation
    ///
    /// Call this before accepting an update from a peer.
    pub fn validate_incoming_update(&self, update: &SignedLedgerUpdate) -> DepositsResult<()> {
        // 1. Verify the operator signature
        update
            .verify_operator_signature()
            .map_err(|e| DepositsError::ProtocolViolation {
                violation_type: "invalid_signature".to_string(),
                details: e,
            })?;

        // 2. Validate signer is authorized
        self.validate_update_signer(update)?;

        // 3. Validate hash chain (truncation-safe: compare against tip, not by index)
        // Only validates the expected next update. Past updates were already
        // validated on first receipt; future updates will be validated when
        // we catch up to them.
        if update.sequence_number > 0 {
            let next_seq = self.next_sequence();

            if update.sequence_number == next_seq {
                let tip_hash = self
                    .history
                    .last()
                    .map(|u| u.content_hash)
                    .unwrap_or([0u8; 32]);
                if update.previous_hash != tip_hash {
                    return Err(DepositsError::ProtocolViolation {
                        violation_type: "hash_chain_break".to_string(),
                        details: format!(
                            "Previous hash mismatch at seq {}: expected {:02x?}, got {:02x?}",
                            update.sequence_number,
                            &tip_hash[..8],
                            &update.previous_hash[..8]
                        ),
                    });
                }
            }
        }

        // 4. Decode and validate operation against dispute state
        use crate::tlv::TlvDecode;
        let operation = LedgerOperation::tlv_decode(&update.message).map_err(|e| {
            DepositsError::InvalidMessage {
                reason: format!("Failed to decode operation: {}", e),
            }
        })?;

        let discriminant = operation.discriminant();
        if !self.dispute_state_allows(&operation) {
            return Err(DepositsError::ProtocolViolation {
                violation_type: "dispute_state_violation".to_string(),
                details: format!(
                    "Operation {} not allowed in {:?} state",
                    discriminant, self.state.dispute_state
                ),
            });
        }

        // 5. After QuorumBegin, all updates must have valid co-signatures
        // Use quorum_state (derived from apply_state_changes) instead of scanning history
        if self.state.quorum_state == QuorumState::Active {
            // Exception: DisputeEnter can be signed by any quorum member
            if !matches!(operation, LedgerOperation::DisputeEnter { .. })
                && !update.has_cosign_signature()
            {
                return Err(DepositsError::ProtocolViolation {
                    violation_type: "missing_cosignature".to_string(),
                    details: format!(
                        "Co-signature required after QuorumBegin (seq {})",
                        update.sequence_number
                    ),
                });
            }
        }

        // 6. First QuorumBegin must be cosigned per DEP-05 §Lifecycle.
        // The state still reads PreQuorum at this point (the
        // transition to Active happens in apply_state_changes), so
        // check 5 above hasn't fired. Without this gate, the operator
        // could unilaterally append a QuorumBegin — making up a
        // membership set and/or pointing to a reserves outpoint that
        // doesn't exist or hasn't confirmed — with no peer attestation.
        //
        // The cosign_threshold helper handles the staged-set lookup
        // (no quorum_members yet, but op is QuorumBegin) and returns
        // Tier-0 strict majority since quorum_expiry isn't set on a
        // pre-quorum ledger.
        if self.state.quorum_state == QuorumState::PreQuorum
            && matches!(operation, LedgerOperation::QuorumBegin { .. })
        {
            let staged: Vec<bitcoin::secp256k1::PublicKey> = self
                .state
                .next_quorum_members
                .iter()
                .map(|m| m.pubkey)
                .collect();
            if staged.is_empty() {
                return Err(DepositsError::ProtocolViolation {
                    violation_type: "empty_quorum".to_string(),
                    details: "QuorumBegin with no staged members is not allowed — \
                        append QuorumAddMember entries before QuorumBegin"
                        .to_string(),
                });
            }
            let req = deposits_protocol::cosign_threshold::cosign_requirement(
                &self.state,
                &operation,
                update.block_height,
            );
            update
                .verify_cosign_signatures(&staged, req.required_sigs)
                .map_err(|e| DepositsError::ProtocolViolation {
                    violation_type: "missing_cosignature".to_string(),
                    details: format!(
                        "First QuorumBegin requires {} of {} staged-member cosignatures: {}",
                        req.required_sigs,
                        staged.len(),
                        e
                    ),
                })?;
        }

        Ok(())
    }

    /// Where an incoming update sits against this replica's tip, by sequence and
    /// `previous_hash` alone (no signature check).
    pub fn classify_incoming_update(&self, update: &SignedLedgerUpdate) -> IncomingUpdate {
        let next_seq = self.next_sequence();
        let tip_hash = self.history.last().map(|u| u.chain_hash());
        let follows_tip = tip_hash == Some(update.previous_hash)
            || (tip_hash.is_none() && update.previous_hash == [0u8; 32]);
        if update.sequence_number < next_seq {
            IncomingUpdate::Past
        } else if update.sequence_number == next_seq {
            if follows_tip {
                IncomingUpdate::Next
            } else {
                IncomingUpdate::Unlinked
            }
        } else if tip_hash.is_some() && follows_tip {
            IncomingUpdate::Skip
        } else {
            IncomingUpdate::Gap
        }
    }

    /// Validate only the hash chain of an incoming update (no signature check).
    ///
    /// The one chain fault a replica can prove on sight is a skip: an update
    /// that follows our tip by `previous_hash` but claims a later sequence.
    /// That is the structural NonConformingUpdate `verify_non_conforming_update`
    /// grounds ("follows an update of this ledger at another sequence"), so a
    /// member that disputes on it holds the proof its cosigners will demand.
    /// An update that follows nothing we hold (`Unlinked`) is not reported:
    /// the verifier fails closed on it, so a dispute on it could never
    /// confiscate. A later sequence that does not follow our tip is a gap.
    pub fn validate_incoming_update_hash_chain(
        &self,
        update: &SignedLedgerUpdate,
    ) -> DepositsResult<()> {
        if self.classify_incoming_update(update) == IncomingUpdate::Skip {
            return Err(DepositsError::ProtocolViolation {
                violation_type: "sequence_skip".to_string(),
                details: format!(
                    "update at seq {} follows our tip at seq {}",
                    update.sequence_number,
                    self.next_sequence().saturating_sub(1)
                ),
            });
        }
        Ok(())
    }

    /// Validate DisputeAcquire or DisputeYield against the entropy selection.
    ///
    /// This validates that:
    /// - DisputeAcquire: the new_custodian is the entropy-selected winner
    /// - DisputeYield: the parent_pubkey (branch owner) is NOT the winner
    ///
    /// # Arguments
    /// * `operation` - The DisputeAcquire or DisputeYield operation
    /// * `candidates` - All pubkeys who published DisputeArmed
    ///
    /// In the on-chain-lottery design, the lottery script enforces
    /// the winner: only the `(sum mod N)`-th candidate (per revealed
    /// preimages) can spend the lottery output. The state machine
    /// trusts that selection and just verifies the new_custodian is
    /// among the candidates and the claim_txid is non-zero.
    /// Verification that `claim_txid` actually spends the expected
    /// lottery output is a separate component's responsibility (it
    /// requires on-chain access).
    pub fn validate_custody_resolution(
        &self,
        operation: &LedgerOperation,
        candidates: &[PublicKey],
    ) -> DepositsResult<()> {
        match operation {
            LedgerOperation::DisputeAcquire {
                new_custodian,
                claim_txid,
                ..
            } => {
                if !candidates.contains(new_custodian) {
                    return Err(DepositsError::ProtocolViolation {
                        violation_type: "custody_acquire_not_candidate".to_string(),
                        details: format!(
                            "DisputeAcquire new_custodian {} is not in the candidate set",
                            new_custodian
                        ),
                    });
                }
                if claim_txid == &[0u8; 32] {
                    return Err(DepositsError::ProtocolViolation {
                        violation_type: "custody_acquire_missing_claim".to_string(),
                        details: "DisputeAcquire claim_txid must be non-zero".to_string(),
                    });
                }
            }
            LedgerOperation::DisputeYield { .. } => {
                // DisputeYield is unilateral — a candidate self-tombstoning.
                // No cross-candidate validation needed in the new design.
            }
            _ => {
                // Not a custody resolution operation
            }
        }
        Ok(())
    }

    /// Validate DisputeYield against the entropy selection.
    ///
    /// Verifies that the branch owner (parent_pubkey) is NOT the entropy-selected winner.
    /// If they were the winner, they should publish DisputeAcquire instead.
    ///
    /// # Arguments
    /// * `entropy_block_hash` - The entropy block hash (from the winning DisputeAcquire)
    /// * `candidates` - All pubkeys who published DisputeArmed before the entropy block
    pub fn validate_custody_yield(
        &self,
        entropy_block_hash: &[u8; 32],
        candidates: &[PublicKey],
    ) -> DepositsResult<()> {
        use crate::types::is_entropy_winner;

        // The branch owner (parent_pubkey) must NOT be the winner
        if is_entropy_winner(entropy_block_hash, &self.state.parent_pubkey, candidates) {
            return Err(DepositsError::ProtocolViolation {
                violation_type: "custody_yield_is_winner".to_string(),
                details: format!(
                    "DisputeYield invalid: {} is the entropy winner and should DisputeAcquire",
                    self.state.parent_pubkey
                ),
            });
        }
        Ok(())
    }

    // ========================================================================
    // Role and Participant Methods
    // ========================================================================

    /// Check if we are the operator of this ledger.
    pub fn is_operator(&self) -> bool {
        self.role == LedgerRole::Operator
    }

    /// Check if we are the partner of this ledger.
    pub fn is_partner(&self) -> bool {
        self.role == LedgerRole::Partner
    }

    /// Check if we are an auditor of this ledger.
    pub fn is_auditor(&self) -> bool {
        self.role == LedgerRole::Auditor
    }

    /// Get the operator's public key.
    pub fn operator_key(&self) -> PublicKey {
        self.state.operator_key
    }

    /// Get the unique ledger identifier (hash of operator + reserves + genesis_block).
    pub fn ledger_id(&self) -> [u8; 32] {
        self.state.ledger_id
    }

    /// Get the ledger_id as a hex string.
    pub fn ledger_id_hex(&self) -> String {
        self.state.ledger_id_hex()
    }

    /// Get the genesis block height.
    pub fn genesis_block(&self) -> u32 {
        self.state.genesis_block
    }

    /// Get the reserves identifier (UTXO address for BDK, pubkey string for LDK).
    pub fn reserves_key(&self) -> &str {
        &self.state.reserves_key
    }

    /// Try to get reserves_key as a PublicKey (works for LDK where it's a pubkey string).
    /// Returns None for BDK where reserves_key is an address.
    pub fn reserves_key_as_pubkey(&self) -> Option<PublicKey> {
        use std::str::FromStr;
        PublicKey::from_str(&self.state.reserves_key).ok()
    }

    /// Get all quorum participants for this ledger.
    /// Returns: operator + active members + pending members. For LDK, also includes reserves partner.
    pub fn quorum_participants(&self) -> Vec<PublicKey> {
        let mut participants = Vec::with_capacity(
            2 + self.state.quorum_members.len() + self.state.next_quorum_members.len(),
        );
        participants.push(self.state.operator_key);
        // Include reserves partner if it's a valid pubkey (LDK)
        if let Some(reserves_pubkey) = self.reserves_key_as_pubkey() {
            participants.push(reserves_pubkey);
        }
        participants.extend(self.state.quorum_members.iter().map(|m| m.pubkey));
        participants.extend(self.state.next_quorum_members.iter().map(|m| m.pubkey));
        participants
    }

    /// Get all partners (channel partner + active + pending quorum members).
    /// This is the set of nodes the operator broadcasts updates to.
    pub fn all_partners(&self) -> Vec<PublicKey> {
        let mut partners = Vec::with_capacity(
            1 + self.state.quorum_members.len() + self.state.next_quorum_members.len(),
        );
        // Include reserves partner if it's a valid pubkey (LDK)
        if let Some(reserves_pubkey) = self.reserves_key_as_pubkey() {
            partners.push(reserves_pubkey);
        }
        partners.extend(self.state.quorum_members.iter().map(|m| m.pubkey));
        partners.extend(self.state.next_quorum_members.iter().map(|m| m.pubkey));
        partners
    }

    /// Add a quorum member to this ledger with their collateral ledger ID.
    pub fn add_quorum_member(
        &mut self,
        partner: PublicKey,
        member_ledger_id: String,
    ) -> DepositsResult<()> {
        if partner == self.state.operator_key {
            return Err(DepositsError::InvalidState(
                "Operator cannot be a quorum member".to_string(),
            ));
        }
        // Compare with reserves_key (which is a String)
        if partner.to_string() == self.state.reserves_key {
            return Err(DepositsError::InvalidState(
                "Channel partner is already part of the quorum".to_string(),
            ));
        }
        if self
            .state
            .quorum_members
            .iter()
            .any(|m| m.pubkey == partner)
            || self
                .state
                .next_quorum_members
                .iter()
                .any(|m| m.pubkey == partner)
        {
            return Err(DepositsError::InvalidState(format!(
                "Quorum member {} already exists",
                partner
            )));
        }
        self.state
            .next_quorum_members
            .push(crate::types::QuorumMember {
                min_collateral_bps: None,
                dormancy_blocks: None,
                dormancy_notice_blocks: None,
                pubkey: partner,
                ledger_id: member_ledger_id,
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
                supported_rulesets: Vec::new(),
            });
        Ok(())
    }

    // ========================================================================
    // Hash Chain Methods
    // ========================================================================

    /// Get the chain hash of the last update (tail hash).
    /// Returns zero hash if no updates exist yet.
    ///
    /// chain_hash = SHA256(content_hash || operator_signature), which is
    /// the value the next update must use as its previous_hash.
    pub fn tail_hash(&self) -> [u8; 32] {
        self.history
            .last()
            .map(|u| u.chain_hash())
            .unwrap_or([0u8; 32])
    }

    /// Every `every` updates, replay the segment since the previous checkpoint from it and
    /// compare the result with the live `state`, which is kept up to date update by update
    /// through code a replay does not share (on 2026-10-30 a cl replica applied one transfer
    /// twice and published a false proof from the doubled balance). A difference is our own
    /// fault: the live state is replaced by the replay and the caller logs it, accusing no one.
    /// Proofs we publish are judged from these checkpoints, never from the live state. Cost:
    /// one replay of `every` updates and one state comparison per checkpoint.
    pub fn verify_checkpoint(&mut self, every: u64) -> CheckpointOutcome {
        let Some(tip) = self.history.last() else {
            return CheckpointOutcome::NotDue;
        };
        let seq = tip.sequence_number;
        let tip_hash = tip.chain_hash();
        if every == 0
            || seq % every != 0
            || self.state.sequence != seq
            || self
                .verified_checkpoint
                .as_ref()
                .is_some_and(|c| c.seq >= seq)
        {
            return CheckpointOutcome::NotDue;
        }
        let first = self.history.first().map_or(0, |u| u.sequence_number);
        let base = match &self.verified_checkpoint {
            Some(c) if c.seq + 1 >= first => Some((c.state.clone(), c.seq + 1)),
            _ if first == 0 => match deposits_protocol::fraud::genesis_state(&self.history[0]) {
                Ok(s) => Some((s, 0)),
                Err(e) => return CheckpointOutcome::Unavailable(e),
            },
            _ => None,
        };
        let Some((mut state, from)) = base else {
            self.verified_checkpoint = Some(VerifiedCheckpoint {
                seq,
                chain_hash: tip_hash,
                state: self.state.clone(),
                bootstrapped: true,
            });
            return CheckpointOutcome::Bootstrapped(format!(
                "no replayable base below seq {} (history starts at {})",
                seq, first
            ));
        };
        for u in self.history[(from - first) as usize..].iter() {
            if u.sequence_number > seq {
                break;
            }
            if let Err(e) = state.apply_update_in_place(u) {
                return CheckpointOutcome::Unavailable(format!(
                    "the segment does not replay at seq {}: {}",
                    u.sequence_number, e
                ));
            }
        }
        if state.sequence != seq {
            return CheckpointOutcome::Unavailable(format!(
                "the segment reached seq {}, not {}",
                state.sequence, seq
            ));
        }
        let outcome = if state != self.state {
            self.state = state.clone();
            CheckpointOutcome::Mismatch
        } else {
            CheckpointOutcome::Taken
        };
        self.verified_checkpoint = Some(VerifiedCheckpoint {
            seq,
            chain_hash: tip_hash,
            state,
            bootstrapped: false,
        });
        outcome
    }

    /// Rebuild the live state from the newest verified checkpoint and the updates after it.
    /// `Err` when there is no checkpoint on what the history holds, or the segment does not
    /// replay; the caller falls back to a replay from genesis or a relay catch-up.
    pub fn repair_from_checkpoint(&mut self) -> Result<u64, String> {
        let cp = self
            .verified_checkpoint
            .as_ref()
            .ok_or("no verified checkpoint")?;
        let first = self.history.first().map_or(0, |u| u.sequence_number);
        let i = cp
            .seq
            .checked_sub(first)
            .ok_or("the checkpoint is older than the history held")? as usize;
        if self.history.get(i).map(|u| u.chain_hash()) != Some(cp.chain_hash) {
            return Err("the checkpoint is not on the history held".into());
        }
        let mut state = cp.state.clone();
        let mut n = 0u64;
        for u in &self.history[i + 1..] {
            state
                .apply_update_in_place(u)
                .map_err(|e| format!("seq {}: {}", u.sequence_number, e))?;
            n += 1;
        }
        self.state = state;
        Ok(n)
    }

    /// Get the next expected sequence number.
    /// Derived from the last history entry, not from `history.len()`,
    /// so it remains correct after history truncation.
    pub fn next_sequence(&self) -> u64 {
        self.history
            .last()
            .map(|u| u.sequence_number + 1)
            .unwrap_or(0)
    }

    /// Find the sequence number of a hash in the update history.
    /// Returns None if the hash doesn't exist.
    pub fn find_hash_sequence(&self, target_hash: &[u8; 32]) -> Option<u64> {
        // Zero hash represents genesis (before any updates)
        if target_hash == &[0u8; 32] {
            return Some(0);
        }
        for update in &self.history {
            if &update.content_hash == target_hash {
                return Some(update.sequence_number);
            }
        }
        None
    }

    /// Check if a hash is valid for reserves (exists and is at or after committed hash).
    pub fn is_valid_reserves_hash(
        &self,
        target_hash: &[u8; 32],
        committed_hash: &[u8; 32],
    ) -> bool {
        let is_zero_committed = committed_hash == &[0u8; 32];
        let target_seq = match self.find_hash_sequence(target_hash) {
            Some(seq) => seq,
            None => return false,
        };
        if is_zero_committed {
            return true;
        }
        match self.find_hash_sequence(committed_hash) {
            Some(committed_seq) => target_seq >= committed_seq,
            None => false,
        }
    }

    // ========================================================================
    // State Query Methods
    // ========================================================================

    /// Check if this ledger is closed (has a LedgerClose as the last operation).
    /// Note: This checks the message_type field for quick detection without deserialization.
    pub fn is_closed(&self) -> bool {
        use crate::messages::consts::LEDGER_CLOSE;
        if let Some(last_update) = self.history.last() {
            last_update.message_type == LEDGER_CLOSE
        } else {
            false
        }
    }

    /// Get total deposit liability (`balance + locked_balance` across deposits,
    /// per DEP-05).
    pub fn total_deposit_liability(&self) -> u64 {
        self.state.total_deposit_balance()
    }

    /// Check if a credit has been issued for a given payment hash.
    /// This scans the history and deserializes InvoiceCredit messages to check.
    pub fn has_credit_for_payment(&self, payment_hash: &[u8; 32]) -> bool {
        use crate::tlv::TlvDecode;

        for update in &self.history {
            if update.message_type == crate::messages::consts::RECEIVING_CREDIT_PAYMENT
                || update.message_type == crate::messages::consts::BATCH
            {
                if let Ok(op) = LedgerOperation::tlv_decode(&update.message) {
                    if op.leaves().iter().any(|o| {
                        matches!(o, LedgerOperation::InvoiceCredit { payment_hash: hash, .. }
                            if hash == payment_hash)
                    }) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Recompute all derived state by replaying the history.
    ///
    /// Rebuilds from a fresh `LedgerState` carrying only this ledger's identity
    /// (operator/reserves keys, genesis), then replays every history op through
    /// the canonical state machine. Two things this MUST get right (both were
    /// historically wrong, which silently corrupted the rebuild):
    ///   1. Decode via `LedgerOperation::tlv_decode` — the same codec the
    ///      messages were written with and that `apply_inbound` reads. The old
    ///      path used `DepositsMessage::decode`/`to_operation`, which doesn't
    ///      round-trip current ops, so they decoded to nothing and were skipped
    ///      → deposits/reserves dropped from the rebuilt state.
    ///   2. Reset ALL derived state, not just a few fields. Starting from a
    ///      fresh state (vs clearing `deposits`/`reserves` only) guarantees
    ///      per-op invariants like the `credited_payments` replay-protection set
    ///      don't carry stale entries that make replayed InvoiceCredits trip
    ///      `duplicate_credit`.
    pub fn recompute_state(&mut self) -> DepositsResult<()> {
        let mut state = LedgerState::new(
            self.state.operator_key,
            self.state.reserves_key.clone(),
            self.state.genesis_block,
        );

        // Decode, apply and the envelope post-hooks (a DepositOpen's
        // opened_at_block, a QuorumBegin's note_quorum_begin) live in
        // LedgerState::apply_update_in_place, shared with every replay.
        for update in &self.history {
            state.apply_update_in_place(update)?;
        }
        self.state = state;
        Ok(())
    }

    // ========================================================================
    // Collateral Methods
    // ========================================================================

    // ========================================================================
    // Operation Application
    // ========================================================================

    /// Apply an operation to the ledger.
    ///
    /// This updates the state and advances the sequence/hash.
    pub fn apply_operation(&mut self, operation: &LedgerOperation) -> DepositsResult<LedgerUpdate> {
        // Validate the operation
        self.validate_operation(operation)?;

        // Create the update
        let update = LedgerUpdate::new(
            self.state.sequence + 1,
            operation.clone(),
            self.state.chain_tip_hash,
        );

        // Apply state changes
        self.apply_state_changes(operation)?;

        // Update sequence and hash
        self.state.sequence = update.sequence_number;
        self.state.chain_tip_hash = update.content_hash;

        Ok(update)
    }

    /// Append an operation to the ledger with full history tracking.
    ///
    /// This method:
    /// 1. Validates the operation
    /// 2. Serializes it to bytes using TLV encoding
    /// 3. Creates a SignedLedgerUpdate (unsigned - caller should sign)
    /// 4. Applies state changes
    /// 5. Appends to history
    ///
    /// Returns (previous_hash, new_hash, sequence_number) for signing.
    pub fn append_operation(
        &mut self,
        operation: LedgerOperation,
    ) -> DepositsResult<([u8; 32], [u8; 32], u64)> {
        self.append_operation_with_block(operation, 0, [0u8; 32])
    }

    /// DEP-02 §Block height and hash: the header the operator signs a new update with. Never
    /// below the chain's last height (a reorganisation that lowered our tip leaves us there,
    /// with that update's hash), and always naming a block: the caller's hash, else (no chain
    /// view) a stand-in. The hash is never judged against any chain.
    pub fn signing_header(&self, block_height: u32, block_hash: [u8; 32]) -> (u32, [u8; 32]) {
        signing_header_after(
            self.history.last().map(|u| (u.block_height, u.block_hash)),
            block_height,
            block_hash,
        )
    }

    /// Append an operation with block info.
    ///
    /// Same as `append_operation` but includes current block height and hash.
    pub fn append_operation_with_block(
        &mut self,
        operation: LedgerOperation,
        block_height: u32,
        block_hash: [u8; 32],
    ) -> DepositsResult<([u8; 32], [u8; 32], u64)> {
        use crate::tlv::TlvEncode;
        use bitcoin::hashes::{sha256, Hash};

        // Check if ledger is closed
        if self.is_closed() {
            return Err(DepositsError::InvalidState(
                "Cannot append to closed ledger".to_string(),
            ));
        }
        let (block_height, block_hash) = self.signing_header(block_height, block_hash);

        // Validate the operation
        self.validate_operation(&operation)?;

        // Validate fee change constraints (needs block_height context)
        if let LedgerOperation::FeeChange {
            deposit_id,
            new_fees,
            effective_block,
        } = &operation
        {
            crate::operation_validation::validate_deposit_fee_change(
                self,
                deposit_id,
                new_fees,
                *effective_block,
                block_height,
            )
            .map_err(|e| DepositsError::ProtocolViolation {
                violation_type: "fee_change_violation".to_string(),
                details: e,
            })?;
        }

        // Serialize the operation
        let message_bytes = operation.tlv_encode();

        // Compute hashes
        let prev_hash = self.state.chain_tip_hash;
        // Use next_sequence() (last_entry.seq + 1) instead of history.len(),
        // because history can be truncated (compacted) while state.hash still
        // tracks the true last-entry hash. history.len() would assign a stale
        // sequence number after compaction → "Sequence gap before persist".
        let sequence = self.next_sequence();

        // Create SignedLedgerUpdate (unsigned - caller should populate signatures)
        let mut signed_update = SignedLedgerUpdate {
            message_type: operation.message_type(),
            message: message_bytes,
            operator_signature: [0u8; 64],
            cosignatures: Vec::new(),
            operator_id: self.state.operator_key,
            ledger_id: self.state.ledger_id,
            sequence_number: sequence,
            previous_hash: prev_hash,
            content_hash: [0u8; 32],
            block_height,
            block_hash,
        };
        signed_update.content_hash = signed_update.compute_hash();
        let new_hash = signed_update.content_hash;

        // Apply state changes under the update's height and sequence (DEP-20 exits). A balance
        // commitment that is not the fold is not built: a judge folds no state past it (DEP-02).
        let ctx = deposits_protocol::types::ApplyCtx {
            height: block_height,
            seq: sequence,
            hash: new_hash,
        };
        deposits_protocol::types::with_apply_ctx(ctx, || self.state.apply_checked_in_place(&operation))?;

        // Update state.hash to content_hash for now — will be updated to
        // chain_hash() after operator signing via finalize_chain_hash()
        self.state.chain_tip_hash = new_hash;

        // Record the QuorumBegin's location (for duration / entry-link).
        if matches!(operation, LedgerOperation::QuorumBegin { .. }) {
            self.state
                .note_quorum_begin(block_height, sequence, new_hash);
        }

        // Update sequence (hash is set above, will become chain_hash after signing)
        self.state.sequence = sequence;

        // Append to history
        self.history.push(signed_update);

        Ok((prev_hash, new_hash, sequence))
    }

    /// Validate and build an update WITHOUT applying state changes.
    /// Returns a StagedUpdate that must be signed (and optionally cosigned)
    /// before being committed via `commit_staged`.
    ///
    /// The ledger state is completely unchanged after this call.
    pub fn stage_operation(
        &self,
        operation: LedgerOperation,
        block_height: u32,
        block_hash: [u8; 32],
    ) -> DepositsResult<StagedUpdate> {
        use crate::tlv::TlvEncode;
        use bitcoin::hashes::{sha256, Hash};

        if self.is_closed() {
            return Err(DepositsError::InvalidState(
                "Cannot append to closed ledger".to_string(),
            ));
        }
        let (block_height, block_hash) = self.signing_header(block_height, block_hash);
        self.check_quorum_begin_at(&operation, block_height)?;

        // Author-side role guards. These check whether THIS NODE is
        // entitled to author the operation onto THIS ledger — a check
        // that's only meaningful from the author's perspective. They
        // deliberately do NOT live in `validate_operation`, which is
        // also called from `validate_for_cosign` (cosigner perspective,
        // role = Partner) and would otherwise refuse every legitimate
        // cosign request for ops with author-role semantics.
        if let LedgerOperation::QuorumJoin { .. } = &operation {
            if !self.is_operator() {
                return Err(DepositsError::ProtocolViolation {
                    violation_type: "quorum_join_wrong_role".to_string(),
                    details: "QuorumJoin can only be added to operator's own ledger".to_string(),
                });
            }
        }

        self.validate_operation(&operation)?;

        if let LedgerOperation::FeeChange {
            deposit_id,
            new_fees,
            effective_block,
        } = &operation
        {
            crate::operation_validation::validate_deposit_fee_change(
                self,
                deposit_id,
                new_fees,
                *effective_block,
                block_height,
            )
            .map_err(|e| DepositsError::ProtocolViolation {
                violation_type: "fee_change_violation".to_string(),
                details: e,
            })?;
        }

        // Operator's pre-sign gate. `check_speculative` is the same
        // method the cosigner runs before signing (see
        // request_handlers/cosign.rs) — refusing to broadcast anything
        // it flags means the operator and every cosigner agree on
        // conformance before a single signature is collected, so a
        // failed round is caught at the author's door rather than
        // after a wasted Nostr round-trip.
        //
        // The Dep16Authorizer enforces the dep-16 descriptor logic
        // (witness satisfies obligation) on signature-bearing variants:
        // wallets sign the dep-17 operation preimage with the nonce/
        // expiry they picked, and this gate fails any op whose witness
        // doesn't satisfy the descriptor at this height.
        // DEP-05 §Operation expiry window: past the quorum's window a member may refuse, so the
        // operator does not build it (local policy; within the window it MUST accept).
        if let Some(why) = deposits_protocol::types::expiry_window_refusal(
            &operation,
            self.state.max_op_expiry_blocks,
            block_height,
        ) {
            return Err(DepositsError::ProtocolViolation {
                violation_type: "expiry_window".to_string(),
                details: why,
            });
        }
        // DEP-09 §Transfer Timeout Limits: the members would refuse it, so it is not built.
        if let Some(why) = self.lock_timeout_refusal(&operation, block_height) {
            return Err(DepositsError::ProtocolViolation {
                violation_type: "lock_timeout_exceeds_max".to_string(),
                details: why,
            });
        }

        // DEP-09 §Transfer ID: one lock for an id. Nor would they cosign this.
        self.check_pending_ids(&operation)?;

        let authorizer = crate::dep16::Dep16Authorizer::new();
        let violations = self
            .state
            .check_speculative(&operation, &authorizer, block_height);
        if let Some(v) = violations.first() {
            return Err(DepositsError::ProtocolViolation {
                violation_type: "conformance".to_string(),
                details: v.to_string(),
            });
        }

        let message_bytes = operation.tlv_encode();
        let prev_hash = self.state.chain_tip_hash;
        let sequence = self.next_sequence();

        let mut update = SignedLedgerUpdate {
            message_type: operation.message_type(),
            message: message_bytes,
            operator_signature: [0u8; 64],
            cosignatures: Vec::new(),
            operator_id: self.state.operator_key,
            ledger_id: self.state.ledger_id,
            sequence_number: sequence,
            previous_hash: prev_hash,
            content_hash: [0u8; 32],
            block_height,
            block_hash,
        };
        update.content_hash = update.compute_hash();

        Ok(StagedUpdate { operation, update })
    }

    /// Commit a signed StagedUpdate: apply state changes, update hash chain, push to history.
    ///
    /// The update MUST have a non-zero operator_signature. If the ledger has an active
    /// quorum, the cosign_signature must also be non-zero.
    ///
    /// Call this only after signing (and cosigning if needed).
    pub fn commit_staged(&mut self, staged: StagedUpdate) -> DepositsResult<()> {
        // `apply_signed` is the canonical state-advance path: it verifies
        // sequence, chain continuity, custody, content_hash integrity,
        // the operator BIP-340 signature, cosig threshold against the
        // active quorum, ledger_id derivation for seq-0, then runs the
        // state-machine + conformance pipeline. Any of these failing
        // (missing/invalid signatures included) returns an error before
        // any state mutation. The staged update's `block_height` is the
        // operator's cosigned view of the tip; descriptor `after()`
        // checks evaluate at that horizon via the Dep16Authorizer.
        let authorizer = crate::dep16::Dep16Authorizer::new();
        let new_state = self.state.apply_signed(&staged.update, &authorizer)?;
        self.state = new_state;

        // Record the QuorumBegin's location (for duration / entry-link).
        if matches!(staged.operation, LedgerOperation::QuorumBegin { .. }) {
            self.state.note_quorum_begin(
                staged.update.block_height,
                staged.update.sequence_number,
                staged.update.content_hash,
            );
        }

        // Push to history
        self.history.push(staged.update);

        Ok(())
    }

    /// Update the signature on the last history entry.
    ///
    /// This is used after `append_operation` to add signatures from the porcupine dance.
    pub fn sign_last_update(&mut self, operator_sig: [u8; 64]) {
        if let Some(update) = self.history.last_mut() {
            update.operator_signature = operator_sig;
        }
    }

    /// Apply majority cosignatures to the last history entry and recompute hash.
    /// Entries are sorted by pubkey for deterministic hashing.
    /// Must be called BEFORE operator signing.
    pub fn apply_cosignatures(&mut self, mut entries: Vec<crate::types::CosignEntry>) {
        entries.sort_by(|a, b| {
            a.cosigner_pubkey
                .serialize()
                .cmp(&b.cosigner_pubkey.serialize())
        });
        if let Some(update) = self.history.last_mut() {
            update.cosignatures = entries;
            // Recompute content_hash to include all cosig entries
            update.content_hash = update.compute_hash();
            self.state.chain_tip_hash = update.content_hash;
        }
    }

    /// Finalize state.hash to chain_hash after operator signing.
    ///
    /// chain_hash = SHA256(content_hash || operator_signature)
    /// This becomes the next update's previous_hash.
    pub fn finalize_chain_hash(&mut self) {
        if let Some(update) = self.history.last() {
            self.state.chain_tip_hash = update.chain_hash();
        }
    }

    /// Validate an operation before applying.
    fn validate_operation(&self, operation: &LedgerOperation) -> DepositsResult<()> {
        // Batch admission gates (DEP-02 §"Batch"): reject empty, oversized,
        // or nested batches before any inner op is touched. Validation of
        // each inner op happens when the applier recurses through it.
        if let LedgerOperation::Batch(ops) = operation {
            if ops.is_empty() {
                return Err(DepositsError::ProtocolViolation {
                    violation_type: "batch_empty".to_string(),
                    details: "Batch operation MUST contain at least one inner op".to_string(),
                });
            }
            if ops.len() > deposits_protocol::messages::MAX_BATCH_OPS {
                return Err(DepositsError::ProtocolViolation {
                    violation_type: "batch_oversized".to_string(),
                    details: format!(
                        "Batch contains {} inner ops; MAX_BATCH_OPS = {}",
                        ops.len(),
                        deposits_protocol::messages::MAX_BATCH_OPS
                    ),
                });
            }
            if ops.iter().any(|o| matches!(o, LedgerOperation::Batch(_))) {
                return Err(DepositsError::ProtocolViolation {
                    violation_type: "batch_nested".to_string(),
                    details: "Batch operations MUST NOT contain another Batch".to_string(),
                });
            }
            if let Some(why) = deposits_protocol::messages::batch_refusal(ops) {
                return Err(DepositsError::ProtocolViolation {
                    violation_type: "batch_shape".to_string(),
                    details: why,
                });
            }
        }

        // Check dispute state allows this operation type
        let discriminant = operation.discriminant();
        if !self.dispute_state_allows(&operation) {
            return Err(DepositsError::ProtocolViolation {
                violation_type: "dispute_state_violation".to_string(),
                details: format!(
                    "Operation {} not allowed in {:?} state",
                    discriminant, self.state.dispute_state
                ),
            });
        }

        // Pre-release policy cap on the cosigner count Q. The lottery
        // script supports up to MAX_DISPUTANTS=15 but Q is policy-capped
        // until production reliability data justifies lifting it. Q must
        // also be one of {3, 5, 7} — odd-only so thresholds have a clean
        // majority, Q≥3 for redundancy. Operator is *not* counted in Q.
        if let LedgerOperation::QuorumBegin {
            quorum_members,
            quorum_expiry,
            ..
        } = operation
        {
            let q = quorum_members.len();
            if !crate::constants::VALID_QUORUM_SIZES.contains(&q) {
                return Err(DepositsError::ProtocolViolation {
                    violation_type: "quorum_size_invalid".to_string(),
                    details: format!(
                        "QuorumBegin Q={} (cosigner count) is not in the \
                         allowed set {:?}. Q must be odd, ≥3 for redundancy, \
                         and ≤{} per the pre-release policy cap. The script \
                         supports up to {} disputants but Q is restricted \
                         until production reliability data justifies lifting it.",
                        q,
                        crate::constants::VALID_QUORUM_SIZES,
                        crate::constants::MAX_QUORUM_SIZE_POLICY,
                        crate::constants::MAX_DISPUTANTS
                    ),
                });
            }

            // Each declared member must have an existing QuorumAddMember
            // consent in next_quorum_members. The operator can only rotate
            // to members who have explicitly consented; QuorumBegin is not
            // a unilateral "anyone I name is now a cosigner" lever.
            //
            // Operator can shorten the set (drop members) by omission, or
            // formally remove via QuorumRemoveMember. Adding a new member
            // without prior consent is rejected here.
            //
            // Note: a member's prior consent (a QuorumAddMember that was
            // promoted to active by a previous QuorumBegin) does NOT carry
            // forward as standing consent for future rotations. Each new
            // QuorumBegin needs fresh staging. Self-rescue via
            // `quorum repair` past quorum_expiry must re-stage every
            // member it wants to keep.
            let staged: std::collections::HashMap<_, _> = self
                .state
                .next_quorum_members
                .iter()
                .map(|m| (m.pubkey, m))
                .collect();
            for declared in quorum_members {
                if !staged.contains_key(&declared.pubkey) {
                    return Err(DepositsError::ProtocolViolation {
                        violation_type: "quorum_member_unstaged".to_string(),
                        details: format!(
                            "QuorumBegin declares member {} who has no \
                             corresponding QuorumAddMember consent in \
                             next_quorum_members. Operator must record consent \
                             before including a member in a rotation.",
                            declared.pubkey
                        ),
                    });
                }
            }

            // The operator can shorten the expiry (e.g., to align rotations
            // with a calendar quarter) but cannot extend any member's
            // committed `membership_until`. The natural ceiling is the MIN
            // of the declared members' commitments — the most-impatient
            // member sets the deadline, since the on-chain script tree can
            // only encode one timelock.
            let min_committed: Option<u32> = deposits_protocol::types::quorum_expiry_ceiling(
                quorum_members
                    .iter()
                    .filter_map(|m| staged.get(&m.pubkey).copied()),
            );
            if let Some(ceiling) = min_committed {
                if *quorum_expiry > ceiling {
                    return Err(DepositsError::ProtocolViolation {
                        violation_type: "quorum_expiry_exceeds_commitment".to_string(),
                        details: format!(
                            "QuorumBegin quorum_expiry={} exceeds the most-impatient \
                             declared member's membership_until={}. The operator can \
                             shorten the expiry but cannot extend a member's commitment.",
                            quorum_expiry, ceiling
                        ),
                    });
                }
            }
        }

        match operation {
            LedgerOperation::DepositOpen { deposit_id, .. } => {
                if self.state.deposits.contains_key(deposit_id) {
                    return Err(DepositsError::DepositAlreadyExists);
                }
            }
            LedgerOperation::DepositClose { deposit_id, .. } => {
                let deposit = self
                    .state
                    .deposits
                    .get(deposit_id)
                    .ok_or(DepositsError::DepositNotFound)?;
                if deposit.balance > 0 {
                    return Err(DepositsError::NonZeroBalance {
                        balance: deposit.balance,
                    });
                }
            }
            LedgerOperation::InvoiceLock {
                deposit_id, amount, ..
            }
            | LedgerOperation::OnchainLock {
                deposit_id, amount, ..
            } => {
                let deposit = self
                    .state
                    .deposits
                    .get(deposit_id)
                    .ok_or(DepositsError::DepositNotFound)?;
                if deposit.available_balance() < *amount {
                    return Err(DepositsError::InsufficientDepositBalance {
                        available: deposit.available_balance(),
                        required: *amount,
                    });
                }
            }
            LedgerOperation::QuorumJoin {
                operator_id,
                ledger_id,
                membership_expires,
            } => {
                // Note: the "must be authored by the operator of this
                // ledger" check used to live here as `is_operator()`,
                // but that's a property of the AUTHOR's role, not the
                // operation itself. This validator runs from both the
                // operator's stage path and from every cosigner's
                // validate_for_cosign — on a cosigner the role is
                // `Partner` and the check would refuse every legitimate
                // QuorumJoin cosign request, leaving the operator
                // unable to record any new quorum-memberships once
                // their own quorum is Active. Author-side enforcement
                // now lives in `stage_operation` (which only the
                // operator runs); signature verification at the
                // message-handler layer is the security boundary that
                // actually prevents a non-operator from forging the
                // update onto someone else's chain.
                //
                // Ratchet check: if renewing, new expiration must be
                // >= existing. Perspective-invariant, so it stays here.
                if let Some(existing) = self
                    .state
                    .joined_quorums
                    .iter()
                    .find(|m| &m.operator_id == operator_id && &m.ledger_id == ledger_id)
                {
                    if *membership_expires < existing.membership_expires {
                        return Err(DepositsError::ProtocolViolation {
                            violation_type: "quorum_join_ratchet".to_string(),
                            details: format!(
                                "Cannot reduce membership duration: new {} < existing {}",
                                membership_expires, existing.membership_expires
                            ),
                        });
                    }
                }
            }
            LedgerOperation::DisputeArmed {
                commitment_hash,
                replacement_collateral,
                rearm_round,
                ..
            } => {
                // Must be in active quorum to arm
                if self.state.quorum_state != QuorumState::Active {
                    return Err(DepositsError::ProtocolViolation {
                        violation_type: "custody_armed_no_quorum".to_string(),
                        details: "Cannot arm without any quorum members".to_string(),
                    });
                }

                // Re-arm rules (DEP-03, vector dispute_rearm.json). `dispute_state
                // == Armed` means there is already a DisputeArmed on this fork. A
                // re-arm must repeat its `commitment_hash` (changing it would let a
                // disputant grind for a winning lottery commit after seeing the
                // entropy block) and must declare replacement collateral. A fresh
                // pledge after a failed one (collateral after collateral) is a valid
                // re-arm: DEP-03's eligibility cut counts an armer's first four
                // arms; the fold does not bound them.
                // DEP-06 Phase 4 (strict-lottery-v8): an arm for a later re-arm round
                // (`rearm_round` above the fork's last arm round) starts that round with a
                // fresh commitment; the state gate (`dispute_state_allows`) admitted it. A
                // lower round is refused; within a round the rules below hold. Mirrors cl's
                // fold; vector dispute_rearm.json.
                let round = rearm_round.unwrap_or(1);
                let last = self.state.arm_round.unwrap_or(1);
                if round < last {
                    return Err(DepositsError::ProtocolViolation {
                        violation_type: "dispute_armed_rearm".to_string(),
                        details: format!("a round-{} arm after a round-{} arm", round, last),
                    });
                }
                if round == last
                    && self.state.dispute_state == deposits_protocol::DisputeState::Armed
                {
                    use crate::tlv::TlvDecode;
                    let prior: Option<[u8; 20]> = self.history.iter().rev().find_map(|u| {
                        match crate::messages::LedgerOperation::tlv_decode(&u.message) {
                            Ok(crate::messages::LedgerOperation::DisputeArmed {
                                commitment_hash,
                                ..
                            }) => Some(commitment_hash),
                            _ => None,
                        }
                    });
                    if let Some(prior_commit) = prior {
                        if *commitment_hash != prior_commit {
                            return Err(DepositsError::ProtocolViolation {
                                violation_type: "dispute_armed_commitment_changed".to_string(),
                                details: "Re-arm commitment_hash must match the prior arm; \
                                     the lottery commitment is immutable once arming begins"
                                    .to_string(),
                            });
                        }
                        if replacement_collateral.is_none() {
                            return Err(DepositsError::ProtocolViolation {
                                violation_type: "dispute_armed_no_upgrade".to_string(),
                                details: "Re-arm rejected: a re-arm must declare \
                                     replacement_collateral."
                                    .to_string(),
                            });
                        }
                    }
                }
            }
            LedgerOperation::DisputeAcquire { claim_txid, .. } => {
                // Basic well-formedness: claim_txid must be non-zero. The
                // on-chain lottery script enforces winner selection;
                // cross-candidate validation lives in
                // `validate_custody_resolution()` which knows the
                // observed DisputeArmed set from Nostr.
                if claim_txid == &[0u8; 32] {
                    return Err(DepositsError::ProtocolViolation {
                        violation_type: "custody_acquire_no_claim".to_string(),
                        details: "DisputeAcquire requires a non-zero claim_txid".to_string(),
                    });
                }
            }
            _ => {
                // Other operations have simpler or no validation
            }
        }
        Ok(())
    }

    /// Apply state changes for an operation.
    ///
    /// Delegates to `LedgerState::apply()` which clones the state and returns a new one.
    /// The old state is replaced atomically — failed transitions leave state unchanged.
    pub fn apply_state_changes(&mut self, operation: &LedgerOperation) -> DepositsResult<()> {
        self.state.apply_in_place(operation)?;
        Ok(())
    }

    /// Apply state changes and return any conformance violations (watcher path).
    ///
    /// Always applies the operation (even if non-conforming) so the watcher
    /// can continue tracking the ledger. Returns violations for logging/dispute.
    pub fn apply_and_check(
        &mut self,
        operation: &LedgerOperation,
        current_height: u32,
    ) -> DepositsResult<Vec<deposits_protocol::ConformanceViolation>> {
        self.apply_and_check_at(operation, current_height, current_height, 0)
    }

    /// [`apply_and_check`](Self::apply_and_check) under the carrying update's height and
    /// sequence (the DEP-20 exit rules read both).
    pub fn apply_and_check_at(
        &mut self,
        operation: &LedgerOperation,
        current_height: u32,
        update_height: u32,
        update_seq: u64,
    ) -> DepositsResult<Vec<deposits_protocol::ConformanceViolation>> {
        let authorizer = crate::dep16::Dep16Authorizer::new();
        let ctx = deposits_protocol::types::ApplyCtx {
            height: update_height,
            seq: update_seq,
            hash: [0; 32],
        };
        let (new_state, violations) = deposits_protocol::types::with_apply_ctx(ctx, || {
            self.state
                .apply_with_verifier(operation, &authorizer, current_height)
        })?;
        if matches!(operation, LedgerOperation::QuorumBegin { .. }) {
            let before = std::mem::replace(&mut self.state, new_state);
            self.pre_quorum_begin = Some((update_seq, before));
        } else {
            self.state = new_state;
        }
        Ok(violations)
    }

    // ========================================================================
    // Export Methods
    // ========================================================================

    /// Export the complete ledger for validation and audit.
    ///
    /// Creates a `LedgerExport` containing all signed updates and metadata.
    pub fn export(&self, block_height: u32) -> crate::validation::LedgerExport {
        crate::validation::LedgerExport::new(
            self.state.ledger_id,
            self.state.genesis_block,
            self.state.operator_key,
            self.state.reserves_key.clone(),
            self.history.clone(),
            block_height,
        )
    }

    /// Export the ledger to a JSON string.
    ///
    /// Returns a human-readable JSON representation suitable for debugging and inspection.
    pub fn export_json(&self, block_height: u32) -> Result<String, serde_json::Error> {
        self.export(block_height).to_json()
    }

    /// Export the ledger to binary (bincode).
    ///
    /// Returns a compact binary representation suitable for storage and transmission.
    pub fn export_binary(&self, block_height: u32) -> Vec<u8> {
        self.export(block_height).to_binary()
    }

    /// Import and validate a ledger from an export.
    ///
    /// Validates the export and reconstructs the ledger state by replaying all updates.
    pub fn from_export(
        export: crate::validation::LedgerExport,
    ) -> Result<Self, crate::validation::ValidationError> {
        crate::validation::LedgerConformanceValidator::from_export(export)
    }

    /// Import from JSON and validate.
    ///
    /// Parses JSON and validates the ledger export.
    pub fn from_export_json(json: &str) -> Result<Self, crate::validation::ValidationError> {
        let export = crate::validation::LedgerExport::from_json(json).map_err(|e| {
            crate::validation::ValidationError::DecodeError(format!("JSON decode failed: {}", e))
        })?;
        Self::from_export(export)
    }

    /// Import from binary and validate.
    ///
    /// Parses bincode and validates the ledger export.
    pub fn from_export_binary(data: &[u8]) -> Result<Self, crate::validation::ValidationError> {
        let export = crate::validation::LedgerExport::from_binary(data)?;
        Self::from_export(export)
    }

    /// Reconstruct a Ledger from a persisted state and update history.
    ///
    /// This is used when loading from the append-only JSONL format:
    /// - First row: LedgerState (the initial/current state)
    /// - Subsequent rows: SignedLedgerUpdate (each update that was applied)
    ///
    /// The state should be the CURRENT state after all updates have been applied.
    /// This method rebuilds the ledger by verifying the chain and storing history.
    pub fn reconstruct(initial_state: LedgerState, updates: Vec<SignedLedgerUpdate>) -> Self {
        // Validate and apply each update to reconstruct the state chain
        // The stored state should already be the final state, but we verify continuity
        let mut content_hash = initial_state.chain_tip_hash;

        for update in &updates {
            // Verify this update continues the chain
            if update.previous_hash != content_hash {
                tracing::warn!(
                    "Update {} has mismatched previous_hash, chain may be corrupted",
                    update.sequence_number
                );
            }
            // Update content_hash to this update's hash for next iteration
            content_hash = update.content_hash;
        }

        // Return ledger with the final state and all history
        Self {
            state: initial_state,
            protocol: LedgerProtocolState::default(),
            role: LedgerRole::Partner, // Default role for reconstructed ledgers
            history: updates,
            created_at: std::collections::HashMap::new(),
            pre_quorum_begin: None,
            credits_dropped: Default::default(),
            payments_dropped: Default::default(),
            verified_checkpoint: None,
        }
    }

    /// Cosigner-edge validation: combines stateless `validate_operation`
    /// with the DEP-05 §Lifecycle tier rule for what's cosignable at
    /// the current chain tip.
    ///
    /// Past `quorum_expiry`, the helper refuses value-moving operations
    /// but permits establishment ops (`QuorumAddMember`,
    /// `QuorumRemoveMember`, `QuorumBegin`) at the threshold matching
    /// the current lifecycle tier — the operator's degraded self-rescue
    /// path. See DEP-05 §Lifecycle and DEP-06 §Race for the full
    /// behaviour.
    ///
    /// Legacy-ruleset ledgers preserve the pre-Lifecycle behavior: past
    /// expiry, refuse everything. They predate the cascade and have
    /// literal on-chain timelocks that don't anchor to `quorum_expiry`.
    ///
    /// Callers: cosign request handlers, before they sign anything. NOT
    /// the operator's own apply path — operators are free to attempt
    /// degraded re-establishment by collecting their own signatures
    /// against this helper's permission gate.
    /// DEP-05 §"Born expired": refuse a `QuorumBegin` whose `quorum_expiry` is at or
    /// below the update's own signed `block_height`.
    pub fn check_quorum_begin_at(
        &self,
        operation: &LedgerOperation,
        block_height: u32,
    ) -> DepositsResult<()> {
        if let LedgerOperation::QuorumBegin {
            quorum_expiry,
            protocol_version,
            ..
        } = operation
        {
            // DEP-18: a rule of anchor-ladder-v5, judged under the ruleset the QuorumBegin names.
            let gated = deposits_protocol::types::ruleset_forbids_born_expired(
                protocol_version.as_deref().unwrap_or(""),
            );
            if gated && deposits_protocol::types::quorum_born_expired(*quorum_expiry, block_height)
            {
                return Err(DepositsError::ProtocolViolation {
                    violation_type: "quorum_expiry_not_after_block".to_string(),
                    details: format!(
                        "QuorumBegin quorum_expiry={} is not after its block_height={}: the \
                         quorum would be born expired. Collect fresh member consents first.",
                        quorum_expiry, block_height
                    ),
                });
            }
        }
        Ok(())
    }

    /// Why a lock `operation` carries (a `Batch`: any of them) may not be cosigned or built
    /// in an update at `height`: its `timeout_height` is past the quorum's cap.
    pub fn lock_timeout_refusal(&self, operation: &LedgerOperation, height: u32) -> Option<String> {
        deposits_protocol::types::lock_timeout_refusal(
            operation,
            deposits_protocol::types::lock_timeout_cap(
                self.state
                    .quorum_members
                    .iter()
                    .map(|m| m.max_transfer_timeout_blocks),
            ),
            height,
        )
    }

    /// The deposit that paid the invoice with payment hash `id` on this ledger, however long ago.
    /// Decodes of the updates in memory only those that may pay one.
    pub fn invoice_payer(&self, id: &[u8; 32]) -> Option<crate::types::DepositId> {
        // an operation's TLV starts with its discriminant: InvoiceFulfill or Batch
        let may = |m: &[u8]| !matches!(m, [0, 1, d, ..] if *d != 33 && *d != 90);
        let held = self.history.iter().rev().filter(|u| may(&u.message));
        let mut paid = held.filter_map(|u| {
            let op = <LedgerOperation as crate::tlv::TlvDecode>::tlv_decode(&u.message).ok()?;
            let mut all = op.leaves().iter().filter_map(invoice_paid);
            all.find(|(paid, _)| paid == id)
        });
        let held = paid.next().map(|(_, by)| by);
        held.or_else(|| self.payments_dropped.get(id).map(|(_, by)| *by))
    }

    /// Whether `by` completed a transfer locked to `sha256(hash)` in the last [`BOUGHT_BLOCKS`], as
    /// far back as `history` goes. Read afresh for each lock: to remember every transfer would
    /// take an entry for each of millions.
    pub fn bought(&self, by: &crate::types::DepositId, hash: &[u8; 32]) -> bool {
        let Some(tip) = self.history.last().map(|u| u.block_height) else {
            return false;
        };
        let script = format!("sha256({})", hex::encode(hash));
        // an operation's TLV starts with its discriminant
        let of = |m: &[u8], d: u8| m.starts_with(&[0, 1, d]);
        let holds = |m: &[u8], what: &[u8]| m.windows(what.len()).any(|w| w == what);
        let decoded = |m: &[u8]| <LedgerOperation as crate::tlv::TlvDecode>::tlv_decode(m).ok();
        // the lock may be as old again as the longest timeout
        let recent = (self.history.iter().rev())
            .take_while(|u| u.block_height.saturating_add(2 * BOUGHT_BLOCKS) >= tip);
        let locks = recent
            .clone()
            .filter(|u| of(&u.message, 70) && holds(&u.message, script.as_bytes()));
        let ids: Vec<[u8; 32]> = locks
            .filter_map(|u| match decoded(&u.message)? {
                LedgerOperation::TransferLock {
                    source_deposit_id,
                    transfer_id,
                    ..
                } if source_deposit_id == *by => Some(transfer_id),
                _ => None,
            })
            .collect();
        !ids.is_empty()
            && recent
                .take_while(|u| u.block_height.saturating_add(BOUGHT_BLOCKS) >= tip)
                .filter(|u| of(&u.message, 71))
                .any(|u| {
                    matches!(decoded(&u.message), Some(LedgerOperation::TransferComplete { transfer_id, .. })
                        if ids.contains(&transfer_id))
                })
    }

    fn check_pending_ids(&self, operation: &LedgerOperation) -> DepositsResult<()> {
        let paid = |id: &[u8; 32]| self.invoice_payer(id);
        let again = || {
            let bought = |by: &crate::types::DepositId, hash: &[u8; 32]| self.bought(by, hash);
            (self.state).repeated_hash_refusal(operation, paid, bought)
        };
        match self.state.pending_id_refusal(operation, paid).or_else(again) {
            None => Ok(()),
            Some(details) => Err(DepositsError::ProtocolViolation {
                violation_type: "pending_id_taken".to_string(),
                details,
            }),
        }
    }

    /// Take the oldest `n` updates out of memory, remembering what they credited. Every cut of
    /// `history` goes through here.
    pub fn drop_history(&mut self, n: usize) {
        if self.history.first().is_some_and(|u| u.sequence_number == 0) {
            // a whole chain: what another had credited is not this one's
            self.credits_dropped.clear();
            self.payments_dropped.clear();
        }
        for u in self.history.drain(..n) {
            let Ok(op) = <LedgerOperation as crate::tlv::TlvDecode>::tlv_decode(&u.message) else {
                continue;
            };
            for leaf in op.leaves() {
                if let Some((id, by)) = invoice_paid(leaf) {
                    self.payments_dropped.insert(id, (u.sequence_number, by));
                }
                if let LedgerOperation::OnchainCredit {
                    txid,
                    vout,
                    funding_address,
                    ..
                } = leaf
                {
                    self.credits_dropped
                        .entry((*txid, *vout, funding_address.clone()))
                        .or_insert(u.sequence_number);
                }
            }
        }
    }

    /// The first sequence at which this ledger credited output `vout` of `txid` (internal byte
    /// order), however long ago: [`crate::fraud::onchain_credit_seq`] over the whole chain.
    pub fn onchain_credit_seq(&self, txid: &[u8; 32], vout: u32) -> Option<u64> {
        let mut shown = *txid;
        shown.reverse();
        let dropped = [*txid, shown].into_iter().filter_map(|t| {
            self.credits_dropped
                .range((t, vout, String::new())..)
                .take_while(|((x, v, _), _)| (*x, *v) == (t, vout))
                .map(|(_, seq)| *seq)
                .min()
        });
        dropped
            .min()
            .or_else(|| crate::fraud::onchain_credit_seq(&self.history, txid, vout))
    }

    /// Whether an `OnchainCredit` on this ledger names `address`, however long ago.
    pub fn credited_address(&self, address: &str) -> bool {
        self.credits_dropped.keys().any(|(_, _, a)| a == address)
            || self.history.iter().any(|u| {
                <LedgerOperation as crate::tlv::TlvDecode>::tlv_decode(&u.message).is_ok_and(|op| {
                    op.leaves().iter().any(|leaf| {
                        matches!(leaf, LedgerOperation::OnchainCredit { funding_address, .. }
                            if funding_address == address)
                    })
                })
            })
    }

    /// Member policy, never judged (a repeated outpoint is no rule break: ledgers were seeded
    /// with hundreds of credits naming one): why we do not cosign `operation`, or `None`. An
    /// `OnchainCredit` that names a funding address is the credit of a payment to an offer
    /// (DEP-10 §Completion), owed once; a second one for the same output and address,
    /// however long ago, is an operator crediting one payment twice. A credit that names no
    /// address (the operator's own word, a seeded balance) is not looked at.
    pub fn repeat_credit_refusal(&self, operation: &LedgerOperation) -> Option<String> {
        fn key(op: &LedgerOperation) -> Option<(&[u8; 32], u32, &str)> {
            match op {
                LedgerOperation::OnchainCredit {
                    txid,
                    vout,
                    funding_address,
                    ..
                } if !funding_address.is_empty() => Some((txid, *vout, funding_address.as_str())),
                _ => None,
            }
        }
        let new: Vec<_> = operation.leaves().iter().filter_map(key).collect();
        if new.is_empty() {
            return None;
        }
        if new.iter().enumerate().any(|(i, k)| new[..i].contains(k)) {
            return Some("refused: one payment credited twice in one update".to_string());
        }
        let dropped = new.iter().find_map(|(txid, vout, address)| {
            self.credits_dropped
                .get(&(**txid, *vout, address.to_string()))
        });
        if let Some(seq) = dropped {
            return Some(format!(
                "refused: the payment this credits was credited at sequence {seq}"
            ));
        }
        self.history.iter().find_map(|u| {
            let op = <LedgerOperation as crate::tlv::TlvDecode>::tlv_decode(&u.message).ok()?;
            op.leaves()
                .iter()
                .filter_map(key)
                .any(|old| new.contains(&old))
                .then(|| {
                    format!(
                        "refused: the payment this credits was credited at sequence {}",
                        u.sequence_number
                    )
                })
        })
    }

    pub fn validate_for_cosign(
        &self,
        operation: &LedgerOperation,
        current_block_height: u32,
    ) -> DepositsResult<()> {
        self.validate_for_cosign_at(operation, current_block_height, current_block_height)
    }

    /// [`validate_for_cosign`](Self::validate_for_cosign) for an update signed at
    /// `update_height`: a lock's timeout is bounded from the height of the update that carries
    /// it (DEP-09 §Transfer Timeout Limits), which every member reads alike, not from each
    /// member's own tip.
    pub fn validate_for_cosign_at(
        &self,
        operation: &LedgerOperation,
        current_block_height: u32,
        update_height: u32,
    ) -> DepositsResult<()> {
        // Quorum policy: a lock must not hold a depositor's funds longer than the strictest
        // member's `max_transfer_timeout_blocks`. Grounds to refuse a cosignature (and for the
        // operator not to build the lock), never to convict. Vector: lock_timeout_cap.json.
        if let Some(why) = self.lock_timeout_refusal(operation, update_height) {
            return Err(DepositsError::ProtocolViolation {
                violation_type: "lock_timeout_exceeds_max".to_string(),
                details: why,
            });
        }

        self.check_pending_ids(operation)?;
        self.validate_operation(operation)?;

        if let Some(why) = self.repeat_credit_refusal(operation) {
            return Err(DepositsError::ProtocolViolation {
                violation_type: "repeat_onchain_credit".to_string(),
                details: why,
            });
        }

        // An unknown ruleset (or none yet) keeps "fatal at expiry"; every
        // registered ruleset anchors its tiers to quorum_expiry, so the
        // DEP-05 §Lifecycle cascade applies.
        if crate::ruleset::lookup(&self.state.active_ruleset_name).is_none() {
            if let Some(expiry) = self.state.quorum_expiry {
                if current_block_height > expiry
                    && self.state.quorum_state == deposits_protocol::QuorumState::Active
                {
                    return Err(DepositsError::ProtocolViolation {
                        violation_type: "post_expiry_cosign_refused".to_string(),
                        details: format!(
                            "Quorum expired at block {}; current {}. Legacy ruleset \
                             cosigners refuse to sign past expiry — the operator \
                             must rotate before the deadline. Migrate to \
                             `cltv-offset-v2` for the degraded self-rescue path.",
                            expiry, current_block_height
                        ),
                    });
                }
            }
            return Ok(());
        }

        // cltv-offset-v2 cascade: refuse only what the helper refuses.
        // Value-moving ops past expiry → refused. Establishment ops at
        // every tier (including Tier 3 / operator-alone) → permitted.
        let req = deposits_protocol::cosign_threshold::cosign_requirement(
            &self.state,
            operation,
            current_block_height,
        );
        if !req.allowed {
            return Err(DepositsError::ProtocolViolation {
                violation_type: "uncosignable_op_at_tier".to_string(),
                details: req.reason,
            });
        }

        Ok(())
    }
}

// ============================================================================
// Stateless Validation Utilities
// ============================================================================

/// Stateless validation utilities for ledgers.
///
/// All methods take `&Ledger` and don't mutate anything. This struct provides
/// pre-flight checks and validation without modifying ledger state.
pub struct LedgerValidator;

impl LedgerValidator {
    /// Check if an operation can be appended to the ledger.
    ///
    /// Validates business rules without mutating the ledger.
    pub fn can_append_operation(
        ledger: &Ledger,
        operation: &LedgerOperation,
    ) -> DepositsResult<()> {
        match operation {
            LedgerOperation::DepositOpen { deposit_id, .. } => {
                // Validate: deposit must not already exist
                if ledger.state.deposits.contains_key(deposit_id) {
                    return Err(DepositsError::ProtocolViolation {
                        violation_type: "duplicate_deposit".to_string(),
                        details: format!(
                            "Deposit already exists for id {}",
                            hex::encode(deposit_id)
                        ),
                    });
                }
            }
            LedgerOperation::DepositClose { deposit_id, .. } => {
                // Validate: deposit must exist and have zero balance
                if let Some(deposit) = ledger.state.deposits.get(deposit_id) {
                    if deposit.balance != 0 {
                        return Err(DepositsError::NonZeroBalance {
                            balance: deposit.balance,
                        });
                    }
                    if !deposit.invoices.is_empty() {
                        return Err(DepositsError::OutstandingInvoices {
                            count: deposit.invoices.len(),
                        });
                    }
                } else {
                    return Err(DepositsError::DepositNotFound);
                }
            }
            LedgerOperation::LedgerClose => {
                // Validate: no deposits remaining
                if !ledger.state.deposits.is_empty() {
                    return Err(DepositsError::ProtocolViolation {
                        violation_type: "ledger_close_with_deposits".to_string(),
                        details: format!(
                            "Cannot close ledger with {} active deposits",
                            ledger.state.deposits.len()
                        ),
                    });
                }
            }
            _ => {
                // Other operations validated in apply_operation
            }
        }
        Ok(())
    }

    /// Find the length of the valid chain.
    ///
    /// Walks the chain from genesis, returns index of first invalid update
    /// (or len if all valid).
    pub fn find_valid_chain_length(ledger: &Ledger) -> usize {
        let mut expected_previous_hash = [0u8; 32];

        for (i, update) in ledger.history.iter().enumerate() {
            // Check sequence number
            if update.sequence_number != i as u64 {
                return i;
            }

            // Check previous hash
            if update.previous_hash != expected_previous_hash {
                return i;
            }

            // Next update's `previous_hash` references this update's
            // `chain_hash()` (which folds in `operator_signature`), NOT
            // `content_hash`. See `commit_staged`.
            expected_previous_hash = update.chain_hash();
        }

        ledger.history.len()
    }

    /// Get the total balance across all deposits (balance + locked, per DEP-05).
    pub fn total_balance(ledger: &Ledger) -> u64 {
        ledger.state.total_deposit_balance()
    }

    /// Get total locked balance across all deposits.
    pub fn total_locked_balance(ledger: &Ledger) -> u64 {
        ledger
            .state
            .deposits
            .values()
            .map(|d| d.locked_balance)
            .sum()
    }

    /// Calculate minimum required reserves.
    ///
    /// In the 100%+100% backing model:
    /// - Reserves in this channel must be >= 100% of deposits
    /// - Collateral in other channels provides additional 100% security
    pub fn calculate_minimum_reserves(ledger: &Ledger) -> u64 {
        let total_deposits = Self::total_balance(ledger);
        // Add pending invoices calculation when tracked
        let max_outstanding_invoice = 0u64;

        // 100% of deposits + max outstanding invoice
        total_deposits.saturating_add(max_outstanding_invoice)
    }

    /// Check if the ledger has sufficient reserves for current deposits.
    pub fn has_sufficient_reserves(ledger: &Ledger) -> bool {
        ledger.state.reserves_amount >= Self::calculate_minimum_reserves(ledger)
    }

    /// Calculate excess reserves above the minimum requirement.
    pub fn excess_reserves(ledger: &Ledger) -> u64 {
        let min_required = Self::calculate_minimum_reserves(ledger);
        ledger.state.reserves_amount.saturating_sub(min_required)
    }

    // ========================================================================
    // Collateral Validation Methods
    // ========================================================================

    /// Validate reserves are sufficient for a given deposit liability.
    ///
    /// Obligations must not exceed reserves.
    ///
    /// Returns Ok if reserves are sufficient, Err with details if not.
    pub fn validate_collateral_for_liability(
        ledger: &Ledger,
        deposit_liability: u64,
        _current_block: u32,
        _max_attestation_age_blocks: u32,
    ) -> DepositsResult<()> {
        if ledger.state.reserves_amount < deposit_liability {
            return Err(DepositsError::InsufficientReserves {
                required: deposit_liability,
                available: ledger.state.reserves_amount,
            });
        }

        Ok(())
    }

    /// Check if a collateral decrease is allowed.
    ///
    /// Collateral decreases are not allowed within the reporting period
    /// after an increase, to prevent gaming the system.
    pub fn can_decrease_collateral(
        _ledger: &Ledger,
        _current_block: u32,
        _reporting_period_blocks: u32,
    ) -> bool {
        // TODO: Track last collateral increase block in state if needed
        true
    }

    // ========================================================================
    // Hash Chain Validation Methods
    // ========================================================================

    /// Find the sequence number for a given hash in the ledger history.
    ///
    /// Returns None if the hash is not found in the history.
    pub fn find_hash_sequence(ledger: &Ledger, target_hash: &[u8; 32]) -> Option<u64> {
        // Zero hash represents genesis (before any updates)
        if target_hash == &[0u8; 32] {
            return Some(0);
        }

        // Search through history for matching hash
        for update in &ledger.history {
            if update.content_hash == *target_hash {
                return Some(update.sequence_number);
            }
        }

        None
    }

    /// Check if a hash exists in the ledger chain and is >= the committed hash.
    ///
    /// A hash is valid for reserves if:
    /// 1. It exists in the update chain, AND
    /// 2. Its sequence number is >= the committed hash's sequence number
    ///
    /// This is used to validate UpdateReserves operations to ensure
    /// they reference a valid ledger state that hasn't been rolled back.
    pub fn is_valid_reserves_hash(
        ledger: &Ledger,
        target_hash: &[u8; 32],
        committed_hash: &[u8; 32],
    ) -> bool {
        // Zero hash means no commitment yet - any valid hash is acceptable
        let is_zero_committed = committed_hash == &[0u8; 32];

        // Find the sequence number of the target hash
        let target_seq = match Self::find_hash_sequence(ledger, target_hash) {
            Some(seq) => seq,
            None => return false, // Hash doesn't exist in chain
        };

        // If no prior commitment, any existing hash is valid
        if is_zero_committed {
            return true;
        }

        // Find the sequence number of the committed hash
        match Self::find_hash_sequence(ledger, committed_hash) {
            Some(committed_seq) => target_seq >= committed_seq,
            None => {
                // Committed hash not found - this shouldn't happen but be safe
                false
            }
        }
    }

    /// Check if the partner's ACK is up to date with the current ledger state.
    /// ACK tracking was removed with legacy Lightning fields — always returns true.
    pub fn is_partner_ack_current(_ledger: &Ledger) -> bool {
        true
    }

    /// Check if the channel commitment is up to date with the current ledger state.
    /// Commitment tracking was removed with legacy Lightning fields — always returns true.
    pub fn is_commitment_current(_ledger: &Ledger) -> bool {
        true
    }

    /// Get the sequence number difference between current state and partner's ACK.
    ///
    /// Returns 0 — ACK tracking was removed with the legacy Lightning protocol fields.
    pub fn unacked_update_count(_ledger: &Ledger) -> u64 {
        0
    }
}

// ============================================================================
// Ledger Manager
// ============================================================================

/// Complex multi-step operations for ledgers.
///
/// Wraps a ledger and provides convenience methods for multi-update sequences
/// like reserves topup before credit, reducing reserves to minimum, etc.
pub struct LedgerManager {
    ledger: Ledger,
}

impl LedgerManager {
    /// Create a new manager for an existing ledger.
    pub fn new(ledger: Ledger) -> Self {
        Self { ledger }
    }

    /// Create a new ledger as operator.
    pub fn create_as_operator(
        operator_key: PublicKey,
        reserves_key: String,
        genesis_block: u32,
    ) -> Self {
        Self::new(Ledger::new_as_operator(
            operator_key,
            reserves_key,
            genesis_block,
        ))
    }

    /// Create a new ledger as partner.
    pub fn create_as_partner(
        operator_key: PublicKey,
        reserves_key: String,
        genesis_block: u32,
    ) -> Self {
        Self::new(Ledger::new_as_partner(
            operator_key,
            reserves_key,
            genesis_block,
        ))
    }

    /// Get a reference to the underlying ledger.
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// Get a mutable reference to the underlying ledger.
    pub fn ledger_mut(&mut self) -> &mut Ledger {
        &mut self.ledger
    }

    /// Consume the manager and return the underlying ledger.
    pub fn into_ledger(self) -> Ledger {
        self.ledger
    }

    // ========================================================================
    // Reserves Management
    // ========================================================================

    /// Calculate reserves needed for a given credit amount.
    ///
    /// Returns the reserves needed to cover current deposits plus the new credit.
    pub fn reserves_needed_for_credit(&self, credit_amount: u64) -> u64 {
        let current_balance = LedgerValidator::total_balance(&self.ledger);
        current_balance.saturating_add(credit_amount)
    }

    /// Check if reserves topup is needed before a credit.
    ///
    /// Returns Some(required_amount) if topup is needed, None otherwise.
    pub fn reserves_topup_needed(&self, credit_amount: u64) -> Option<u64> {
        let required = self.reserves_needed_for_credit(credit_amount);
        if self.ledger.reserves_amount() < required {
            Some(required)
        } else {
            None
        }
    }

    /// Calculate excess reserves that can be withdrawn.
    ///
    /// Returns the amount of reserves above the minimum requirement.
    pub fn excess_reserves(&self) -> u64 {
        LedgerValidator::excess_reserves(&self.ledger)
    }

    /// Calculate minimum required reserves.
    pub fn minimum_reserves(&self) -> u64 {
        LedgerValidator::calculate_minimum_reserves(&self.ledger)
    }

    // ========================================================================
    // Collateral Management
    // ========================================================================

    /// Check if collateral decrease is allowed.
    ///
    /// Decreases are not allowed within the reporting period after an increase.
    pub fn can_decrease_collateral(
        &self,
        current_block: u32,
        reporting_period_blocks: u32,
    ) -> bool {
        LedgerValidator::can_decrease_collateral(
            &self.ledger,
            current_block,
            reporting_period_blocks,
        )
    }

    /// Validate collateral is sufficient for current deposits.
    pub fn validate_collateral(
        &self,
        current_block: u32,
        max_attestation_age_blocks: u32,
    ) -> DepositsResult<()> {
        let deposit_liability = LedgerValidator::total_balance(&self.ledger);
        LedgerValidator::validate_collateral_for_liability(
            &self.ledger,
            deposit_liability,
            current_block,
            max_attestation_age_blocks,
        )
    }

    /// Get total collateral (reserves amount).
    pub fn total_collateral(&self, _current_block: u32, _max_age_blocks: u32) -> u64 {
        self.ledger.state.reserves_amount
    }

    // ========================================================================
    // Hash Chain Management
    // ========================================================================

    /// Check if partner ACK is current.
    pub fn is_partner_synced(&self) -> bool {
        LedgerValidator::is_partner_ack_current(&self.ledger)
    }

    /// Check if commitment is current.
    pub fn is_commitment_synced(&self) -> bool {
        LedgerValidator::is_commitment_current(&self.ledger)
    }

    /// Get count of unacked updates.
    pub fn unacked_count(&self) -> u64 {
        LedgerValidator::unacked_update_count(&self.ledger)
    }

    /// Validate a hash for reserves update.
    pub fn is_valid_reserves_hash(&self, target_hash: &[u8; 32]) -> bool {
        // No commitment tracking — any valid hash in the chain is acceptable
        LedgerValidator::is_valid_reserves_hash(&self.ledger, target_hash, &[0u8; 32])
    }

    // ========================================================================
    // Update Handling
    // ========================================================================

    /// Append a signed update with out-of-order support.
    pub fn append_update(&mut self, update: SignedLedgerUpdate) -> usize {
        self.ledger.append_signed_update(update)
    }

    /// Get pending update count.
    pub fn pending_count(&self) -> usize {
        self.ledger.pending_count()
    }

    /// Check if there are gaps in updates.
    pub fn has_gaps(&self) -> bool {
        self.ledger.has_gaps()
    }

    // ========================================================================
    // Factory Methods
    // ========================================================================

    /// Create a new empty ledger without any operations.
    ///
    /// This creates a new ledger in its initial state. The genesis hash is `[0u8; 32]`
    /// since no operations have been applied yet.
    ///
    /// Use this when initializing a ledger from a handshake message (like `LedgerOpenRequest`)
    /// where the handshake itself is not recorded as a ledger operation.
    pub fn create_empty_ledger(
        operator_key: PublicKey,
        reserves_key: String,
        role: LedgerRole,
        quorum_members: Vec<crate::types::QuorumMember>,
        genesis_block: u32,
    ) -> (Self, [u8; 32]) {
        let ledger = Ledger::new(
            operator_key,
            reserves_key,
            role,
            quorum_members,
            genesis_block,
        );
        let genesis_hash = ledger.state.chain_tip_hash; // Initial hash from LedgerState::new()
        (Self::new(ledger), genesis_hash)
    }

    /// Create a new ledger with the given genesis operation.
    ///
    /// This creates a new ledger, applies the genesis operation as the first update,
    /// and returns the manager along with the genesis hash.
    pub fn create_ledger(
        operator_key: PublicKey,
        reserves_key: String,
        role: LedgerRole,
        quorum_members: Vec<crate::types::QuorumMember>,
        genesis_block: u32,
        genesis_operation: LedgerOperation,
    ) -> DepositsResult<(Self, [u8; 32])> {
        // Create the base ledger
        let mut ledger = Ledger::new(
            operator_key,
            reserves_key,
            role,
            quorum_members,
            genesis_block,
        );

        // Apply the genesis operation
        let update = ledger.apply_operation(&genesis_operation)?;
        let genesis_hash = update.content_hash;

        Ok((Self::new(ledger), genesis_hash))
    }

    // ========================================================================
    // Composite Operations
    // ========================================================================

    /// Credit a payment with automatic reserves topup if needed.
    ///
    /// If the current reserves are insufficient, this will first apply a
    /// reserves increase, then apply the credit.
    ///
    /// The credit_operation must be an `InvoiceCredit` or `OnchainCredit` variant.
    pub fn credit_payment_with_reserves_topup(
        &mut self,
        credit_operation: LedgerOperation,
    ) -> DepositsResult<Vec<[u8; 32]>> {
        // Extract the credit amount from the operation
        let credit_amount = match &credit_operation {
            LedgerOperation::InvoiceCredit { amount, .. } => *amount,
            LedgerOperation::OnchainCredit { amount, .. } => *amount,
            _ => {
                return Err(DepositsError::InvalidReservesDecrease(
                    "Expected InvoiceCredit or OnchainCredit operation".to_string(),
                ))
            }
        };

        let mut hashes = Vec::new();

        // Check if reserves topup is needed — directly adjust reserves amount
        // (ReservesIncrease operation was removed; reserves are now set at LedgerOpen
        // and updated at QuorumBegin)
        if let Some(required_amount) = self.reserves_topup_needed(credit_amount) {
            self.ledger.state.reserves_amount = required_amount;
        }

        // Apply the credit operation
        let credit_update = self.ledger.apply_operation(&credit_operation)?;
        hashes.push(credit_update.content_hash);

        Ok(hashes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::FeeStructure;

    fn test_pubkey() -> PublicKey {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[1u8; 32]).unwrap();
        PublicKey::from_secret_key(&secp, &sk)
    }

    fn test_pubkey_2() -> PublicKey {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[2u8; 32]).unwrap();
        PublicKey::from_secret_key(&secp, &sk)
    }

    /// A node keeps the newest updates in memory: the tail it holds is indexed by sequence, not by
    /// position, when an update is appended, repeated or fills a gap.
    #[test]
    fn a_history_that_lost_its_front_is_appended_to_by_sequence() {
        let update = |seq: u64, mark: u8| SignedLedgerUpdate {
            message: vec![mark],
            message_type: 0,
            operator_id: test_pubkey(),
            ledger_id: [0; 32],
            sequence_number: seq,
            previous_hash: [0; 32],
            content_hash: [mark; 32],
            block_height: 0,
            block_hash: [0; 32],
            operator_signature: [0; 64],
            cosignatures: Vec::new(),
        };
        let mut l = Ledger::new_as_operator(test_pubkey(), "r".into(), 0);
        l.history = (7..10).map(|s| update(s, 0)).collect();
        assert_eq!(l.append_signed_update(update(11, 0)), 0, "ahead of a gap");
        assert_eq!(l.append_signed_update(update(10, 0)), 2, "fills it");
        l.append_signed_update(update(8, 1));
        l.append_signed_update(update(1, 1));
        let held: Vec<_> = l.history.iter().map(|u| (u.sequence_number, u.message[0])).collect();
        assert_eq!(held, [(7, 0), (8, 1), (9, 0), (10, 0), (11, 0)]);
    }

    /// DEP-05 "When a quorum_expired dispute ends" / DEP-06 "Losers yield": where a
    /// DisputeYield is valid, against the vector shared with cl-deposits. Each case's `ops`
    /// are appended through the real path (`append_operation_with_block`: the state gate and
    /// the op rules), then one DisputeYield.
    /// The fork's ops of a `claim_after_yield.json` case, through the real append path.
    fn cay_fork(case: &serde_json::Value, me: PublicKey, other: PublicKey) -> Ledger {
        let name = case["name"].as_str().unwrap();
        let mut ledger = Ledger::new_as_operator(me, other.to_string(), 0);
        ledger.state.quorum_state = QuorumState::Active;
        ledger.state.active_ruleset_name = case["ruleset"].as_str().unwrap().to_string();
        let arm = |commit: u8, round: Option<u32>| LedgerOperation::DisputeArmed {
            armed_block: 100,
            commitment_hash: [commit; 20],
            target_reserves: "t".into(),
            replacement_collateral: Some(crate::messages::ReplacementCollateral {
                txid: [3; 32],
                vout: 0,
                amount: 50_000,
            }),
            rearm_round: round,
        };
        for o in case["ops"].as_array().unwrap() {
            let op = match o["op"].as_str().unwrap() {
                "enter" => LedgerOperation::DisputeEnter {
                    last_valid_sequence: 0,
                    reason: o["reason"].as_str().unwrap().into(),
                    anchor_block_hash: None,
                    anchor_block_height: None,
                    fraud_proof_hash: None,
                    fraud_proof: None,
                },
                "arm" => arm(0x11, None),
                "arm_round_2" => arm(0x22, Some(2)),
                "yield" => LedgerOperation::dispute_yield(),
                other => panic!("{name}: unknown op {other}"),
            };
            ledger
                .append_operation_with_block(op, 100, [0u8; 32])
                .unwrap_or_else(|e| panic!("{name}: setup op {o} refused: {e:?}"));
        }
        ledger
    }

    /// DEP-06 "A claim after the claimant's own yield" (ruled 2026-11-23, the advantage rule),
    /// `claim_after_yield.json` (shared with cl-deposits and the spec), the fold half: the fork
    /// is `self`'s (its `parent_pubkey`); after its ops, one acquire by `self` or another
    /// participant, taken (`accept`, custodian of record its author) or refused. The binding
    /// half is deposits-node's `claim_after_yield_matches_the_shared_vector`.
    #[test]
    fn claim_after_yield_fold_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/claim_after_yield.json")).unwrap();
        let (me, other) = (test_pubkey(), test_pubkey_2());
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() >= 8);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let mut ledger = cay_fork(case, me, other);
            assert_eq!(ledger.state.parent_pubkey, me, "{name}");
            let custodian = if case["acquire_by"] == "self" { me } else { other };
            let got = ledger.append_operation_with_block(
                LedgerOperation::DisputeAcquire {
                    new_custodian: custodian,
                    claim_txid: [4; 32],
                    new_reserves_address: String::new(),
                    confiscation_txid: None,
                },
                100,
                [0u8; 32],
            );
            assert_eq!(
                if got.is_ok() { "accept" } else { "reject" },
                case["fold"].as_str().unwrap(),
                "{name}: {got:?}"
            );
            if got.is_ok() {
                assert_eq!(ledger.state.operator_key, custodian, "{name}: custodian of record");
                assert_eq!(ledger.state.dispute_state, deposits_protocol::DisputeState::Normal);
            }
        }
    }

    /// DEP-06 "What a yield must say" (`yield-evidence-v9`), `yield_evidence.json`, the fold
    /// half: an entered, armed fork under the case's ruleset takes the case's yield or refuses
    /// it (under v9, exactly one reason; earlier rulesets, any). The judge half is
    /// deposits-node's `yield_evidence_matches_the_shared_vector`.
    #[test]
    fn yield_evidence_fold_vector() {
        use bitcoin::hashes::Hash as _;
        use std::str::FromStr as _;
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/yield_evidence.json")).unwrap();
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() >= 35);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let r = &case["reasons"];
            let txid = |k: &str| {
                r[k].as_str()
                    .map(|t| bitcoin::Txid::from_str(t).unwrap().to_byte_array())
            };
            let hash = |k: &str| -> Option<[u8; 32]> {
                r[k].as_str()
                    .map(|h| hex::decode(h).unwrap().try_into().unwrap())
            };
            let reestablished = hash("reestablished");
            let mut l = Ledger::new_as_operator(test_pubkey(), test_pubkey_2().to_string(), 0);
            l.state.quorum_state = QuorumState::Active;
            l.state.active_ruleset_name = case["ruleset"].as_str().unwrap().to_string();
            for op in [
                LedgerOperation::DisputeEnter {
                    last_valid_sequence: 0,
                    reason: "equivocation".into(),
                    anchor_block_hash: None,
                    anchor_block_height: None,
                    fraud_proof_hash: None,
                    fraud_proof: None,
                },
                LedgerOperation::DisputeArmed {
                    armed_block: 100,
                    commitment_hash: [1; 20],
                    target_reserves: "t".into(),
                    replacement_collateral: None,
                    rearm_round: None,
                },
            ] {
                l.append_operation_with_block(op, 100, [0; 32]).unwrap();
            }
            let got = l.append_operation_with_block(
                LedgerOperation::DisputeYield {
                    lost_to: txid("lost_to"),
                    reestablished,
                    excluded_by: txid("excluded_by"),
                    superseded_by: hash("superseded_by"),
                },
                100,
                [0; 32],
            );
            assert_eq!(
                if got.is_ok() { "accept" } else { "reject" },
                case["fold"].as_str().unwrap(),
                "{name}: {got:?}"
            );
        }
    }

    #[test]
    fn dispute_yield_states_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/dispute_yield_states.json"))
                .unwrap();
        let state_name = |s: deposits_protocol::DisputeState| match s {
            deposits_protocol::DisputeState::Normal => "normal",
            deposits_protocol::DisputeState::Disputed => "disputed",
            deposits_protocol::DisputeState::Armed => "armed",
            deposits_protocol::DisputeState::Tombstoned => "tombstoned",
        };
        let arm =
            |commit: u8, collateral: bool, round: Option<u32>| LedgerOperation::DisputeArmed {
                armed_block: 100,
                commitment_hash: [commit; 20],
                target_reserves: "t".into(),
                replacement_collateral: collateral.then_some(
                    crate::messages::ReplacementCollateral {
                        txid: [3; 32],
                        vout: 0,
                        amount: 50_000,
                    },
                ),
                rearm_round: round,
            };
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() >= 10, "every dispute state, armed and un-armed");
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let mut ledger = Ledger::new_as_operator(test_pubkey(), test_pubkey_2().to_string(), 0);
            ledger.state.quorum_state = QuorumState::Active;
            for o in case["ops"].as_array().unwrap() {
                let op = match o["op"].as_str().unwrap() {
                    "enter" => LedgerOperation::DisputeEnter {
                        last_valid_sequence: 0,
                        reason: o["reason"].as_str().unwrap().into(),
                        anchor_block_hash: None,
                        anchor_block_height: None,
                        fraud_proof_hash: None,
                        fraud_proof: None,
                    },
                    "arm" => arm(0x11, true, None),
                    "arm_bare" => arm(0x11, false, None),
                    "arm_round_2" => arm(0x22, true, Some(2)),
                    "yield" => LedgerOperation::dispute_yield(),
                    "acquire" => LedgerOperation::DisputeAcquire {
                        new_custodian: test_pubkey_2(),
                        claim_txid: [4; 32],
                        new_reserves_address: String::new(),
                        confiscation_txid: None,
                    },
                    other => panic!("{name}: unknown op {other}"),
                };
                ledger
                    .append_operation_with_block(op, 100, [0u8; 32])
                    .unwrap_or_else(|e| panic!("{name}: setup op {o} refused: {e:?}"));
            }
            assert_eq!(
                state_name(ledger.state.dispute_state),
                case["state_before"].as_str().unwrap(),
                "{name}: state before the yield"
            );
            let got =
                ledger.append_operation_with_block(LedgerOperation::dispute_yield(), 100, [0u8; 32]);
            assert_eq!(
                if got.is_ok() { "accept" } else { "reject" },
                case["yield"].as_str().unwrap(),
                "{name}: {got:?}"
            );
            if let Some(after) = case["state_after"].as_str() {
                assert_eq!(
                    state_name(ledger.state.dispute_state),
                    after,
                    "{name}: state after"
                );
            }
        }
    }

    /// DEP-03 re-arm shape and DEP-06 Phase 4 re-arm rounds (TLV 366), against the vector
    /// shared with cl-deposits: `prior` is the fork's latest arm, then an optional yield or
    /// acquire, then `next` must be taken (the state gate and the arm rules) or refused.
    #[test]
    fn rearm_vector() {
        use crate::tlv::TlvEncode;
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/dispute_rearm.json")).unwrap();
        let arm = |c: &serde_json::Value| LedgerOperation::DisputeArmed {
            armed_block: 100,
            commitment_hash: hex::decode(c["commitment"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            target_reserves: "t".into(),
            replacement_collateral: c["collateral"].as_bool().unwrap().then_some(
                crate::messages::ReplacementCollateral {
                    txid: [3; 32],
                    vout: 0,
                    amount: 50_000,
                },
            ),
            rearm_round: c["round"].as_u64().map(|r| r as u32),
        };
        let cases = v["cases"].as_array().unwrap();
        assert!(
            cases.len() >= 13,
            "the vector carries the re-arm round cases"
        );
        for case in cases {
            let mut ledger = Ledger::new_as_operator(test_pubkey(), test_pubkey_2().to_string(), 0);
            ledger.state.quorum_state = QuorumState::Active;
            if let Some(r) = case["ruleset"].as_str() {
                ledger.state.active_ruleset_name = r.to_string();
            }
            ledger.state.dispute_state = deposits_protocol::DisputeState::Armed;
            ledger.state.arm_round = Some(case["prior"]["round"].as_u64().unwrap_or(1) as u32);
            if case["yield_between"].as_bool() == Some(true) {
                ledger.state.dispute_state = deposits_protocol::DisputeState::Tombstoned;
            }
            if case["acquire_between"].as_bool() == Some(true) {
                ledger.state.dispute_state = deposits_protocol::DisputeState::Normal;
            }
            ledger.history = vec![SignedLedgerUpdate {
                message: arm(&case["prior"]).tlv_encode(),
                message_type: 1,
                operator_id: test_pubkey(),
                ledger_id: [9u8; 32],
                sequence_number: 5,
                previous_hash: [0u8; 32],
                content_hash: [5u8; 32],
                block_height: 100,
                block_hash: [0u8; 32],
                operator_signature: [7u8; 64],
                cosignatures: Vec::new(),
            }];
            if case["enter_between"].as_bool() == Some(true) {
                ledger
                    .append_operation_with_block(
                        LedgerOperation::DisputeEnter {
                            last_valid_sequence: 6,
                            reason: "equivocation".into(),
                            anchor_block_hash: None,
                            anchor_block_height: None,
                            fraud_proof_hash: None,
                            fraud_proof: None,
                        },
                        100,
                        [0u8; 32],
                    )
                    .unwrap();
            }
            let next = arm(&case["next"]);
            let got = if ledger.dispute_state_allows(&next) {
                ledger.validate_operation(&next)
            } else {
                Err(DepositsError::ProtocolViolation {
                    violation_type: "dispute_state_violation".into(),
                    details: format!("{:?}", ledger.state.dispute_state),
                })
            };
            assert_eq!(
                got.is_ok(),
                case["ok"].as_bool().unwrap(),
                "{}: {:?}",
                case["name"],
                got
            );
        }
    }

    #[test]
    fn test_ledger_creation() {
        let op = test_pubkey();
        let partner = test_pubkey_2();
        let ledger = Ledger::new_as_operator(op, partner.to_string(), 0);

        assert_eq!(ledger.role, LedgerRole::Operator);
        assert_eq!(ledger.sequence(), 0);
        assert_eq!(ledger.total_deposit_balance(), 0);
    }

    #[test]
    fn test_reserves_set_at_open() {
        let op_key = test_pubkey();
        let partner = test_pubkey_2();
        let mut ledger = Ledger::new(op_key, partner.to_string(), LedgerRole::Operator, vec![], 0);

        // Set reserves via LedgerOpen
        let open = LedgerOperation::LedgerOpen {
            operator_id: op_key,
            reserves_id: "bcrt1q...".to_string(),
            genesis_block: 0,
            reserves_amount: 100_000,
            collateral_amount: 0,
            protocol_version: None,
        };

        let update = ledger.apply_operation(&open).unwrap();
        assert_eq!(update.sequence_number, 1);
        assert_eq!(ledger.reserves_amount(), 100_000);
    }

    /// What an operator builds outside the cosigned stage (its dispute's forks, an entry) is folded
    /// as a judge folds it: a balance commitment that is not the state after its operation is not
    /// built, and nothing changes (DEP-02 §"No successor state"; fold-stops (c)).
    #[test]
    fn an_operator_does_not_build_a_commitment_its_judge_refuses() {
        use crate::messages::BalanceCommitment;
        let mut ledger = Ledger::new_as_operator(test_pubkey(), test_pubkey_2().to_string(), 0);
        ledger.state.reserves_amount = 100_000_000;
        let descriptor = format!("pk({})", hex::encode(test_pubkey_2().serialize()));
        let deposit_id = crate::types::compute_deposit_id(&descriptor);
        ledger
            .append_operation_with_block(
                LedgerOperation::DepositOpen {
                    deposit_id,
                    descriptor,
                    fees: Some(FeeStructure::default()),
                    transfer_fees: None,
                    payment_hash: None,
                    invoice: None,
                    cosigner_guarantee_signature: None,
                    receive_requires_sig: false,
                    fee_change_after_blocks: None,
                    fee_change_notice_blocks: None,
                    fee_change_limit_bps: None,
                    commitment: None,
                },
                1,
                [0; 32],
            )
            .unwrap();
        let credit = |balance_after| LedgerOperation::InvoiceCredit {
            payment_hash: [0u8; 32],
            deposit_id,
            amount: 50_000,
            invoice_id: "inv1".to_string(),
            sequence_number: 1,
            wallet_authorization: None,
            commitment: Some(BalanceCommitment { balance_after, locked_after: 0 }),
        };
        let before = ledger.state.clone();
        let r = ledger.append_operation_with_block(credit(50_001), 1, [0; 32]);
        assert!(r.as_ref().is_err_and(|e| e.to_string().contains("BalanceCommitmentMismatch")), "{r:?}");
        assert_eq!(ledger.state, before, "and changes nothing");
        ledger.append_operation_with_block(credit(50_000), 1, [0; 32]).unwrap();
        assert_eq!(ledger.state.deposits[&deposit_id].balance, 50_000);
    }

    #[test]
    fn test_deposit_lifecycle() {
        let op_key = test_pubkey();
        let partner = test_pubkey_2();
        let mut ledger = Ledger::new_as_operator(op_key, partner.to_string(), 0);

        // Set reserves directly on state (reserves are now set at LedgerOpen)
        ledger.state.reserves_amount = 100_000;

        // Open deposit
        let user = test_pubkey_2();
        let descriptor = format!("pk({})", hex::encode(user.serialize()));
        let deposit_id = crate::types::compute_deposit_id(&descriptor);
        ledger
            .apply_operation(&LedgerOperation::DepositOpen {
                deposit_id,
                descriptor: descriptor.clone(),
                fees: Some(FeeStructure::default()),
                transfer_fees: None,
                payment_hash: None,
                invoice: None,
                cosigner_guarantee_signature: None,
                receive_requires_sig: false,
                fee_change_after_blocks: None,
                fee_change_notice_blocks: None,
                fee_change_limit_bps: None,
                commitment: None,
            })
            .unwrap();

        assert_eq!(ledger.state.deposits.len(), 1);

        // Credit deposit
        ledger
            .apply_operation(&LedgerOperation::InvoiceCredit {
                payment_hash: [0u8; 32],
                deposit_id,
                amount: 50_000,
                invoice_id: "inv1".to_string(),
                sequence_number: 1,
                wallet_authorization: None,
                commitment: None,
            })
            .unwrap();

        assert_eq!(
            ledger.state.deposits.get(&deposit_id).unwrap().balance,
            50_000
        );
    }

    #[test]
    fn incoming_update_classified_against_the_tip() {
        let op = test_pubkey();
        let mut ledger = Ledger::new_as_operator(op, test_pubkey_2().to_string(), 0);
        let applied = ledger
            .apply_operation(&LedgerOperation::LedgerOpen {
                operator_id: op,
                reserves_id: "bcrt1q...".to_string(),
                genesis_block: 0,
                reserves_amount: 100_000,
                collateral_amount: 0,
                protocol_version: None,
            })
            .unwrap();
        let tip = SignedLedgerUpdate {
            message: vec![1, 2, 3],
            message_type: 1,
            operator_id: op,
            ledger_id: [9u8; 32],
            sequence_number: applied.sequence_number,
            previous_hash: applied.previous_hash,
            content_hash: [5u8; 32],
            block_height: 0,
            block_hash: [0u8; 32],
            operator_signature: [7u8; 64],
            cosignatures: Vec::new(),
        };
        ledger.history = vec![tip.clone()];
        let at = |seq: u64, prev: [u8; 32]| SignedLedgerUpdate {
            sequence_number: seq,
            previous_hash: prev,
            ..tip.clone()
        };
        let next = tip.sequence_number + 1;
        let linked = tip.chain_hash();
        let mut other = linked;
        other[0] ^= 0xFF;

        assert_eq!(ledger.classify_incoming_update(&tip), IncomingUpdate::Past);
        assert_eq!(
            ledger.classify_incoming_update(&at(next, linked)),
            IncomingUpdate::Next
        );
        assert_eq!(
            ledger.classify_incoming_update(&at(next, other)),
            IncomingUpdate::Unlinked
        );
        assert_eq!(
            ledger.classify_incoming_update(&at(next + 4, linked)),
            IncomingUpdate::Skip
        );
        assert_eq!(
            ledger.classify_incoming_update(&at(next + 4, other)),
            IncomingUpdate::Gap
        );
        // A content_hash is not a link: only chain_hash names the predecessor.
        assert_eq!(
            ledger.classify_incoming_update(&at(next + 4, tip.content_hash)),
            IncomingUpdate::Gap
        );

        // Only the skip is reported: it is the chain fault the verifier proves.
        assert!(ledger
            .validate_incoming_update_hash_chain(&at(next, linked))
            .is_ok());
        assert!(ledger
            .validate_incoming_update_hash_chain(&at(next, other))
            .is_ok());
        assert!(ledger
            .validate_incoming_update_hash_chain(&at(next + 4, other))
            .is_ok());
        assert!(matches!(
            ledger.validate_incoming_update_hash_chain(&at(next + 4, linked)),
            Err(DepositsError::ProtocolViolation { violation_type, .. }) if violation_type == "sequence_skip"
        ));
    }

    #[test]
    fn test_hash_chain() {
        let op = test_pubkey();
        let partner = test_pubkey_2();
        let mut ledger = Ledger::new_as_operator(op, partner.to_string(), 0);

        let initial_hash = ledger.hash();
        assert_eq!(initial_hash, [0u8; 32]);

        // Apply a LedgerOpen with reserves to change the hash
        let op_key = test_pubkey();
        let open = LedgerOperation::LedgerOpen {
            operator_id: op_key,
            reserves_id: "bcrt1q...".to_string(),
            genesis_block: 0,
            reserves_amount: 100_000,
            collateral_amount: 0,
            protocol_version: None,
        };
        ledger.apply_operation(&open).unwrap();

        let hash_after_1 = ledger.hash();
        assert_ne!(hash_after_1, initial_hash);

        // Apply a deposit open to change the hash again
        let deposit_id = crate::types::compute_deposit_id("pk(test_hash)");
        let deposit_open = LedgerOperation::DepositOpen {
            deposit_id,
            descriptor: "pk(test_hash)".to_string(),
            fees: None,
            transfer_fees: None,
            payment_hash: None,
            invoice: None,
            cosigner_guarantee_signature: None,
            receive_requires_sig: false,
            fee_change_after_blocks: None,
            fee_change_notice_blocks: None,
            fee_change_limit_bps: None,
            commitment: None,
        };
        ledger.apply_operation(&deposit_open).unwrap();

        let hash_after_2 = ledger.hash();
        assert_ne!(hash_after_2, hash_after_1);
    }

    #[test]
    fn test_ledger_export() {
        let op_key = test_pubkey();
        let partner = test_pubkey_2();
        let ledger = Ledger::new_as_operator(op_key, partner.to_string(), 0);

        // Export the ledger
        let export = ledger.export(1000);

        assert_eq!(export.version, 1);
        assert_eq!(export.operator_id, op_key);
        assert_eq!(export.reserves_id, partner.to_string());
        assert!(export.updates.is_empty());
        assert_eq!(export.block_height, 1000);
    }

    #[test]
    fn test_ledger_export_json() {
        let op_key = test_pubkey();
        let partner = test_pubkey_2();
        let ledger = Ledger::new_as_operator(op_key, partner.to_string(), 0);

        // Export to JSON
        let json = ledger
            .export_json(1000)
            .expect("JSON export should succeed");

        assert!(json.contains("\"version\": 1"));
        assert!(json.contains("reserves_id"));
    }

    #[test]
    fn test_ledger_export_binary() {
        let op_key = test_pubkey();
        let partner = test_pubkey_2();
        let ledger = Ledger::new_as_operator(op_key, partner.to_string(), 0);

        // Export to binary
        let binary = ledger.export_binary(1000);

        assert!(!binary.is_empty());
    }

    #[test]
    fn test_transfer_lock_complete_flow() {
        use crate::types::{compute_deposit_id, Deposit, DescriptorWitness, TransferFeeSchedule};

        let op_key = test_pubkey();
        let partner = test_pubkey_2();
        let mut ledger = Ledger::new_as_operator(op_key, partner.to_string(), 0);

        // Create source and destination deposits
        let source_id = compute_deposit_id("pk(alice)");
        let dest_id = compute_deposit_id("pk(bob)");

        let source_deposit = Deposit {
            deposit_id: source_id,
            descriptor: "pk(alice)".to_string(),
            balance: 100_000,
            locked_balance: 0,
            invoices: Vec::new(),
            fees: FeeStructure::default(),
            last_fee_assessment: 0,
            transfer_fees: TransferFeeSchedule::default(),
            receive_requires_sig: false,
            fee_change_after_blocks: None,
            fee_change_notice_blocks: None,
            fee_change_limit_bps: None,
            opened_at_block: 0,
            last_signed_activity: 0,
            pending_fee_change: None,
            seen_nonces: Default::default(),
        };
        let dest_deposit = Deposit {
            deposit_id: dest_id,
            descriptor: "pk(bob)".to_string(),
            balance: 50_000,
            locked_balance: 0,
            invoices: Vec::new(),
            fees: FeeStructure::default(),
            last_fee_assessment: 0,
            transfer_fees: TransferFeeSchedule::default(),
            receive_requires_sig: false,
            fee_change_after_blocks: None,
            fee_change_notice_blocks: None,
            fee_change_limit_bps: None,
            opened_at_block: 0,
            last_signed_activity: 0,
            pending_fee_change: None,
            seen_nonces: Default::default(),
        };
        ledger.state.deposits.insert(source_id, source_deposit);
        ledger.state.deposits.insert(dest_id, dest_deposit);
        ledger.state.rebuild_balance_cache(); // direct inserts bypass apply_in_place

        // Create transfer lock
        let nonce = [0x42u8; 32];
        let transfer_id = [0xAAu8; 32];
        let amount = 30_000u64;
        let fee = 500u64;

        let lock_op = LedgerOperation::TransferLock {
            transfer_nonce: nonce,
            source_deposit_id: source_id,
            destination_deposit_id: dest_id,
            amount,
            fee,
            completion_script: "sha256(deadbeef)".to_string(),
            timeout_height: 900_000,
            transfer_id,
            nonce: 0,
            expiry: u32::MAX,
            witness: DescriptorWitness {
                stack: vec![[0x11u8; 64].to_vec()],
            },
            commitment: None,
        };

        ledger.apply_operation(&lock_op).unwrap();

        // Verify locked increased; balance is unchanged (it's the total
        // obligation, and the lock just marks a portion in-flight).
        let source = ledger.state.deposits.get(&source_id).unwrap();
        assert_eq!(source.balance, 100_000);
        assert_eq!(source.locked_balance, 30_500); // amount + fee

        // Verify pending transfer was created
        assert_eq!(ledger.state.pending_transfers.len(), 1);
        let pending = ledger.state.pending_transfers.get(&transfer_id).unwrap();
        assert_eq!(pending.amount, amount);
        assert_eq!(pending.fee, fee);
        assert_eq!(pending.source_deposit_id, source_id);
        assert_eq!(pending.destination_deposit_id, dest_id);

        // Complete the transfer
        let complete_op = LedgerOperation::TransferComplete {
            transfer_id,
            script_witness: DescriptorWitness {
                stack: vec![[0x22u8; 32].to_vec()],
            }, // preimage
            commitment: None,
            dest_commitment: None,
        };

        ledger.apply_operation(&complete_op).unwrap();

        // Verify pending transfer was removed
        assert!(ledger.state.pending_transfers.is_empty());

        // After Complete: source.balance lost the `amount` that actually left;
        // fee is operator income (not tracked as per-deposit obligation).
        let source = ledger.state.deposits.get(&source_id).unwrap();
        assert_eq!(source.locked_balance, 0);
        assert_eq!(source.balance, 100_000 - 30_000); // 70,000

        // Verify destination received the amount (not the fee)
        let dest = ledger.state.deposits.get(&dest_id).unwrap();
        assert_eq!(dest.balance, 50_000 + 30_000); // 80,000
    }

    #[test]
    fn test_transfer_lock_timeout_flow() {
        use crate::types::{compute_deposit_id, Deposit, DescriptorWitness, TransferFeeSchedule};

        let op_key = test_pubkey();
        let partner = test_pubkey_2();
        let mut ledger = Ledger::new_as_operator(op_key, partner.to_string(), 0);

        // Create source deposit
        let source_id = compute_deposit_id("pk(alice)");
        let dest_id = compute_deposit_id("pk(bob)");

        let source_deposit = Deposit {
            deposit_id: source_id,
            descriptor: "pk(alice)".to_string(),
            balance: 100_000,
            locked_balance: 0,
            invoices: Vec::new(),
            fees: FeeStructure::default(),
            last_fee_assessment: 0,
            transfer_fees: TransferFeeSchedule::default(),
            receive_requires_sig: false,
            fee_change_after_blocks: None,
            fee_change_notice_blocks: None,
            fee_change_limit_bps: None,
            opened_at_block: 0,
            last_signed_activity: 0,
            pending_fee_change: None,
            seen_nonces: Default::default(),
        };
        ledger.state.deposits.insert(source_id, source_deposit);
        ledger.state.rebuild_balance_cache(); // direct insert bypasses apply_in_place

        // Create transfer lock
        let transfer_id = [0xBBu8; 32];
        let amount = 25_000u64;
        let fee = 250u64;

        let lock_op = LedgerOperation::TransferLock {
            transfer_nonce: [0x11u8; 32],
            source_deposit_id: source_id,
            destination_deposit_id: dest_id,
            amount,
            fee,
            completion_script: "sha256(cafebabe)".to_string(),
            timeout_height: 850_000,
            transfer_id,
            nonce: 0,
            expiry: u32::MAX,
            witness: DescriptorWitness {
                stack: vec![[0x33u8; 64].to_vec()],
            },
            commitment: None,
        };

        ledger.apply_operation(&lock_op).unwrap();

        // Verify funds locked; balance unchanged (total obligation is the same).
        let source = ledger.state.deposits.get(&source_id).unwrap();
        assert_eq!(source.balance, 100_000);
        assert_eq!(source.locked_balance, 25_250);

        // Timeout the transfer (deadline passed, preimage not revealed)
        let timeout_op = LedgerOperation::TransferFail {
            transfer_id,
            block_hash: [0x99u8; 32],
            reason: 1,
            commitment: None,
        };

        ledger.apply_operation(&timeout_op).unwrap();

        // Verify pending transfer was removed
        assert!(ledger.state.pending_transfers.is_empty());

        // Source gets amount + proportional portion of fee back; the fixed
        // portion (TransferFeeSchedule::default().fixed_msats = 2) is
        // charged to the operator even on failure and shows up on
        // fees_accumulated.
        let source = ledger.state.deposits.get(&source_id).unwrap();
        assert_eq!(source.locked_balance, 0);
        assert_eq!(source.balance, 100_000 - 2);
        assert_eq!(ledger.state.fees_accumulated, 2);
    }

    /// `VALID_QUORUM_SIZES` rejection at QuorumBegin.
    ///
    /// Asserts that each `Q ∈ VALID_QUORUM_SIZES = {3, 5, 7}` (cosigner
    /// count, operator not counted) is accepted by the policy gate, and
    /// that out-of-set values (even `Q`, `Q < 3`, `Q > 7`) are rejected
    /// with `quorum_size_invalid`. In-set cases may still fail downstream
    /// cosignature checks but that's a different error.
    #[test]
    fn quorum_begin_policy_cap_rejects_oversize() {
        use crate::constants::VALID_QUORUM_SIZES;
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};

        fn pk(seed: u8) -> PublicKey {
            let secp = Secp256k1::new();
            let mut bytes = [0u8; 32];
            bytes[31] = seed;
            let sk = SecretKey::from_slice(&bytes).unwrap();
            PublicKey::from_secret_key(&secp, &sk)
        }

        let operator = pk(1);
        let mut ledger = Ledger::new(
            operator,
            "rid".to_string(),
            LedgerRole::Operator,
            Vec::new(),
            100,
        );
        ledger.state.parent_pubkey = operator;
        ledger.state.reserves_amount = 1_000_000;

        let make_op = |cosigners: Vec<PublicKey>| LedgerOperation::QuorumBegin {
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
            // (closure body unchanged below; quorum_members wraps each pubkey in
            //  QuorumMemberRef::pubkey_only — see the field assignment.)
            reserves_id: "rid".into(),
            spending_txid: [0; 32],
            new_outpoint_txid: [0; 32],
            new_outpoint_vout: 0,
            amount: 1_000_000,
            quorum_expiry: 1_000_000,
            ledger_hash: [0; 32],
            quorum_members: cosigners
                .into_iter()
                .map(crate::messages::QuorumMemberRef::pubkey_only)
                .collect(),
            collateral_amount: 0,
            protocol_version: Some("cltv-offset-v2".to_string()),
        };

        // Q is the cosigner count, operator not counted. Each value in
        // VALID_QUORUM_SIZES (currently {3, 5, 7}) must NOT trip the
        // policy gate; if validate_operation returns an error, it must
        // be a different one (e.g. cosignature checks).
        for &q in &VALID_QUORUM_SIZES {
            let valid = make_op((2..=(q as u8 + 1)).map(pk).collect());
            if let Err(DepositsError::ProtocolViolation { violation_type, .. }) =
                ledger.validate_operation(&valid)
            {
                assert_ne!(
                    violation_type, "quorum_size_invalid",
                    "Q={} (in VALID_QUORUM_SIZES) must NOT trip the policy gate",
                    q
                );
            }
        }

        // Even Q (4) → not in the allowed set → policy reject.
        let even = make_op((2..=5).map(pk).collect()); // 4 cosigners
        let err = ledger
            .validate_operation(&even)
            .expect_err("Q=4 must be rejected (even)");
        match err {
            DepositsError::ProtocolViolation { violation_type, .. } => {
                assert_eq!(violation_type, "quorum_size_invalid")
            }
            other => panic!("expected ProtocolViolation, got {:?}", other),
        }

        // Q below floor (1) → reductive → policy reject.
        let too_small = make_op(vec![pk(2)]); // 1 cosigner
        let err = ledger
            .validate_operation(&too_small)
            .expect_err("Q=1 must be rejected (below floor)");
        match err {
            DepositsError::ProtocolViolation { violation_type, .. } => {
                assert_eq!(violation_type, "quorum_size_invalid")
            }
            other => panic!("expected ProtocolViolation, got {:?}", other),
        }

        // Q above cap (9) → over MAX_QUORUM_SIZE_POLICY → policy reject.
        let too_big = make_op((2..=10).map(pk).collect()); // 9 cosigners
        let err = ledger
            .validate_operation(&too_big)
            .expect_err("Q=9 must be rejected (above cap)");
        match err {
            DepositsError::ProtocolViolation { violation_type, .. } => {
                assert_eq!(violation_type, "quorum_size_invalid")
            }
            other => panic!("expected ProtocolViolation, got {:?}", other),
        }
    }

    /// `validate_for_cosign` refuses ops past `quorum_expiry`.
    ///
    /// Verifies all four boundary cases:
    ///  - Active quorum + before expiry → accept
    ///  - Active quorum + at expiry → accept (boundary is inclusive of expiry)
    ///  - Active quorum + past expiry → refuse with `post_expiry_cosign_refused`
    ///  - PreQuorum (no expiry set) + any block height → accept
    #[test]
    fn validate_for_cosign_refuses_post_expiry() {
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        use deposits_protocol::types::QuorumMember;
        use deposits_protocol::QuorumState;

        fn pk(seed: u8) -> PublicKey {
            let secp = Secp256k1::new();
            let mut bytes = [0u8; 32];
            bytes[31] = seed;
            let sk = SecretKey::from_slice(&bytes).unwrap();
            PublicKey::from_secret_key(&secp, &sk)
        }

        let operator = pk(1);
        let mut ledger = Ledger::new(
            operator,
            "rid".to_string(),
            LedgerRole::Operator,
            Vec::new(),
            100,
        );
        ledger.state.parent_pubkey = operator;
        ledger.state.reserves_amount = 1_000_000;

        // LedgerClose is the simplest op (no fields), used here as a probe
        // to check the expiry gate fires regardless of op shape.
        let op = LedgerOperation::LedgerClose;

        // PreQuorum: no expiry set, all block heights pass.
        ledger.state.quorum_state = QuorumState::PreQuorum;
        ledger.state.quorum_expiry = None;
        assert!(ledger.validate_for_cosign(&op, 1_000_000).is_ok());

        // Activate the quorum at expiry block 500.
        ledger.state.quorum_state = QuorumState::Active;
        ledger.state.quorum_expiry = Some(500);
        ledger.state.quorum_members = vec![QuorumMember {
            min_collateral_bps: None,
            dormancy_blocks: None,
            dormancy_notice_blocks: None,
            pubkey: pk(2),
            ledger_id: "m1".into(),
            min_fee_bps: None,
            min_fee_fixed: None,
            max_fee_period: None,
            membership_until: Some(500),
            dispute_response_blocks: None,
            dispute_arm_blocks: None,
            service_response_blocks: None,
            max_transfer_timeout_blocks: None,
            max_descriptor_bytes: None,
            compensation_bps: None,
            compensation_deposit_id: None,
            compensation_frequency_blocks: None,
            supported_rulesets: vec!["cltv-offset-v2".to_string()],
        }];

        // Before expiry → accept.
        assert!(
            ledger.validate_for_cosign(&op, 499).is_ok(),
            "block 499 with expiry 500 should pass"
        );
        // At expiry → accept (the expiry block itself is the last cosignable block).
        assert!(
            ledger.validate_for_cosign(&op, 500).is_ok(),
            "block 500 with expiry 500 should pass (boundary inclusive)"
        );
        // Past expiry → refuse with `post_expiry_cosign_refused`.
        let err = ledger
            .validate_for_cosign(&op, 501)
            .expect_err("block 501 with expiry 500 must refuse");
        match err {
            DepositsError::ProtocolViolation { violation_type, .. } => {
                assert_eq!(violation_type, "post_expiry_cosign_refused")
            }
            other => panic!("expected ProtocolViolation, got {:?}", other),
        }

        // Way past expiry → still refuse.
        let err = ledger
            .validate_for_cosign(&op, 1_000_000)
            .expect_err("far-past expiry must refuse");
        match err {
            DepositsError::ProtocolViolation { violation_type, .. } => {
                assert_eq!(violation_type, "post_expiry_cosign_refused")
            }
            other => panic!("expected ProtocolViolation, got {:?}", other),
        }
    }

    /// A cosigner refuses to sign a lock whose `timeout_height` exceeds the
    /// strictest quorum member's `max_transfer_timeout_blocks` — the symmetric
    /// enforcement of the bounded fund-lock policy (an operator can't lock a
    /// depositor's funds longer than the quorum agreed).
    #[test]
    fn validate_for_cosign_refuses_overlong_lock_timeout() {
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        use deposits_protocol::types::{DescriptorWitness, QuorumMember};

        fn pk(seed: u8) -> PublicKey {
            let secp = Secp256k1::new();
            let mut bytes = [0u8; 32];
            bytes[31] = seed;
            let sk = SecretKey::from_slice(&bytes).unwrap();
            PublicKey::from_secret_key(&secp, &sk)
        }
        let operator = pk(1);
        let mut ledger = Ledger::new(
            operator,
            "rid".into(),
            LedgerRole::Operator,
            Vec::new(),
            100,
        );
        ledger.state.parent_pubkey = operator;
        // One member caps lock timeouts at 1008 blocks.
        ledger.state.quorum_members = vec![QuorumMember {
            min_collateral_bps: None,
            dormancy_blocks: None,
            dormancy_notice_blocks: None,
            pubkey: pk(2),
            ledger_id: "m1".into(),
            min_fee_bps: None,
            min_fee_fixed: None,
            max_fee_period: None,
            membership_until: None,
            dispute_response_blocks: None,
            dispute_arm_blocks: None,
            service_response_blocks: None,
            max_transfer_timeout_blocks: Some(1008),
            max_descriptor_bytes: None,
            compensation_bps: None,
            compensation_deposit_id: None,
            compensation_frequency_blocks: None,
            supported_rulesets: vec!["cltv-offset-v2".to_string()],
        }];

        let current = 100_000u32;
        let over_cap = LedgerOperation::InvoiceLock {
            deposit_id: [0xde; 16],
            amount: 1000,
            payment_id: [0xab; 32],
            sequence_number: 1,
            nonce: 1,
            expiry: u32::MAX,
            timeout_height: Some(current + 1009), // cap is current + 1008
            fee: None,
            witness: DescriptorWitness::new(),
            commitment: None,
        };
        // The cap gate runs before structural validation, so over-cap refuses
        // with exactly this policy violation.
        let err = ledger
            .validate_for_cosign(&over_cap, current)
            .expect_err("over-cap lock timeout must refuse");
        match err {
            DepositsError::ProtocolViolation { violation_type, .. } => {
                assert_eq!(violation_type, "lock_timeout_exceeds_max")
            }
            other => panic!("expected ProtocolViolation, got {:?}", other),
        }
        // The bound runs from the height of the update that carries the lock (DEP-09), which
        // every member reads alike: a member whose own tip is ahead refuses the same lock,
        // and one whose tip is behind does not refuse a lock that is within the cap.
        let refused = |r: DepositsResult<()>| {
            matches!(r, Err(DepositsError::ProtocolViolation { violation_type, .. })
                if violation_type == "lock_timeout_exceeds_max")
        };
        assert!(refused(ledger.validate_for_cosign_at(&over_cap, current + 500, current)));
        assert!(!refused(ledger.validate_for_cosign_at(&over_cap, current - 500, current + 1)));
        assert!(ledger.lock_timeout_refusal(&over_cap, current).is_some());
        assert!(ledger.lock_timeout_refusal(&over_cap, current + 1).is_none());
    }

    /// `QuorumJoin` author-role guard must NOT fire from the cosigner's
    /// perspective.
    ///
    /// Regression: the operator records "I joined someone else's
    /// quorum" by committing a `QuorumJoin` to their own chain. Once
    /// the operator's own quorum is Active every commit needs majority
    /// cosigs. Cosigners run the same validator on their replica of
    /// the operator's ledger — but their role there is `Partner`, not
    /// `Operator`, so an author-role check that lives inside
    /// `validate_operation` (which `validate_for_cosign` calls)
    /// guarantees every cosign refuses with `quorum_join_wrong_role`,
    /// stalling joins forever. The role check belongs in
    /// `stage_operation` (author-only); `validate_for_cosign` only
    /// runs the perspective-invariant pieces.
    #[test]
    fn quorum_join_validates_on_cosigner_with_partner_role() {
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};

        fn pk(seed: u8) -> PublicKey {
            let secp = Secp256k1::new();
            let mut bytes = [0u8; 32];
            bytes[31] = seed;
            let sk = SecretKey::from_slice(&bytes).unwrap();
            PublicKey::from_secret_key(&secp, &sk)
        }

        let operator = pk(1);
        let target_op = pk(2);
        // Build the operator's own ledger as a *partner* replica — i.e.
        // exactly the perspective a cosigner has when validating an
        // incoming QuorumJoin cosign request.
        let mut cosigner_view = Ledger::new(
            operator,
            "rid".to_string(),
            LedgerRole::Partner,
            Vec::new(),
            100,
        );
        cosigner_view.state.parent_pubkey = operator;
        // Skip the PreQuorum gate so we're exercising the
        // post-activation cosign path (where this bug manifests).

        let op = LedgerOperation::QuorumJoin {
            operator_id: target_op,
            ledger_id: "target".to_string(),
            membership_expires: 1_000_000,
        };

        // Used to fail with `quorum_join_wrong_role` because
        // `validate_operation` rejected on `!is_operator()`. Must now
        // pass: the cosigner's role is irrelevant to whether the
        // operation is well-formed against the replica's state.
        cosigner_view
            .validate_for_cosign(&op, 200)
            .expect("cosigner with Partner role must be able to validate QuorumJoin");

        // Ratchet check still fires (perspective-invariant). Pre-seed
        // an existing membership with a longer expiry and verify a
        // shorter one is rejected.
        cosigner_view
            .state
            .joined_quorums
            .push(deposits_protocol::types::QuorumMembership {
                operator_id: target_op,
                ledger_id: "target".to_string(),
                membership_expires: 2_000_000,
                joined_at_sequence: 1,
            });
        let shorter = LedgerOperation::QuorumJoin {
            operator_id: target_op,
            ledger_id: "target".to_string(),
            membership_expires: 1_000_000,
        };
        let err = cosigner_view
            .validate_for_cosign(&shorter, 200)
            .expect_err("ratchet must still refuse a reduced membership_expires");
        match err {
            DepositsError::ProtocolViolation { violation_type, .. } => {
                assert_eq!(violation_type, "quorum_join_ratchet")
            }
            other => panic!(
                "expected ProtocolViolation::quorum_join_ratchet, got {:?}",
                other
            ),
        }

        // Author-side guard still fires when a Partner tries to author
        // (stage) the same op — only the Operator may add QuorumJoin
        // to their own chain.
        let err = cosigner_view
            .stage_operation(
                LedgerOperation::QuorumJoin {
                    operator_id: target_op,
                    ledger_id: "target".to_string(),
                    membership_expires: 3_000_000,
                },
                100,
                [0u8; 32],
            )
            .expect_err("partner staging QuorumJoin must refuse");
        match err {
            DepositsError::ProtocolViolation { violation_type, .. } => {
                assert_eq!(violation_type, "quorum_join_wrong_role")
            }
            other => panic!(
                "expected ProtocolViolation::quorum_join_wrong_role, got {:?}",
                other
            ),
        }
    }
}

#[cfg(test)]
mod updates_at_seq_tests {
    use super::updates_at_seq;

    #[test]
    fn finds_the_updates_at_a_sequence() {
        let pk = bitcoin::secp256k1::PublicKey::from_slice(&[
            0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce,
            0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81,
            0x5b, 0x16, 0xf8, 0x17, 0x98,
        ])
        .unwrap();
        let mk = |seq: u64, tag: u8| crate::types::SignedLedgerUpdate {
            message: vec![],
            message_type: 0,
            operator_id: pk,
            ledger_id: [0; 32],
            sequence_number: seq,
            previous_hash: [0; 32],
            content_hash: [tag; 32],
            block_height: 0,
            block_hash: [0; 32],
            operator_signature: [0; 64],
            cosignatures: vec![],
        };
        let h = vec![mk(5, 1), mk(6, 2), mk(6, 3), mk(7, 4)];
        assert!(updates_at_seq(&h, 4).is_empty());
        assert_eq!(updates_at_seq(&h, 5).len(), 1);
        assert_eq!(
            updates_at_seq(&h, 6)
                .iter()
                .map(|u| u.content_hash[0])
                .collect::<Vec<_>>(),
            vec![2, 3]
        );
        assert_eq!(updates_at_seq(&h, 7)[0].content_hash[0], 4);
        assert!(updates_at_seq(&h, 8).is_empty());
        assert!(updates_at_seq(&[], 1).is_empty());
    }
}
