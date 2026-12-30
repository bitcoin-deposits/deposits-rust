use super::types::*;
use super::wire_types::*;
use super::*;

use crate::tlv::{TlvBuilder, TlvDecode, TlvEncode, TlvError, TlvReader, TlvResult};

/// TLV field type constants for LedgerOperation
mod ledger_op_tlv {
    pub const DISCRIMINANT: u64 = 0;
    pub const AMOUNT: u64 = 2;
    // 4 was SPEND_TO (unused; declare freed)
    pub const QUORUM_MEMBERS: u64 = 6;
    /// Parallel array to QUORUM_MEMBERS — one ledger_id string per
    /// member, length-prefixed (u8). Empty when constructed by older
    /// callers; new producers populate from QuorumAddMember.member_ledger_id.
    pub const QUORUM_MEMBER_LEDGER_IDS: u64 = 276;
    pub const FEES: u64 = 12;
    pub const PAYMENT_HASH: u64 = 14;
    pub const INVOICE: u64 = 16;
    pub const COSIGNER_SIG: u64 = 18;
    pub const NEW_FEES: u64 = 20;
    // 24 reserved (was DEPOSIT_PUBKEY on legacy wire — never emitted
    // by current code, dropped post-Wave-1 since identity is the
    // miniscript descriptor, not a single pubkey)
    pub const INVOICE_ID: u64 = 26;
    pub const SEQUENCE_NUMBER: u64 = 28;
    pub const PAYMENT_ID: u64 = 30;
    pub const PREIMAGE: u64 = 34;
    pub const BLOCK_HEIGHT: u64 = 36;
    // 38 was COLLATERAL_OPERATOR (removed with collateral-in-UTXO migration)
    // 40 was SIGNATURE (unused; declare freed)
    pub const LEDGER_HASH: u64 = 42;
    pub const QUORUM_MEMBER: u64 = 44;
    pub const QUORUM_MEMBER_SIG: u64 = 46;
    pub const OPERATOR_SIG: u64 = 48;
    // LedgerOpen fields
    pub const OPERATOR_ID: u64 = 56;
    pub const RESERVES_ID: u64 = 58;
    pub const RESERVES_AMOUNT: u64 = 62;
    // 64 was collateral_enforcement_block (removed)
    pub const GENESIS_BLOCK: u64 = 96;
    // Onchain operation fields
    pub const TXID: u64 = 66;
    pub const VOUT: u64 = 68;
    pub const DESTINATION_ADDRESS: u64 = 70;
    pub const WITHDRAWAL_ID: u64 = 72;
    pub const FUNDING_ADDRESS: u64 = 74;
    // 76 was LOCK_UNTIL_BLOCK (removed with collateral-in-UTXO migration)
    // QuorumJoin fields
    pub const MEMBERSHIP_EXPIRES: u64 = 82;
    // QuorumBegin fields
    pub const SPENDING_TXID: u64 = 90;
    pub const NEW_OUTPOINT_TXID: u64 = 84;
    pub const NEW_OUTPOINT_VOUT: u64 = 92;
    pub const QUORUM_EXPIRY: u64 = 86;
    pub const TOTAL_COLLATERAL: u64 = 88;
    // Dispute fields
    pub const REASON: u64 = 100;
    pub const LAST_VALID_SEQUENCE: u64 = 102;
    pub const NEW_CUSTODIAN: u64 = 108;
    pub const ARMED_BLOCK: u64 = 118;
    pub const CLAIM_TXID: u64 = 110;
    pub const NEW_RESERVES_ADDRESS: u64 = 120;
    // DisputeArmed lottery fields
    pub const COMMITMENT_HASH: u64 = 112;
    pub const TARGET_RESERVES: u64 = 122;
    /// DisputeArmed replacement-collateral declaration (DEP-03 §"Replacement
    /// collateral declaration"). All three are written when a producer
    /// pledges replacement collateral; absent on legacy events.
    pub const REPLACEMENT_COLLATERAL_TXID: u64 = 280; // [u8; 32]
    pub const REPLACEMENT_COLLATERAL_VOUT: u64 = 282; // u32
    pub const REPLACEMENT_COLLATERAL_AMOUNT: u64 = 284; // u64 sats
    /// QuorumBegin protocol-ruleset name. Optional; absent →
    /// `legacy` (matches every pre-versioned QuorumBegin on chain).
    pub const PROTOCOL_VERSION: u64 = 286;
    // Per-deposit dep-16 replay-protection fields (phase 3)
    pub const NONCE: u64 = 288; // u64, per-deposit monotonic nonce
    pub const EXPIRY: u64 = 290; // u32, block height after which the signature is invalid
                                 // Quorum/Collateral ledger binding fields
    pub const MEMBER_LEDGER_ID: u64 = 114;
    // 124 was COLLATERAL_LEDGER_ID (removed with collateral-in-UTXO migration)
    // Descriptor-based deposit fields
    pub const DEPOSIT_ID: u64 = 200; // 16-byte deposit identifier
    pub const DESCRIPTOR: u64 = 202; // Variable-length string
    pub const WITNESS: u64 = 204; // Nested TLV with stack elements
    pub const WITNESS_ELEMENT: u64 = 206; // Single stack element (bytes)
    pub const NEW_DESCRIPTOR: u64 = 208; // New descriptor for key rotation

    // Transfer operation fields
    pub const TRANSFER_NONCE: u64 = 210; // [u8; 32], transfer-level identity (was NONCE pre-phase-3)
    pub const SOURCE_DEPOSIT_ID: u64 = 212;
    pub const DESTINATION_DEPOSIT_ID: u64 = 214;
    pub const COMPLETION_SCRIPT: u64 = 216;
    pub const TIMEOUT_HEIGHT: u64 = 218;
    /// InvoiceLock fund-lock timeout. ODD = optional per the TLV convention, so
    /// pre-timeout decoders skip it and old/new nodes stay interoperable. Distinct
    /// from the even/required transfer TIMEOUT_HEIGHT(218).
    pub const INVOICE_LOCK_TIMEOUT: u64 = 219;
    /// InvoiceLock operator fee budget (msats, on top of amount). ODD = optional
    /// per the TLV convention, so pre-fee decoders skip it and a legacy
    /// amount-only lock round-trips byte-identically.
    pub const INVOICE_FEE: u64 = 221;
    /// Balance commitments (DEP-02 §Balance Commitments). ODD = optional:
    /// legacy ops carry none and round-trip byte-identically; unknown
    /// decoders skip them. 223/225 = the op's primary deposit's post-op
    /// (balance, locked_balance) in msats; 227/229 = TransferComplete's
    /// destination pair. The pair MUST appear together — decode rejects a
    /// half-present pair (see `read_commitment`).
    pub const BALANCE_AFTER: u64 = 223;
    pub const LOCKED_AFTER: u64 = 225;
    pub const DEST_BALANCE_AFTER: u64 = 227;
    pub const DEST_LOCKED_AFTER: u64 = 229;
    pub const TRANSFER_ID: u64 = 220;
    pub const BLOCK_HASH: u64 = 222;
    pub const SCRIPT_WITNESS: u64 = 224;
    pub const TRANSFER_FEES: u64 = 226;
    pub const FAIL_REASON: u64 = 228; // u8 (0 = timeout)
    pub const RECEIVE_REQUIRES_SIG: u64 = 232; // u8 (0 or 1)
                                               // Quorum member fee limits (on QuorumAddMember)
    pub const MIN_FEE_BPS: u64 = 234; // u16
    pub const MIN_FEE_FIXED: u64 = 236; // u64 (msats/year)
    pub const MAX_FEE_PERIOD: u64 = 238; // u32 (blocks)
    pub const FEE_CHANGE_AFTER: u64 = 244; // u32 (blocks after open)
    pub const FEE_CHANGE_NOTICE: u64 = 246; // u32 (notice blocks)
    pub const FEE_CHANGE_LIMIT_BPS: u64 = 248; // u16 (default 1000 = 10%)
    pub const EFFECTIVE_BLOCK: u64 = 250; // u32 (on FeeChange)
                                          // 240 was COLLATERAL_LOCK_AMOUNT (removed with collateral-in-UTXO migration)
    pub const MEMBERSHIP_UNTIL: u64 = 242; // u32 (block height) — on QuorumAddMember

    // Per-quorum timing parameters (on QuorumAddMember)
    pub const DISPUTE_RESPONSE_BLOCKS: u64 = 252; // u32
    pub const DISPUTE_ARM_BLOCKS: u64 = 254; // u32
    pub const SERVICE_RESPONSE_BLOCKS: u64 = 256; // u32
    pub const MAX_TRANSFER_TIMEOUT_BLOCKS: u64 = 258; // u32
    pub const MAX_DESCRIPTOR_BYTES: u64 = 262; // u32

    // Member compensation negotiated at quorum formation.
    // `compensation_bps` is the portion of *collected* fees the operator
    // commits to pay this member (300 = 3%). The payout lands in the
    // member's chosen deposit on the operator's ledger at the member's
    // chosen cadence.
    pub const COMPENSATION_BPS: u64 = 264; // u16
    pub const COMPENSATION_DEPOSIT_ID: u64 = 266; // [u8; 16]
    pub const COMPENSATION_FREQUENCY_BLOCKS: u64 = 268; // u32

    // Delivery operation fields
    pub const REQUEST_HASH: u64 = 270; // [u8; 32]
    pub const TARGET_LEDGER_ID: u64 = 272; // [u8; 32]
    pub const TARGET_OPERATOR: u64 = 274; // pubkey (33 bytes)

    /// QuorumAddMember: canonical TLV-encoded QuorumMemberResponse blob
    /// returned by the member during consent. Absent on legacy events.
    pub const MEMBER_RESPONSE: u64 = 288; // var-length bytes
    /// QuorumAddMember: BIP-340 signature by the member over the
    /// QuorumMemberResponse digest.
    pub const MEMBER_SIGNATURE: u64 = 290; // [u8; 64]
    pub const MIN_COLLATERAL_BPS: u64 = 314; // u16, QuorumAddMember (DEP-05)
                                             // DEP-20 §3 settlement fields.
    pub const EXIT_CUTOFF_HEIGHT: u64 = 278; // u32, QuorumBegin
    pub const EXIT_OUTPUTS: u64 = 280; // repeated deposit_id(16)‖amount(8)‖vout(4), QuorumBegin
    pub const SPLICE_IN_OUTPOINT: u64 = 282; // txid(32)‖vout(4 BE), QuorumBegin (DEP-20 §4)
    pub const SPLICE_IN_AMOUNT: u64 = 284; // u64 msats, QuorumBegin
    pub const REFERENCE_FEERATE: u64 = 292; // u32 sat/vB, QuorumBegin (DEP-03, DEP-20 §8)
    pub const ROTATION_HEIGHT: u64 = 306; // u32, DormancyNotice
    pub const MANIFEST_HASH: u64 = 308; // [u8; 32], DormancyNotice
    pub const MIGRATION_RECEIVER: u64 = 288; // pubkey, DormancyNotice
    pub const DORMANCY_BLOCKS: u64 = 318; // u32, QuorumAddMember
    pub const DORMANCY_NOTICE_BLOCKS: u64 = 332; // u32, QuorumAddMember
    pub const DORMANCY_OUTPUTS: u64 = 336; // repeated deposit_id‖amount‖vout, QuorumBegin
    pub const MIGRATION_MANIFEST: u64 = 316; // QuorumBegin, DormancyNotice (DEP-20 §8.3)
    pub const MIGRATION_VOUT: u64 = 290; // u32, QuorumBegin
    pub const DORMANCY_ACCEPT: u64 = 338; // signed update bytes, DormancyNotice
    pub const PREMIUM_MSATS: u64 = 340; // u64, DormancyNotice
    pub const RECEIVER_QUORUM_BEGIN: u64 = 342; // signed update bytes, DormancyNotice (L4)
    pub const CONSUMED_NOTICE: u64 = 344; // [u8; 32], QuorumBegin (DEP-20 §8.3)
    pub const SOURCE_NOTICE_UPDATE: u64 = 346; // MigrationCredit
    pub const SOURCE_QB_UPDATE: u64 = 348; // MigrationCredit, ObligationRecord
    pub const CONFISCATION_TX: u64 = 350; // MigrationCredit (after a custody change)
    pub const CONFISCATION_TXID: u64 = 352; // DisputeAcquire
    pub const SOURCE_LEDGER_ID: u64 = 354; // DormancyAccept
    pub const UNCREDITED_PROOF: u64 = 356; // ObligationRecord (payment form)
    pub const ROTATION_RUNGS: u64 = 358; // QuorumBegin: repeated txid(32), rung 0 first (DEP-03 §Fee ladder)
    pub const MAX_OP_EXPIRY_BLOCKS: u64 = 375; // u32, QuorumBegin (odd, optional; DEP-05 §Operation expiry window)
    pub const CHALLENGED_LEDGER_ID: u64 = 360; // QuorumChallenge (DEP-06 §Spend challenge)
    pub const CHALLENGED_TXID: u64 = 362; // QuorumChallenge
    pub const CHALLENGED_ANCHOR: u64 = 364; // QuorumChallenge
    // DEP-23: 420 to 442. 376 is the previous design's (its QuorumChallengeAnswer, operation
    // 48): not on this line, and not reused.
    pub const ROLE: u64 = 420; // u8, QuorumAddMember: 0 member, 1 standby
    pub const COLLATERAL_RETURN: u64 = 421; // script, QuorumBegin
    pub const SUCCESSION_MAX: u64 = 422; // u64 msats, QuorumAddMember
    pub const REMOVED_KEYS: u64 = 424; // repeated pubkey(33), QuorumRemoval
    pub const REMOVAL_PROOFS: u64 = 426; // JSON array, QuorumRemoval
    pub const VACATE_REASON: u64 = 428; // u8, QuorumRemoval
    pub const VACATE_HEIGHT: u64 = 430; // u32, QuorumRemoval
    pub const UNCREDITED: u64 = 432; // repeated deposit_id(16)‖amount_msats(8), QuorumRemoval
    pub const QUORUM_STANDBYS: u64 = 434; // repeated pubkey(33), QuorumBegin, QuorumRemoval
    pub const REMOVAL_HASH: u64 = 438; // [u8; 32], OperatorSeat
    pub const DECIDING_BLOCK_HASH: u64 = 440; // [u8; 32], OperatorSeat
    pub const DECIDING_BLOCK_HEIGHT: u64 = 442; // u32, OperatorSeat
    /// DisputeArmed re-arm round (DEP-06 Phase 4, strict-lottery-v8): u32, absent = round 1.
    pub const REARM_ROUND: u64 = 366;
    /// DisputeYield reasons (DEP-06 "What a yield must say", `yield-evidence-v9`): odd, so a
    /// decoder that does not know them skips them. Each is 32 bytes.
    pub const YIELD_LOST_TO: u64 = 367;
    pub const YIELD_REESTABLISHED: u64 = 369;
    pub const YIELD_EXCLUDED_BY: u64 = 371;
    pub const YIELD_SUPERSEDED_BY: u64 = 373;
    pub const OFFER_EVENT_ID: u64 = 310; // [u8; 32], DormancyAccept
    pub const ACCEPTED_TOTAL: u64 = 312; // u64, DormancyAccept
    pub const EXIT_ADDRESS: u64 = 300; // scriptPubKey bytes, ExitRequest
    pub const EXPIRES_AT_HEIGHT: u64 = 302; // u32, ExitRequest (optional)
    pub const EXIT_REQUEST_ID: u64 = 304; // [u8; 32], ExitCancel

    /// DisputeEnter QuorumExpired evidence: a confirmed block whose
    /// height exceeds the disputed ledger's `quorum_expiry`. Receivers
    /// verify both fields against a block oracle before accepting the
    /// dispute. Both Some or both None.
    pub const DISPUTE_ANCHOR_BLOCK_HASH: u64 = 292; // [u8; 32]
    pub const DISPUTE_ANCHOR_BLOCK_HEIGHT: u64 = 294; // u32
    pub const DISPUTE_FRAUD_PROOF_HASH: u64 = 344; // 32 bytes, DisputeEnter (DEP-19 §6)
    pub const DISPUTE_FRAUD_PROOF: u64 = 345; // variable, DisputeEnter (odd; DEP-03 §Grounded arms)

    /// InvoiceCredit settlement-atomic authorization: BIP-340 signature by
    /// the depositor's authorization key over the canonical credit
    /// preimage `(deposit_id || payment_hash || amount)`. Present means
    /// the wallet pre-authorized this credit and the resulting operation
    /// is settlement-atomic — verifiers REJECT the credit if the
    /// signature doesn't match. Absent reverts to the legacy deterrence
    /// path (operator credits unilaterally; fraud-proof recourse). See
    /// DEP-07 §"Tiered receive" and the `invoice_receive` row of the
    /// Kind-39100 guarantee matrix (DEP-04).
    pub const INVOICE_CREDIT_WALLET_AUTH: u64 = 296; // [u8; 64]

    /// Batch operation payload: a single bytes blob containing a u16 BE
    /// count followed by `count` length-prefixed (u32 BE) inner-op TLV
    /// encodings. The bytes-field framing keeps Batch's wire shape
    /// recognizable to old decoders (they see one unknown TLV field and
    /// skip it without crashing).
    pub const BATCH_OPS: u64 = 298; // var-length bytes
}

/// Write an optional balance commitment as its two flat odd tags. Absent →
/// nothing written, so legacy encodings stay byte-identical (DEP-02
/// §Balance Commitments).
fn write_commitment(
    builder: TlvBuilder,
    commitment: &Option<BalanceCommitment>,
    balance_tag: u64,
    locked_tag: u64,
) -> TlvBuilder {
    match commitment {
        Some(c) => builder
            .u64_field(balance_tag, c.balance_after)
            .u64_field(locked_tag, c.locked_after),
        None => builder,
    }
}

/// A field that names an update's sequence: at most 2^64 - 2, as an update's own (DEP-02,
/// `sequence_bounds.json`).
fn read_sequence(reader: &TlvReader, field_type: u64) -> TlvResult<u64> {
    match reader.read_u64(field_type)? {
        u64::MAX => Err(TlvError::InvalidFieldValue {
            field_type,
            reason: "2^64 - 1 is no sequence".to_string(),
        }),
        seq => Ok(seq),
    }
}

/// Read an optional balance commitment from its two flat odd tags. The pair
/// MUST appear together (DEP-02): a half-present pair is a decode error, so
/// a malformed producer can't ship an ambiguous commitment.
fn read_commitment(
    reader: &TlvReader,
    balance_tag: u64,
    locked_tag: u64,
) -> TlvResult<Option<BalanceCommitment>> {
    let balance = reader.read_u64_opt(balance_tag)?;
    let locked = reader.read_u64_opt(locked_tag)?;
    match (balance, locked) {
        (Some(balance_after), Some(locked_after)) => Ok(Some(BalanceCommitment {
            balance_after,
            locked_after,
        })),
        (None, None) => Ok(None),
        (Some(_), None) => Err(TlvError::MissingRequiredField {
            field_type: locked_tag,
        }),
        (None, Some(_)) => Err(TlvError::MissingRequiredField {
            field_type: balance_tag,
        }),
    }
}

impl TlvEncode for LedgerOperation {
    fn tlv_encode(&self) -> Vec<u8> {
        use ledger_op_tlv::*;

        let mut builder = TlvBuilder::new().u8_field(DISCRIMINANT, self.discriminant());

        match self {
            Self::LedgerOpen {
                operator_id,
                reserves_id,
                genesis_block,
                reserves_amount,
                collateral_amount,
                protocol_version,
            } => {
                builder = builder
                    .pubkey_field(OPERATOR_ID, operator_id)
                    .string_field(RESERVES_ID, reserves_id)
                    .u32_field(GENESIS_BLOCK, *genesis_block)
                    .u64_field(RESERVES_AMOUNT, *reserves_amount)
                    .u64_field(TOTAL_COLLATERAL, *collateral_amount);
                if let Some(v) = protocol_version {
                    builder = builder.string_field(PROTOCOL_VERSION, v);
                }
            }
            Self::QuorumBegin {
                reserves_id,
                spending_txid,
                new_outpoint_txid,
                new_outpoint_vout,
                amount,
                quorum_expiry,
                ledger_hash,
                quorum_members,
                collateral_amount,
                protocol_version,
                exit_cutoff_height,
                exit_outputs,
                splice_in_outpoint,
                splice_in_amount,
                reference_feerate,
                dormancy_outputs,
                migration_manifest,
                migration_receiver,
                migration_vout,
                consumed_notice,
                rotation_rungs,
                max_op_expiry_blocks,
                quorum_standbys,
                collateral_return,
            } => {
                let (members_bytes, standbys_bytes, lids_bytes) =
                    write_vault_keys(quorum_members, quorum_standbys);
                let any_lids = !lids_bytes.is_empty();
                builder = builder
                    .string_field(RESERVES_ID, reserves_id)
                    .bytes_field(SPENDING_TXID, spending_txid)
                    .bytes_field(NEW_OUTPOINT_TXID, new_outpoint_txid)
                    .u32_field(NEW_OUTPOINT_VOUT, *new_outpoint_vout)
                    .u64_field(AMOUNT, *amount)
                    .u32_field(QUORUM_EXPIRY, *quorum_expiry)
                    .bytes_field(LEDGER_HASH, ledger_hash)
                    .bytes_field(QUORUM_MEMBERS, &members_bytes)
                    .u64_field(TOTAL_COLLATERAL, *collateral_amount);
                if any_lids {
                    builder = builder.bytes_field(QUORUM_MEMBER_LEDGER_IDS, &lids_bytes);
                }
                if let Some(v) = protocol_version {
                    builder = builder.string_field(PROTOCOL_VERSION, v);
                }
                if let Some(c) = exit_cutoff_height {
                    builder = builder.u32_field(EXIT_CUTOFF_HEIGHT, *c);
                }
                if !exit_outputs.is_empty() {
                    let mut b = Vec::with_capacity(exit_outputs.len() * 28);
                    for e in exit_outputs {
                        b.extend_from_slice(&e.deposit_id);
                        b.extend_from_slice(&e.amount.to_be_bytes());
                        b.extend_from_slice(&e.vout.to_be_bytes());
                    }
                    builder = builder.bytes_field(EXIT_OUTPUTS, &b);
                }
                if let Some((txid, vout)) = splice_in_outpoint {
                    let mut b = txid.to_vec();
                    b.extend_from_slice(&vout.to_be_bytes());
                    builder = builder.bytes_field(SPLICE_IN_OUTPOINT, &b);
                }
                if let Some(a) = splice_in_amount {
                    builder = builder.u64_field(SPLICE_IN_AMOUNT, *a);
                }
                if let Some(f) = reference_feerate {
                    builder = builder.u32_field(REFERENCE_FEERATE, *f);
                }
                if !dormancy_outputs.is_empty() {
                    let mut b = Vec::with_capacity(dormancy_outputs.len() * 28);
                    for e in dormancy_outputs {
                        b.extend_from_slice(&e.deposit_id);
                        b.extend_from_slice(&e.amount.to_be_bytes());
                        b.extend_from_slice(&e.vout.to_be_bytes());
                    }
                    builder = builder.bytes_field(DORMANCY_OUTPUTS, &b);
                }
                if !migration_manifest.is_empty() {
                    builder = builder
                        .bytes_field(MIGRATION_MANIFEST, &encode_manifest(migration_manifest));
                }
                if let Some(r) = migration_receiver {
                    builder = builder.bytes_field(MIGRATION_RECEIVER, &r.serialize());
                }
                if let Some(v) = migration_vout {
                    builder = builder.u32_field(MIGRATION_VOUT, *v);
                }
                if let Some(c) = consumed_notice {
                    builder = builder.bytes_field(CONSUMED_NOTICE, c);
                }
                if !rotation_rungs.is_empty() {
                    builder = builder.bytes_field(ROTATION_RUNGS, &rotation_rungs.concat());
                }
                if let Some(v) = max_op_expiry_blocks {
                    builder = builder.u32_field(MAX_OP_EXPIRY_BLOCKS, *v);
                }
                if let Some(v) = collateral_return {
                    builder = builder.bytes_field(COLLATERAL_RETURN, v);
                }
                if !quorum_standbys.is_empty() {
                    builder = builder.bytes_field(QUORUM_STANDBYS, &standbys_bytes);
                }
            }
            Self::DepositOpen {
                deposit_id,
                descriptor,
                fees,
                transfer_fees,
                payment_hash,
                invoice,
                cosigner_guarantee_signature,
                receive_requires_sig,
                fee_change_after_blocks,
                fee_change_notice_blocks,
                fee_change_limit_bps,
                commitment,
            } => {
                builder = builder
                    .deposit_id_field(DEPOSIT_ID, deposit_id)
                    .string_field(DESCRIPTOR, descriptor);
                if let Some(f) = fees {
                    builder = builder.nested(FEES, f);
                }
                if let Some(tf) = transfer_fees {
                    builder = builder.nested(TRANSFER_FEES, tf);
                }
                if let Some(h) = payment_hash {
                    builder = builder.bytes_field(PAYMENT_HASH, h);
                }
                if let Some(inv) = invoice {
                    builder = builder.string_field(INVOICE, inv);
                }
                if let Some(sig) = cosigner_guarantee_signature {
                    builder = builder.bytes_field(COSIGNER_SIG, sig);
                }
                if *receive_requires_sig {
                    builder = builder.u8_field(RECEIVE_REQUIRES_SIG, 1);
                }
                if let Some(v) = fee_change_after_blocks {
                    builder = builder.u32_field(FEE_CHANGE_AFTER, *v);
                }
                if let Some(v) = fee_change_notice_blocks {
                    builder = builder.u32_field(FEE_CHANGE_NOTICE, *v);
                }
                if let Some(v) = fee_change_limit_bps {
                    builder = builder.u16_field(FEE_CHANGE_LIMIT_BPS, *v);
                }
                builder = write_commitment(builder, commitment, BALANCE_AFTER, LOCKED_AFTER);
            }
            Self::DepositClose {
                deposit_id,
                commitment,
            } => {
                builder = builder.deposit_id_field(DEPOSIT_ID, deposit_id);
                builder = write_commitment(builder, commitment, BALANCE_AFTER, LOCKED_AFTER);
            }
            Self::FeeChange {
                deposit_id,
                new_fees,
                effective_block,
            } => {
                builder = builder
                    .deposit_id_field(DEPOSIT_ID, deposit_id)
                    .nested(NEW_FEES, new_fees)
                    .u32_field(EFFECTIVE_BLOCK, *effective_block);
            }
            Self::DepositKeyRotate {
                deposit_id,
                new_descriptor,
                nonce,
                expiry,
                witness,
            } => {
                builder = builder
                    .deposit_id_field(DEPOSIT_ID, deposit_id)
                    .string_field(NEW_DESCRIPTOR, new_descriptor)
                    .u64_field(NONCE, *nonce)
                    .u32_field(EXPIRY, *expiry)
                    .witness_field(WITNESS, witness);
            }
            Self::ExitRequest {
                deposit_id,
                amount,
                exit_address,
                expires_at_height,
                nonce,
                expiry,
                witness,
                skipped,
            } => {
                builder = builder
                    .deposit_id_field(DEPOSIT_ID, deposit_id)
                    .u64_field(AMOUNT, *amount)
                    .bytes_field(EXIT_ADDRESS, exit_address);
                if let Some(h) = expires_at_height {
                    builder = builder.u32_field(EXPIRES_AT_HEIGHT, *h);
                }
                builder = builder
                    .u64_field(NONCE, *nonce)
                    .u32_field(EXPIRY, *expiry)
                    .witness_field(WITNESS, witness);
                for (t, b) in skipped {
                    builder = builder.bytes_field(*t, b);
                }
            }
            Self::DormancyNotice {
                rotation_height,
                migration_receiver,
                manifest_hash,
                migration_manifest,
                dormancy_accept,
                premium,
                receiver_quorum_begin,
                skipped,
            } => {
                builder = builder.u32_field(ROTATION_HEIGHT, *rotation_height);
                if let Some(r) = migration_receiver {
                    builder = builder.bytes_field(MIGRATION_RECEIVER, &r.serialize());
                }
                if let Some(h) = manifest_hash {
                    builder = builder.bytes_field(MANIFEST_HASH, h);
                }
                if !migration_manifest.is_empty() {
                    builder = builder
                        .bytes_field(MIGRATION_MANIFEST, &encode_manifest(migration_manifest));
                }
                if let Some(a) = dormancy_accept {
                    builder = builder.bytes_field(DORMANCY_ACCEPT, a);
                }
                if let Some(p) = premium {
                    builder = builder.u64_field(PREMIUM_MSATS, *p);
                }
                if let Some(q) = receiver_quorum_begin {
                    builder = builder.bytes_field(RECEIVER_QUORUM_BEGIN, q);
                }
                for (t, b) in skipped {
                    builder = builder.bytes_field(*t, b);
                }
            }
            Self::MigrationCredit {
                source_notice_update,
                source_qb_update,
                confiscation_tx,
            } => {
                builder = builder
                    .bytes_field(SOURCE_NOTICE_UPDATE, source_notice_update)
                    .bytes_field(SOURCE_QB_UPDATE, source_qb_update);
                if let Some(t) = confiscation_tx {
                    builder = builder.bytes_field(CONFISCATION_TX, t);
                }
            }
            Self::ObligationRecord {
                source_notice_update,
                source_qb_update,
                uncredited_proof,
            } => {
                if let Some(b) = source_notice_update {
                    builder = builder.bytes_field(SOURCE_NOTICE_UPDATE, b);
                }
                if let Some(b) = source_qb_update {
                    builder = builder.bytes_field(SOURCE_QB_UPDATE, b);
                }
                if let Some(b) = uncredited_proof {
                    builder = builder.bytes_field(UNCREDITED_PROOF, b);
                }
            }
            Self::DormancyAccept {
                premium_deposit,
                exit_address,
                expires_at_height,
                manifest_hash,
                offer_event_id,
                accepted_total,
                source_ledger_id,
            } => {
                if let Some(d) = premium_deposit {
                    builder = builder.deposit_id_field(DEPOSIT_ID, d);
                }
                builder = builder
                    .bytes_field(EXIT_ADDRESS, exit_address)
                    .u32_field(EXPIRES_AT_HEIGHT, *expires_at_height)
                    .bytes_field(MANIFEST_HASH, manifest_hash)
                    .bytes_field(OFFER_EVENT_ID, offer_event_id)
                    .u64_field(ACCEPTED_TOTAL, *accepted_total);
                if let Some(s) = source_ledger_id {
                    builder = builder.bytes_field(SOURCE_LEDGER_ID, s);
                }
            }
            Self::ExitCancel {
                deposit_id,
                exit_request_id,
                nonce,
                expiry,
                witness,
            } => {
                builder = builder
                    .deposit_id_field(DEPOSIT_ID, deposit_id)
                    .bytes_field(EXIT_REQUEST_ID, exit_request_id)
                    .u64_field(NONCE, *nonce)
                    .u32_field(EXPIRY, *expiry)
                    .witness_field(WITNESS, witness);
            }
            Self::InvoiceCredit {
                payment_hash,
                deposit_id,
                amount,
                invoice_id,
                sequence_number,
                wallet_authorization,
                commitment,
            } => {
                builder = builder
                    .bytes_field(PAYMENT_HASH, payment_hash)
                    .deposit_id_field(DEPOSIT_ID, deposit_id)
                    .u64_field(AMOUNT, *amount)
                    .string_field(INVOICE_ID, invoice_id)
                    .u64_field(SEQUENCE_NUMBER, *sequence_number);
                if let Some(sig) = wallet_authorization {
                    builder = builder.bytes_field(INVOICE_CREDIT_WALLET_AUTH, sig);
                }
                builder = write_commitment(builder, commitment, BALANCE_AFTER, LOCKED_AFTER);
            }
            Self::InvoiceLock {
                deposit_id,
                amount,
                payment_id,
                sequence_number,
                nonce,
                expiry,
                timeout_height,
                fee,
                witness,
                commitment,
            } => {
                builder = builder
                    .deposit_id_field(DEPOSIT_ID, deposit_id)
                    .u64_field(AMOUNT, *amount)
                    .bytes_field(PAYMENT_ID, payment_id)
                    .u64_field(SEQUENCE_NUMBER, *sequence_number)
                    .u64_field(NONCE, *nonce)
                    .u32_field(EXPIRY, *expiry)
                    .witness_field(WITNESS, witness);
                // Optional (odd tags): only written when set, so legacy locks
                // round-trip byte-identically and old decoders skip them.
                if let Some(t) = timeout_height {
                    builder = builder.u32_field(INVOICE_LOCK_TIMEOUT, *t);
                }
                if let Some(f) = fee {
                    builder = builder.u64_field(INVOICE_FEE, *f);
                }
                builder = write_commitment(builder, commitment, BALANCE_AFTER, LOCKED_AFTER);
            }
            Self::InvoiceFail {
                deposit_id,
                payment_id,
                sequence_number,
                commitment,
            } => {
                builder = builder
                    .deposit_id_field(DEPOSIT_ID, deposit_id)
                    .bytes_field(PAYMENT_ID, payment_id)
                    .u64_field(SEQUENCE_NUMBER, *sequence_number);
                builder = write_commitment(builder, commitment, BALANCE_AFTER, LOCKED_AFTER);
            }
            Self::InvoiceFulfill {
                deposit_id,
                amount,
                payment_id,
                sequence_number,
                witness,
                preimage,
                commitment,
            } => {
                builder = builder
                    .deposit_id_field(DEPOSIT_ID, deposit_id)
                    .u64_field(AMOUNT, *amount)
                    .bytes_field(PAYMENT_ID, payment_id)
                    .u64_field(SEQUENCE_NUMBER, *sequence_number)
                    .witness_field(WITNESS, witness)
                    .bytes_field(PREIMAGE, preimage);
                builder = write_commitment(builder, commitment, BALANCE_AFTER, LOCKED_AFTER);
            }
            Self::OnchainCredit {
                txid,
                vout,
                deposit_id,
                amount,
                funding_address,
                commitment,
            } => {
                builder = builder
                    .bytes_field(TXID, txid)
                    .u32_field(VOUT, *vout)
                    .deposit_id_field(DEPOSIT_ID, deposit_id)
                    .u64_field(AMOUNT, *amount)
                    .string_field(FUNDING_ADDRESS, funding_address);
                builder = write_commitment(builder, commitment, BALANCE_AFTER, LOCKED_AFTER);
            }
            Self::OnchainLock {
                deposit_id,
                amount,
                fee_sats,
                destination_address,
                withdrawal_id,
                nonce,
                expiry,
                witness,
                commitment,
            } => {
                builder = builder
                    .deposit_id_field(DEPOSIT_ID, deposit_id)
                    .u64_field(AMOUNT, *amount)
                    .u64_field(FEES, *fee_sats)
                    .string_field(DESTINATION_ADDRESS, destination_address)
                    .bytes_field(WITHDRAWAL_ID, withdrawal_id)
                    .u64_field(NONCE, *nonce)
                    .u32_field(EXPIRY, *expiry)
                    .witness_field(WITNESS, witness);
                builder = write_commitment(builder, commitment, BALANCE_AFTER, LOCKED_AFTER);
            }
            Self::OnchainFail {
                deposit_id,
                withdrawal_id,
                commitment,
            } => {
                builder = builder
                    .deposit_id_field(DEPOSIT_ID, deposit_id)
                    .bytes_field(WITHDRAWAL_ID, withdrawal_id);
                builder = write_commitment(builder, commitment, BALANCE_AFTER, LOCKED_AFTER);
            }
            Self::OnchainFulfill {
                deposit_id,
                withdrawal_id,
                amount,
                txid,
                destination_address,
                commitment,
            } => {
                builder = builder
                    .deposit_id_field(DEPOSIT_ID, deposit_id)
                    .bytes_field(WITHDRAWAL_ID, withdrawal_id)
                    .u64_field(AMOUNT, *amount)
                    .bytes_field(TXID, txid)
                    .string_field(DESTINATION_ADDRESS, destination_address);
                builder = write_commitment(builder, commitment, BALANCE_AFTER, LOCKED_AFTER);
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
                nonce,
                expiry,
                witness,
                commitment,
            } => {
                builder = builder
                    .bytes_field(TRANSFER_NONCE, transfer_nonce)
                    .deposit_id_field(SOURCE_DEPOSIT_ID, source_deposit_id)
                    .deposit_id_field(DESTINATION_DEPOSIT_ID, destination_deposit_id)
                    .u64_field(AMOUNT, *amount)
                    .u64_field(FEES, *fee)
                    .string_field(COMPLETION_SCRIPT, completion_script)
                    .u32_field(TIMEOUT_HEIGHT, *timeout_height)
                    .bytes_field(TRANSFER_ID, transfer_id)
                    .u64_field(NONCE, *nonce)
                    .u32_field(EXPIRY, *expiry)
                    .witness_field(WITNESS, witness);
                builder = write_commitment(builder, commitment, BALANCE_AFTER, LOCKED_AFTER);
            }
            Self::TransferComplete {
                transfer_id,
                script_witness,
                fee,
                commitment,
                dest_commitment,
            } => {
                builder = builder
                    .bytes_field(TRANSFER_ID, transfer_id)
                    .witness_field(SCRIPT_WITNESS, script_witness);
                if let Some(fee) = fee {
                    builder = builder.u64_field(FEES, *fee);
                }
                builder = write_commitment(builder, commitment, BALANCE_AFTER, LOCKED_AFTER);
                builder = write_commitment(
                    builder,
                    dest_commitment,
                    DEST_BALANCE_AFTER,
                    DEST_LOCKED_AFTER,
                );
            }
            Self::TransferFail {
                transfer_id,
                block_hash,
                reason,
                commitment,
            } => {
                builder = builder
                    .bytes_field(TRANSFER_ID, transfer_id)
                    .bytes_field(BLOCK_HASH, block_hash)
                    .u8_field(FAIL_REASON, *reason);
                builder = write_commitment(builder, commitment, BALANCE_AFTER, LOCKED_AFTER);
            }
            Self::QuorumAddMember {
                quorum_member,
                quorum_member_signature,
                member_ledger_id,
                min_fee_bps,
                min_fee_fixed,
                max_fee_period,
                membership_until,
                dispute_response_blocks,
                dispute_arm_blocks,
                service_response_blocks,
                max_transfer_timeout_blocks,
                max_descriptor_bytes,
                compensation_bps,
                compensation_deposit_id,
                compensation_frequency_blocks,
                min_collateral_bps,
                dormancy_blocks,
                dormancy_notice_blocks,
                member_response,
                member_signature,
                role,
                succession_max_msats,
            } => {
                builder = builder
                    .pubkey_field(QUORUM_MEMBER, quorum_member)
                    .bytes_field(QUORUM_MEMBER_SIG, quorum_member_signature)
                    .string_field(MEMBER_LEDGER_ID, member_ledger_id);
                if let Some(bps) = min_fee_bps {
                    builder = builder.u16_field(MIN_FEE_BPS, *bps);
                }
                if let Some(fixed) = min_fee_fixed {
                    builder = builder.u64_field(MIN_FEE_FIXED, *fixed);
                }
                if let Some(period) = max_fee_period {
                    builder = builder.u32_field(MAX_FEE_PERIOD, *period);
                }
                if let Some(until) = membership_until {
                    builder = builder.u32_field(MEMBERSHIP_UNTIL, *until);
                }
                if let Some(v) = dispute_response_blocks {
                    builder = builder.u32_field(DISPUTE_RESPONSE_BLOCKS, *v);
                }
                if let Some(v) = dispute_arm_blocks {
                    builder = builder.u32_field(DISPUTE_ARM_BLOCKS, *v);
                }
                if let Some(v) = service_response_blocks {
                    builder = builder.u32_field(SERVICE_RESPONSE_BLOCKS, *v);
                }
                if let Some(v) = max_transfer_timeout_blocks {
                    builder = builder.u32_field(MAX_TRANSFER_TIMEOUT_BLOCKS, *v);
                }
                if let Some(v) = max_descriptor_bytes {
                    builder = builder.u32_field(MAX_DESCRIPTOR_BYTES, *v);
                }
                if let Some(v) = compensation_bps {
                    builder = builder.u16_field(COMPENSATION_BPS, *v);
                }
                if let Some(v) = compensation_deposit_id {
                    builder = builder.deposit_id_field(COMPENSATION_DEPOSIT_ID, v);
                }
                if let Some(v) = compensation_frequency_blocks {
                    builder = builder.u32_field(COMPENSATION_FREQUENCY_BLOCKS, *v);
                }
                if let Some(v) = dormancy_blocks {
                    builder = builder.u32_field(DORMANCY_BLOCKS, *v);
                }
                if let Some(v) = dormancy_notice_blocks {
                    builder = builder.u32_field(DORMANCY_NOTICE_BLOCKS, *v);
                }
                if let Some(v) = min_collateral_bps {
                    builder = builder.u16_field(MIN_COLLATERAL_BPS, *v);
                }
                if let Some(v) = member_response {
                    builder = builder.bytes_field(MEMBER_RESPONSE, v);
                }
                if let Some(v) = member_signature {
                    builder = builder.bytes_field(MEMBER_SIGNATURE, v);
                }
                if let Some(v) = role {
                    builder = builder.u8_field(ROLE, *v);
                }
                if let Some(v) = succession_max_msats {
                    builder = builder.u64_field(SUCCESSION_MAX, *v);
                }
            }
            Self::QuorumRemoveMember {
                quorum_member,
                operator_signature,
            } => {
                builder = builder
                    .pubkey_field(QUORUM_MEMBER, quorum_member)
                    .bytes_field(OPERATOR_SIG, operator_signature);
            }
            Self::QuorumJoin {
                operator_id,
                ledger_id,
                membership_expires,
            } => {
                // Note: TLV field ID is RESERVES_ID (58) for wire compatibility,
                // even though the Rust field is now named ledger_id
                builder = builder
                    .pubkey_field(OPERATOR_ID, operator_id)
                    .string_field(RESERVES_ID, ledger_id)
                    .u32_field(MEMBERSHIP_EXPIRES, *membership_expires);
            }
            Self::QuorumUpgrade {
                new_protocol_version,
            } => {
                builder = builder.string_field(PROTOCOL_VERSION, new_protocol_version);
            }
            Self::FeeCollect {
                deposit_id,
                amount,
                block_height,
                commitment,
            } => {
                builder = builder
                    .deposit_id_field(DEPOSIT_ID, deposit_id)
                    .u64_field(AMOUNT, *amount)
                    .u32_field(BLOCK_HEIGHT, *block_height);
                builder = write_commitment(builder, commitment, BALANCE_AFTER, LOCKED_AFTER);
            }
            Self::DisputeEnter {
                last_valid_sequence,
                reason,
                anchor_block_hash,
                anchor_block_height,
                fraud_proof_hash,
                fraud_proof,
            } => {
                builder = builder
                    .u64_field(LAST_VALID_SEQUENCE, *last_valid_sequence)
                    .string_field(REASON, reason);
                if let Some(h) = anchor_block_hash {
                    builder = builder.bytes_field(DISPUTE_ANCHOR_BLOCK_HASH, h);
                }
                if let Some(h) = anchor_block_height {
                    builder = builder.u32_field(DISPUTE_ANCHOR_BLOCK_HEIGHT, *h);
                }
                if let Some(h) = fraud_proof_hash {
                    builder = builder.bytes_field(DISPUTE_FRAUD_PROOF_HASH, h);
                }
                if let Some(p) = fraud_proof {
                    builder = builder.string_field(DISPUTE_FRAUD_PROOF, p);
                }
            }
            Self::DisputeArmed {
                armed_block,
                commitment_hash,
                target_reserves,
                replacement_collateral,
                rearm_round,
            } => {
                builder = builder
                    .u32_field(ARMED_BLOCK, *armed_block)
                    .bytes_field(COMMITMENT_HASH, commitment_hash)
                    .string_field(TARGET_RESERVES, target_reserves);
                if let Some(rc) = replacement_collateral {
                    builder = builder
                        .bytes_field(REPLACEMENT_COLLATERAL_TXID, &rc.txid)
                        .u32_field(REPLACEMENT_COLLATERAL_VOUT, rc.vout)
                        .u64_field(REPLACEMENT_COLLATERAL_AMOUNT, rc.amount);
                }
                if let Some(r) = rearm_round {
                    builder = builder.u32_field(REARM_ROUND, *r);
                }
            }
            Self::DisputeAcquire {
                new_custodian,
                claim_txid,
                new_reserves_address,
                confiscation_txid,
            } => {
                builder = builder
                    .pubkey_field(NEW_CUSTODIAN, new_custodian)
                    .bytes_field(CLAIM_TXID, claim_txid)
                    .string_field(NEW_RESERVES_ADDRESS, new_reserves_address);
                if let Some(t) = confiscation_txid {
                    builder = builder.bytes_field(CONFISCATION_TXID, t);
                }
            }
            Self::DeliveryEmbed {
                request_hash,
                target_ledger_id,
                target_operator,
            } => {
                builder = builder
                    .bytes_field(REQUEST_HASH, request_hash)
                    .bytes_field(TARGET_LEDGER_ID, target_ledger_id)
                    .pubkey_field(TARGET_OPERATOR, target_operator);
            }
            Self::QuorumChallenge {
                challenged_ledger_id,
                challenged_txid,
                challenged_anchor,
            } => {
                builder = builder
                    .bytes_field(CHALLENGED_LEDGER_ID, challenged_ledger_id)
                    .bytes_field(CHALLENGED_TXID, challenged_txid)
                    .bytes_field(CHALLENGED_ANCHOR, challenged_anchor);
            }
            Self::DisputeYield {
                lost_to,
                reestablished,
                excluded_by,
                superseded_by,
            } => {
                if let Some(t) = lost_to {
                    builder = builder.bytes_field(YIELD_LOST_TO, t);
                }
                if let Some(h) = reestablished {
                    builder = builder.bytes_field(YIELD_REESTABLISHED, h);
                }
                if let Some(t) = excluded_by {
                    builder = builder.bytes_field(YIELD_EXCLUDED_BY, t);
                }
                if let Some(h) = superseded_by {
                    builder = builder.bytes_field(YIELD_SUPERSEDED_BY, h);
                }
            }
            Self::QuorumRemoval {
                reserves_id,
                spending_txid,
                new_outpoint_txid,
                new_outpoint_vout,
                amount,
                ledger_hash,
                quorum_members,
                quorum_standbys,
                collateral_amount,
                splice_in_outpoint,
                splice_in_amount,
                rotation_rungs,
                removed_keys,
                removal_proofs,
                vacate_reason,
                vacate_height,
                uncredited,
            } => {
                let (members_bytes, standbys_bytes, lids_bytes) =
                    write_vault_keys(quorum_members, quorum_standbys);
                builder = builder
                    .string_field(RESERVES_ID, reserves_id)
                    .bytes_field(SPENDING_TXID, spending_txid)
                    .bytes_field(NEW_OUTPOINT_TXID, new_outpoint_txid)
                    .u32_field(NEW_OUTPOINT_VOUT, *new_outpoint_vout)
                    .u64_field(AMOUNT, *amount)
                    .bytes_field(LEDGER_HASH, ledger_hash)
                    .bytes_field(QUORUM_MEMBERS, &members_bytes)
                    .u64_field(TOTAL_COLLATERAL, *collateral_amount);
                if !lids_bytes.is_empty() {
                    builder = builder.bytes_field(QUORUM_MEMBER_LEDGER_IDS, &lids_bytes);
                }
                if let Some((txid, vout)) = splice_in_outpoint {
                    let mut b = txid.to_vec();
                    b.extend_from_slice(&vout.to_be_bytes());
                    builder = builder.bytes_field(SPLICE_IN_OUTPOINT, &b);
                }
                if let Some(a) = splice_in_amount {
                    builder = builder.u64_field(SPLICE_IN_AMOUNT, *a);
                }
                if !rotation_rungs.is_empty() {
                    builder = builder.bytes_field(ROTATION_RUNGS, &rotation_rungs.concat());
                }
                if !removed_keys.is_empty() {
                    let mut b = Vec::with_capacity(removed_keys.len() * 33);
                    for k in removed_keys {
                        b.extend_from_slice(&k.serialize());
                    }
                    builder = builder.bytes_field(REMOVED_KEYS, &b);
                }
                if let Some(p) = removal_proofs {
                    builder = builder.string_field(REMOVAL_PROOFS, p);
                }
                if let Some(r) = vacate_reason {
                    builder = builder.u8_field(VACATE_REASON, *r);
                }
                if let Some(h) = vacate_height {
                    builder = builder.u32_field(VACATE_HEIGHT, *h);
                }
                if !uncredited.is_empty() {
                    let mut b = Vec::with_capacity(uncredited.len() * 24);
                    for (id, msats) in uncredited {
                        b.extend_from_slice(id);
                        b.extend_from_slice(&msats.to_be_bytes());
                    }
                    builder = builder.bytes_field(UNCREDITED, &b);
                }
                if !quorum_standbys.is_empty() {
                    builder = builder.bytes_field(QUORUM_STANDBYS, &standbys_bytes);
                }
            }
            Self::OperatorSeat {
                removal_hash,
                deciding_block_hash,
                deciding_block_height,
            } => {
                builder = builder
                    .bytes_field(REMOVAL_HASH, removal_hash)
                    .bytes_field(DECIDING_BLOCK_HASH, deciding_block_hash)
                    .u32_field(DECIDING_BLOCK_HEIGHT, *deciding_block_height);
            }
            Self::LedgerClose => {}
            Self::Batch(ops) => {
                // u16 BE count + repeated (u32 BE length-prefix, inner TLV bytes)
                let mut blob: Vec<u8> = Vec::new();
                let len = ops.len() as u16;
                blob.extend_from_slice(&len.to_be_bytes());
                for inner in ops {
                    let inner_bytes = inner.tlv_encode();
                    blob.extend_from_slice(&(inner_bytes.len() as u32).to_be_bytes());
                    blob.extend_from_slice(&inner_bytes);
                }
                builder = builder.bytes_field(BATCH_OPS, &blob);
            }
        }

        builder.build()
    }
}

impl TlvDecode for LedgerOperation {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        use ledger_op_tlv::*;

        let reader = TlvReader::new(data)?;
        let discriminant = reader.read_u8(DISCRIMINANT)?;
        super::op_shapes::check(discriminant, &reader)?;

        match discriminant {
            1 => Ok(Self::LedgerOpen {
                operator_id: reader.read_pubkey(OPERATOR_ID)?,
                reserves_id: reader.read_string(RESERVES_ID)?,
                genesis_block: reader.read_u32_opt(GENESIS_BLOCK)?.unwrap_or(0),
                reserves_amount: reader.read_u64_opt(RESERVES_AMOUNT)?.unwrap_or(0),
                collateral_amount: reader.read_u64_opt(TOTAL_COLLATERAL)?.unwrap_or(0),
                protocol_version: reader.read_string_opt(PROTOCOL_VERSION)?,
            }),
            12 => {
                let (quorum_members, quorum_standbys) = read_vault_keys(&reader)?;
                Ok(Self::QuorumBegin {
                    reserves_id: reader.read_string(RESERVES_ID)?,
                    spending_txid: reader.read_bytes(SPENDING_TXID)?,
                    new_outpoint_txid: reader.read_bytes(NEW_OUTPOINT_TXID)?,
                    new_outpoint_vout: reader.read_u32(NEW_OUTPOINT_VOUT)?,
                    amount: reader.read_u64(AMOUNT)?,
                    quorum_expiry: reader.read_u32(QUORUM_EXPIRY)?,
                    ledger_hash: reader.read_bytes(LEDGER_HASH)?,
                    quorum_members,
                    collateral_amount: reader.read_u64(TOTAL_COLLATERAL)?,
                    protocol_version: reader.read_string_opt(PROTOCOL_VERSION)?,
                    exit_cutoff_height: reader.read_u32_opt(EXIT_CUTOFF_HEIGHT)?,
                    exit_outputs: match reader.read_raw_opt(EXIT_OUTPUTS) {
                        None => Vec::new(),
                        Some(b) => {
                            if b.len() % 28 != 0 {
                                return Err(TlvError::InvalidFieldValue {
                                    field_type: EXIT_OUTPUTS,
                                    reason: "exit_outputs not a multiple of 28 bytes".into(),
                                });
                            }
                            b.chunks(28)
                                .map(|c| ExitOutput {
                                    deposit_id: c[..16].try_into().unwrap(),
                                    amount: u64::from_be_bytes(c[16..24].try_into().unwrap()),
                                    vout: u32::from_be_bytes(c[24..28].try_into().unwrap()),
                                })
                                .collect()
                        }
                    },
                    splice_in_outpoint: match reader.read_raw_opt(SPLICE_IN_OUTPOINT) {
                        None => None,
                        Some(b) if b.len() == 36 => Some((
                            b[..32].try_into().unwrap(),
                            u32::from_be_bytes(b[32..36].try_into().unwrap()),
                        )),
                        Some(_) => {
                            return Err(TlvError::InvalidFieldValue {
                                field_type: SPLICE_IN_OUTPOINT,
                                reason: "splice_in_outpoint is not 36 bytes".into(),
                            })
                        }
                    },
                    splice_in_amount: reader.read_u64_opt(SPLICE_IN_AMOUNT)?,
                    reference_feerate: reader.read_u32_opt(REFERENCE_FEERATE)?,
                    dormancy_outputs: read_exit_outputs(
                        reader.read_raw_opt(DORMANCY_OUTPUTS),
                        DORMANCY_OUTPUTS,
                    )?,
                    migration_manifest: read_manifest(reader.read_raw_opt(MIGRATION_MANIFEST))?,
                    migration_receiver: read_pubkey_opt(
                        reader.read_raw_opt(MIGRATION_RECEIVER),
                        MIGRATION_RECEIVER,
                    )?,
                    migration_vout: reader.read_u32_opt(MIGRATION_VOUT)?,
                    consumed_notice: reader.read_bytes_opt(CONSUMED_NOTICE)?,
                    rotation_rungs: match reader.read_raw_opt(ROTATION_RUNGS) {
                        None => Vec::new(),
                        Some(b) if !b.is_empty() && b.len() % 32 == 0 => {
                            b.chunks(32).map(|c| c.try_into().unwrap()).collect()
                        }
                        Some(_) => {
                            return Err(TlvError::InvalidFieldValue {
                                field_type: ROTATION_RUNGS,
                                reason: "rotation_rungs is not a list of 32-byte txids".into(),
                            })
                        }
                    },
                    max_op_expiry_blocks: reader.read_u32_opt(MAX_OP_EXPIRY_BLOCKS)?,
                    quorum_standbys,
                    collateral_return: reader.read_raw_opt(COLLATERAL_RETURN).map(|b| b.to_vec()),
                })
            }
            20 => Ok(Self::DepositOpen {
                deposit_id: reader.read_deposit_id(DEPOSIT_ID)?,
                descriptor: reader.read_string(DESCRIPTOR)?,
                fees: reader.read_nested_opt(FEES)?,
                transfer_fees: reader.read_nested_opt(TRANSFER_FEES)?,
                payment_hash: reader.read_bytes_opt(PAYMENT_HASH)?,
                invoice: reader.read_string_opt(INVOICE)?,
                cosigner_guarantee_signature: reader.read_bytes_opt(COSIGNER_SIG)?,
                receive_requires_sig: reader.read_u8(RECEIVE_REQUIRES_SIG).unwrap_or(0) != 0,
                fee_change_after_blocks: reader.read_u32_opt(FEE_CHANGE_AFTER)?,
                fee_change_notice_blocks: reader.read_u32_opt(FEE_CHANGE_NOTICE)?,
                fee_change_limit_bps: reader.read_u16_opt(FEE_CHANGE_LIMIT_BPS)?,
                commitment: read_commitment(&reader, BALANCE_AFTER, LOCKED_AFTER)?,
            }),
            21 => Ok(Self::DepositClose {
                deposit_id: reader.read_deposit_id(DEPOSIT_ID)?,
                commitment: read_commitment(&reader, BALANCE_AFTER, LOCKED_AFTER)?,
            }),
            22 => Ok(Self::FeeChange {
                deposit_id: reader.read_deposit_id(DEPOSIT_ID)?,
                new_fees: reader.read_nested(NEW_FEES)?,
                effective_block: reader.read_u32_opt(EFFECTIVE_BLOCK)?.unwrap_or(0),
            }),
            23 => Ok(Self::DepositKeyRotate {
                deposit_id: reader.read_deposit_id(DEPOSIT_ID)?,
                new_descriptor: reader.read_string(NEW_DESCRIPTOR)?,
                nonce: reader.read_u64(NONCE)?,
                expiry: reader.read_u32(EXPIRY)?,
                witness: reader.read_witness(WITNESS)?,
            }),
            100 => Ok(Self::ExitRequest {
                deposit_id: reader.read_deposit_id(DEPOSIT_ID)?,
                amount: reader.read_u64(AMOUNT)?,
                exit_address: reader.read_raw(EXIT_ADDRESS)?.to_vec(),
                expires_at_height: reader.read_u32_opt(EXPIRES_AT_HEIGHT)?,
                nonce: reader.read_u64(NONCE)?,
                expiry: reader.read_u32(EXPIRY)?,
                witness: reader.read_witness(WITNESS)?,
                skipped: super::op_shapes::skipped(discriminant, &reader),
            }),
            102 => Ok(Self::DormancyNotice {
                rotation_height: reader.read_u32(ROTATION_HEIGHT)?,
                migration_receiver: read_pubkey_opt(
                    reader.read_raw_opt(MIGRATION_RECEIVER),
                    MIGRATION_RECEIVER,
                )?,
                manifest_hash: reader.read_bytes_opt(MANIFEST_HASH)?,
                migration_manifest: read_manifest(reader.read_raw_opt(MIGRATION_MANIFEST))?,
                dormancy_accept: reader.read_raw_opt(DORMANCY_ACCEPT).map(|b| b.to_vec()),
                premium: reader.read_u64_opt(PREMIUM_MSATS)?,
                receiver_quorum_begin: reader
                    .read_raw_opt(RECEIVER_QUORUM_BEGIN)
                    .map(|b| b.to_vec()),
                skipped: super::op_shapes::skipped(discriminant, &reader),
            }),
            105 => Ok(Self::MigrationCredit {
                source_notice_update: reader.read_raw(SOURCE_NOTICE_UPDATE)?.to_vec(),
                source_qb_update: reader.read_raw(SOURCE_QB_UPDATE)?.to_vec(),
                confiscation_tx: reader.read_raw_opt(CONFISCATION_TX).map(|b| b.to_vec()),
            }),
            106 => Ok(Self::ObligationRecord {
                source_notice_update: reader
                    .read_raw_opt(SOURCE_NOTICE_UPDATE)
                    .map(|b| b.to_vec()),
                source_qb_update: reader.read_raw_opt(SOURCE_QB_UPDATE).map(|b| b.to_vec()),
                uncredited_proof: reader.read_raw_opt(UNCREDITED_PROOF).map(|b| b.to_vec()),
            }),
            103 => Ok(Self::DormancyAccept {
                premium_deposit: match reader.read_raw_opt(DEPOSIT_ID) {
                    None => None,
                    Some(b) => Some(b.try_into().map_err(|_| TlvError::InvalidFieldValue {
                        field_type: DEPOSIT_ID,
                        reason: "deposit_id is not 16 bytes".into(),
                    })?),
                },
                exit_address: reader.read_raw(EXIT_ADDRESS)?.to_vec(),
                expires_at_height: reader.read_u32(EXPIRES_AT_HEIGHT)?,
                manifest_hash: reader.read_bytes(MANIFEST_HASH)?,
                offer_event_id: reader.read_bytes(OFFER_EVENT_ID)?,
                accepted_total: reader.read_u64(ACCEPTED_TOTAL)?,
                source_ledger_id: reader.read_bytes_opt(SOURCE_LEDGER_ID)?,
            }),
            101 => Ok(Self::ExitCancel {
                deposit_id: reader.read_deposit_id(DEPOSIT_ID)?,
                exit_request_id: reader.read_bytes(EXIT_REQUEST_ID)?,
                nonce: reader.read_u64(NONCE)?,
                expiry: reader.read_u32(EXPIRY)?,
                witness: reader.read_witness(WITNESS)?,
            }),
            30 => Ok(Self::InvoiceCredit {
                payment_hash: reader.read_bytes(PAYMENT_HASH)?,
                deposit_id: reader.read_deposit_id(DEPOSIT_ID)?,
                amount: reader.read_u64(AMOUNT)?,
                invoice_id: reader.read_string(INVOICE_ID)?,
                sequence_number: read_sequence(&reader, SEQUENCE_NUMBER)?,
                wallet_authorization: reader.read_bytes_opt(INVOICE_CREDIT_WALLET_AUTH)?,
                commitment: read_commitment(&reader, BALANCE_AFTER, LOCKED_AFTER)?,
            }),
            31 => Ok(Self::InvoiceLock {
                deposit_id: reader.read_deposit_id(DEPOSIT_ID)?,
                amount: reader.read_u64(AMOUNT)?,
                payment_id: reader.read_bytes(PAYMENT_ID)?,
                sequence_number: read_sequence(&reader, SEQUENCE_NUMBER)?,
                nonce: reader.read_u64(NONCE)?,
                expiry: reader.read_u32(EXPIRY)?,
                // Absent on legacy ops → None (no enforced release deadline).
                timeout_height: reader.read_u32_opt(INVOICE_LOCK_TIMEOUT)?,
                // Absent on legacy ops → None (amount-only lock).
                fee: reader.read_u64_opt(INVOICE_FEE)?,
                witness: reader.read_witness(WITNESS)?,
                commitment: read_commitment(&reader, BALANCE_AFTER, LOCKED_AFTER)?,
            }),
            32 => Ok(Self::InvoiceFail {
                deposit_id: reader.read_deposit_id(DEPOSIT_ID)?,
                // amount removed — read from the open lock at apply time. Old
                // events that still carry an AMOUNT tag decode fine (unread tags
                // are skipped).
                payment_id: reader.read_bytes(PAYMENT_ID)?,
                sequence_number: read_sequence(&reader, SEQUENCE_NUMBER)?,
                commitment: read_commitment(&reader, BALANCE_AFTER, LOCKED_AFTER)?,
            }),
            33 => Ok(Self::InvoiceFulfill {
                deposit_id: reader.read_deposit_id(DEPOSIT_ID)?,
                amount: reader.read_u64(AMOUNT)?,
                payment_id: reader.read_bytes(PAYMENT_ID)?,
                sequence_number: read_sequence(&reader, SEQUENCE_NUMBER)?,
                witness: reader.read_witness(WITNESS)?,
                preimage: reader.read_bytes(PREIMAGE)?,
                commitment: read_commitment(&reader, BALANCE_AFTER, LOCKED_AFTER)?,
            }),
            35 => Ok(Self::OnchainCredit {
                txid: reader.read_bytes(TXID)?,
                vout: reader.read_u32(VOUT)?,
                deposit_id: reader.read_deposit_id(DEPOSIT_ID)?,
                amount: reader.read_u64(AMOUNT)?,
                funding_address: reader.read_string(FUNDING_ADDRESS)?,
                commitment: read_commitment(&reader, BALANCE_AFTER, LOCKED_AFTER)?,
            }),
            36 => Ok(Self::OnchainLock {
                deposit_id: reader.read_deposit_id(DEPOSIT_ID)?,
                amount: reader.read_u64(AMOUNT)?,
                fee_sats: reader.read_u64(FEES)?,
                destination_address: reader.read_string(DESTINATION_ADDRESS)?,
                withdrawal_id: reader.read_bytes(WITHDRAWAL_ID)?,
                nonce: reader.read_u64(NONCE)?,
                expiry: reader.read_u32(EXPIRY)?,
                witness: reader.read_witness(WITNESS)?,
                commitment: read_commitment(&reader, BALANCE_AFTER, LOCKED_AFTER)?,
            }),
            37 => Ok(Self::OnchainFail {
                deposit_id: reader.read_deposit_id(DEPOSIT_ID)?,
                withdrawal_id: reader.read_bytes(WITHDRAWAL_ID)?,
                commitment: read_commitment(&reader, BALANCE_AFTER, LOCKED_AFTER)?,
            }),
            38 => Ok(Self::OnchainFulfill {
                deposit_id: reader.read_deposit_id(DEPOSIT_ID)?,
                withdrawal_id: reader.read_bytes(WITHDRAWAL_ID)?,
                amount: reader.read_u64(AMOUNT)?,
                txid: reader.read_bytes(TXID)?,
                destination_address: reader.read_string(DESTINATION_ADDRESS)?,
                commitment: read_commitment(&reader, BALANCE_AFTER, LOCKED_AFTER)?,
            }),
            70 => Ok(Self::TransferLock {
                transfer_nonce: reader.read_bytes(TRANSFER_NONCE)?,
                source_deposit_id: reader.read_deposit_id(SOURCE_DEPOSIT_ID)?,
                destination_deposit_id: reader.read_deposit_id(DESTINATION_DEPOSIT_ID)?,
                amount: reader.read_u64(AMOUNT)?,
                fee: reader.read_u64(FEES)?,
                completion_script: reader.read_string(COMPLETION_SCRIPT)?,
                timeout_height: reader.read_u32(TIMEOUT_HEIGHT)?,
                transfer_id: reader.read_bytes(TRANSFER_ID)?,
                nonce: reader.read_u64(NONCE)?,
                expiry: reader.read_u32(EXPIRY)?,
                witness: reader.read_witness(WITNESS)?,
                commitment: read_commitment(&reader, BALANCE_AFTER, LOCKED_AFTER)?,
            }),
            71 => Ok(Self::TransferComplete {
                transfer_id: reader.read_bytes(TRANSFER_ID)?,
                script_witness: reader.read_witness(SCRIPT_WITNESS)?,
                fee: reader.read_u64_opt(FEES)?,
                commitment: read_commitment(&reader, BALANCE_AFTER, LOCKED_AFTER)?,
                dest_commitment: read_commitment(&reader, DEST_BALANCE_AFTER, DEST_LOCKED_AFTER)?,
            }),
            72 => Ok(Self::TransferFail {
                transfer_id: reader.read_bytes(TRANSFER_ID)?,
                block_hash: reader.read_bytes(BLOCK_HASH)?,
                reason: reader.read_u8(FAIL_REASON).unwrap_or(1),
                commitment: read_commitment(&reader, BALANCE_AFTER, LOCKED_AFTER)?,
            }),
            43 => Ok(Self::QuorumAddMember {
                quorum_member: reader.read_pubkey(QUORUM_MEMBER)?,
                quorum_member_signature: reader.read_bytes(QUORUM_MEMBER_SIG)?,
                member_ledger_id: reader.read_string(MEMBER_LEDGER_ID)?,
                min_fee_bps: reader.read_u16_opt(MIN_FEE_BPS)?,
                min_fee_fixed: reader.read_u64_opt(MIN_FEE_FIXED)?,
                max_fee_period: reader.read_u32_opt(MAX_FEE_PERIOD)?,
                membership_until: reader.read_u32_opt(MEMBERSHIP_UNTIL)?,
                dispute_response_blocks: reader.read_u32_opt(DISPUTE_RESPONSE_BLOCKS)?,
                dispute_arm_blocks: reader.read_u32_opt(DISPUTE_ARM_BLOCKS)?,
                service_response_blocks: reader.read_u32_opt(SERVICE_RESPONSE_BLOCKS)?,
                max_transfer_timeout_blocks: reader.read_u32_opt(MAX_TRANSFER_TIMEOUT_BLOCKS)?,
                max_descriptor_bytes: reader.read_u32_opt(MAX_DESCRIPTOR_BYTES)?,
                compensation_bps: reader.read_u16_opt(COMPENSATION_BPS)?,
                compensation_deposit_id: reader.read_deposit_id_opt(COMPENSATION_DEPOSIT_ID)?,
                compensation_frequency_blocks: reader
                    .read_u32_opt(COMPENSATION_FREQUENCY_BLOCKS)?,
                min_collateral_bps: reader.read_u16_opt(MIN_COLLATERAL_BPS)?,
                dormancy_blocks: reader.read_u32_opt(DORMANCY_BLOCKS)?,
                dormancy_notice_blocks: reader.read_u32_opt(DORMANCY_NOTICE_BLOCKS)?,
                member_response: reader.read_raw_opt(MEMBER_RESPONSE).map(|b| b.to_vec()),
                member_signature: reader.read_bytes_opt(MEMBER_SIGNATURE)?,
                role: reader.read_u8_opt(ROLE)?,
                succession_max_msats: reader.read_u64_opt(SUCCESSION_MAX)?,
            }),
            44 => Ok(Self::QuorumRemoveMember {
                quorum_member: reader.read_pubkey(QUORUM_MEMBER)?,
                operator_signature: reader.read_bytes(OPERATOR_SIG)?,
            }),
            46 => Ok(Self::QuorumJoin {
                operator_id: reader.read_pubkey(OPERATOR_ID)?,
                // Note: TLV field ID is RESERVES_ID (58) for wire compatibility
                ledger_id: reader.read_string(RESERVES_ID)?,
                membership_expires: reader.read_u32(MEMBERSHIP_EXPIRES)?,
            }),
            45 => Ok(Self::QuorumUpgrade {
                new_protocol_version: reader.read_string(PROTOCOL_VERSION)?,
            }),
            50 => Ok(Self::FeeCollect {
                deposit_id: reader.read_deposit_id(DEPOSIT_ID)?,
                amount: reader.read_u64(AMOUNT)?,
                block_height: reader.read_u32(BLOCK_HEIGHT)?,
                commitment: read_commitment(&reader, BALANCE_AFTER, LOCKED_AFTER)?,
            }),
            54 => Ok(Self::DisputeEnter {
                last_valid_sequence: read_sequence(&reader, LAST_VALID_SEQUENCE)?,
                reason: reader.read_string(REASON)?,
                anchor_block_hash: reader.read_bytes_opt(DISPUTE_ANCHOR_BLOCK_HASH)?,
                anchor_block_height: reader.read_u32_opt(DISPUTE_ANCHOR_BLOCK_HEIGHT)?,
                fraud_proof_hash: reader.read_bytes_opt(DISPUTE_FRAUD_PROOF_HASH)?,
                fraud_proof: reader.read_string_opt(DISPUTE_FRAUD_PROOF)?,
            }),
            55 => Ok(Self::DisputeAcquire {
                new_custodian: reader.read_pubkey(NEW_CUSTODIAN)?,
                claim_txid: reader.read_bytes(CLAIM_TXID)?,
                new_reserves_address: reader.read_string(NEW_RESERVES_ADDRESS)?,
                confiscation_txid: reader.read_bytes_opt(CONFISCATION_TXID)?,
            }),
            56 => Ok(Self::DisputeYield {
                lost_to: reader.read_bytes_opt(YIELD_LOST_TO)?,
                reestablished: reader.read_bytes_opt(YIELD_REESTABLISHED)?,
                excluded_by: reader.read_bytes_opt(YIELD_EXCLUDED_BY)?,
                superseded_by: reader.read_bytes_opt(YIELD_SUPERSEDED_BY)?,
            }),
            57 => {
                let armed_block = reader.read_u32(ARMED_BLOCK)?;
                let commitment_hash = reader.read_bytes(COMMITMENT_HASH)?;
                let target_reserves = reader.read_string(TARGET_RESERVES)?;
                // Replacement collateral: optional, all-or-nothing. New
                // producers emit all three fields; legacy events omit them.
                // Partial presence (some fields, not all) is a malformed
                // event and falls through to MissingRequiredField.
                let rc_txid = reader.read_bytes_opt::<32>(REPLACEMENT_COLLATERAL_TXID)?;
                let rc_vout = reader.read_u32_opt(REPLACEMENT_COLLATERAL_VOUT)?;
                let rc_amount = reader.read_u64_opt(REPLACEMENT_COLLATERAL_AMOUNT)?;
                let replacement_collateral = match (rc_txid, rc_vout, rc_amount) {
                    (Some(txid), Some(vout), Some(amount)) => {
                        Some(ReplacementCollateral { txid, vout, amount })
                    }
                    (None, None, None) => None,
                    _ => return Err(TlvError::InvalidFieldValue {
                        field_type: REPLACEMENT_COLLATERAL_TXID,
                        reason: "DisputeArmed replacement_collateral fields must be all present or all absent".into(),
                    }),
                };
                let rearm_round = reader.read_u32_opt(REARM_ROUND)?;
                Ok(Self::DisputeArmed {
                    armed_block,
                    commitment_hash,
                    target_reserves,
                    replacement_collateral,
                    rearm_round,
                })
            }
            80 => Ok(Self::DeliveryEmbed {
                request_hash: reader.read_bytes(REQUEST_HASH)?,
                target_ledger_id: reader.read_bytes(TARGET_LEDGER_ID)?,
                target_operator: reader.read_pubkey(TARGET_OPERATOR)?,
            }),
            47 => Ok(Self::QuorumChallenge {
                challenged_ledger_id: reader.read_bytes(CHALLENGED_LEDGER_ID)?,
                challenged_txid: reader.read_bytes(CHALLENGED_TXID)?,
                challenged_anchor: reader.read_bytes(CHALLENGED_ANCHOR)?,
            }),
            120 => {
                let (quorum_members, quorum_standbys) = read_vault_keys(&reader)?;
                Ok(Self::QuorumRemoval {
                    reserves_id: reader.read_string(RESERVES_ID)?,
                    spending_txid: reader.read_bytes(SPENDING_TXID)?,
                    new_outpoint_txid: reader.read_bytes(NEW_OUTPOINT_TXID)?,
                    new_outpoint_vout: reader.read_u32(NEW_OUTPOINT_VOUT)?,
                    amount: reader.read_u64(AMOUNT)?,
                    ledger_hash: reader.read_bytes(LEDGER_HASH)?,
                    quorum_members,
                    quorum_standbys,
                    collateral_amount: reader.read_u64(TOTAL_COLLATERAL)?,
                    splice_in_outpoint: match reader.read_raw_opt(SPLICE_IN_OUTPOINT) {
                        None => None,
                        Some(b) if b.len() == 36 => Some((
                            b[..32].try_into().unwrap(),
                            u32::from_be_bytes(b[32..36].try_into().unwrap()),
                        )),
                        Some(_) => {
                            return Err(TlvError::InvalidFieldValue {
                                field_type: SPLICE_IN_OUTPOINT,
                                reason: "splice_in_outpoint is not 36 bytes".into(),
                            })
                        }
                    },
                    splice_in_amount: reader.read_u64_opt(SPLICE_IN_AMOUNT)?,
                    rotation_rungs: match reader.read_raw_opt(ROTATION_RUNGS) {
                        None => Vec::new(),
                        Some(b) if !b.is_empty() && b.len() % 32 == 0 => {
                            b.chunks(32).map(|c| c.try_into().unwrap()).collect()
                        }
                        Some(_) => {
                            return Err(TlvError::InvalidFieldValue {
                                field_type: ROTATION_RUNGS,
                                reason: "rotation_rungs is not a list of 32-byte txids".into(),
                            })
                        }
                    },
                    removed_keys: read_pubkeys(
                        reader.read_raw_opt(REMOVED_KEYS).unwrap_or(&[]),
                        REMOVED_KEYS,
                    )?,
                    removal_proofs: reader.read_string_opt(REMOVAL_PROOFS)?,
                    vacate_reason: reader.read_u8_opt(VACATE_REASON)?,
                    vacate_height: reader.read_u32_opt(VACATE_HEIGHT)?,
                    uncredited: match reader.read_raw_opt(UNCREDITED) {
                        None => Vec::new(),
                        Some(b) if b.len() % 24 == 0 => b
                            .chunks(24)
                            .map(|c| {
                                (
                                    c[..16].try_into().unwrap(),
                                    u64::from_be_bytes(c[16..24].try_into().unwrap()),
                                )
                            })
                            .collect(),
                        Some(_) => {
                            return Err(TlvError::InvalidFieldValue {
                                field_type: UNCREDITED,
                                reason: "uncredited is not a list of 24-byte entries".into(),
                            })
                        }
                    },
                })
            }
            121 => Ok(Self::OperatorSeat {
                removal_hash: reader.read_bytes(REMOVAL_HASH)?,
                deciding_block_hash: reader.read_bytes(DECIDING_BLOCK_HASH)?,
                deciding_block_height: reader.read_u32(DECIDING_BLOCK_HEIGHT)?,
            }),
            60 => Ok(Self::LedgerClose),
            90 => {
                use crate::messages::types::MAX_BATCH_OPS;
                let blob: &[u8] = reader.read_raw(BATCH_OPS)?;
                if blob.len() < 2 {
                    return Err(TlvError::InvalidFieldValue {
                        field_type: BATCH_OPS,
                        reason: "Batch blob too short for count header".into(),
                    });
                }
                let count = u16::from_be_bytes([blob[0], blob[1]]) as usize;
                if count > MAX_BATCH_OPS {
                    return Err(TlvError::InvalidFieldValue {
                        field_type: BATCH_OPS,
                        reason: format!(
                            "Batch op count {} exceeds MAX_BATCH_OPS={}",
                            count, MAX_BATCH_OPS
                        ),
                    });
                }
                let mut ops = Vec::with_capacity(count);
                let mut cursor = 2usize;
                for _ in 0..count {
                    if cursor + 4 > blob.len() {
                        return Err(TlvError::InvalidFieldValue {
                            field_type: BATCH_OPS,
                            reason: "truncated inner-op length prefix".into(),
                        });
                    }
                    let inner_len = u32::from_be_bytes([
                        blob[cursor],
                        blob[cursor + 1],
                        blob[cursor + 2],
                        blob[cursor + 3],
                    ]) as usize;
                    cursor += 4;
                    if cursor + inner_len > blob.len() {
                        return Err(TlvError::InvalidFieldValue {
                            field_type: BATCH_OPS,
                            reason: "truncated inner-op body".into(),
                        });
                    }
                    // Flat-Batch invariant — reject nested Batch at decode
                    // time so the apply path doesn't need a recursive guard.
                    // By its discriminant, before it is decoded: anyone can sign
                    // an update thousands of batches deep.
                    let inner = &blob[cursor..cursor + inner_len];
                    if TlvReader::new(inner)?.read_u8(DISCRIMINANT)? == 90 {
                        return Err(TlvError::InvalidFieldValue {
                            field_type: BATCH_OPS,
                            reason: "nested Batch is forbidden".into(),
                        });
                    }
                    let inner = Self::tlv_decode(inner)?;
                    cursor += inner_len;
                    ops.push(inner);
                }
                if cursor != blob.len() {
                    return Err(TlvError::InvalidFieldValue {
                        field_type: BATCH_OPS,
                        reason: "trailing bytes after declared count".into(),
                    });
                }
                if ops.is_empty() {
                    return Err(TlvError::InvalidFieldValue {
                        field_type: BATCH_OPS,
                        reason: "empty Batch is forbidden".into(),
                    });
                }
                Ok(Self::Batch(ops))
            }
            d => Err(TlvError::InvalidFieldValue {
                field_type: DISCRIMINANT,
                reason: format!("unknown LedgerOperation discriminant: {}", d),
            }),
        }
    }
}

/// TLV field type constants for LedgerUpdateMsg
mod ledger_update_tlv {
    pub const OPERATOR_ID: u64 = 0;
    pub const RESERVES_ID: u64 = 2;
    pub const OPERATION: u64 = 4;
    pub const SEQUENCE_NUMBER: u64 = 6;
    pub const PREVIOUS_HASH: u64 = 8;
    pub const CURRENT_HASH: u64 = 10;
    pub const OPERATOR_SIGNATURE: u64 = 12;
}

impl TlvEncode for LedgerUpdateMsg {
    fn tlv_encode(&self) -> Vec<u8> {
        use ledger_update_tlv::*;
        TlvBuilder::new()
            .pubkey_field(OPERATOR_ID, &self.operator_id)
            .string_field(RESERVES_ID, &self.reserves_id)
            .nested(OPERATION, &self.operation)
            .u64_field(SEQUENCE_NUMBER, self.sequence_number)
            .bytes_field(PREVIOUS_HASH, &self.previous_hash)
            .bytes_field(CURRENT_HASH, &self.content_hash)
            .bytes_field(OPERATOR_SIGNATURE, &self.operator_signature)
            .build()
    }
}

impl TlvDecode for LedgerUpdateMsg {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        use ledger_update_tlv::*;
        let reader = TlvReader::new(data)?;
        Ok(Self {
            operator_id: reader.read_pubkey(OPERATOR_ID)?,
            reserves_id: reader.read_string(RESERVES_ID)?,
            operation: reader.read_nested(OPERATION)?,
            sequence_number: reader.read_u64(SEQUENCE_NUMBER)?,
            previous_hash: reader.read_bytes(PREVIOUS_HASH)?,
            content_hash: reader.read_bytes(CURRENT_HASH)?,
            operator_signature: reader.read_bytes(OPERATOR_SIGNATURE)?,
        })
    }
}

/// TLV field type constants for LedgerUpdateResponseMsg
mod ledger_response_tlv {
    pub const OPERATOR_ID: u64 = 0;
    pub const RESERVES_ID: u64 = 2;
    pub const REQUEST_HASH: u64 = 4;
    pub const ACCEPTED: u64 = 6;
    pub const ERROR: u64 = 8;
    pub const COSIGN_SIGNATURE: u64 = 10;
    pub const CONFIRMED_SEQUENCE: u64 = 12;
    pub const CONFIRMED_HASH: u64 = 14;
}

impl TlvEncode for LedgerUpdateResponseMsg {
    fn tlv_encode(&self) -> Vec<u8> {
        use ledger_response_tlv::*;
        let mut builder = TlvBuilder::new()
            .pubkey_field(OPERATOR_ID, &self.operator_id)
            .string_field(RESERVES_ID, &self.reserves_id)
            .bytes_field(REQUEST_HASH, &self.request_hash)
            .u8_field(ACCEPTED, if self.accepted { 1 } else { 0 });

        if let Some(ref err) = self.error {
            builder = builder.string_field(ERROR, err);
        }
        if let Some(ref sig) = self.cosign_signature {
            builder = builder.bytes_field(COSIGN_SIGNATURE, sig);
        }

        builder
            .u64_field(CONFIRMED_SEQUENCE, self.confirmed_sequence)
            .bytes_field(CONFIRMED_HASH, &self.confirmed_hash)
            .build()
    }
}

impl TlvDecode for LedgerUpdateResponseMsg {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        use ledger_response_tlv::*;
        let reader = TlvReader::new(data)?;
        Ok(Self {
            operator_id: reader.read_pubkey(OPERATOR_ID)?,
            reserves_id: reader.read_string(RESERVES_ID)?,
            request_hash: reader.read_bytes(REQUEST_HASH)?,
            accepted: reader.read_u8(ACCEPTED)? != 0,
            error: reader.read_string_opt(ERROR)?,
            cosign_signature: reader.read_bytes_opt(COSIGN_SIGNATURE)?,
            confirmed_sequence: reader.read_u64(CONFIRMED_SEQUENCE)?,
            confirmed_hash: reader.read_bytes(CONFIRMED_HASH)?,
        })
    }
}

/// TLV field type constants for HandshakeMsg
mod handshake_tlv {
    pub const PROTOCOL_VERSION: u64 = 0;
    pub const MIN_PROTOCOL_VERSION: u64 = 2;
    pub const FEATURES: u64 = 4;
    pub const OPERATOR_PUBKEY: u64 = 6;
    pub const PARTNER_PUBKEY: u64 = 8;
    pub const FUNDING_TXID: u64 = 10;
    pub const FUNDING_VOUT: u64 = 12;
    // 14 was COLLATERAL_ENFORCEMENT_BLOCK (removed)
}

impl TlvEncode for HandshakeMsg {
    fn tlv_encode(&self) -> Vec<u8> {
        use handshake_tlv::*;
        TlvBuilder::new()
            .u16_field(PROTOCOL_VERSION, self.protocol_version)
            .u16_field(MIN_PROTOCOL_VERSION, self.min_protocol_version)
            .u32_field(FEATURES, self.features)
            .pubkey_field(OPERATOR_PUBKEY, &self.operator_id)
            .string_field(PARTNER_PUBKEY, &self.reserves_id)
            .bytes_field(FUNDING_TXID, &self.funding_txid)
            .u16_field(FUNDING_VOUT, self.funding_vout)
            .build()
    }
}

impl TlvDecode for HandshakeMsg {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        use handshake_tlv::*;
        let reader = TlvReader::new(data)?;
        Ok(Self {
            protocol_version: reader.read_u16(PROTOCOL_VERSION)?,
            min_protocol_version: reader.read_u16(MIN_PROTOCOL_VERSION)?,
            features: reader.read_u32(FEATURES)?,
            operator_id: reader.read_pubkey(OPERATOR_PUBKEY)?,
            reserves_id: reader.read_string(PARTNER_PUBKEY)?,
            funding_txid: reader.read_bytes(FUNDING_TXID)?,
            funding_vout: reader.read_u16(FUNDING_VOUT)?,
        })
    }
}

/// TLV field type constants for HandshakeResponseMsg
mod handshake_response_tlv {
    pub const REQUEST_HASH: u64 = 0;
    pub const PROTOCOL_VERSION: u64 = 2;
    pub const ACCEPTED: u64 = 4;
    pub const ERROR: u64 = 6;
    pub const PARTNER_PUBKEY: u64 = 8;
}

impl TlvEncode for HandshakeResponseMsg {
    fn tlv_encode(&self) -> Vec<u8> {
        use handshake_response_tlv::*;
        let mut builder = TlvBuilder::new()
            .bytes_field(REQUEST_HASH, &self.request_hash)
            .u16_field(PROTOCOL_VERSION, self.protocol_version)
            .u8_field(ACCEPTED, if self.accepted { 1 } else { 0 });

        if let Some(ref err) = self.error {
            builder = builder.string_field(ERROR, err);
        }

        builder
            .string_field(PARTNER_PUBKEY, &self.reserves_id)
            .build()
    }
}

impl TlvDecode for HandshakeResponseMsg {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        use handshake_response_tlv::*;
        let reader = TlvReader::new(data)?;
        Ok(Self {
            request_hash: reader.read_bytes(REQUEST_HASH)?,
            protocol_version: reader.read_u16(PROTOCOL_VERSION)?,
            accepted: reader.read_u8(ACCEPTED)? != 0,
            error: reader.read_string_opt(ERROR)?,
            reserves_id: reader.read_string(PARTNER_PUBKEY)?,
        })
    }
}

// NOTE: TlvEncode/TlvDecode for SignedLedgerUpdate are implemented in types.rs

/// TLV for SyncMsg
mod sync_msg_tlv {
    pub const LEDGER_ID: u64 = 0;
    pub const LAST_KNOWN_SEQUENCE: u64 = 2;
    pub const LAST_KNOWN_HASH: u64 = 4;
}

impl TlvEncode for SyncMsg {
    fn tlv_encode(&self) -> Vec<u8> {
        use sync_msg_tlv::*;
        TlvBuilder::new()
            .bytes_field(LEDGER_ID, &self.ledger_id)
            .u64_field(LAST_KNOWN_SEQUENCE, self.last_known_sequence)
            .bytes_field(LAST_KNOWN_HASH, &self.last_known_hash)
            .build()
    }
}

impl TlvDecode for SyncMsg {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        use sync_msg_tlv::*;
        let reader = TlvReader::new(data)?;
        Ok(Self {
            ledger_id: reader.read_bytes(LEDGER_ID)?,
            last_known_sequence: reader.read_u64(LAST_KNOWN_SEQUENCE)?,
            last_known_hash: reader.read_bytes(LAST_KNOWN_HASH)?,
        })
    }
}

/// TLV for SyncResponseMsg
mod sync_response_tlv {
    pub const LEDGER_ID: u64 = 0;
    pub const REQUEST_HASH: u64 = 2;
    pub const UPDATES: u64 = 4;
    pub const CURRENT_SEQUENCE: u64 = 6;
    pub const CURRENT_HASH: u64 = 8;
}

impl TlvEncode for SyncResponseMsg {
    fn tlv_encode(&self) -> Vec<u8> {
        use sync_response_tlv::*;
        TlvBuilder::new()
            .bytes_field(LEDGER_ID, &self.ledger_id)
            .bytes_field(REQUEST_HASH, &self.request_hash)
            .vec_field(UPDATES, &self.updates)
            .u64_field(CURRENT_SEQUENCE, self.current_sequence)
            .bytes_field(CURRENT_HASH, &self.content_hash)
            .build()
    }
}

impl TlvDecode for SyncResponseMsg {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        use sync_response_tlv::*;
        let reader = TlvReader::new(data)?;
        Ok(Self {
            ledger_id: reader.read_bytes(LEDGER_ID)?,
            request_hash: reader.read_bytes(REQUEST_HASH)?,
            updates: reader.read_vec(UPDATES)?,
            current_sequence: reader.read_u64(CURRENT_SEQUENCE)?,
            content_hash: reader.read_bytes(CURRENT_HASH)?,
        })
    }
}

// ============================================================================
// TLV Encoding for Coordination Messages
// ============================================================================

mod coordination_tlv {
    pub const DISCRIMINANT: u64 = 0;
    pub const OPERATOR_ID: u64 = 2;
    pub const RESERVES_ID: u64 = 4;
    pub const AMOUNT: u64 = 6;
    pub const PAYMENT_HASH: u64 = 8;
    pub const EXPIRES: u64 = 10;
    pub const ASSIGNED_DEPOSIT: u64 = 12;
    pub const INVOICE_ID: u64 = 14;
    pub const BOLT11_INVOICE: u64 = 16;
    pub const OPERATOR_SIGNATURE: u64 = 18;
    pub const REQUESTER_PUBKEY: u64 = 20;
    pub const PROTOCOL_VERSION: u64 = 22;
    pub const TIMESTAMP: u64 = 24;
    pub const SIGNATURE: u64 = 26;
    pub const VOTE_ROUND_ID: u64 = 28;
    pub const SEQUENCE_NUMBER: u64 = 30;
    pub const STATE_HASH: u64 = 32;
    pub const CLAIMED_RESERVES: u64 = 34;
    pub const COLLATERAL_AMOUNTS: u64 = 36;
    pub const RESERVES_OUTPOINT: u64 = 38;
    pub const DESTINATION_SCRIPT: u64 = 40;
    pub const FEE_RATE_SAT_VBYTE: u64 = 42;
    pub const VOTER_PUBKEY: u64 = 44;
    pub const VOTE: u64 = 46;
    pub const VOTER_SEQUENCE: u64 = 48;
    pub const VOTER_STATE_HASH: u64 = 50;
    pub const EVIDENCE: u64 = 52;
    pub const SPEND_SIGNATURE: u64 = 54;
    // UpdateReserves fields
    pub const CHANNEL_ID: u64 = 56;
    pub const RESERVES_SATS: u64 = 58;
    pub const SCRIPT_PUBKEY: u64 = 60;
    pub const LEDGER_HASH: u64 = 62;
    pub const REMOTE_LEDGER_HASH: u64 = 64;
    // QuorumJoinRequest compensation proposal
    pub const COMPENSATION_BPS: u64 = 66;
    pub const COMPENSATION_DEPOSIT_ID: u64 = 68;
    pub const COMPENSATION_FREQUENCY_BLOCKS: u64 = 70;
}

impl TlvEncode for CoordinationMsg {
    fn tlv_encode(&self) -> Vec<u8> {
        use coordination_tlv::*;
        match self {
            Self::CosignInvoice {
                operator_id,
                reserves_id,
                amount,
                payment_hash,
                expires,
                assigned_deposit,
                invoice_id,
                bolt11_invoice,
            } => TlvBuilder::new()
                .u8_field(DISCRIMINANT, 0)
                .pubkey_field(OPERATOR_ID, operator_id)
                .string_field(RESERVES_ID, reserves_id)
                .u64_field(AMOUNT, *amount)
                .bytes_field(PAYMENT_HASH, payment_hash)
                .u64_field(EXPIRES, *expires)
                .pubkey_field(ASSIGNED_DEPOSIT, assigned_deposit)
                .string_field(INVOICE_ID, invoice_id)
                .string_field(BOLT11_INVOICE, bolt11_invoice)
                .build(),
            Self::CollateralConsentRequest {
                operator_id,
                reserves_id,
                operator_signature,
            } => TlvBuilder::new()
                .u8_field(DISCRIMINANT, 1)
                .pubkey_field(OPERATOR_ID, operator_id)
                .string_field(RESERVES_ID, reserves_id)
                .bytes_field(OPERATOR_SIGNATURE, operator_signature)
                .build(),
            Self::QuorumJoinRequest {
                requester_pubkey,
                operator_id,
                reserves_id,
                protocol_version,
                timestamp,
                signature,
                compensation_bps,
                compensation_deposit_id,
                compensation_frequency_blocks,
            } => {
                let mut b = TlvBuilder::new()
                    .u8_field(DISCRIMINANT, 2)
                    .pubkey_field(REQUESTER_PUBKEY, requester_pubkey)
                    .pubkey_field(OPERATOR_ID, operator_id)
                    .string_field(RESERVES_ID, reserves_id)
                    .u16_field(PROTOCOL_VERSION, *protocol_version)
                    .u64_field(TIMESTAMP, *timestamp)
                    .bytes_field(SIGNATURE, signature);
                if let Some(v) = compensation_bps {
                    b = b.u16_field(COMPENSATION_BPS, *v);
                }
                if let Some(v) = compensation_deposit_id {
                    b = b.deposit_id_field(COMPENSATION_DEPOSIT_ID, v);
                }
                if let Some(v) = compensation_frequency_blocks {
                    b = b.u32_field(COMPENSATION_FREQUENCY_BLOCKS, *v);
                }
                b.build()
            }
            Self::QuorumVoteRequest {
                vote_round_id,
                operator_id,
                reserves_id,
                sequence_number,
                state_hash,
                claimed_reserves,
                collateral_amounts,
                reserves_outpoint,
                destination_script,
                fee_rate_sat_vbyte,
                timestamp,
            } => {
                // Encode Vec<u64> as concatenated big-endian bytes
                let collateral_bytes: Vec<u8> = collateral_amounts
                    .iter()
                    .flat_map(|v| v.to_be_bytes())
                    .collect();
                TlvBuilder::new()
                    .u8_field(DISCRIMINANT, 3)
                    .bytes_field(VOTE_ROUND_ID, vote_round_id)
                    .pubkey_field(OPERATOR_ID, operator_id)
                    .string_field(RESERVES_ID, reserves_id)
                    .u64_field(SEQUENCE_NUMBER, *sequence_number)
                    .bytes_field(STATE_HASH, state_hash)
                    .u64_field(CLAIMED_RESERVES, *claimed_reserves)
                    .bytes_field(COLLATERAL_AMOUNTS, &collateral_bytes)
                    .bytes_field(RESERVES_OUTPOINT, reserves_outpoint)
                    .bytes_field(DESTINATION_SCRIPT, destination_script)
                    .u64_field(FEE_RATE_SAT_VBYTE, *fee_rate_sat_vbyte)
                    .u64_field(TIMESTAMP, *timestamp)
                    .build()
            }
            Self::QuorumVote {
                vote_round_id,
                voter_pubkey,
                vote,
                voter_sequence,
                voter_state_hash,
                evidence,
                signature,
                spend_signature,
            } => {
                let mut builder = TlvBuilder::new()
                    .u8_field(DISCRIMINANT, 4)
                    .bytes_field(VOTE_ROUND_ID, vote_round_id)
                    .pubkey_field(VOTER_PUBKEY, voter_pubkey)
                    .u8_field(VOTE, if *vote { 1 } else { 0 })
                    .u64_field(VOTER_SEQUENCE, *voter_sequence)
                    .bytes_field(VOTER_STATE_HASH, voter_state_hash);
                if let Some(ev) = evidence {
                    builder = builder.bytes_field(EVIDENCE, ev);
                }
                builder = builder.bytes_field(SIGNATURE, signature);
                if let Some(spend_sig) = spend_signature {
                    builder = builder.bytes_field(SPEND_SIGNATURE, spend_sig);
                }
                builder.build()
            }
            Self::UpdateReserves {
                channel_id,
                reserves_sats,
                script_pubkey,
                ledger_hash,
                remote_ledger_hash,
            } => TlvBuilder::new()
                .u8_field(DISCRIMINANT, 5)
                .bytes_field(CHANNEL_ID, channel_id)
                .u64_field(RESERVES_SATS, *reserves_sats)
                .bytes_field(SCRIPT_PUBKEY, script_pubkey)
                .bytes_field(LEDGER_HASH, ledger_hash)
                .bytes_field(REMOTE_LEDGER_HASH, remote_ledger_hash)
                .build(),
        }
    }
}

impl TlvDecode for CoordinationMsg {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        use coordination_tlv::*;
        let reader = TlvReader::new(data)?;
        let discriminant = reader.read_u8(DISCRIMINANT)?;
        match discriminant {
            0 => Ok(Self::CosignInvoice {
                operator_id: reader.read_pubkey(OPERATOR_ID)?,
                reserves_id: reader.read_string(RESERVES_ID)?,
                amount: reader.read_u64(AMOUNT)?,
                payment_hash: reader.read_bytes(PAYMENT_HASH)?,
                expires: reader.read_u64(EXPIRES)?,
                assigned_deposit: reader.read_pubkey(ASSIGNED_DEPOSIT)?,
                invoice_id: reader.read_string(INVOICE_ID)?,
                bolt11_invoice: reader.read_string(BOLT11_INVOICE)?,
            }),
            1 => Ok(Self::CollateralConsentRequest {
                operator_id: reader.read_pubkey(OPERATOR_ID)?,
                reserves_id: reader.read_string(RESERVES_ID)?,
                operator_signature: reader.read_bytes(OPERATOR_SIGNATURE)?,
            }),
            2 => Ok(Self::QuorumJoinRequest {
                requester_pubkey: reader.read_pubkey(REQUESTER_PUBKEY)?,
                operator_id: reader.read_pubkey(OPERATOR_ID)?,
                reserves_id: reader.read_string(RESERVES_ID)?,
                protocol_version: reader.read_u16(PROTOCOL_VERSION)?,
                timestamp: reader.read_u64(TIMESTAMP)?,
                signature: reader.read_bytes(SIGNATURE)?,
                compensation_bps: reader.read_u16_opt(COMPENSATION_BPS)?,
                compensation_deposit_id: reader.read_deposit_id_opt(COMPENSATION_DEPOSIT_ID)?,
                compensation_frequency_blocks: reader
                    .read_u32_opt(COMPENSATION_FREQUENCY_BLOCKS)?,
            }),
            3 => {
                // Decode Vec<u64> from concatenated big-endian bytes
                let collateral_raw = reader.read_raw(COLLATERAL_AMOUNTS)?;
                let collateral_amounts: Vec<u64> = collateral_raw
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .map(|chunk| u64::from_be_bytes(*chunk))
                    .collect();
                Ok(Self::QuorumVoteRequest {
                    vote_round_id: reader.read_bytes(VOTE_ROUND_ID)?,
                    operator_id: reader.read_pubkey(OPERATOR_ID)?,
                    reserves_id: reader.read_string(RESERVES_ID)?,
                    sequence_number: reader.read_u64(SEQUENCE_NUMBER)?,
                    state_hash: reader.read_bytes(STATE_HASH)?,
                    claimed_reserves: reader.read_u64(CLAIMED_RESERVES)?,
                    collateral_amounts,
                    reserves_outpoint: reader.read_raw(RESERVES_OUTPOINT)?.to_vec(),
                    destination_script: reader.read_raw(DESTINATION_SCRIPT)?.to_vec(),
                    fee_rate_sat_vbyte: reader.read_u64(FEE_RATE_SAT_VBYTE)?,
                    timestamp: reader.read_u64(TIMESTAMP)?,
                })
            }
            4 => Ok(Self::QuorumVote {
                vote_round_id: reader.read_bytes(VOTE_ROUND_ID)?,
                voter_pubkey: reader.read_pubkey(VOTER_PUBKEY)?,
                vote: reader.read_u8(VOTE)? != 0,
                voter_sequence: reader.read_u64(VOTER_SEQUENCE)?,
                voter_state_hash: reader.read_bytes(VOTER_STATE_HASH)?,
                evidence: reader.read_raw_opt(EVIDENCE).map(|b| b.to_vec()),
                signature: reader.read_bytes(SIGNATURE)?,
                spend_signature: reader.read_bytes_opt(SPEND_SIGNATURE)?,
            }),
            5 => Ok(Self::UpdateReserves {
                channel_id: reader.read_bytes(CHANNEL_ID)?,
                reserves_sats: reader.read_u64(RESERVES_SATS)?,
                script_pubkey: reader.read_raw(SCRIPT_PUBKEY)?.to_vec(),
                ledger_hash: reader.read_bytes(LEDGER_HASH)?,
                remote_ledger_hash: reader.read_bytes(REMOTE_LEDGER_HASH)?,
            }),
            d => Err(TlvError::InvalidFieldValue {
                field_type: DISCRIMINANT,
                reason: format!("unknown CoordinationMsg discriminant: {}", d),
            }),
        }
    }
}

mod coordination_response_tlv {
    pub const DISCRIMINANT: u64 = 0;
    pub const REQUEST_HASH: u64 = 2;
    pub const COSIGNATURE: u64 = 4;
    pub const OPERATOR_ID: u64 = 6;
    pub const RESERVES_ID: u64 = 8;
    pub const CONSENT_GRANTED: u64 = 10;
    pub const QUORUM_MEMBER_SIGNATURE: u64 = 12;
    pub const ACCEPTED: u64 = 14;
    pub const MEMBERS: u64 = 16;
    pub const THRESHOLD: u64 = 18;
    pub const LAST_SEQUENCE: u64 = 20;
    pub const CURRENT_STATE_HASH: u64 = 22;
    pub const REJECTION_REASON: u64 = 24;
    pub const UPDATES: u64 = 26;
    pub const START_SEQUENCE: u64 = 28;
    pub const IS_FINAL: u64 = 30;
    pub const CHANGE_TYPE: u64 = 32;
    pub const MEMBER_PUBKEY: u64 = 34;
    pub const NEW_MEMBERS: u64 = 36;
    pub const NEW_THRESHOLD: u64 = 38;
    pub const TIMESTAMP: u64 = 40;
    pub const OPERATOR_SIGNATURE: u64 = 42;
    // AcceptReserves fields
    pub const CHANNEL_ID: u64 = 44;
}

impl TlvEncode for CoordinationResponseMsg {
    fn tlv_encode(&self) -> Vec<u8> {
        use coordination_response_tlv::*;
        match self {
            Self::InvoiceCosigned {
                request_hash,
                cosignature,
            } => TlvBuilder::new()
                .u8_field(DISCRIMINANT, 0)
                .bytes_field(REQUEST_HASH, request_hash)
                .bytes_field(COSIGNATURE, cosignature)
                .build(),
            Self::CollateralConsentResponse {
                request_hash,
                operator_id,
                reserves_id,
                consent_granted,
                quorum_member_signature,
            } => TlvBuilder::new()
                .u8_field(DISCRIMINANT, 1)
                .bytes_field(REQUEST_HASH, request_hash)
                .pubkey_field(OPERATOR_ID, operator_id)
                .string_field(RESERVES_ID, reserves_id)
                .u8_field(CONSENT_GRANTED, if *consent_granted { 1 } else { 0 })
                .bytes_field(QUORUM_MEMBER_SIGNATURE, quorum_member_signature)
                .build(),
            Self::QuorumJoinResponse {
                request_hash,
                accepted,
                members,
                threshold,
                last_sequence,
                content_hash,
                rejection_reason,
            } => {
                // Encode Vec<PublicKey> as concatenated compressed pubkey bytes (33 bytes each)
                let members_bytes: Vec<u8> = members.iter().flat_map(|pk| pk.serialize()).collect();
                let mut builder = TlvBuilder::new()
                    .u8_field(DISCRIMINANT, 2)
                    .bytes_field(REQUEST_HASH, request_hash)
                    .u8_field(ACCEPTED, if *accepted { 1 } else { 0 })
                    .bytes_field(MEMBERS, &members_bytes)
                    .u16_field(THRESHOLD, *threshold)
                    .u64_field(LAST_SEQUENCE, *last_sequence)
                    .bytes_field(CURRENT_STATE_HASH, content_hash);
                if let Some(reason) = rejection_reason {
                    builder = builder.string_field(REJECTION_REASON, reason);
                }
                builder.build()
            }
            Self::QuorumStateSync {
                request_hash,
                operator_id,
                reserves_id,
                updates,
                start_sequence,
                is_final,
            } => TlvBuilder::new()
                .u8_field(DISCRIMINANT, 3)
                .bytes_field(REQUEST_HASH, request_hash)
                .pubkey_field(OPERATOR_ID, operator_id)
                .string_field(RESERVES_ID, reserves_id)
                .vec_field(UPDATES, updates)
                .u64_field(START_SEQUENCE, *start_sequence)
                .u8_field(IS_FINAL, if *is_final { 1 } else { 0 })
                .build(),
            Self::QuorumMembershipChange {
                request_hash,
                operator_id,
                reserves_id,
                change_type,
                member_pubkey,
                new_members,
                new_threshold,
                timestamp,
                operator_signature,
            } => {
                // Encode Vec<PublicKey> as concatenated compressed pubkey bytes (33 bytes each)
                let new_members_bytes: Vec<u8> =
                    new_members.iter().flat_map(|pk| pk.serialize()).collect();
                TlvBuilder::new()
                    .u8_field(DISCRIMINANT, 4)
                    .bytes_field(REQUEST_HASH, request_hash)
                    .pubkey_field(OPERATOR_ID, operator_id)
                    .string_field(RESERVES_ID, reserves_id)
                    .string_field(CHANGE_TYPE, change_type)
                    .pubkey_field(MEMBER_PUBKEY, member_pubkey)
                    .bytes_field(NEW_MEMBERS, &new_members_bytes)
                    .u16_field(NEW_THRESHOLD, *new_threshold)
                    .u64_field(TIMESTAMP, *timestamp)
                    .bytes_field(OPERATOR_SIGNATURE, operator_signature)
                    .build()
            }
            Self::AcceptReserves { channel_id } => TlvBuilder::new()
                .u8_field(DISCRIMINANT, 5)
                .bytes_field(CHANNEL_ID, channel_id)
                .build(),
        }
    }
}

impl TlvDecode for CoordinationResponseMsg {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        use coordination_response_tlv::*;
        let reader = TlvReader::new(data)?;
        let discriminant = reader.read_u8(DISCRIMINANT)?;
        match discriminant {
            0 => Ok(Self::InvoiceCosigned {
                request_hash: reader.read_bytes(REQUEST_HASH)?,
                cosignature: reader.read_bytes(COSIGNATURE)?,
            }),
            1 => Ok(Self::CollateralConsentResponse {
                request_hash: reader.read_bytes(REQUEST_HASH)?,
                operator_id: reader.read_pubkey(OPERATOR_ID)?,
                reserves_id: reader.read_string(RESERVES_ID)?,
                consent_granted: reader.read_u8(CONSENT_GRANTED)? != 0,
                quorum_member_signature: reader.read_bytes(QUORUM_MEMBER_SIGNATURE)?,
            }),
            2 => {
                // Decode Vec<PublicKey> from concatenated 33-byte compressed pubkeys
                let members_raw = reader.read_raw(MEMBERS)?;
                let members: Result<Vec<PublicKey>, _> = members_raw
                    .as_chunks::<33>()
                    .0
                    .iter()
                    .map(|c| PublicKey::from_slice(c))
                    .collect();
                let members = members.map_err(|e| TlvError::InvalidFieldValue {
                    field_type: MEMBERS,
                    reason: format!("invalid pubkey: {}", e),
                })?;
                Ok(Self::QuorumJoinResponse {
                    request_hash: reader.read_bytes(REQUEST_HASH)?,
                    accepted: reader.read_u8(ACCEPTED)? != 0,
                    members,
                    threshold: reader.read_u16(THRESHOLD)?,
                    last_sequence: reader.read_u64(LAST_SEQUENCE)?,
                    content_hash: reader.read_bytes(CURRENT_STATE_HASH)?,
                    rejection_reason: reader.read_string_opt(REJECTION_REASON)?,
                })
            }
            3 => Ok(Self::QuorumStateSync {
                request_hash: reader.read_bytes(REQUEST_HASH)?,
                operator_id: reader.read_pubkey(OPERATOR_ID)?,
                reserves_id: reader.read_string(RESERVES_ID)?,
                updates: reader.read_vec(UPDATES)?,
                start_sequence: reader.read_u64(START_SEQUENCE)?,
                is_final: reader.read_u8(IS_FINAL)? != 0,
            }),
            4 => {
                // Decode Vec<PublicKey> from concatenated 33-byte compressed pubkeys
                let new_members_raw = reader.read_raw(NEW_MEMBERS)?;
                let new_members: Result<Vec<PublicKey>, _> = new_members_raw
                    .as_chunks::<33>()
                    .0
                    .iter()
                    .map(|c| PublicKey::from_slice(c))
                    .collect();
                let new_members = new_members.map_err(|e| TlvError::InvalidFieldValue {
                    field_type: NEW_MEMBERS,
                    reason: format!("invalid pubkey: {}", e),
                })?;
                Ok(Self::QuorumMembershipChange {
                    request_hash: reader.read_bytes(REQUEST_HASH)?,
                    operator_id: reader.read_pubkey(OPERATOR_ID)?,
                    reserves_id: reader.read_string(RESERVES_ID)?,
                    change_type: reader.read_string(CHANGE_TYPE)?,
                    member_pubkey: reader.read_pubkey(MEMBER_PUBKEY)?,
                    new_members,
                    new_threshold: reader.read_u16(NEW_THRESHOLD)?,
                    timestamp: reader.read_u64(TIMESTAMP)?,
                    operator_signature: reader.read_bytes(OPERATOR_SIGNATURE)?,
                })
            }
            5 => Ok(Self::AcceptReserves {
                channel_id: reader.read_bytes(CHANNEL_ID)?,
            }),
            d => Err(TlvError::InvalidFieldValue {
                field_type: DISCRIMINANT,
                reason: format!("unknown CoordinationResponseMsg discriminant: {}", d),
            }),
        }
    }
}

// ============================================================================
// TLV Encoding for ReservesAddOutputMsg
// ============================================================================

mod reserves_add_output_tlv {
    pub const INITIAL_AMOUNT: u64 = 0;
    pub const SPEND_TO: u64 = 2;
    pub const RESERVES_ID: u64 = 4;
    pub const QUORUM_MEMBERS: u64 = 6;
}

impl TlvEncode for crate::wire_messages::ReservesAddOutputMsg {
    fn tlv_encode(&self) -> Vec<u8> {
        use reserves_add_output_tlv::*;
        // Encode Vec<PublicKey> as concatenated compressed pubkey bytes (33 bytes each)
        let partners_bytes: Vec<u8> = self
            .quorum_members
            .iter()
            .flat_map(|pk| pk.serialize())
            .collect();
        TlvBuilder::new()
            .u64_field(INITIAL_AMOUNT, self.initial_amount)
            .pubkey_field(SPEND_TO, &self.spend_to)
            .string_field(RESERVES_ID, &self.reserves_id)
            .bytes_field(QUORUM_MEMBERS, &partners_bytes)
            .build()
    }
}

impl TlvDecode for crate::wire_messages::ReservesAddOutputMsg {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        use reserves_add_output_tlv::*;
        let reader = TlvReader::new(data)?;
        // Decode Vec<PublicKey> from concatenated 33-byte compressed pubkeys
        let partners_raw = reader.read_raw(QUORUM_MEMBERS)?;
        let quorum_members: Result<Vec<bitcoin::secp256k1::PublicKey>, _> = partners_raw
            .chunks(33)
            .map(bitcoin::secp256k1::PublicKey::from_slice)
            .collect();
        let quorum_members = quorum_members.map_err(|e| TlvError::InvalidFieldValue {
            field_type: QUORUM_MEMBERS,
            reason: format!("invalid pubkey: {}", e),
        })?;
        Ok(Self {
            initial_amount: reader.read_u64(INITIAL_AMOUNT)?,
            spend_to: reader.read_pubkey(SPEND_TO)?,
            reserves_id: reader.read_string(RESERVES_ID)?,
            quorum_members,
        })
    }
}

// ============================================================================
// TLV Encoding for ReservesRemoveOutputMsg
// ============================================================================

mod reserves_remove_output_tlv {
    pub const RESERVES_ID: u64 = 0;
    pub const REMOVE_ALL: u64 = 2;
}

impl TlvEncode for crate::wire_messages::ReservesRemoveOutputMsg {
    fn tlv_encode(&self) -> Vec<u8> {
        use reserves_remove_output_tlv::*;
        TlvBuilder::new()
            .string_field(RESERVES_ID, &self.reserves_id)
            .u8_field(REMOVE_ALL, if self.remove_all { 1 } else { 0 })
            .build()
    }
}

impl TlvDecode for crate::wire_messages::ReservesRemoveOutputMsg {
    fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        use reserves_remove_output_tlv::*;
        let reader = TlvReader::new(data)?;
        Ok(Self {
            reserves_id: reader.read_string(RESERVES_ID)?,
            remove_all: reader.read_u8(REMOVE_ALL)? != 0,
        })
    }
}

// ============================================================================
// TLV Encoding for DepositsMessage (main enum)
// ============================================================================

mod message_v2_tlv {
    pub const MESSAGE_TYPE: u64 = 0;
    pub const MESSAGE_BODY: u64 = 2;
}

impl DepositsMessage {
    /// Encode this message to TLV wire format
    pub fn tlv_encode(&self) -> Vec<u8> {
        use message_v2_tlv::*;
        let (msg_type, body) = match self {
            Self::LedgerUpdate(msg) => (LEDGER_UPDATE, msg.tlv_encode()),
            Self::LedgerUpdateResponse(msg) => (LEDGER_UPDATE_RESPONSE, msg.tlv_encode()),
            Self::Handshake(msg) => (HANDSHAKE, msg.tlv_encode()),
            Self::HandshakeResponse(msg) => (HANDSHAKE_RESPONSE, msg.tlv_encode()),
            Self::Sync(msg) => (SYNC, msg.tlv_encode()),
            Self::SyncResponse(msg) => (SYNC_RESPONSE, msg.tlv_encode()),
            Self::Coordination(msg) => (COORDINATION, msg.tlv_encode()),
            Self::CoordinationResponse(msg) => (COORDINATION_RESPONSE, msg.tlv_encode()),
            Self::ReservesAddOutput(msg) => (RESERVES_ADD_OUTPUT, msg.tlv_encode()),
            Self::ReservesRemoveOutput(msg) => (RESERVES_REMOVE_OUTPUT, msg.tlv_encode()),
        };
        TlvBuilder::new()
            .u16_field(MESSAGE_TYPE, msg_type)
            .bytes_field(MESSAGE_BODY, &body)
            .build()
    }

    /// Decode this message from TLV wire format
    pub fn tlv_decode(data: &[u8]) -> TlvResult<Self> {
        use message_v2_tlv::*;
        let reader = TlvReader::new(data)?;
        let msg_type = reader.read_u16(MESSAGE_TYPE)?;
        let body = reader.read_raw(MESSAGE_BODY)?;
        match msg_type {
            LEDGER_UPDATE => Ok(Self::LedgerUpdate(LedgerUpdateMsg::tlv_decode(body)?)),
            LEDGER_UPDATE_RESPONSE => Ok(Self::LedgerUpdateResponse(
                LedgerUpdateResponseMsg::tlv_decode(body)?,
            )),
            HANDSHAKE => Ok(Self::Handshake(HandshakeMsg::tlv_decode(body)?)),
            HANDSHAKE_RESPONSE => Ok(Self::HandshakeResponse(HandshakeResponseMsg::tlv_decode(
                body,
            )?)),
            SYNC => Ok(Self::Sync(SyncMsg::tlv_decode(body)?)),
            SYNC_RESPONSE => Ok(Self::SyncResponse(SyncResponseMsg::tlv_decode(body)?)),
            COORDINATION => Ok(Self::Coordination(CoordinationMsg::tlv_decode(body)?)),
            COORDINATION_RESPONSE => Ok(Self::CoordinationResponse(
                CoordinationResponseMsg::tlv_decode(body)?,
            )),
            RESERVES_ADD_OUTPUT => Ok(Self::ReservesAddOutput(
                crate::wire_messages::ReservesAddOutputMsg::tlv_decode(body)?,
            )),
            RESERVES_REMOVE_OUTPUT => Ok(Self::ReservesRemoveOutput(
                crate::wire_messages::ReservesRemoveOutputMsg::tlv_decode(body)?,
            )),
            _ => Err(TlvError::InvalidFieldValue {
                field_type: MESSAGE_TYPE,
                reason: format!("unknown message type: 0x{:04X}", msg_type),
            }),
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

/// DEP-02 type 316 (DEP-20 §8.3 manifest).
/// The keys of a vault as `QuorumBegin` and `QuorumRemoval` carry them: the members (TLV 6), the
/// standbys (TLV 434), and one list of ledger ids parallel to the members and then the standbys
/// (TLV 276), each `u8 len ‖ bytes`. The id list is empty when no key names a ledger.
fn write_vault_keys(
    members: &[QuorumMemberRef],
    standbys: &[QuorumMemberRef],
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let keys = |ms: &[QuorumMemberRef]| {
        let mut b = Vec::with_capacity(ms.len() * 33);
        for m in ms {
            b.extend_from_slice(&m.pubkey.serialize());
        }
        b
    };
    let mut lids = Vec::new();
    if members
        .iter()
        .chain(standbys)
        .any(|m| !m.member_ledger_id.is_empty())
    {
        for m in members.iter().chain(standbys) {
            let lid = m.member_ledger_id.as_bytes();
            lids.push(lid.len() as u8);
            lids.extend_from_slice(lid);
        }
    }
    (keys(members), keys(standbys), lids)
}

fn read_pubkeys(raw: &[u8], field_type: u64) -> Result<Vec<PublicKey>, TlvError> {
    if raw.len() % 33 != 0 {
        return Err(TlvError::InvalidFieldValue {
            field_type,
            reason: "not a list of 33-byte public keys".into(),
        });
    }
    raw.chunks(33)
        .map(|c| {
            PublicKey::from_slice(c).map_err(|e| TlvError::InvalidFieldValue {
                field_type,
                reason: format!("invalid public key: {e}"),
            })
        })
        .collect()
}

fn read_vault_keys(
    reader: &TlvReader,
) -> Result<(Vec<QuorumMemberRef>, Vec<QuorumMemberRef>), TlvError> {
    use ledger_op_tlv::*;
    let members = read_pubkeys(
        reader.read_raw_opt(QUORUM_MEMBERS).unwrap_or(&[]),
        QUORUM_MEMBERS,
    )?;
    let standbys = read_pubkeys(
        reader.read_raw_opt(QUORUM_STANDBYS).unwrap_or(&[]),
        QUORUM_STANDBYS,
    )?;
    let mut ids: Vec<String> = Vec::new();
    let mut rest = reader.read_raw_opt(QUORUM_MEMBER_LEDGER_IDS).unwrap_or(&[]);
    while let Some((&len, tail)) = rest.split_first() {
        // Cut short, or not text: refused (DEP-02 §Reading a record).
        let Some((id, after)) = tail.split_at_checked(len as usize) else {
            return Err(TlvError::InvalidFieldValue {
                field_type: QUORUM_MEMBER_LEDGER_IDS,
                reason: "truncated ledger id list".into(),
            });
        };
        ids.push(crate::tlv::decode_string(id)?);
        rest = after;
    }
    let n = members.len();
    let refs = |keys: Vec<PublicKey>, base: usize| {
        keys.into_iter()
            .enumerate()
            .map(|(i, pubkey)| QuorumMemberRef {
                pubkey,
                member_ledger_id: ids.get(base + i).cloned().unwrap_or_default(),
            })
            .collect::<Vec<_>>()
    };
    Ok((refs(members, 0), refs(standbys, n)))
}

fn read_manifest(raw: Option<&[u8]>) -> Result<Vec<ManifestEntry>, TlvError> {
    match raw {
        None => Ok(Vec::new()),
        Some(b) => decode_manifest(b).map_err(|reason| TlvError::InvalidFieldValue {
            field_type: ledger_op_tlv::MIGRATION_MANIFEST,
            reason,
        }),
    }
}

fn read_pubkey_opt(
    raw: Option<&[u8]>,
    field_type: u64,
) -> Result<Option<bitcoin::secp256k1::PublicKey>, TlvError> {
    raw.map(|b| {
        bitcoin::secp256k1::PublicKey::from_slice(b).map_err(|e| TlvError::InvalidFieldValue {
            field_type,
            reason: e.to_string(),
        })
    })
    .transpose()
}

/// DEP-02 type 280 / 336: repeated `deposit_id(16) ‖ amount_msats(8) ‖ vout(4)`.
fn read_exit_outputs(raw: Option<&[u8]>, field_type: u64) -> Result<Vec<ExitOutput>, TlvError> {
    let Some(b) = raw else { return Ok(Vec::new()) };
    if b.len() % 28 != 0 {
        return Err(TlvError::InvalidFieldValue {
            field_type,
            reason: "not a multiple of 28 bytes".into(),
        });
    }
    Ok(b.chunks(28)
        .map(|c| ExitOutput {
            deposit_id: c[..16].try_into().unwrap(),
            amount: u64::from_be_bytes(c[16..24].try_into().unwrap()),
            vout: u32::from_be_bytes(c[24..28].try_into().unwrap()),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `depth` batches one inside the other, about a plain operation: what a stranger can sign.
    fn nested_batches(depth: usize) -> Vec<u8> {
        let mut op = LedgerOperation::LedgerClose.tlv_encode();
        for _ in 0..depth {
            let mut blob = vec![0u8, 1];
            blob.extend_from_slice(&(op.len() as u32).to_be_bytes());
            blob.extend_from_slice(&op);
            op = TlvBuilder::new()
                .u8_field(ledger_op_tlv::DISCRIMINANT, 90)
                .bytes_field(ledger_op_tlv::BATCH_OPS, &blob)
                .build();
        }
        op
    }

    /// A batch inside a batch was refused only once the inner one was decoded, so each level cost
    /// a stack frame: one event within a relay's size limit overflowed a worker's 2 MiB stack,
    /// which aborts the process.
    #[test]
    fn a_batch_inside_a_batch_is_refused_at_any_depth() {
        assert!(LedgerOperation::tlv_decode(&nested_batches(1)).is_ok());
        for depth in [2, 3, 3_000] {
            let bytes = nested_batches(depth);
            assert!(bytes.len() < 48 * 1024, "{} bytes: fits a 64 KiB event", bytes.len());
            let decoded = std::thread::Builder::new()
                .stack_size(2 * 1024 * 1024)
                .spawn(move || LedgerOperation::tlv_decode(&bytes))
                .unwrap()
                .join()
                .unwrap();
            assert!(
                decoded.unwrap_err().to_string().contains("nested Batch"),
                "depth {depth}"
            );
        }
    }

    fn test_pubkey() -> PublicKey {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[1u8; 32]).unwrap();
        PublicKey::from_secret_key(&secp, &sk)
    }

    #[test]
    fn test_message_type_constants() {
        // All message types should be odd per BOLT 1
        assert_eq!(LEDGER_UPDATE & 1, 1);
        assert_eq!(LEDGER_UPDATE_RESPONSE & 1, 1);
        assert_eq!(HANDSHAKE & 1, 1);
        assert_eq!(HANDSHAKE_RESPONSE & 1, 1);
        assert_eq!(SYNC & 1, 1);
        assert_eq!(SYNC_RESPONSE & 1, 1);
        assert_eq!(COORDINATION & 1, 1);
        assert_eq!(COORDINATION_RESPONSE & 1, 1);
    }

    #[test]
    fn test_ledger_operation_roundtrip() {
        // Test non-deposit operations that fully round-trip with BinaryCodec.
        // BinaryCodec is legacy + lossy (it drops descriptors and balance
        // commitments), so only the commitment-less shape round-trips here;
        // the committed shape round-trips via the TLV codec below.
        let ops = vec![LedgerOperation::FeeCollect {
            deposit_id: crate::types::compute_deposit_id("pk(test)"),
            amount: 500,
            block_height: 800000,
            commitment: None,
        }];

        for op in ops {
            let mut bytes = Vec::new();
            op.write_to(&mut bytes).unwrap();
            let decoded = LedgerOperation::read_from(&mut &bytes[..]).unwrap();
            assert_eq!(op, decoded);
        }

        // Balance commitments (DEP-02 §Balance Commitments) live on the TLV
        // wire format: a committed FeeCollect must round-trip losslessly, and
        // the commitment must actually appear on the wire.
        let committed = LedgerOperation::FeeCollect {
            deposit_id: crate::types::compute_deposit_id("pk(test)"),
            amount: 500,
            block_height: 800000,
            commitment: Some(BalanceCommitment {
                balance_after: 123_456,
                locked_after: 7_890,
            }),
        };
        let bytes = committed.tlv_encode();
        assert_eq!(committed, LedgerOperation::tlv_decode(&bytes).unwrap());
        let legacy = LedgerOperation::FeeCollect {
            deposit_id: crate::types::compute_deposit_id("pk(test)"),
            amount: 500,
            block_height: 800000,
            commitment: None,
        };
        assert_ne!(legacy.tlv_encode(), bytes, "commitment must be on the wire");
        assert_eq!(
            legacy,
            LedgerOperation::tlv_decode(&legacy.tlv_encode()).unwrap()
        );

        // Test DepositOpen separately - BinaryCodec is a legacy format that uses 33-byte
        // legacy pubkey encoding for deposit_id and doesn't preserve the descriptor.
        // The descriptor becomes "legacy(<hex_deposit_id>)" on decode.
        let deposit_id = crate::types::compute_deposit_id("pk(test)");
        let deposit_open = LedgerOperation::DepositOpen {
            deposit_id,
            descriptor: "pk(test)".to_string(),
            fees: Some(FeeStructure {
                annualized_msats: 1000,
                annualized_bps: 50,
                frequency_blocks: 144,
            }),
            transfer_fees: None,
            payment_hash: Some([0xAB; 32]),
            invoice: Some("lnbc...".to_string()),
            cosigner_guarantee_signature: None,
            receive_requires_sig: false,
            fee_change_after_blocks: None,
            fee_change_notice_blocks: None,
            fee_change_limit_bps: None,
            commitment: None,
        };

        let mut bytes = Vec::new();
        deposit_open.write_to(&mut bytes).unwrap();
        let decoded = LedgerOperation::read_from(&mut &bytes[..]).unwrap();

        // Verify deposit_id is preserved, descriptor becomes legacy format
        if let LedgerOperation::DepositOpen {
            deposit_id: decoded_id,
            descriptor,
            ..
        } = decoded
        {
            assert_eq!(decoded_id, deposit_id);
            assert_eq!(descriptor, format!("legacy({})", hex::encode(deposit_id)));
        } else {
            panic!("Expected DepositOpen");
        }
    }

    #[test]
    fn test_ledger_update_message_roundtrip() {
        let msg = DepositsMessage::LedgerUpdate(LedgerUpdateMsg {
            operator_id: test_pubkey(),
            reserves_id: test_pubkey().to_string(),
            operation: LedgerOperation::FeeCollect {
                deposit_id: crate::types::compute_deposit_id("pk(test)"),
                amount: 500,
                block_height: 800000,
                commitment: None,
            },
            sequence_number: 1,
            previous_hash: [0u8; 32],
            content_hash: [0xAB; 32],
            operator_signature: [0xCD; 64],
        });

        let encoded = msg.encode();
        let decoded = DepositsMessage::decode(&encoded).unwrap();
        assert_eq!(msg, decoded);
        assert_eq!(decoded.message_type(), LEDGER_UPDATE);
    }

    #[test]
    fn test_handshake_roundtrip() {
        let msg = DepositsMessage::Handshake(HandshakeMsg {
            protocol_version: PROTOCOL_VERSION,
            min_protocol_version: MIN_PROTOCOL_VERSION,
            features: 0,
            operator_id: test_pubkey(),
            reserves_id: test_pubkey().to_string(),
            funding_txid: [0x11; 32],
            funding_vout: 0,
        });

        let encoded = msg.encode();
        let decoded = DepositsMessage::decode(&encoded).unwrap();
        assert_eq!(msg, decoded);
    }

    #[test]
    fn test_coordination_message_roundtrip() {
        let msg = DepositsMessage::Coordination(CoordinationMsg::CosignInvoice {
            operator_id: test_pubkey(),
            reserves_id: test_pubkey().to_string(),
            amount: 50000,
            payment_hash: [0x11; 32],
            expires: 1234567890,
            assigned_deposit: test_pubkey(),
            invoice_id: "inv123".to_string(),
            bolt11_invoice: "lnbc...".to_string(),
        });

        let encoded = msg.encode();
        let decoded = DepositsMessage::decode(&encoded).unwrap();
        assert_eq!(msg, decoded);
    }

    #[test]
    fn test_all_message_types_are_odd() {
        // Per BOLT 1: odd types MAY be ignored if not understood
        let types = [
            LEDGER_UPDATE,
            LEDGER_UPDATE_RESPONSE,
            HANDSHAKE,
            HANDSHAKE_RESPONSE,
            SYNC,
            SYNC_RESPONSE,
            COORDINATION,
            COORDINATION_RESPONSE,
        ];
        for t in types {
            assert!(t & 1 == 1, "Message type 0x{:04X} is not odd", t);
        }
    }

    // ========================================================================
    // TLV Roundtrip Tests
    // ========================================================================

    #[test]
    fn test_ledger_operation_tlv_roundtrip() {
        use crate::tlv::{TlvDecode, TlvEncode};

        let ops = vec![
            LedgerOperation::DepositOpen {
                deposit_id: crate::types::compute_deposit_id("pk(test)"),
                descriptor: "pk(test)".to_string(),
                fees: Some(FeeStructure::new(100, 10, 144)),
                transfer_fees: None,
                payment_hash: Some([0xAA; 32]),
                invoice: Some("lnbc...".to_string()),
                cosigner_guarantee_signature: None,
                receive_requires_sig: false,
                fee_change_after_blocks: Some(52560),
                fee_change_notice_blocks: Some(2016),
                fee_change_limit_bps: Some(1000),
                commitment: None,
            },
            LedgerOperation::DepositClose {
                deposit_id: crate::types::compute_deposit_id("pk(test)"),
                commitment: None,
            },
            LedgerOperation::InvoiceCredit {
                payment_hash: [0xBB; 32],
                deposit_id: crate::types::compute_deposit_id("pk(test)"),
                amount: 50000,
                invoice_id: "inv123".to_string(),
                sequence_number: 1,
                wallet_authorization: None,
                commitment: None,
            },
            LedgerOperation::LedgerClose,
        ];

        for op in ops {
            let encoded = op.tlv_encode();
            let decoded = LedgerOperation::tlv_decode(&encoded).unwrap();
            assert_eq!(op, decoded, "TLV roundtrip failed for {:?}", op);
        }
    }

    #[test]
    fn test_ledger_update_msg_tlv_roundtrip() {
        use crate::tlv::{TlvDecode, TlvEncode};

        let msg = LedgerUpdateMsg {
            operator_id: test_pubkey(),
            reserves_id: test_pubkey().to_string(),
            operation: LedgerOperation::FeeCollect {
                deposit_id: crate::types::compute_deposit_id("pk(test)"),
                amount: 500,
                block_height: 800000,
                commitment: None,
            },
            sequence_number: 1,
            previous_hash: [0u8; 32],
            content_hash: [0xAB; 32],
            operator_signature: [0xCD; 64],
        };

        let encoded = msg.tlv_encode();
        let decoded = LedgerUpdateMsg::tlv_decode(&encoded).unwrap();
        assert_eq!(msg, decoded);
    }

    #[test]
    fn test_ledger_update_response_msg_tlv_roundtrip() {
        use crate::tlv::{TlvDecode, TlvEncode};

        let msg = LedgerUpdateResponseMsg {
            operator_id: test_pubkey(),
            reserves_id: test_pubkey().to_string(),
            request_hash: [0xAA; 32],
            accepted: true,
            error: None,
            cosign_signature: Some([0xBB; 64]),
            confirmed_sequence: 5,
            confirmed_hash: [0xCC; 32],
        };

        let encoded = msg.tlv_encode();
        let decoded = LedgerUpdateResponseMsg::tlv_decode(&encoded).unwrap();
        assert_eq!(msg, decoded);
    }

    #[test]
    fn test_handshake_msg_tlv_roundtrip() {
        use crate::tlv::{TlvDecode, TlvEncode};

        let msg = HandshakeMsg {
            protocol_version: PROTOCOL_VERSION,
            min_protocol_version: MIN_PROTOCOL_VERSION,
            features: 0,
            operator_id: test_pubkey(),
            reserves_id: test_pubkey().to_string(),
            funding_txid: [0x11; 32],
            funding_vout: 0,
        };

        let encoded = msg.tlv_encode();
        let decoded = HandshakeMsg::tlv_decode(&encoded).unwrap();
        assert_eq!(msg, decoded);
    }

    #[test]
    fn test_handshake_response_msg_tlv_roundtrip() {
        use crate::tlv::{TlvDecode, TlvEncode};

        let msg = HandshakeResponseMsg {
            request_hash: [0xAA; 32],
            protocol_version: PROTOCOL_VERSION,
            accepted: true,
            error: None,
            reserves_id: test_pubkey().to_string(),
        };

        let encoded = msg.tlv_encode();
        let decoded = HandshakeResponseMsg::tlv_decode(&encoded).unwrap();
        assert_eq!(msg, decoded);
    }

    #[test]
    fn test_sync_msg_tlv_roundtrip() {
        use crate::tlv::{TlvDecode, TlvEncode};

        let msg = SyncMsg {
            ledger_id: [0x12; 32],
            last_known_sequence: 5,
            last_known_hash: [0xAA; 32],
        };

        let encoded = msg.tlv_encode();
        let decoded = SyncMsg::tlv_decode(&encoded).unwrap();
        assert_eq!(msg, decoded);
    }

    #[test]
    fn test_sync_response_msg_tlv_roundtrip() {
        use crate::tlv::{TlvDecode, TlvEncode};

        let mut update = SignedLedgerUpdate {
            // Valid TLV: tag=0 (discriminant), len=1, value=60 (LedgerClose)
            message: vec![0x00, 0x01, 60],
            message_type: LEDGER_CLOSE,
            operator_id: test_pubkey(),
            ledger_id: [0x12; 32],
            sequence_number: 1,
            previous_hash: [0xCC; 32],
            content_hash: [0u8; 32], // will be computed
            block_height: 12345,
            block_hash: [0x11; 32],
            operator_signature: [0xEE; 64],
            cosignatures: vec![crate::types::CosignEntry {
                cosigner_pubkey: test_pubkey(),
                cosign_signature: [0xFF; 64],
                member_ledger_hash: [0xDD; 32],
            }],
        };
        update.content_hash = update.compute_hash();

        let msg = SyncResponseMsg {
            ledger_id: [0x12; 32],
            request_hash: [0xAA; 32],
            updates: vec![update],
            current_sequence: 10,
            content_hash: [0xBB; 32],
        };

        let encoded = msg.tlv_encode();
        let decoded = SyncResponseMsg::tlv_decode(&encoded).unwrap();
        assert_eq!(msg, decoded);
    }

    #[test]
    fn test_coordination_msg_tlv_roundtrip() {
        use crate::tlv::{TlvDecode, TlvEncode};

        let msgs = vec![
            CoordinationMsg::CosignInvoice {
                operator_id: test_pubkey(),
                reserves_id: test_pubkey().to_string(),
                amount: 100000,
                payment_hash: [0xAA; 32],
                expires: 1234567890,
                assigned_deposit: test_pubkey(),
                invoice_id: "inv123".to_string(),
                bolt11_invoice: "lnbc100...".to_string(),
            },
            CoordinationMsg::CollateralConsentRequest {
                operator_id: test_pubkey(),
                reserves_id: test_pubkey().to_string(),
                operator_signature: [0xBB; 64],
            },
            CoordinationMsg::QuorumVoteRequest {
                vote_round_id: [0xCC; 32],
                operator_id: test_pubkey(),
                reserves_id: test_pubkey().to_string(),
                sequence_number: 50,
                state_hash: [0xDD; 32],
                claimed_reserves: 500000,
                collateral_amounts: vec![100000, 200000, 150000],
                reserves_outpoint: vec![0xEE; 36],
                destination_script: vec![0xFF; 25],
                fee_rate_sat_vbyte: 5,
                timestamp: 1234567890,
            },
        ];

        for msg in msgs {
            let encoded = msg.tlv_encode();
            let decoded = CoordinationMsg::tlv_decode(&encoded).unwrap();
            assert_eq!(msg, decoded);
        }
    }

    #[test]
    fn test_coordination_response_msg_tlv_roundtrip() {
        use crate::tlv::{TlvDecode, TlvEncode};

        let msgs = vec![
            CoordinationResponseMsg::InvoiceCosigned {
                request_hash: [0xAA; 32],
                cosignature: [0xBB; 64],
            },
            CoordinationResponseMsg::QuorumJoinResponse {
                request_hash: [0xCC; 32],
                accepted: true,
                members: vec![test_pubkey(), test_pubkey()],
                threshold: 2,
                last_sequence: 100,
                content_hash: [0xDD; 32],
                rejection_reason: None,
            },
        ];

        for msg in msgs {
            let encoded = msg.tlv_encode();
            let decoded = CoordinationResponseMsg::tlv_decode(&encoded).unwrap();
            assert_eq!(msg, decoded);
        }
    }

    #[test]
    fn test_deposits_message_v2_tlv_roundtrip() {
        let messages = vec![
            DepositsMessage::LedgerUpdate(LedgerUpdateMsg {
                operator_id: test_pubkey(),
                reserves_id: test_pubkey().to_string(),
                operation: LedgerOperation::InvoiceCredit {
                    payment_hash: [0xAA; 32],
                    deposit_id: crate::types::compute_deposit_id("pk(test)"),
                    amount: 100000,
                    invoice_id: "inv123".to_string(),
                    sequence_number: 1,
                    wallet_authorization: None,
                    commitment: None,
                },
                sequence_number: 1,
                previous_hash: [0xBB; 32],
                content_hash: [0xCC; 32],
                operator_signature: [0xDD; 64],
            }),
            DepositsMessage::Handshake(HandshakeMsg {
                protocol_version: PROTOCOL_VERSION,
                min_protocol_version: 1,
                features: 0,
                operator_id: test_pubkey(),
                reserves_id: test_pubkey().to_string(),
                funding_txid: [0xEE; 32],
                funding_vout: 0,
            }),
            DepositsMessage::Sync(SyncMsg {
                ledger_id: [0x12; 32],
                last_known_sequence: 5,
                last_known_hash: [0xFF; 32],
            }),
        ];

        for msg in messages {
            let encoded = msg.tlv_encode();
            let decoded = DepositsMessage::tlv_decode(&encoded).unwrap();
            assert_eq!(msg, decoded);
        }
    }

    #[test]
    fn test_transfer_lock_wire_roundtrip() {
        let source_id = crate::types::compute_deposit_id("pk(alice)");
        let dest_id = crate::types::compute_deposit_id("pk(bob)");

        let op = LedgerOperation::TransferLock {
            transfer_nonce: [0x42u8; 32],
            source_deposit_id: source_id,
            destination_deposit_id: dest_id,
            amount: 100_000,
            fee: 1_000,
            completion_script:
                "sha256(deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567)"
                    .to_string(),
            timeout_height: 850_000,
            transfer_id: [0xABu8; 32],
            nonce: 0,
            expiry: u32::MAX,
            witness: DescriptorWitness {
                stack: vec![[0x11u8; 64].to_vec()],
            },
            commitment: None,
        };

        let mut bytes = Vec::new();
        op.write_to(&mut bytes).unwrap();
        let decoded = LedgerOperation::read_from(&mut &bytes[..]).unwrap();

        // Wire encoding preserves source and dest deposit IDs
        if let LedgerOperation::TransferLock {
            transfer_nonce: nonce,
            source_deposit_id,
            destination_deposit_id,
            amount,
            fee,
            completion_script,
            timeout_height,
            transfer_id,
            witness,
            ..
        } = decoded
        {
            assert_eq!(nonce, [0x42u8; 32]);
            assert_eq!(source_deposit_id, source_id);
            assert_eq!(destination_deposit_id, dest_id);
            assert_eq!(amount, 100_000);
            assert_eq!(fee, 1_000);
            assert_eq!(
                completion_script,
                "sha256(deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567)"
            );
            assert_eq!(timeout_height, 850_000);
            assert_eq!(transfer_id, [0xABu8; 32]);
            assert_eq!(witness.stack.len(), 1);
            assert_eq!(witness.stack[0].len(), 64);
        } else {
            panic!("Expected TransferLock");
        }
    }

    #[test]
    fn test_transfer_complete_wire_roundtrip() {
        let op = LedgerOperation::TransferComplete {
            fee: None,
            transfer_id: [0xCDu8; 32],
            script_witness: DescriptorWitness {
                stack: vec![
                    [0x11u8; 32].to_vec(), // preimage
                ],
            },
            commitment: None,
            dest_commitment: None,
        };

        let mut bytes = Vec::new();
        op.write_to(&mut bytes).unwrap();
        let decoded = LedgerOperation::read_from(&mut &bytes[..]).unwrap();

        if let LedgerOperation::TransferComplete {
            transfer_id,
            script_witness,
            ..
        } = decoded
        {
            assert_eq!(transfer_id, [0xCDu8; 32]);
            assert_eq!(script_witness.stack.len(), 1);
            assert_eq!(script_witness.stack[0], [0x11u8; 32].to_vec());
        } else {
            panic!("Expected TransferComplete");
        }
    }

    #[test]
    fn test_transfer_fail_wire_roundtrip() {
        let op = LedgerOperation::TransferFail {
            transfer_id: [0xEFu8; 32],
            block_hash: [0x99u8; 32],
            reason: 1,
            commitment: None,
        };

        let mut bytes = Vec::new();
        op.write_to(&mut bytes).unwrap();
        let decoded = LedgerOperation::read_from(&mut &bytes[..]).unwrap();

        assert_eq!(op, decoded);
    }

    #[test]
    fn test_transfer_lock_tlv_roundtrip() {
        let source_id = crate::types::compute_deposit_id("pk(source_key)");
        let dest_id = crate::types::compute_deposit_id("pk(dest_key)");

        let op = LedgerOperation::TransferLock {
            transfer_nonce: [0x55u8; 32],
            source_deposit_id: source_id,
            destination_deposit_id: dest_id,
            amount: 250_000,
            fee: 2_500,
            completion_script: "sha256(cafebabe)".to_string(),
            timeout_height: 900_000,
            transfer_id: [0x77u8; 32],
            nonce: 0,
            expiry: u32::MAX,
            witness: DescriptorWitness {
                stack: vec![[0x88u8; 64].to_vec()],
            },
            commitment: None,
        };

        let encoded = op.tlv_encode();
        let decoded = LedgerOperation::tlv_decode(&encoded).unwrap();

        if let LedgerOperation::TransferLock {
            transfer_nonce: nonce,
            source_deposit_id,
            destination_deposit_id,
            amount,
            fee,
            completion_script,
            timeout_height,
            transfer_id,
            witness,
            ..
        } = decoded
        {
            assert_eq!(nonce, [0x55u8; 32]);
            assert_eq!(source_deposit_id, source_id);
            assert_eq!(destination_deposit_id, dest_id);
            assert_eq!(amount, 250_000);
            assert_eq!(fee, 2_500);
            assert_eq!(completion_script, "sha256(cafebabe)");
            assert_eq!(timeout_height, 900_000);
            assert_eq!(transfer_id, [0x77u8; 32]);
            assert_eq!(witness.stack.len(), 1);
        } else {
            panic!("Expected TransferLock");
        }
    }

    #[test]
    fn test_transfer_complete_tlv_roundtrip() {
        let op = LedgerOperation::TransferComplete {
            fee: None,
            transfer_id: [0xAAu8; 32],
            script_witness: DescriptorWitness {
                stack: vec![
                    vec![1, 2, 3, 4], // arbitrary witness data
                    vec![5, 6, 7, 8],
                ],
            },
            commitment: None,
            dest_commitment: None,
        };

        let encoded = op.tlv_encode();
        let decoded = LedgerOperation::tlv_decode(&encoded).unwrap();

        if let LedgerOperation::TransferComplete {
            transfer_id,
            script_witness,
            ..
        } = decoded
        {
            assert_eq!(transfer_id, [0xAAu8; 32]);
            assert_eq!(script_witness.stack.len(), 2);
            assert_eq!(script_witness.stack[0], vec![1, 2, 3, 4]);
            assert_eq!(script_witness.stack[1], vec![5, 6, 7, 8]);
        } else {
            panic!("Expected TransferComplete");
        }
    }

    #[test]
    fn test_transfer_fail_tlv_roundtrip() {
        let op = LedgerOperation::TransferFail {
            transfer_id: [0xBBu8; 32],
            block_hash: [0xCCu8; 32],
            reason: 1,
            commitment: None,
        };

        let encoded = op.tlv_encode();
        let decoded = LedgerOperation::tlv_decode(&encoded).unwrap();

        assert_eq!(op, decoded);
    }

    #[test]
    fn test_transfer_discriminants() {
        let source_id = crate::types::compute_deposit_id("pk(test)");
        let dest_id = crate::types::compute_deposit_id("pk(test2)");

        let lock = LedgerOperation::TransferLock {
            transfer_nonce: [0u8; 32],
            source_deposit_id: source_id,
            destination_deposit_id: dest_id,
            amount: 1000,
            fee: 10,
            completion_script: "sha256(00)".to_string(),
            timeout_height: 100,
            transfer_id: [0u8; 32],
            nonce: 0,
            expiry: u32::MAX,
            witness: DescriptorWitness { stack: vec![] },
            commitment: None,
        };

        let complete = LedgerOperation::TransferComplete {
            fee: None,
            transfer_id: [0u8; 32],
            script_witness: DescriptorWitness { stack: vec![] },
            commitment: None,
            dest_commitment: None,
        };

        let timeout = LedgerOperation::TransferFail {
            transfer_id: [0u8; 32],
            block_hash: [0u8; 32],
            reason: 1,
            commitment: None,
        };

        assert_eq!(lock.discriminant(), 70);
        assert_eq!(complete.discriminant(), 71);
        assert_eq!(timeout.discriminant(), 72);
    }
}
