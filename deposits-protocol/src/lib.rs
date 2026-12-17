//! Bitcoin Deposits Protocol — wire format, types, and encoding
//!
//! Pure protocol definitions with no state machine or handler logic.
//! Depends only on bitcoin, serde, and crypto primitives.

#![allow(missing_docs)]

pub mod constants;
pub mod cosign_threshold;
pub mod display_name;
pub mod error;
pub mod fraud;
pub mod messages;
pub mod signature_utils;
pub mod text;
pub mod tlv;
pub mod types;
pub mod wire_messages;

/// Kaitai Struct generated parser (for reading raw TLV bytes)
#[cfg(feature = "kaitai-parser")]
#[allow(clippy::all, unused_parens)]
#[path = "../generated/deposits_protocol.rs"]
pub mod kaitai_parser;

// Re-exports
pub use constants::{
    COLLATERAL_REPORTING_PERIOD_BLOCKS, DEFAULT_EMERGENCY_TIMEOUT_BLOCKS,
    DEPOSITS_PROTOCOL_VERSION, MAX_EMERGENCY_TIMEOUT_BLOCKS, MAX_RESERVES_OUTPUT_SATS,
    MIN_EMERGENCY_TIMEOUT_BLOCKS, MIN_RESERVES_OUTPUT_SATS, MIN_RESERVES_RATIO_PERCENT,
};
pub use error::{DepositsError, DepositsResult, HandlerError};
pub use messages::{DepositsMessage, HashStrategy, LedgerOperation, ReplacementCollateral};
pub use signature_utils::{
    invoice_cosign_signing_message, offer_cosign_signing_message, offer_digest,
    signed_offer_cosign_digest,
};
pub use text::{tail, x_only};
pub use tlv::{TlvBuilder, TlvDecode, TlvEncode, TlvError, TlvReader, TlvResult, TlvStream};
pub use types::{
    compute_deposit_id, entropy_selection_score, is_entropy_winner, select_entropy_winner,
    serde_32, serde_64, serde_opt_64, serde_pubkey, serde_pubkey_map, serde_pubkey_vec, AllowAll,
    AuditResult, Authorizer, ChannelId, CommitmentExtraOutput, ConformanceViolation,
    CrossLedgerViolation, DenyAll, Deposit, DepositId, DepositInfo, DepositOffer,
    DepositOfferStatus, DescriptorWitness, DisputeState, FeeStructure, Invoice, InvoiceInfo,
    LedgerState, LedgerStateUpdate, LedgerUpdate, OnChainWithdrawal, OnChainWithdrawalStatus,
    PendingInvoice, PendingTransfer, QuorumJoinRequestMsg, QuorumJoinResponseMsg, QuorumState,
    QuorumVoteMsg, ReservesOutput, ReservesStatus, SignedLedgerUpdate, SignedLedgerUpdateLog,
    TransferFeeSchedule, Violation, WithdrawalCompleteResult, WithdrawalLockResult,
};

/// The first `n` bytes of `s`, or all of it if it is shorter or `n` is inside a character. A
/// string off the network is whatever its sender put there: `&s[..n]` on it panics.
pub fn short(s: &str, n: usize) -> &str {
    s.get(..n).unwrap_or(s)
}

#[cfg(test)]
mod short_tests {
    use super::short;

    #[test]
    fn a_string_is_cut_between_characters_or_not_at_all() {
        assert_eq!(short("0123456789", 4), "0123");
        assert_eq!(short("01", 4), "01");
        assert_eq!(short("", 4), "");
        assert_eq!(short("012\u{20ac}", 4), "012\u{20ac}");
        assert_eq!(short("012\u{20ac}", 3), "012");
    }
}
