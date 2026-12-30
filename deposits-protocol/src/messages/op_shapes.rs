//! What each operation's TLV record holds (DEP-02 §Operations): one that lacks a required field,
//! has an unknown even one, or holds one of the wrong form is no operation. Unknown odd types are
//! skipped. The same table as cl-deposits' `*operations*`, and the two are compared by
//! `tests/decoder_diff.rs`: an operation one of them read and the other refused split a ledger.

use crate::tlv::{TlvError, TlvReader, TlvResult};

enum Form {
    /// Exactly so many bytes.
    Fixed(usize),
    /// One byte, 0 or 1.
    Bool,
    /// A count, then that many length-prefixed elements, and nothing after them.
    Witness,
    /// Records back to back, at least one: a list of none is said by leaving the field out, so an
    /// operation has one encoding.
    List,
    /// Checked where it is read.
    Other,
}
use Form::*;

/// A field's type, whether it must be there, its form.
type Field = (u64, bool, Form);

/// Fields whose balance commitment is both or neither (DEP-02 §Balance Commitments).
const PAIRS: [(u64, u64); 2] = [(223, 225), (227, 229)];

fn fields(discriminant: u8) -> Option<&'static [Field]> {
    Some(match discriminant {
        // ledger-open
        1 => &[
            (56, true, Fixed(33)), // operator-id
            (58, true, Other), // reserves-id
            (96, true, Fixed(4)), // genesis-block
            (62, true, Fixed(8)), // reserves-amount
            (88, true, Fixed(8)), // collateral-amount
            (286, false, Other), // protocol-version
        ],
        // quorum-begin
        12 => &[
            (58, true, Other), // reserves-id
            (90, true, Fixed(32)), // spending-txid
            (84, true, Fixed(32)), // new-outpoint-txid
            (92, true, Fixed(4)), // new-outpoint-vout
            (2, true, Fixed(8)), // amount
            (86, true, Fixed(4)), // quorum-expiry
            (42, true, Fixed(32)), // ledger-hash
            (6, true, Other), // quorum-members
            (88, true, Fixed(8)), // collateral-amount
            (276, false, List), // quorum-member-ledger-ids
            (286, false, Other), // protocol-version
            (278, false, Fixed(4)), // exit-cutoff-height
            (280, false, List), // exit-outputs
            (282, false, Fixed(36)), // splice-in-outpoint
            (284, false, Fixed(8)), // splice-in-amount
            (292, false, Fixed(4)), // reference-feerate
            (336, false, List), // dormancy-outputs
            (316, false, List), // migration-manifest
            (288, false, Fixed(33)), // migration-receiver
            (290, false, Fixed(4)), // migration-vout
            (344, false, Fixed(32)), // consumed-notice
            (358, false, List), // rotation-rungs
            (375, false, Fixed(4)), // max-op-expiry-blocks
            (434, false, List), // quorum-standbys
            (421, false, Other), // collateral-return
        ],
        // deposit-open
        20 => &[
            (200, true, Fixed(16)), // deposit-id
            (202, true, Other), // descriptor
            (12, false, Other), // fees
            (226, false, Other), // transfer-fees
            (14, false, Fixed(32)), // payment-hash
            (16, false, Other), // invoice
            (18, false, Fixed(64)), // cosigner-guarantee-signature
            (232, false, Bool), // receive-requires-sig
            (244, false, Fixed(4)), // fee-change-after-blocks
            (246, false, Fixed(4)), // fee-change-notice-blocks
            (248, false, Fixed(2)), // fee-change-limit-bps
            (223, false, Fixed(8)), // balance-after
            (225, false, Fixed(8)), // locked-after
        ],
        // deposit-close
        21 => &[
            (200, true, Fixed(16)), // deposit-id
            (223, false, Fixed(8)), // balance-after
            (225, false, Fixed(8)), // locked-after
        ],
        // fee-change
        22 => &[
            (200, true, Fixed(16)), // deposit-id
            (20, true, Other), // new-fees
            (250, true, Fixed(4)), // effective-block
        ],
        // deposit-key-rotate
        23 => &[
            (200, true, Fixed(16)), // deposit-id
            (208, true, Other), // new-descriptor
            (288, true, Fixed(8)), // nonce
            (290, true, Fixed(4)), // expiry
            (204, true, Witness), // witness
        ],
        // invoice-credit
        30 => &[
            (14, true, Fixed(32)), // payment-hash
            (200, true, Fixed(16)), // deposit-id
            (2, true, Fixed(8)), // amount
            (26, true, Other), // invoice-id
            (28, true, Fixed(8)), // sequence-number
            (296, false, Fixed(64)), // wallet-authorization
            (223, false, Fixed(8)), // balance-after
            (225, false, Fixed(8)), // locked-after
        ],
        // invoice-lock
        31 => &[
            (200, true, Fixed(16)), // deposit-id
            (2, true, Fixed(8)), // amount
            (30, true, Fixed(32)), // payment-id
            (28, true, Fixed(8)), // sequence-number
            (288, true, Fixed(8)), // nonce
            (290, true, Fixed(4)), // expiry
            (204, true, Witness), // witness
            (219, false, Fixed(4)), // timeout-height
            (221, false, Fixed(8)), // fee
            (223, false, Fixed(8)), // balance-after
            (225, false, Fixed(8)), // locked-after
        ],
        // invoice-fail
        32 => &[
            (200, true, Fixed(16)), // deposit-id
            (30, true, Fixed(32)), // payment-id
            (28, true, Fixed(8)), // sequence-number
            (223, false, Fixed(8)), // balance-after
            (225, false, Fixed(8)), // locked-after
        ],
        // invoice-fulfill
        33 => &[
            (200, true, Fixed(16)), // deposit-id
            (2, true, Fixed(8)), // amount
            (30, true, Fixed(32)), // payment-id
            (28, true, Fixed(8)), // sequence-number
            (204, true, Witness), // witness
            (34, true, Fixed(32)), // preimage
            (223, false, Fixed(8)), // balance-after
            (225, false, Fixed(8)), // locked-after
        ],
        // onchain-credit
        35 => &[
            (66, true, Fixed(32)), // txid
            (68, true, Fixed(4)), // vout
            (200, true, Fixed(16)), // deposit-id
            (2, true, Fixed(8)), // amount
            (74, true, Other), // funding-address
            (223, false, Fixed(8)), // balance-after
            (225, false, Fixed(8)), // locked-after
        ],
        // onchain-lock
        36 => &[
            (200, true, Fixed(16)), // deposit-id
            (2, true, Fixed(8)), // amount
            (12, true, Fixed(8)), // fee-sats
            (70, true, Other), // destination-address
            (72, true, Fixed(32)), // withdrawal-id
            (288, true, Fixed(8)), // nonce
            (290, true, Fixed(4)), // expiry
            (204, true, Witness), // witness
            (223, false, Fixed(8)), // balance-after
            (225, false, Fixed(8)), // locked-after
        ],
        // onchain-fail
        37 => &[
            (200, true, Fixed(16)), // deposit-id
            (72, true, Fixed(32)), // withdrawal-id
            (223, false, Fixed(8)), // balance-after
            (225, false, Fixed(8)), // locked-after
        ],
        // onchain-fulfill
        38 => &[
            (200, true, Fixed(16)), // deposit-id
            (72, true, Fixed(32)), // withdrawal-id
            (2, true, Fixed(8)), // amount
            (66, true, Fixed(32)), // txid
            (70, true, Other), // destination-address
            (223, false, Fixed(8)), // balance-after
            (225, false, Fixed(8)), // locked-after
        ],
        // quorum-add-member
        43 => &[
            (44, true, Fixed(33)), // quorum-member
            (46, true, Fixed(64)), // quorum-member-signature
            (114, true, Other), // member-ledger-id
            (234, false, Fixed(2)), // min-fee-bps
            (236, false, Fixed(8)), // min-fee-fixed
            (238, false, Fixed(4)), // max-fee-period
            (242, false, Fixed(4)), // membership-until
            (252, false, Fixed(4)), // dispute-response-blocks
            (256, false, Fixed(4)), // service-response-blocks
            (258, false, Fixed(4)), // max-transfer-timeout-blocks
            (262, false, Fixed(4)), // max-descriptor-bytes
            (264, false, Fixed(2)), // compensation-bps
            (266, false, Fixed(16)), // compensation-deposit-id
            (268, false, Fixed(4)), // compensation-frequency-blocks
            (314, false, Fixed(2)), // min-collateral-bps
            (318, false, Fixed(4)), // dormancy-blocks
            (332, false, Fixed(4)), // dormancy-notice-blocks
            (288, false, Other), // member-response
            (290, false, Fixed(64)), // member-signature
            (420, false, Fixed(1)), // role
            (422, false, Fixed(8)), // succession-max
        ],
        // quorum-remove-member
        44 => &[
            (44, true, Fixed(33)), // quorum-member
            (48, true, Fixed(64)), // operator-signature
        ],
        // quorum-upgrade
        45 => &[
            (286, true, Other), // new-protocol-version
        ],
        // quorum-join
        46 => &[
            (56, true, Fixed(33)), // operator-id
            (58, true, Other), // ledger-id
            (82, true, Fixed(4)), // membership-expires
        ],
        // quorum-challenge
        47 => &[
            (360, true, Fixed(32)), // challenged-ledger-id
            (362, true, Fixed(32)), // challenged-txid
            (364, true, Fixed(32)), // challenged-anchor
        ],
        // quorum-removal
        120 => &[
            (58, true, Other), // reserves-id
            (90, true, Fixed(32)), // spending-txid
            (84, true, Fixed(32)), // new-outpoint-txid
            (92, true, Fixed(4)), // new-outpoint-vout
            (2, true, Fixed(8)), // amount
            (42, true, Fixed(32)), // ledger-hash
            (6, true, Other), // quorum-members
            (88, true, Fixed(8)), // collateral-amount
            (276, false, List), // quorum-member-ledger-ids
            (282, false, Fixed(36)), // splice-in-outpoint
            (284, false, Fixed(8)), // splice-in-amount
            (358, false, List), // rotation-rungs
            (424, false, List), // removed-keys
            (426, false, Other), // removal-proofs
            (428, false, Fixed(1)), // vacate-reason
            (430, false, Fixed(4)), // vacate-height
            (432, false, List), // uncredited
            (434, false, List), // quorum-standbys
        ],
        // operator-seat
        121 => &[
            (438, true, Fixed(32)), // removal-hash
            (440, true, Fixed(32)), // deciding-block-hash
            (442, true, Fixed(4)), // deciding-block-height
        ],
        // fee-collect
        50 => &[
            (200, true, Fixed(16)), // deposit-id
            (2, true, Fixed(8)), // amount
            (36, true, Fixed(4)), // block-height
            (223, false, Fixed(8)), // balance-after
            (225, false, Fixed(8)), // locked-after
        ],
        // dispute-enter
        54 => &[
            (102, true, Fixed(8)), // last-valid-sequence
            (100, true, Other), // reason
            (344, false, Fixed(32)), // fraud-proof-hash
            (345, false, Other), // fraud-proof
        ],
        // ledger-close
        60 => &[
        ],
        // transfer-lock
        70 => &[
            (210, true, Fixed(32)), // transfer-nonce
            (212, true, Fixed(16)), // source-deposit-id
            (214, true, Fixed(16)), // destination-deposit-id
            (2, true, Fixed(8)), // amount
            (12, true, Fixed(8)), // fee
            (216, true, Other), // completion-script
            (218, true, Fixed(4)), // timeout-height
            (220, true, Fixed(32)), // transfer-id
            (288, true, Fixed(8)), // nonce
            (290, true, Fixed(4)), // expiry
            (204, true, Witness), // witness
            (223, false, Fixed(8)), // balance-after
            (225, false, Fixed(8)), // locked-after
        ],
        // transfer-complete
        71 => &[
            (220, true, Fixed(32)), // transfer-id
            (224, true, Witness), // script-witness
            (12, false, Fixed(8)), // fee
            (223, false, Fixed(8)), // balance-after
            (225, false, Fixed(8)), // locked-after
            (227, false, Fixed(8)), // dest-balance-after
            (229, false, Fixed(8)), // dest-locked-after
        ],
        // transfer-fail
        72 => &[
            (220, true, Fixed(32)), // transfer-id
            (222, true, Fixed(32)), // block-hash
            (228, true, Fixed(1)), // reason
            (223, false, Fixed(8)), // balance-after
            (225, false, Fixed(8)), // locked-after
        ],
        // delivery-embed
        80 => &[
            (270, true, Fixed(32)), // request-hash
            (272, true, Fixed(32)), // target-ledger-id
            (274, true, Fixed(33)), // target-operator
        ],
        // batch
        90 => &[
            (298, true, Other), // ops
        ],
        // exit-request
        100 => &[
            (200, true, Fixed(16)), // deposit-id
            (2, true, Fixed(8)), // amount
            (300, true, Other), // exit-address
            (302, false, Fixed(4)), // expires-at-height
            (288, true, Fixed(8)), // nonce
            (290, true, Fixed(4)), // expiry
            (204, true, Witness), // witness
        ],
        // dormancy-notice
        102 => &[
            (306, true, Fixed(4)), // rotation-height
            (288, false, Fixed(33)), // migration-receiver
            (308, false, Fixed(32)), // manifest-hash
            (316, false, List), // migration-manifest
            (338, false, Other), // dormancy-accept
            (340, false, Fixed(8)), // premium
            (342, false, Other), // receiver-quorum-begin
        ],
        // dormancy-accept
        103 => &[
            (200, false, Fixed(16)), // deposit-id
            (300, true, Other), // exit-address
            (302, true, Fixed(4)), // expires-at-height
            (308, true, Fixed(32)), // manifest-hash
            (310, true, Fixed(32)), // offer-event-id
            (312, true, Fixed(8)), // accepted-total
            (354, false, Fixed(32)), // source-ledger-id
        ],
        // migration-credit
        105 => &[
            (346, true, Other), // source-notice-update
            (348, true, Other), // source-qb-update
        ],
        // exit-cancel
        101 => &[
            (200, true, Fixed(16)), // deposit-id
            (304, true, Fixed(32)), // exit-request-id
            (288, true, Fixed(8)), // nonce
            (290, true, Fixed(4)), // expiry
            (204, true, Witness), // witness
        ],
        _ => return None,
    })
}

/// Whether the record behind `reader`, of operation `discriminant`, has the form it must.
pub(super) fn check(discriminant: u8, reader: &TlvReader) -> TlvResult<()> {
    let Some(fields) = fields(discriminant) else {
        // Not even one the codec still knows of the design before DEP-23: cl-deposits reads none.
        return Err(TlvError::InvalidFieldValue {
            field_type: 0,
            reason: format!("no operation {discriminant}"),
        });
    };
    let bad = |field_type: u64, reason: &str| {
        Err(TlvError::InvalidFieldValue {
            field_type,
            reason: reason.into(),
        })
    };
    for (t, required, form) in fields {
        let Some(b) = reader.read_raw_opt(*t) else {
            if *required {
                return Err(TlvError::MissingRequiredField { field_type: *t });
            }
            continue;
        };
        match form {
            Fixed(n) if b.len() != *n => return bad(*t, &format!("{} bytes, not {n}", b.len())),
            List if b.is_empty() => return bad(*t, "a list of none"),
            Bool if !matches!(b, [0] | [1]) => return bad(*t, "neither 0 nor 1"),
            Witness if !whole_witness(b) => return bad(*t, "a witness cut short or with more after it"),
            _ => {}
        }
    }
    for (a, b) in PAIRS {
        let here = |t: u64| reader.read_raw_opt(t).is_some();
        if fields.iter().any(|f| f.0 == b) && here(a) != here(b) {
            return bad(a, "half of a balance commitment");
        }
    }
    for t in reader.types() {
        if t != 0 && t % 2 == 0 && !fields.iter().any(|f| f.0 == t) {
            return bad(t, "an even type this operation does not have");
        }
    }
    Ok(())
}

/// The records of types operation `discriminant` does not have: odd ones, once checked.
pub(super) fn skipped(discriminant: u8, reader: &TlvReader) -> Vec<(u64, Vec<u8>)> {
    let known = fields(discriminant).unwrap_or(&[]);
    reader
        .types()
        .filter(|t| *t != 0 && !known.iter().any(|f| f.0 == *t))
        .filter_map(|t| Some((t, reader.read_raw_opt(t)?.to_vec())))
        .collect()
}

fn whole_witness(b: &[u8]) -> bool {
    let mut rest = b;
    let Ok(count) = crate::tlv::read_varint(&mut rest) else {
        return false;
    };
    for _ in 0..count {
        match crate::tlv::read_varint(&mut rest) {
            Ok(n) if n <= rest.len() as u64 => rest = &rest[n as usize..],
            _ => return false,
        }
    }
    rest.is_empty()
}
