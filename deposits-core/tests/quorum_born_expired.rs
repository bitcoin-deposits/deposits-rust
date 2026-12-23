//! DEP-05 §"Born expired": a QuorumBegin whose quorum_expiry is at or below its own signed
//! block_height is refused by the author (staging) and by every cosigner. The arithmetic is
//! pinned by the vector shared with cl-deposits (deposits-protocol/tests/vectors/quorum_expiry.json).

use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use deposits_core::ledger::Ledger;
use deposits_core::messages::{LedgerOperation, QuorumMemberRef};

fn pk(i: u8) -> PublicKey {
    PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[i; 32]).unwrap())
}

fn qb(expiry: u32) -> LedgerOperation {
    qb_under(expiry, "anchor-ladder-v5")
}

fn qb_under(expiry: u32, ruleset: &str) -> LedgerOperation {
    LedgerOperation::QuorumBegin {
        reserves_id: "x".into(),
        spending_txid: [0; 32],
        new_outpoint_txid: [0; 32],
        new_outpoint_vout: 0,
        amount: 0,
        quorum_expiry: expiry,
        ledger_hash: [0; 32],
        quorum_members: [2u8, 3, 4]
            .iter()
            .map(|i| QuorumMemberRef::new(pk(*i), String::new()))
            .collect(),
        collateral_amount: 0,
        protocol_version: Some(ruleset.into()),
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
    }
}

#[test]
fn a_quorum_born_expired_is_refused() {
    let ledger = Ledger::new_as_operator(pk(1), "x".into(), 0);
    // DEP-18: a rule of anchor-ladder-v5. A QuorumBegin naming an earlier ruleset is never
    // judged by it (the soak's own 2026-10-24 rotations, re-applied, were convicted by it).
    assert!(ledger
        .check_quorum_begin_at(&qb_under(7181, "cltv-offset-v2"), 9341)
        .is_ok());
    // Signet soak, 2026-10-28: a rotation at height 9341 to the members' stale 7181.
    let err = ledger.check_quorum_begin_at(&qb(7181), 9341).unwrap_err();
    assert!(
        err.to_string().contains("quorum_expiry_not_after_block"),
        "{}",
        err
    );
    assert!(
        ledger.check_quorum_begin_at(&qb(9341), 9341).is_err(),
        "at the block is already lapsed"
    );
    assert!(
        ledger.check_quorum_begin_at(&qb(9342), 9341).is_ok(),
        "one block after is the earliest"
    );
    // An unsigned header (height 0) judges nothing.
    assert!(ledger.check_quorum_begin_at(&qb(1), 0).is_ok());
    // Other operations are not QuorumBegins.
    let open = LedgerOperation::LedgerOpen {
        operator_id: pk(1),
        reserves_id: "x".into(),
        genesis_block: 0,
        reserves_amount: 0,
        collateral_amount: 0,
        protocol_version: None,
    };
    assert!(ledger.check_quorum_begin_at(&open, 9341).is_ok());
}

/// DEP-02 §"No successor state": the fold itself refuses a QuorumBegin born expired, as
/// cl-deposits folds it, so a replica replaying a recorded one stops there (it was refused only
/// when staging and cosigning; replays went on past it).
#[test]
fn the_fold_refuses_a_quorum_born_expired() {
    use deposits_core::types::{with_apply_ctx, ApplyCtx, LedgerState};
    let mut s = LedgerState::new(pk(1), "x".into(), 0);
    s.next_quorum_members = [2u8, 3, 4]
        .iter()
        .map(|i| deposits_core::types::QuorumMember {
            min_collateral_bps: None,
            dormancy_blocks: None,
            dormancy_notice_blocks: None,
            pubkey: pk(*i),
            ledger_id: String::new(),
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
            supported_rulesets: vec!["anchor-ladder-v5".to_string(), "cltv-offset-v2".to_string()],
        })
        .collect();
    let at = |op: &LedgerOperation, h: u32| {
        with_apply_ctx(ApplyCtx { height: h, seq: 5, hash: [0; 32] }, || s.apply(op))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
    };
    assert!(at(&qb(7181), 9341).contains("quorum_expiry_not_after_block"), "{}", at(&qb(7181), 9341));
    assert!(at(&qb(9341), 9341).contains("quorum_expiry_not_after_block"), "at the block is lapsed");
    assert!(!at(&qb(9342), 9341).contains("quorum_expiry_not_after_block"), "one block after");
    assert!(!at(&qb_under(7181, "cltv-offset-v2"), 9341).contains("quorum_expiry_not_after_block"), "not a rule before v5");
    assert!(!at(&qb(1), 0).contains("quorum_expiry_not_after_block"), "an unsigned header judges nothing");
}
