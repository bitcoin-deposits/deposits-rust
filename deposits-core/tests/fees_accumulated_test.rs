//! Tests for the operator fee accumulator on `LedgerState.fees_accumulated`.
//!
//! Contributions to the accumulator:
//!   - `FeeCollect`            — maintenance fee charged against a deposit
//!   - `TransferComplete`      — the `fee` field on the matching pending transfer
//!   - `TransferFail`          — the fixed portion of the transfer fee
//!                                (proportional portion is zero since nothing moved)
//!   - `InvoiceFail`           — the fixed portion of the transfer fee
//!   - `OnchainFail`           — the fixed portion of the transfer fee
//!
//! Fixed-portion fees on failures are read from the deposit's current
//! `transfer_fees.fixed_msats`. Miner fees (`OnchainLock.fee_sats`) are
//! never accrued to the operator.

use deposits_core::ledger::{Ledger, LedgerRole};
use deposits_core::messages::LedgerOperation;
use deposits_core::types::{
    compute_deposit_id, DescriptorWitness, FeeStructure, LedgerState, TransferFeeSchedule,
};

fn test_pubkey() -> bitcoin::secp256k1::PublicKey {
    use std::str::FromStr;
    bitcoin::secp256k1::PublicKey::from_str(
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )
    .unwrap()
}

fn make_ledger() -> Ledger {
    let state = LedgerState::new(test_pubkey(), "bcrt1qtest".to_string(), 0);
    Ledger {
        state,
        protocol: Default::default(),
        role: LedgerRole::Operator,
        history: Vec::new(),
        created_at: Default::default(),
        pre_quorum_begin: None,
        credits_dropped: Default::default(),
        payments_dropped: Default::default(),
        verified_checkpoint: None,
    }
}

/// Open a deposit with a specific fixed transfer fee (msats). Rate is 20 bps.
fn open_deposit_fixed_fee(ledger: &mut Ledger, descriptor: &str, fixed_msats: u64) -> [u8; 16] {
    let deposit_id = compute_deposit_id(descriptor);
    ledger
        .apply_state_changes(&LedgerOperation::DepositOpen {
            deposit_id,
            descriptor: descriptor.to_string(),
            fees: Some(FeeStructure::default()),
            transfer_fees: Some(TransferFeeSchedule {
                fixed_msats,
                rate_bps: 20,
            }),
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
    deposit_id
}

fn open_deposit(ledger: &mut Ledger, descriptor: &str) -> [u8; 16] {
    open_deposit_fixed_fee(ledger, descriptor, 2)
}

fn credit(ledger: &mut Ledger, deposit_id: [u8; 16], amount: u64, seq: u64) {
    let hash_seed = seq as u8;
    ledger
        .apply_state_changes(&LedgerOperation::InvoiceCredit {
            payment_hash: [hash_seed; 32],
            deposit_id,
            amount,
            invoice_id: format!("inv-{}", seq),
            sequence_number: seq,
            wallet_authorization: None,
            commitment: None,
        })
        .unwrap();
}

#[test]
fn fresh_ledger_has_zero_accumulated_fees() {
    let ledger = make_ledger();
    assert_eq!(ledger.state.fees_accumulated, 0);
}

#[test]
fn fee_collect_adds_to_accumulator() {
    let mut ledger = make_ledger();
    let did = open_deposit(&mut ledger, "pk(alice)");
    credit(&mut ledger, did, 1_000_000, 1);

    ledger
        .apply_state_changes(&LedgerOperation::FeeCollect {
            deposit_id: did,
            amount: 12_345,
            block_height: 2016,
            commitment: None,
        })
        .unwrap();

    assert_eq!(ledger.state.fees_accumulated, 12_345);

    // A second FeeCollect stacks.
    ledger
        .apply_state_changes(&LedgerOperation::FeeCollect {
            deposit_id: did,
            amount: 500,
            block_height: 4032,
            commitment: None,
        })
        .unwrap();
    assert_eq!(ledger.state.fees_accumulated, 12_845);
}

#[test]
fn transfer_complete_adds_fee_to_accumulator() {
    let mut ledger = make_ledger();
    let source = open_deposit(&mut ledger, "pk(alice)");
    let dest = open_deposit(&mut ledger, "pk(bob)");
    credit(&mut ledger, source, 1_000_000, 1);

    let transfer_id = [0xBB; 32];
    let amount = 100_000u64;
    let fee = 777u64;

    ledger
        .apply_state_changes(&LedgerOperation::TransferLock {
            transfer_nonce: [0x42; 32],
            source_deposit_id: source,
            destination_deposit_id: dest,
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
        })
        .unwrap();

    // Lock alone doesn't book the fee — it's still refundable.
    assert_eq!(ledger.state.fees_accumulated, 0);

    ledger
        .apply_state_changes(&LedgerOperation::TransferComplete {
            fee: None,
            transfer_id,
            script_witness: DescriptorWitness {
                stack: vec![[0x22u8; 64].to_vec()],
            },
            commitment: None,
            dest_commitment: None,
        })
        .unwrap();

    assert_eq!(ledger.state.fees_accumulated, fee);
}

#[test]
fn transfer_fail_accumulates_fixed_fee() {
    let mut ledger = make_ledger();
    let source = open_deposit_fixed_fee(&mut ledger, "pk(alice)", 500);
    let dest = open_deposit(&mut ledger, "pk(bob)");
    credit(&mut ledger, source, 1_000_000, 1);

    let transfer_id = [0xCC; 32];
    ledger
        .apply_state_changes(&LedgerOperation::TransferLock {
            transfer_nonce: [0x42; 32],
            source_deposit_id: source,
            destination_deposit_id: dest,
            amount: 50_000,
            // Caller pre-computed fee = fixed(500) + proportional(50_000 * 20bps = 100) = 600.
            fee: 600,
            completion_script: "sha256(deadbeef)".to_string(),
            timeout_height: 900_000,
            transfer_id,
            nonce: 0,
            expiry: u32::MAX,
            witness: DescriptorWitness {
                stack: vec![[0x11u8; 64].to_vec()],
            },
            commitment: None,
        })
        .unwrap();
    ledger
        .apply_state_changes(&LedgerOperation::TransferFail {
            transfer_id,
            block_hash: [0; 32],
            reason: 1,
            commitment: None,
        })
        .unwrap();

    // Fixed portion (500) accrues to operator; proportional portion (100)
    // is refunded to depositor. Lock is fully released.
    assert_eq!(ledger.state.fees_accumulated, 500);
    let src = ledger.state.deposits.get(&source).unwrap();
    assert_eq!(src.locked_balance, 0);
    assert_eq!(src.balance, 1_000_000 - 500);
}

#[test]
fn invoice_fail_accumulates_fixed_fee() {
    let mut ledger = make_ledger();
    let did = open_deposit_fixed_fee(&mut ledger, "pk(alice)", 300);
    credit(&mut ledger, did, 1_000_000, 1);

    let payment_id = [0xEE; 32];
    ledger
        .apply_state_changes(&LedgerOperation::InvoiceLock {
            deposit_id: did,
            amount: 10_000,
            payment_id,
            sequence_number: 2,
            nonce: 0,
            expiry: u32::MAX,
            timeout_height: None,
            fee: None,
            witness: DescriptorWitness {
                stack: vec![[0x11u8; 64].to_vec()],
            },
            commitment: None,
        })
        .unwrap();
    ledger
        .apply_state_changes(&LedgerOperation::InvoiceFail {
            deposit_id: did,
            payment_id,
            sequence_number: 3,
            commitment: None,
        })
        .unwrap();

    assert_eq!(ledger.state.fees_accumulated, 300);
    let d = ledger.state.deposits.get(&did).unwrap();
    assert_eq!(d.locked_balance, 0);
    assert_eq!(d.balance, 1_000_000 - 300);
}

#[test]
fn onchain_fail_accumulates_fixed_fee() {
    // Miner fees don't accrue, but the fixed operator fee does.
    let mut ledger = make_ledger();
    let did = open_deposit_fixed_fee(&mut ledger, "pk(alice)", 400);
    credit(&mut ledger, did, 1_000_000, 1);

    let withdrawal_id = [0xDD; 32];
    ledger
        .apply_state_changes(&LedgerOperation::OnchainLock {
            deposit_id: did,
            amount: 100_000,
            fee_sats: 2_000,
            destination_address: "bcrt1qsomewhere".to_string(),
            withdrawal_id,
            nonce: 0,
            expiry: u32::MAX,
            witness: DescriptorWitness {
                stack: vec![[0x11u8; 64].to_vec()],
            },
            commitment: None,
        })
        .unwrap();
    ledger
        .apply_state_changes(&LedgerOperation::OnchainFail {
            deposit_id: did,
            withdrawal_id,
            commitment: None,
        })
        .unwrap();

    assert_eq!(ledger.state.fees_accumulated, 400);
    let d = ledger.state.deposits.get(&did).unwrap();
    assert_eq!(d.locked_balance, 0);
    assert_eq!(d.balance, 1_000_000 - 400);
}

#[test]
fn onchain_fulfill_does_not_accumulate() {
    // Success path: miner fee leaves to miners, no operator fee model for
    // on-chain withdrawals today. Fulfill stays at 0 on the accumulator.
    let mut ledger = make_ledger();
    let did = open_deposit(&mut ledger, "pk(alice)");
    credit(&mut ledger, did, 1_000_000, 1);

    let withdrawal_id = [0xDD; 32];
    ledger
        .apply_state_changes(&LedgerOperation::OnchainLock {
            deposit_id: did,
            amount: 100_000,
            fee_sats: 2_000,
            destination_address: "bcrt1qsomewhere".to_string(),
            withdrawal_id,
            nonce: 0,
            expiry: u32::MAX,
            witness: DescriptorWitness {
                stack: vec![[0x11u8; 64].to_vec()],
            },
            commitment: None,
        })
        .unwrap();
    ledger
        .apply_state_changes(&LedgerOperation::OnchainFulfill {
            deposit_id: did,
            withdrawal_id,
            amount: 100_000,
            txid: [0xAA; 32],
            destination_address: "bcrt1qsomewhere".to_string(),
            commitment: None,
        })
        .unwrap();

    assert_eq!(ledger.state.fees_accumulated, 0);
}

#[test]
fn accumulator_survives_json_roundtrip() {
    let mut ledger = make_ledger();
    let did = open_deposit(&mut ledger, "pk(alice)");
    credit(&mut ledger, did, 1_000_000, 1);
    ledger
        .apply_state_changes(&LedgerOperation::FeeCollect {
            deposit_id: did,
            amount: 9_999,
            block_height: 2016,
            commitment: None,
        })
        .unwrap();
    assert_eq!(ledger.state.fees_accumulated, 9_999);

    let json = serde_json::to_string(&ledger.state).unwrap();
    let restored: LedgerState = serde_json::from_str(&json).unwrap();
    assert_eq!(restored.fees_accumulated, 9_999);
}

#[test]
fn old_ledger_json_defaults_accumulator_to_zero() {
    // Serde default lets us load a pre-accumulator ledger cleanly.
    let ledger = make_ledger();
    let mut json: serde_json::Value = serde_json::to_value(&ledger.state).unwrap();
    json.as_object_mut().unwrap().remove("fees_accumulated");
    let restored: LedgerState = serde_json::from_value(json).unwrap();
    assert_eq!(restored.fees_accumulated, 0);
}

/// DEP-05 §Obligation Limits (ruled 2026-12-16), as cl-deposits (inspect/reserve-test.lisp): a
/// `TransferComplete` conforms on a ledger already over its reserves. It raises nothing: it moves
/// a locked amount from one deposit to another. It was an `InsufficientReserves` violation: the
/// recipient had shown its preimage, no cosigner signed, and the lock timed out back to the payer.
#[test]
fn a_ledger_over_its_reserves_completes_a_transfer() {
    use deposits_protocol::types::ConformanceViolation;
    use deposits_protocol::AllowAll;
    let mut ledger = make_ledger();
    let source = open_deposit(&mut ledger, "pk(alice)");
    let dest = open_deposit(&mut ledger, "pk(bob)");
    credit(&mut ledger, source, 1_000_000, 1);
    let transfer_id = [0xBD; 32];
    ledger
        .apply_state_changes(&LedgerOperation::TransferLock {
            transfer_nonce: [0x42; 32],
            source_deposit_id: source,
            destination_deposit_id: dest,
            amount: 100_000,
            fee: 0,
            completion_script: "sha256(deadbeef)".to_string(),
            timeout_height: 900_000,
            transfer_id,
            nonce: 0,
            expiry: u32::MAX,
            witness: DescriptorWitness {
                stack: vec![[0x11u8; 64].to_vec()],
            },
            commitment: None,
        })
        .unwrap();
    let owed = |s: &LedgerState| s.deposits.values().map(|d| d.balance).sum::<u64>();
    let mut before = ledger.state.clone();
    let complete = LedgerOperation::TransferComplete {
        fee: None,
        transfer_id,
        script_witness: DescriptorWitness {
            stack: vec![[0x22u8; 64].to_vec()],
        },
        commitment: None,
        dest_commitment: None,
    };
    ledger.apply_state_changes(&complete).unwrap();
    let mut after = ledger.state.clone();
    assert_eq!(owed(&before), owed(&after), "a completion raises nothing");
    let short = |v: Vec<ConformanceViolation>| {
        v.iter()
            .any(|v| matches!(v, ConformanceViolation::InsufficientReserves { .. }))
    };
    for reserves in [1_000_000, 999_999, 0] {
        before.reserves_amount = reserves;
        after.reserves_amount = reserves;
        assert!(
            !short(after.check_conformance(&complete, &before.before(&complete), &AllowAll, 100)),
            "reserves {reserves} against {} owed",
            owed(&after)
        );
    }
}

/// A lock of `amount` + `fee` from `source` to `dest`, under `id`.
fn lock(ledger: &mut Ledger, source: [u8; 16], dest: [u8; 16], id: u8, amount: u64, fee: u64) -> [u8; 32] {
    let transfer_id = [id; 32];
    ledger
        .apply_state_changes(&LedgerOperation::TransferLock {
            transfer_nonce: [id; 32],
            source_deposit_id: source,
            destination_deposit_id: dest,
            amount,
            fee,
            completion_script: "sha256(deadbeef)".to_string(),
            timeout_height: 900_000,
            transfer_id,
            nonce: u64::from(id),
            expiry: u32::MAX,
            witness: DescriptorWitness {
                stack: vec![[0x11u8; 64].to_vec()],
            },
            commitment: None,
        })
        .unwrap();
    transfer_id
}

/// DEP-23 §11 rule 3: under `one-vault-v10` the fee a transfer collects leaves its sender's
/// balance with the amount (the whole declared fee, the completion naming none). Under the
/// rulesets before it the fee was booked and left in the balance.
#[test]
fn under_one_vault_a_completed_transfers_fee_leaves_the_senders_balance() {
    for (ruleset, kept) in [("one-vault-v10", 0u64), ("yield-evidence-v9", 777)] {
        let mut ledger = make_ledger();
        let source = open_deposit(&mut ledger, "pk(alice)");
        let dest = open_deposit(&mut ledger, "pk(bob)");
        credit(&mut ledger, source, 1_000_000, 1);
        ledger.state.active_ruleset_name = ruleset.to_string();
        let transfer_id = lock(&mut ledger, source, dest, 0xB1, 100_000, 777);
        ledger
            .apply_state_changes(&LedgerOperation::TransferComplete {
                fee: None,
                transfer_id,
                script_witness: DescriptorWitness {
                    stack: vec![[0x22u8; 64].to_vec()],
                },
                commitment: None,
                dest_commitment: None,
            })
            .unwrap();
        let src = ledger.state.deposits.get(&source).unwrap();
        assert_eq!((src.balance, src.locked_balance), (1_000_000 - 100_000 - 777 + kept, 0), "{ruleset}");
        assert_eq!(ledger.state.deposits.get(&dest).unwrap().balance, 100_000);
        assert_eq!(ledger.state.fees_accumulated, 777);
    }
}

/// DEP-23 §11 rule 3: a failed transfer's fixed fee is capped by the fee its sender declared.
#[test]
fn under_one_vault_a_failed_transfers_fixed_fee_is_capped_by_the_declared_fee() {
    for (ruleset, kept) in [("one-vault-v10", 100u64), ("yield-evidence-v9", 500)] {
        let mut ledger = make_ledger();
        let source = open_deposit_fixed_fee(&mut ledger, "pk(alice)", 500);
        let dest = open_deposit(&mut ledger, "pk(bob)");
        credit(&mut ledger, source, 1_000_000, 1);
        ledger.state.active_ruleset_name = ruleset.to_string();
        let transfer_id = lock(&mut ledger, source, dest, 0xC1, 50_000, 100);
        ledger
            .apply_state_changes(&LedgerOperation::TransferFail {
                transfer_id,
                block_hash: [0; 32],
                reason: 1,
                commitment: None,
            })
            .unwrap();
        let src = ledger.state.deposits.get(&source).unwrap();
        assert_eq!(ledger.state.fees_accumulated, kept, "{ruleset}");
        assert_eq!((src.balance, src.locked_balance), (1_000_000 - kept, 0));
    }
}

/// DEP-23 §11 rule 3: "`TransferComplete` MAY name the fee collected, in the same `fee` field,
/// at most that. Without it the whole declared fee is collected. What is collected leaves the
/// sender's balance, and the rest of the lock is released." A transfer of 600 declaring a fee of
/// 50, from a deposit of 1000 whose schedule's fixed fee is 80: the cases, and the numbers, of
/// cl-deposits' gate "DEP-07: the operator collects a transfer's fee, up to what the sender
/// declared" (`inspect/property-test.lisp`).
#[test]
fn a_completion_names_the_fee_it_collects_up_to_what_the_sender_declared() {
    // (ruleset, the fee named) -> the sender's balance and lock, the receiver's balance, fees
    let after = |ruleset: &str, fee: Option<u64>| {
        let mut ledger = make_ledger();
        let source = open_deposit_fixed_fee(&mut ledger, "pk(alice)", 80);
        let dest = open_deposit_fixed_fee(&mut ledger, "pk(bob)", 80);
        credit(&mut ledger, source, 1_000, 1);
        ledger.state.active_ruleset_name = ruleset.to_string();
        let transfer_id = lock(&mut ledger, source, dest, 0xD1, 600, 50);
        let locked = ledger.state.clone();
        let done = ledger.apply_state_changes(&LedgerOperation::TransferComplete {
            transfer_id,
            script_witness: DescriptorWitness {
                stack: vec![[0x22u8; 64].to_vec()],
            },
            fee,
            commitment: None,
            dest_commitment: None,
        });
        if let Err(e) = done {
            let s = &ledger.state;
            assert!(s.pending_transfers.contains_key(&transfer_id), "a refusal leaves the lock");
            assert_eq!(s.deposits[&source].balance, locked.deposits[&source].balance);
            assert_eq!(s.deposits[&source].locked_balance, 650);
            assert_eq!(s.fees_accumulated, locked.fees_accumulated);
            return Err(e.to_string());
        }
        let src = &ledger.state.deposits[&source];
        Ok((
            src.balance,
            src.locked_balance,
            ledger.state.deposits[&dest].balance,
            ledger.state.fees_accumulated,
        ))
    };
    let v10 = "one-vault-v10";
    assert_eq!(after(v10, None), Ok((350, 0, 600, 50)), "none named: the whole declared fee");
    assert_eq!(after(v10, Some(20)), Ok((380, 0, 600, 20)), "less: the rest is released");
    assert_eq!(after(v10, Some(0)), Ok((400, 0, 600, 0)), "none");
    assert_eq!(after(v10, Some(50)), Ok((350, 0, 600, 50)), "the whole of it, named");
    let more = after(v10, Some(51)).unwrap_err();
    assert!(more.contains("collects a fee of 51, the sender declared 50"), "{more}");
    // the rulesets before it book the declared fee and leave it with the sender
    let v9 = "yield-evidence-v9";
    assert_eq!(after(v9, None), Ok((400, 0, 600, 50)));
    let unknown = after(v9, Some(20)).unwrap_err();
    assert!(unknown.contains("this ruleset has no collected fee"), "{unknown}");
}
