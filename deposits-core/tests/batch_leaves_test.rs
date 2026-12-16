//! DEP-02 §Batch: what reads an update's operation outside the state machine looks inside a batch.

use deposits_core::messages::{batch_refusal, LedgerOperation as Op, MAX_BATCH_OPS};
use deposits_core::types::{expiry_window_refusal, DescriptorWitness};

fn lock(id: u8, expiry: u32) -> Op {
    Op::InvoiceLock {
        deposit_id: [id; 16],
        amount: 1,
        payment_id: [id; 32],
        sequence_number: 0,
        nonce: 1,
        expiry,
        timeout_height: None,
        fee: None,
        witness: DescriptorWitness { stack: Vec::new() },
        commitment: None,
    }
}

fn credit(id: u8) -> Op {
    Op::InvoiceCredit {
        payment_hash: [id; 32],
        deposit_id: [id; 16],
        amount: 1,
        invoice_id: String::new(),
        sequence_number: 0,
        wallet_authorization: None,
        commitment: None,
    }
}

#[test]
fn a_batch_stands_for_its_inner_operations() {
    let batch = Op::Batch(vec![lock(1, 10), credit(2), lock(1, 10)]);
    assert_eq!(batch.leaves().len(), 3);
    assert_eq!(lock(1, 10).leaves(), &[lock(1, 10)]);
    let ids: Vec<_> = batch.affected_deposit_ids().into_iter().copied().collect();
    assert_eq!(ids, vec![[1; 16], [2; 16], [1; 16]]);
}

#[test]
fn an_expiry_past_the_window_is_refused_inside_a_batch() {
    let window = Some(1008);
    assert!(expiry_window_refusal(&lock(1, 3000), window, 100).is_some());
    assert!(expiry_window_refusal(&lock(1, 1108), window, 100).is_none());
    let batch = |far| Op::Batch(vec![credit(2), lock(1, 1108), lock(3, far)]);
    assert!(expiry_window_refusal(&batch(3000), window, 100).is_some());
    assert!(expiry_window_refusal(&batch(1108), window, 100).is_none());
    assert!(expiry_window_refusal(&batch(3000), None, 100).is_none());
}

#[test]
fn what_a_batch_may_carry() {
    assert!(batch_refusal(&[]).is_some());
    assert!(batch_refusal(&[lock(1, 10), credit(2)]).is_none());
    assert!(batch_refusal(&vec![credit(2); MAX_BATCH_OPS]).is_none());
    assert!(batch_refusal(&vec![credit(2); MAX_BATCH_OPS + 1]).is_some());
    let fail = Op::InvoiceFail {
        deposit_id: [1; 16],
        payment_id: [1; 32],
        sequence_number: 0,
        commitment: None,
    };
    assert!(batch_refusal(&[credit(2), fail]).is_some());
    assert!(batch_refusal(&[Op::LedgerClose]).is_some());
    assert!(batch_refusal(&[Op::Batch(vec![credit(2)])]).is_some());
}

#[test]
fn a_credit_inside_a_batch_counts_as_issued() {
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use deposits_core::{Ledger, SignedLedgerUpdate, TlvEncode};
    let key = SecretKey::from_slice(&[9; 32])
        .unwrap()
        .public_key(&Secp256k1::new());
    let mut ledger = Ledger::new_as_operator(key, "r".into(), 0);
    let mut hold = |op: Op| {
        ledger.history.push(SignedLedgerUpdate {
            message: op.tlv_encode(),
            message_type: op.message_type(),
            operator_id: key,
            ledger_id: [0; 32],
            sequence_number: 0,
            previous_hash: [0; 32],
            content_hash: [0; 32],
            block_height: 0,
            block_hash: [0; 32],
            operator_signature: [0; 64],
            cosignatures: Vec::new(),
        })
    };
    hold(credit(1));
    hold(Op::Batch(vec![lock(3, 10), credit(2)]));
    for (hash, issued) in [(1, true), (2, true), (3, false)] {
        assert_eq!(ledger.has_credit_for_payment(&[hash; 32]), issued, "{hash}");
    }
}
