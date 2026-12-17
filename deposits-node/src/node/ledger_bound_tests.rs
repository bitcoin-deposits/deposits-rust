//! DEP-17 §"the ledger-bound preimage" (`confirmed-vault-v10`) on whole nodes: what a depositor signed
//! for one ledger is worth nothing on another, and a wallet signs again when its ledger moves to the
//! other form. Under `yield-evidence-v9` the cross-ledger replay still works: the negative control.

use super::test_net::{ask, Chain, TestNet, TestNode};
use crate::nostr::LedgerResponse;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey};
use deposits_core::messages::LedgerOperation;
use deposits_core::signing::{send_signed, sign_op, transfer_lock_params};
use deposits_core::signing_form::{form_for, resign_ruleset, BoundLedger};
use deposits_core::types::{DepositId, DescriptorWitness};

const V9: &str = "yield-evidence-v9";
const V10: &str = "confirmed-vault-v10";
const PREIMAGE: [u8; 32] = [0x77; 32];

fn key(b: u8) -> SecretKey {
    SecretKey::from_slice(&[b; 32]).unwrap()
}

fn descriptor(sk: &SecretKey) -> String {
    format!("pk({})", PublicKey::from_secret_key(&Secp256k1::new(), sk))
}

fn deposit(sk: &SecretKey) -> DepositId {
    deposits_core::types::compute_deposit_id(&descriptor(sk))
}

/// `kp`'s ledger under `ruleset`: Alice (0x55) holds 100000, Bob (0x66) has an empty deposit.
fn ledger(kp: &Keypair, reserves: &str, ruleset: &str) -> Chain {
    let mut c = Chain {
        id: deposits_core::types::LedgerState::compute_ledger_id(&kp.public_key(), reserves, 0),
        opener: kp.public_key(),
        reserves: reserves.into(),
        updates: Vec::new(),
    };
    let mut state = deposits_core::types::LedgerState::new(kp.public_key(), reserves.into(), 0);
    let mut ops = vec![LedgerOperation::LedgerOpen {
        operator_id: kp.public_key(),
        reserves_id: reserves.into(),
        genesis_block: 0,
        reserves_amount: 1_000_000_000,
        collateral_amount: 1_000_000_000,
        protocol_version: Some(ruleset.into()),
    }];
    for sk in [key(0x55), key(0x66)] {
        ops.push(LedgerOperation::DepositOpen {
            deposit_id: deposit(&sk),
            descriptor: descriptor(&sk),
            fees: Some(deposits_core::types::FeeStructure {
                annualized_msats: 0,
                annualized_bps: 0,
                frequency_blocks: 2016,
            }),
            transfer_fees: None,
            payment_hash: None,
            invoice: None,
            cosigner_guarantee_signature: None,
            receive_requires_sig: false,
            fee_change_after_blocks: None,
            fee_change_notice_blocks: None,
            fee_change_limit_bps: None,
            commitment: None,
        });
    }
    ops.push(LedgerOperation::OnchainCredit {
        txid: [9; 32],
        vout: 0,
        deposit_id: deposit(&key(0x55)),
        amount: 100_000,
        funding_address: "bcrt1qfund".into(),
        commitment: None,
    });
    for op in ops {
        let op = state.fill_balance_commitments_at(op, 10);
        c.push(kp, op, 10, &[]);
        state
            .apply_update_in_place(c.updates.last().unwrap())
            .unwrap();
    }
    c
}

async fn operator(net: &TestNet, seed: u8, reserves: &str, ruleset: &str) -> (TestNode, String) {
    let mut n = net.node(seed).await;
    let c = ledger(&n.kp, reserves, ruleset);
    n.hold(&c);
    n.start().await;
    (n, hex::encode(c.id))
}

fn balance(n: &TestNode, id: &str, sk: &SecretKey) -> u64 {
    n.ledger(id).state.deposits[&deposit(sk)].balance
}

/// The operator's default schedule.
fn fee(amount: u64) -> u64 {
    2 + amount * 20 / 10_000
}

/// Alice's transfer to Bob, unsigned.
fn transfer(amount: u64, nonce: u64) -> LedgerOperation {
    let hash = sha256::Hash::hash(&PREIMAGE).to_byte_array();
    let mut id = [0xc2; 32];
    id[..8].copy_from_slice(&nonce.to_be_bytes());
    LedgerOperation::TransferLock {
        transfer_nonce: id,
        source_deposit_id: deposit(&key(0x55)),
        destination_deposit_id: deposit(&key(0x66)),
        amount,
        fee: fee(amount),
        completion_script: format!("sha256({})", hex::encode(hash)),
        timeout_height: 1100,
        transfer_id: id,
        nonce,
        expiry: 1144,
        witness: DescriptorWitness::new(),
        commitment: None,
    }
}

/// `op` under the id a lock has in `form`: from v10 the hash of its terms (DEP-09 §Transfer ID).
fn under_its_id(mut op: LedgerOperation, form: BoundLedger) -> LedgerOperation {
    let id = form.and_then(|l| deposits_core::types::lock_id(&l, &op));
    if let (Some(id), LedgerOperation::TransferLock { transfer_id, .. }) = (id, &mut op) {
        *transfer_id = id;
    }
    op
}

fn lock_request(op: &LedgerOperation, form: BoundLedger) -> serde_json::Value {
    transfer_lock_params(&sign_op(op.clone(), &key(0x55), form).unwrap())
}

async fn bob_asks(net: &TestNet, id: &str, action: &str, p: serde_json::Value) -> LedgerResponse {
    ask(net, &key(0x66), id, action, p, 20)
        .await
        .unwrap_or_else(|| panic!("{action}: no answer"))
}

/// Alice pays through her wallet: the operation and how many times she signed it.
async fn alice_pays(net: &TestNet, id: &str, op: LedgerOperation) -> (LedgerResponse, usize) {
    let sent = std::sync::atomic::AtomicUsize::new(0);
    let r = send_signed(
        id,
        op,
        &key(0x55),
        |signed| {
            sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            async move {
                let p = transfer_lock_params(&signed);
                ask(net, &key(0x55), id, "transfer_lock", p, 20)
                    .await
                    .ok_or_else(|| "no answer".to_string())
            }
        },
        |r: &LedgerResponse| if r.success { None } else { r.error.as_deref() },
    )
    .await
    .unwrap();
    (r, sent.into_inner())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transfer_signed_for_one_ledger_pays_nothing_on_another() {
    for (ruleset, v10) in [(V9, false), (V10, true)] {
        let net = TestNet::new(1000).await;
        let (a, ia) = operator(&net, 1, &format!("bcrt1qa{ruleset}"), ruleset).await;
        let (b, ib) = operator(&net, 2, &format!("bcrt1qb{ruleset}"), ruleset).await;
        let form = a.ledger(&ia).state.bound_ledger();
        assert_eq!(form.is_some(), v10);
        let op = under_its_id(transfer(40_000, 1), form);
        let LedgerOperation::TransferLock { transfer_id, .. } = &op else {
            unreachable!()
        };
        let seen = lock_request(&op, form);
        let complete = serde_json::json!({
            "transfer_id": hex::encode(transfer_id), "preimage": hex::encode(PREIMAGE),
        });
        let r = bob_asks(&net, &ia, "transfer_lock", seen.clone()).await;
        assert!(r.success, "{ruleset}: {:?}", r.error);
        let r = bob_asks(&net, &ia, "transfer_complete", complete.clone()).await;
        assert!(r.success, "{ruleset}: {:?}", r.error);
        assert_eq!(balance(&a, &ia, &key(0x66)), 40_000);

        // Bob sends what he saw on the relay to B.
        let before = b.ledger(&ib).next_sequence();
        let r = bob_asks(&net, &ib, "transfer_lock", seen).await;
        assert_eq!(r.success, !v10, "{ruleset}: {:?}", r.error);
        let e = r.error.unwrap_or_default();
        assert_eq!(resign_ruleset(&e), None, "B names no other form: {e}");
        let r = bob_asks(&net, &ib, "transfer_complete", complete).await;
        assert_eq!(r.success, !v10, "{ruleset}: {:?}", r.error);
        let (alice, bob) = (balance(&b, &ib, &key(0x55)), balance(&b, &ib, &key(0x66)));
        if v10 {
            assert_eq!((alice, bob), (100_000, 0), "{ruleset}");
            assert_eq!(b.ledger(&ib).next_sequence(), before, "nothing recorded");
        } else {
            assert_eq!((alice, bob), (60_000, 40_000), "{ruleset}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_signs_again_when_its_ledger_moves_to_the_other_form() {
    let net = TestNet::new(1000).await;
    let (a, ia) = operator(&net, 3, "bcrt1qswitch", V9).await;
    let id = a.ledger(&ia).state.ledger_id;
    let moves = |to: &'static str| {
        a.node.commit_operation(
            &ia,
            LedgerOperation::QuorumUpgrade {
                new_protocol_version: to.into(),
            },
        )
    };
    let first = transfer(1_000, 1);
    let (r, n) = alice_pays(&net, &ia, first.clone()).await;
    assert!(r.success && n == 1, "{:?}", r.error);

    moves(V10).await.unwrap();
    // The old form: refused, with what the wallet needs. And never appended by an operator that
    // judged the request before the move.
    let stale = transfer(1_000, 2);
    let r = bob_asks(&net, &ia, "transfer_lock", lock_request(&stale, None)).await;
    let e = r.error.unwrap_or_default();
    assert_eq!(resign_ruleset(&e), Some(V10), "{e}");
    let before = a.ledger(&ia).next_sequence();
    let signed = sign_op(stale.clone(), &key(0x55), None).unwrap();
    let e = a.node.commit_operation(&ia, signed).await.unwrap_err();
    assert_eq!(resign_ruleset(&e.to_string()), Some(V10), "{e}");
    assert_eq!(a.ledger(&ia).next_sequence(), before);

    // Signed again in the new form, and refused still: `send_signed` keeps the id its caller chose, and
    // its callers watch that one. OPEN before v10 is declared: every wallet takes the id from the terms.
    assert_eq!(form_for(&ia), None);
    let (r, n) = alice_pays(&net, &ia, stale.clone()).await;
    let e = r.error.unwrap_or_default();
    assert!(n == 2 && e.contains("LockIdMismatch: transfer_id"), "{n}: {e}");
    assert_eq!(form_for(&ia), Some(id));
    assert_eq!(a.ledger(&ia).next_sequence(), before);
    let (r, n) = alice_pays(&net, &ia, under_its_id(stale, Some(id))).await;
    assert!(r.success && n == 1, "{n}: {:?}", r.error);
    // What was served before the move has another id in the new form: a replay of its nonce.
    let before = a.ledger(&ia).next_sequence();
    let (r, _) = alice_pays(&net, &ia, under_its_id(first, Some(id))).await;
    assert!(!r.success, "locked twice");
    assert_eq!(a.ledger(&ia).next_sequence(), before, "not appended again");

    // A ledger can go back (a member that does not declare v10 is seated).
    moves(V9).await.unwrap();
    let (r, n) = alice_pays(&net, &ia, transfer(1_000, 4)).await;
    assert!(r.success && n == 2, "{n}: {:?}", r.error);
    assert_eq!(form_for(&ia), None);
}

/// A buffer drain puts its depositor-signed lock in a `Batch`: judged there as it is alone.
#[test]
fn a_batch_hides_no_signature() {
    let kp = Keypair::from_secret_key(&Secp256k1::new(), &key(9));
    let authorizer = deposits_core::dep16::Dep16Authorizer::new();
    // DEP-02 §Batch: under every ruleset, as alone.
    for ruleset in [V9, V10] {
        let mut state = deposits_core::types::LedgerState::new(kp.public_key(), "r".into(), 0);
        for u in &ledger(&kp, "bcrt1qbatch", ruleset).updates {
            state.apply_update_in_place(u).unwrap();
        }
        let payment_id = sha256::Hash::hash(&PREIMAGE).to_byte_array();
        let lock = |amount| LedgerOperation::InvoiceLock {
            deposit_id: deposit(&key(0x55)),
            amount,
            payment_id,
            sequence_number: 0,
            nonce: 1,
            expiry: 1144,
            timeout_height: None,
            fee: None,
            witness: DescriptorWitness::new(),
            commitment: None,
        };
        let judge = |form| {
            let lock = sign_op(lock(1_000), &key(0x55), form).unwrap();
            let batch = LedgerOperation::Batch(vec![lock]);
            let batch = state.fill_balance_commitments_at(batch, 1000);
            state
                .check_speculative(&batch, &authorizer, 1000)
                .is_empty()
        };
        assert!(judge(state.bound_ledger()), "{ruleset}");
        assert!(!judge(Some([0xee; 32])), "{ruleset}: another ledger's");
        // Alice's 50000, spent by an operator that asked her for nothing.
        let theft = LedgerOperation::Batch(vec![
            lock(50_000),
            LedgerOperation::InvoiceFulfill {
                deposit_id: deposit(&key(0x55)),
                amount: 50_000,
                payment_id,
                preimage: PREIMAGE,
                sequence_number: 0,
                witness: DescriptorWitness::new(),
                commitment: None,
            },
        ]);
        let theft = state.fill_balance_commitments_at(theft, 1000);
        let after = state.apply(&theft).unwrap();
        assert_eq!(after.deposits[&deposit(&key(0x55))].balance, 50_000);
        let found = state.check_speculative(&theft, &authorizer, 1000);
        assert!(!found.is_empty(), "{ruleset}");
    }
}
