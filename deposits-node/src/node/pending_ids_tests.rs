//! DEP-09 §Transfer ID, "One lock for an id". Pending locks are kept by an id their depositor chose
//! and everybody can read: for 1 msat anyone took the place of anyone's pending payment, which then
//! stayed locked for good (2026-12-17).
use super::acquisition_tests::{kp, with_vault};
use super::named_dispute_tests::state;
use super::test_net::{ask, Chain, TestNet, TestNode};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::Keypair;
use deposits_core::messages::LedgerOperation as Op;
use deposits_core::signing::sign_op;
use deposits_core::types::{DepositId, DescriptorWitness};

pub(super) const ALICE: u8 = 0x55;
pub(super) const BOB: u8 = 0x66;
pub(super) const MALLORY: u8 = 0x21;
const PRE: [u8; 32] = [0x77; 32];

pub(super) fn desc(k: u8) -> String {
    format!("pk({})", kp(k).public_key())
}

pub(super) fn dep(k: u8) -> DepositId {
    deposits_core::compute_deposit_id(&desc(k))
}

pub(super) struct L {
    chain: Chain,
    pub(super) net: TestNet,
    pub(super) op: TestNode,
    ms: Vec<TestNode>,
    pub(super) id: String,
}

/// A ledger with a quorum of three; Alice has 10,000,000 msat and Mallory 100,000.
async fn ledger() -> L {
    ledger_with(false).await
}

/// [`ledger`], Bob's deposit opened with `receive_requires_sig` = `bob_asks` (DEP-08).
pub(super) async fn ledger_with(bob_asks: bool) -> L {
    let net = TestNet::new(1010).await;
    let mut op = net.node(20).await;
    let mut ms = vec![net.node(21).await, net.node(22).await, net.node(23).await];
    let own = |t: &TestNode| Chain::open(&t.kp, "bcrt1qown", 0, 0);
    let quorum: Vec<(Keypair, String)> = (ms.iter()).map(|m| (m.kp, hex::encode(own(m).id))).collect();
    let mut c = with_vault(&net, &op.kp, "bcrt1qids", &quorum, 9000, 100_000_000, 100_000_000);
    let signers: Vec<_> = quorum.iter().map(|(k, _)| k).collect();
    let open = |k: u8| Op::DepositOpen {
        deposit_id: dep(k),
        descriptor: desc(k),
        fees: None,
        transfer_fees: None,
        payment_hash: None,
        invoice: None,
        cosigner_guarantee_signature: None,
        receive_requires_sig: bob_asks && k == BOB,
        fee_change_after_blocks: None,
        fee_change_notice_blocks: None,
        fee_change_limit_bps: None,
        commitment: None,
    };
    let credit = |k: u8, amount: u64| Op::OnchainCredit {
        txid: [k; 32],
        vout: 0,
        deposit_id: dep(k),
        amount,
        funding_address: String::new(),
        commitment: None,
    };
    let steps = [open(ALICE), open(BOB), open(MALLORY), credit(ALICE, 10_000_000), credit(MALLORY, 100_000)];
    for (i, step) in steps.into_iter().enumerate() {
        let h = 1002 + i as u32;
        let step = state(&c).fill_balance_commitments_at(step, h);
        c.push(&op.kp, step, h, &signers);
    }
    let id = hex::encode(c.id);
    op.hold(&c);
    op.start().await;
    for m in &mut ms {
        let mut o = own(m);
        let join = Op::QuorumJoin {
            operator_id: op.kp.public_key(),
            ledger_id: id.clone(),
            membership_expires: 9000,
        };
        o.push(&m.kp, join, 1000, &[]);
        m.hold(&o);
        m.hold(&c);
        m.start().await;
        m.node.nostr.add_interested_ledger(id.clone());
    }
    L {
        chain: c,
        net,
        op,
        ms,
        id,
    }
}

impl L {
    pub(super) fn locked(&self, k: u8) -> u64 {
        self.op.ledger(&self.id).state.deposits[&dep(k)].locked_balance
    }

    /// What `m` answers an operator that does not look at what it has cosigned.
    async fn hostile(&self, m: &TestNode, op: Op) -> Result<(), String> {
        let mut c = self.chain.clone();
        c.updates = vec![self.op.ledger(&self.id).history.last().unwrap().clone()];
        let op = (self.op.ledger(&self.id).state).fill_balance_commitments_at(op, 1010);
        c.push(&self.op.kp, op, 1010, &[]);
        let u = c.updates.last().unwrap();
        let p = serde_json::json!({
            "sequence_number": u.sequence_number,
            "cosign_data_hex": hex::encode(u.cosign_data()),
            "content_hash_hex": hex::encode(u.content_hash),
            "message_type": u.message_type,
        });
        let mut r = super::acquisition_tests::request("cosign_update", &self.id, p);
        r.sender = self.op.pk().x_only_public_key().0.to_string();
        let (ok, _, e) = m.node.process_cosign_request(&r).await;
        if ok {
            Ok(())
        } else {
            Err(e.unwrap_or_default())
        }
    }

    /// Every member has what the operator has.
    async fn settled(&self) {
        let tip = self.op.ledger(&self.id).state.sequence;
        for _ in 0..200 {
            if (self.ms.iter()).all(|m| m.ledger(&self.id).state.sequence == tip) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("a member is behind");
    }

    pub(super) async fn ask(&self, action: &str, p: serde_json::Value) -> Result<(), String> {
        // the reviewer's: a key that is nobody's here
        let r = ask(&self.net, &kp(0x31).secret_key(), &self.id, action, p, 25).await;
        match r {
            Some(r) if r.success => Ok(()),
            Some(r) => Err(r.error.unwrap_or_default()),
            None => Err("no answer".into()),
        }
    }
}

pub(super) fn lock(nonce: u64, from: u8, to: u8, amount: u64, id: [u8; 32]) -> Op {
    let op = Op::TransferLock {
        transfer_nonce: id,
        source_deposit_id: dep(from),
        destination_deposit_id: dep(to),
        amount,
        fee: 2 + amount * 20 / 10_000,
        completion_script: format!("sha256({})", hex::encode(sha256::Hash::hash(&PRE).to_byte_array())),
        timeout_height: 1150,
        transfer_id: id,
        nonce,
        expiry: 1154,
        witness: DescriptorWitness::new(),
        commitment: None,
    };
    sign_op(op, &kp(from).secret_key()).unwrap()
}

pub(super) fn params(o: &Op) -> serde_json::Value {
    let Op::TransferLock {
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
        ..
    } = o
    else {
        unreachable!()
    };
    serde_json::json!({
        "transfer_nonce": hex::encode(transfer_nonce),
        "source_deposit_id": hex::encode(source_deposit_id),
        "destination_deposit_id": hex::encode(destination_deposit_id),
        "amount": amount, "fee": fee, "completion_script": completion_script,
        "timeout_height": timeout_height, "transfer_id": hex::encode(transfer_id),
        "op_nonce": nonce, "op_expiry": expiry, "signature": hex::encode(&witness.stack[0]),
    })
}

fn withdrawal(nonce: u64, from: u8, sats: u64, id: [u8; 32]) -> Op {
    let key = bitcoin::CompressedPublicKey(kp(0x44).public_key());
    let op = Op::OnchainLock {
        deposit_id: dep(from),
        amount: sats * 1000,
        fee_sats: 5,
        destination_address: bitcoin::Address::p2wpkh(&key, bitcoin::Network::Regtest).to_string(),
        withdrawal_id: id,
        nonce,
        expiry: 1154,
        witness: DescriptorWitness::new(),
        commitment: None,
    };
    sign_op(op, &kp(from).secret_key()).unwrap()
}

fn taken(kind: &str, id: [u8; 32], by: u8) -> String {
    format!(
        "PendingIdTaken: {kind} {} is pending already, locked from deposit {}",
        hex::encode(id),
        hex::encode(dep(by))
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_lock_does_not_take_the_place_of_a_pending_one() {
    let l = ledger().await;
    let id = [0xc2; 32];
    l.ask("transfer_lock", params(&lock(1, ALICE, BOB, 5_000_000, id))).await.unwrap();
    let no = l.ask("transfer_lock", params(&lock(1, MALLORY, MALLORY, 1, id))).await.unwrap_err();
    assert!(no.contains(&taken("transfer_id", id, ALICE)), "{no}");
    let done = serde_json::json!({"transfer_id": hex::encode(id), "preimage": hex::encode(PRE)});
    l.ask("transfer_complete", done).await.unwrap();
    assert_eq!(l.locked(ALICE), 0, "bob was paid, and nothing of alice's is locked");

    // of two at once, one
    let x = [0xc3; 32];
    let node = &l.op.node;
    let (a, b) = tokio::join!(
        node.commit_operation(&l.id, to_hash(lock(2, ALICE, BOB, 1000, x), ALICE, [0x7b; 32])),
        node.commit_operation(&l.id, to_hash(lock(2, MALLORY, BOB, 1000, x), MALLORY, [0x7b; 32]))
    );
    assert!(a.is_ok() != b.is_ok(), "{a:?} {b:?}");
    let no = a.err().or(b.err()).unwrap().to_string();
    assert!(no.contains("PendingIdTaken: transfer_id"), "{no}");
    let w = [7; 32];
    node.commit_operation(&l.id, withdrawal(4, ALICE, 2000, w)).await.unwrap();
    let no = node.commit_operation(&l.id, withdrawal(5, ALICE, 1, w)).await.unwrap_err().to_string();
    assert!(no.contains(&taken("withdrawal_id", w, ALICE)), "{no}");
}

/// An operator that does not look is refused by each of its members.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_do_not_cosign_a_second_lock_of_a_pending_id() {
    let l = ledger().await;
    let id = [0xc2; 32];
    l.ask("transfer_lock", params(&lock(1, ALICE, BOB, 5_000_000, id))).await.unwrap();
    l.settled().await;
    for m in &l.ms {
        let no = l.hostile(m, lock(1, MALLORY, MALLORY, 1, id)).await.unwrap_err();
        assert!(no.contains(&taken("transfer_id", id, ALICE)), "{no}");
        l.hostile(m, lock(1, MALLORY, MALLORY, 1, [0xc9; 32])).await.unwrap();
    }
}

/// A `pointlock` is taken, cosigned, and completed with its scalar and nothing else. It is not
/// advertised until a route over both implementations has been run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pointlock_is_completed_with_its_scalar() {
    let l = ledger().await;
    let scalar = kp(0x42).secret_key();
    let of = |nonce, id| {
        let mut o = lock(nonce, ALICE, BOB, 1_000_000, id);
        let Op::TransferLock {
            completion_script, ..
        } = &mut o
        else {
            unreachable!()
        };
        *completion_script = format!("pointlock({})", kp(0x42).public_key());
        sign_op(o, &kp(ALICE).secret_key()).unwrap()
    };
    l.ask("transfer_lock", params(&of(1, [1; 32]))).await.unwrap();
    let with = |key: &str, secret: [u8; 32]| {
        serde_json::json!({"transfer_id": hex::encode([1; 32]), key: hex::encode(secret)})
    };
    let other = kp(0x43).secret_key().secret_bytes();
    let no = l.ask("transfer_complete", with("scalar", other)).await.unwrap_err();
    assert!(no.contains("Does not open pointlock("), "{no}");
    let no = l.ask("transfer_complete", with("preimage", PRE)).await.unwrap_err();
    assert!(no.contains("Does not open pointlock("), "{no}");
    let right = with("scalar", scalar.secret_bytes());
    l.ask("transfer_complete", right).await.unwrap();
    assert_eq!(l.op.ledger(&l.id).state.deposits[&dep(BOB)].balance, 1_000_000);
    assert_eq!(l.locked(ALICE), 0);
    let caps = crate::operator_policy::default_advertised_capabilities();
    assert!(!caps.supports_obligation("pointlock") && caps.supports_obligation("hashlock"));
}

/// `o` from the same deposit, locked to the hash of `preimage`.
fn to_hash(o: Op, from: u8, preimage: [u8; 32]) -> Op {
    let mut o = o;
    let Op::TransferLock {
        completion_script, ..
    } = &mut o
    else {
        unreachable!()
    };
    let hash = sha256::Hash::hash(&preimage).to_byte_array();
    *completion_script = format!("sha256({})", hex::encode(hash));
    sign_op(o, &kp(from).secret_key()).unwrap()
}

/// `bridge-pay` locks a transfer to an invoice's hash. A second lock of that deposit to it, asked
/// for again because the first answer was lost, pays twice: one preimage opens both. Another
/// deposit's lock is its own business, whoever was first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposit_does_not_lock_twice_to_one_hash() {
    let l = ledger().await;
    let complete = |id: [u8; 32]| serde_json::json!({"transfer_id": hex::encode(id), "preimage": hex::encode(PRE)});
    let again = |nonce, id: u8| lock(nonce, ALICE, BOB, 1_000_000, [id; 32]);
    let refused = |nonce: u64, words: &'static str| {
        let l = &l;
        async move {
            let seq = l.op.ledger(&l.id).state.sequence;
            let no = l.ask("transfer_lock", params(&again(nonce, nonce as u8))).await.unwrap_err();
            assert!(no.contains(words), "the operator: {no}");
            l.settled().await;
            for m in &l.ms {
                for op in [again(nonce, nonce as u8), invoice(nonce, PRE)] {
                    let no = l.hostile(m, op).await.unwrap_err();
                    assert!(no.contains(words), "a member: {no}");
                }
            }
            assert_eq!(l.op.ledger(&l.id).state.sequence, seq);
        }
    };
    // mallory first: that keeps nobody from paying
    l.ask("transfer_lock", params(&lock(1, MALLORY, MALLORY, 1, [1; 32]))).await.unwrap();
    l.ask("transfer_lock", params(&again(2, 2))).await.unwrap();
    refused(3, "pending already, transfer_id").await;
    // of two at once to one new hash, one
    let new = |nonce, id| to_hash(again(nonce, id), ALICE, [0x79; 32]);
    let node = &l.op.node;
    let (a, b) = tokio::join!(
        node.commit_operation(&l.id, new(20, 20)),
        node.commit_operation(&l.id, new(21, 21))
    );
    assert!(a.is_ok() != b.is_ok(), "{a:?} {b:?}");
    l.ask("transfer_complete", complete([2; 32])).await.unwrap();
    refused(4, "has paid for the preimage").await;
    // a member that has just started knows it from its file
    l.settled().await;
    let path = (l.ms[0].node.data_dir).join(format!("wallet/ledgers/{}.jsonl", l.id));
    let fresh = crate::handler::DepositsHandler::load_single_ledger_from_jsonl(&l.id, &path);
    let fresh = fresh.unwrap();
    let hash = sha256::Hash::hash(&PRE).to_byte_array();
    assert!(fresh.bought(&dep(ALICE), &hash) && !fresh.bought(&dep(MALLORY), &hash));
    // and an invoice, then the bridge
    node.commit_operation(&l.id, invoice(5, [0x7a; 32])).await.unwrap();
    let no = node.commit_operation(&l.id, to_hash(again(6, 6), ALICE, [0x7a; 32])).await;
    let no = no.unwrap_err().to_string();
    assert!(no.contains("pending already, payment_id"), "{no}");
}

fn invoice(nonce: u64, preimage: [u8; 32]) -> Op {
    let op = Op::InvoiceLock {
        deposit_id: dep(ALICE),
        amount: 1_000_000,
        payment_id: sha256::Hash::hash(&preimage).to_byte_array(),
        sequence_number: 0,
        nonce,
        expiry: 1154,
        timeout_height: None,
        fee: None,
        witness: DescriptorWitness::new(),
        commitment: None,
    };
    sign_op(op, &kp(ALICE).secret_key()).unwrap()
}

/// Lock 1, fulfil 1, lock 2 of one payment hash, however long ago: an operator that does not look
/// gets no member's cosignature, also when the payment has left the member's memory and after a
/// restart. A hash whose lock failed stays payable, and a ledger that has the pair goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_do_not_cosign_a_second_payment_of_an_invoice() {
    let l = ledger().await;
    let node = &l.op.node;
    let payment_id = sha256::Hash::hash(&PRE).to_byte_array();
    let fulfil = || Op::InvoiceFulfill {
        deposit_id: dep(ALICE),
        amount: 1_000_000,
        payment_id,
        sequence_number: 0,
        witness: DescriptorWitness::new(),
        preimage: PRE,
        commitment: None,
    };
    let (failed, failed_id) = ([0x78; 32], sha256::Hash::hash(&[0x78; 32]).to_byte_array());
    let fail = Op::InvoiceFail {
        deposit_id: dep(ALICE),
        payment_id: failed_id,
        sequence_number: 0,
        commitment: None,
    };
    for op in [invoice(1, PRE), fulfil(), invoice(2, failed), fail] {
        node.commit_operation(&l.id, op).await.unwrap();
    }
    for seed in 60..66 {
        (node.open_deposit(&l.id, &desc(seed), None, None, false).await).unwrap();
    }
    l.settled().await;
    let want = format!(
        "PaymentIdPaid: payment_id {} was paid already, from deposit {}",
        hex::encode(payment_id),
        hex::encode(dep(ALICE))
    );
    for how in ["in memory", "out of memory", "restarted"] {
        for m in &l.ms {
            let arc = m.node.handler.ledgers.lock().unwrap()[&l.id].clone();
            if how == "restarted" {
                let file = format!("wallet/ledgers/{}.jsonl", l.id);
                let path = m.node.data_dir.join(file);
                let read = crate::handler::DepositsHandler::load_single_ledger_from_jsonl(&l.id, &path);
                *arc.write().unwrap() = read.unwrap();
            }
            if how != "in memory" {
                m.node.handler.cap_history(&l.id, &arc, 3);
                assert!(arc.read().unwrap().history.len() <= 4);
                assert_eq!(arc.read().unwrap().payments_dropped.len(), 1);
            }
            let no = l.hostile(m, invoice(3, PRE)).await.unwrap_err();
            assert!(no.contains(&want), "{how}: {no}");
            (l.hostile(m, invoice(3, failed)).await).unwrap_or_else(|e| panic!("{how}: {e}"));
        }
    }
    let no = node.commit_operation(&l.id, invoice(3, PRE)).await.unwrap_err().to_string();
    assert!(no.contains(&want), "{no}");

    // a ledger that has the pair, cosigned by members that did not look
    let mut c = l.chain.clone();
    c.updates = l.op.ledger(&l.id).history;
    let by: Vec<_> = l.ms.iter().map(|m| &m.kp).collect();
    for op in [invoice(3, PRE), fulfil(), invoice(4, [0x79; 32])] {
        let op = state(&c).fill_balance_commitments_at(op, 1010);
        c.push(&l.op.kp, op, 1010, &by);
    }
    let auth = deposits_core::dep16::Dep16Authorizer::new();
    let found = deposits_core::fraud::find_non_conforming_update(&c.updates, &l.op.pk(), &auth);
    assert_eq!(found, None, "nobody is accused");
    let mut held = deposits_core::ledger::Ledger::clone(&l.op.ledger(&l.id));
    held.history = c.updates.clone();
    held.state = state(&c);
    held.validate_for_cosign(&invoice(5, failed), 1010).unwrap();
}
