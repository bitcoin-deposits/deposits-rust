//! DEP-10 §Depth (ruling 2): money from the chain is credited, and its credit cosigned, once it is
//! deep; an operator that waits for that is never convicted for it. At mainnet's six
//! confirmations. Mirrors cl-deposits' inspect/deposit-depth-test.lisp.

use super::carried::TEST_CONFS;
use super::acquisition_tests::{kp, with_vault};
use super::offer_evidence_tests::offered;
use super::test_net::{ops, Chain, TestNet, TestNode};
use bitcoin::hashes::Hash;
use bitcoin::Transaction;
use deposits_core::messages::LedgerOperation;
use deposits_core::types::DepositOfferStatus::Pending;

fn depth(n: &TestNode, confs: u32) {
    let mut all = TEST_CONFS.lock().unwrap();
    all.insert(n.node.data_dir.clone(), confs);
}

/// A node at tip 100 that waits for six confirmations and operates `bcrt1qmine`, no quorum seated.
async fn operator() -> (TestNet, TestNode, Chain, String) {
    let net = TestNet::new(100).await;
    let mut m = net.node(10).await;
    depth(&m, 6);
    let mine = Chain::open(&m.kp, "bcrt1qmine", 20_000_000_000, 30_000_000_000);
    m.hold(&mine);
    m.start().await;
    let id = hex::encode(mine.id);
    (net, m, mine, id)
}

fn credits(n: &TestNode, id: &str) -> Vec<u64> {
    ops(&n.ledger(id).history)
        .into_iter()
        .filter_map(|op| match op {
            LedgerOperation::OnchainCredit { amount, .. } => Some(amount),
            _ => None,
        })
        .collect()
}

/// `blocks` blocks, a pass of the watch after each.
async fn pass(net: &TestNet, m: &TestNode, blocks: u32) {
    for _ in 0..blocks {
        net.mine(1, &[m]);
        m.node.auto_complete_deposits().await;
    }
}

/// A stranger's request, the operator's next update.
async fn sign(m: &TestNode, id: &str, stranger: u8) -> Result<(), String> {
    let descriptor = format!("pk({})", kp(stranger).public_key());
    let r = m
        .node
        .open_deposit(id, &descriptor, None, None, false)
        .await;
    r.map(|_| ()).map_err(|e| e.to_string())
}

#[test]
fn the_depth_is_the_one_a_vault_is_asked_for() {
    use bitcoin::Network::*;
    for n in [Bitcoin, Testnet, Signet, Regtest] {
        assert_eq!(
            deposits_core::fraud::deposit_depth(n),
            deposits_core::quorum_policy::default_quorum_begin_confs(n)
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_is_credited_at_six_confirmations_and_not_before() {
    let (net, m, mine, id) = operator().await;
    let open = offered(&m, &mine, [5; 32], Pending);
    let before = m.ledger(&id).history.len();
    let paid = net.chain.fund(open.script_pubkey(), 9000);
    let named = || async {
        let r = m
            .node
            .complete_deposit_offer(&[5; 32], paid.txid.to_string(), 0);
        r.await.map_err(|e| e.to_string())
    };
    m.node.auto_complete_deposits().await;
    let why = named().await.unwrap_err();
    assert!(why.contains("not yet: the payment has 1 of 6"), "{why}");
    pass(&net, &m, 4).await;
    let why = named().await.unwrap_err();
    assert!(why.contains("not yet: the payment has 5 of 6"), "{why}");
    assert_eq!(
        m.ledger(&id).history.len(),
        before,
        "nothing is on the ledger, the deposit it would open included"
    );
    assert!(m.node.load_offer_watch().owed.is_empty());
    pass(&net, &m, 1).await;
    assert_eq!(credits(&m, &id), [9_000_000]);
    pass(&net, &m, 3).await;
    assert_eq!(named().await, Ok(9_000_000));
    assert_eq!(credits(&m, &id), [9_000_000]);
}

/// The offer ends at 110 and is paid in that block: what it was promised is held until the
/// watch, five blocks behind the tip, has read it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_on_its_offers_last_block_keeps_its_room_and_is_credited() {
    let (net, m, mine, id) = operator().await;
    let open = offered(&m, &mine, [5; 32], Pending);
    let held = || -> u64 { m.node.open_promises(&id).iter().map(|p| p.amount).sum() };
    pass(&net, &m, 10).await;
    assert_eq!(net.chain.tip(), 110);
    net.chain.fund(open.script_pubkey(), 50_000);
    m.node.auto_complete_deposits().await;
    pass(&net, &m, 4).await;
    assert_eq!((held(), credits(&m, &id).len()), (50_000_000, 0));
    pass(&net, &m, 1).await;
    assert_eq!(credits(&m, &id), [50_000_000]);
    pass(&net, &m, 2).await;
    assert_eq!(held(), 0);

    // asleep past its grace as well, the room is held until the watch has read that far
    let last = offered(&m, &mine, [6; 32], Pending);
    m.node
        .save_offer_watch(&super::auto_tasks::OfferWatch {
            scanned: Some(104),
            ..Default::default()
        })
        .unwrap();
    net.chain.fund_at(110, last.script_pubkey(), 40_000);
    assert!(net.chain.tip() > 116);
    assert!(held() >= 50_000_000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reorganisation_before_the_credit_leaves_nothing_and_one_after_it_one_credit() {
    let (net, m, mine, id) = operator().await;
    let open = offered(&m, &mine, [5; 32], Pending);
    let before = m.ledger(&id).history.len();
    let pay = |n: u32| Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::from_consensus(n),
        input: vec![],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(9000),
            script_pubkey: open.script_pubkey(),
        }],
    };
    pass(&net, &m, 1).await;
    let gone = net.chain.confirm(pay(1));
    m.node.auto_complete_deposits().await;
    pass(&net, &m, 4).await;
    // five deep, its block and those above it are replaced
    net.chain.forget(gone);
    net.chain.reorg(101, None);
    pass(&net, &m, 3).await;
    assert_eq!(net.chain.tip(), 108);
    assert_eq!(m.ledger(&id).history.len(), before);
    assert!(m.node.load_offer_watch().owed.is_empty());
    // the same payment in another block
    net.chain.confirm(pay(1));
    pass(&net, &m, 4).await;
    assert_eq!(m.ledger(&id).history.len(), before);
    pass(&net, &m, 6).await;
    assert_eq!(credits(&m, &id), [9_000_000]);
}

/// The evidence is whatever the operator signs next, dated past the payment's block by the
/// ledger's terms (72 here). Blocks that came while it waited, or was busy, or asleep, must not
/// make an honest one sign it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_that_waited_signs_nothing_that_convicts_it() {
    let (net, m, mine, id) = operator().await;
    let open = offered(&m, &mine, [5; 32], Pending);
    m.node.auto_complete_deposits().await;
    let paid = net.chain.fund_at(101, open.script_pubkey(), 9000);
    // 99 blocks, and no pass of the watch among them
    net.mine(100, &[&m]);
    sign(&m, &id, 71).await.unwrap();
    let history = m.ledger(&id).history;
    let txid = paid.txid.to_byte_array();
    let credit = deposits_core::fraud::onchain_credit_seq(&history, &txid, 0);
    assert!(
        credit.is_some_and(|seq| seq < history.last().unwrap().sequence_number),
        "the payment was not credited before another request was signed"
    );

    // One it cannot credit: nothing signed from the block that would prove it left out.
    let second = offered(&m, &mine, [6; 32], Pending);
    let owed = |height| super::auto_tasks::OfferWatch {
        scanned: Some(net.chain.tip()),
        owed: vec![super::auto_tasks::OwedPayment {
            offer_id: hex::encode([6; 32]),
            txid: bitcoin::Txid::from_byte_array([7; 32]).to_string(),
            vout: 0,
            sats: 9000,
            height,
        }],
        ..Default::default()
    };
    let tip = net.chain.tip();
    let limit = |height| {
        m.node.save_offer_watch(&owed(height)).unwrap();
        m.node.offer_sign_limit(&id, tip)
    };
    assert_eq!(limit(tip - 5), Some(tip - 5 + 11), "below any terms' limit");
    assert_eq!(limit(tip - 71), Some(tip), "the last block of 72");
    assert_eq!(limit(tip - 72), Some(tip - 1), "the proof of it");
    assert!(!second.to_string().is_empty());
}

/// A commit re-staged while its cosignatures were asked for is held to the same limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_may_not_be_signed_at_our_tip_is_not_signed() {
    let (net, m, mine, id) = operator().await;
    offered(&m, &mine, [5; 32], Pending);
    // a block the watch cannot read: the payment it may hold is one we cannot credit
    m.node.auto_complete_deposits().await;
    net.chain
        .blind
        .store(true, std::sync::atomic::Ordering::Relaxed);
    net.mine(73, &[&m]);
    let signed = m.ledger(&id).history.len();
    let why = sign(&m, &id, 71).await.unwrap_err();
    assert!(why.contains("may still be owed its credit"), "{why}");
    assert_eq!(m.ledger(&id).history.len(), signed);
    net.chain
        .blind
        .store(false, std::sync::atomic::Ordering::Relaxed);
    sign(&m, &id, 71).await.unwrap();
}

/// An operator from before this (it credits at one confirmation) among members of now: they
/// cosign its credit once it is deep, and only what the output holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_cosign_a_credit_once_it_is_deep() {
    let net = TestNet::new(200).await;
    // a quorum of DEP-23's smallest shape: two members that run nodes and a third that does not
    let (mut a, mut b, mut c) = (net.node(10).await, net.node(11).await, net.node(12).await);
    depth(&a, 1);
    depth(&b, 6);
    depth(&c, 6);
    let mut own = Chain::open(&b.kp, "bcrt1qown", 0, 0);
    let mut own_c = Chain::open(&c.kp, "bcrt1qown", 0, 0);
    let seats = [
        (b.kp, hex::encode(own.id)),
        (c.kp, hex::encode(own_c.id)),
        (kp(13), "cd".repeat(32)),
    ];
    let chain = with_vault(
        &net,
        &a.kp,
        "bcrt1qop",
        &seats,
        5000,
        20_000_000_000,
        30_000_000_000,
    );
    let join = LedgerOperation::QuorumJoin {
        operator_id: a.pk(),
        ledger_id: hex::encode(chain.id),
        membership_expires: 5000,
    };
    own.push(&b.kp, join.clone(), 22, &[]);
    own_c.push(&c.kp, join, 22, &[]);
    b.hold(&own);
    c.hold(&own_c);
    a.hold(&chain);
    b.hold(&chain);
    c.hold(&chain);
    a.start().await;
    b.start().await;
    c.start().await;
    let id = hex::encode(chain.id);
    let descriptor = format!("pk({})", kp(99).public_key());
    a.node
        .open_deposit(&id, &descriptor, None, None, false)
        .await
        .unwrap();
    let address = offered(&a, &chain, [5; 32], Pending);
    let paid = net.chain.fund(address.script_pubkey(), 9000);
    let credit = |msat: u64, to: String| {
        let (a, id, descriptor) = (&a, &id, &descriptor);
        async move {
            a.node
                .credit_deposit_onchain(id, descriptor, msat, paid.txid.to_byte_array(), 0, to)
                .await
                .map_err(|e| e.to_string())
        }
    };
    net.mine(4, &[&a, &b, &c]);
    credit(9_000_000, address.to_string()).await.unwrap_err();
    assert!(credits(&a, &id).is_empty());
    // what a member says to it
    let state = b.ledger(&id).state;
    let asked = |amount: u64, to: &bitcoin::Address| {
        let op = LedgerOperation::OnchainCredit {
            txid: paid.txid.to_byte_array(),
            vout: 0,
            deposit_id: deposits_core::compute_deposit_id(&descriptor),
            amount,
            funding_address: to.to_string(),
            commitment: None,
        };
        b.node.credit_depth_refusal(&state, &op)
    };
    let why = asked(9_000_000, &address).unwrap_err();
    assert!(why.contains("5 of 6"), "{why}");
    net.mine(1, &[&a, &b, &c]);
    assert_eq!(asked(9_000_000, &address), Ok(()));
    let why = asked(9_000_001, &address).unwrap_err();
    assert!(why.contains("less than"), "{why}");
    let elsewhere = bitcoin::Address::p2tr(
        &bitcoin::secp256k1::Secp256k1::new(),
        kp(98).x_only_public_key().0,
        None,
        bitcoin::Network::Regtest,
    );
    let why = asked(9_000_000, &elsewhere).unwrap_err();
    assert!(why.contains("does not pay"), "{why}");
    assert_eq!(credit(9_000_000, address.to_string()).await, Ok(9_000_000));
}

/// A splice-in is asked the same depth, and a migration is accepted only where the ledger's terms
/// leave the time to credit it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn splices_and_migrations_wait_as_long() {
    let net = TestNet::new(200).await;
    let a = net.node(10).await;
    depth(&a, 6);
    let coin = net.chain.fund(a.script(), 5000);
    net.mine(4, &[&a]);
    let splice = || {
        let depth = a.node.deposit_depth();
        a.node
            .wallet
            .splice_prevout(coin.txid.to_byte_array(), 0, depth)
    };
    let why = splice().unwrap_err();
    assert!(why.contains("5 of 6"), "{why}");
    net.mine(1, &[&a]);
    assert_eq!(splice().unwrap().value.to_sat(), 5000);

    let terms = |blocks: Option<u32>| {
        let seats = [(kp(11), "own".to_string())];
        let mut c = with_vault(&net, &a.kp, "bcrt1qop", &seats, 5000, 0, 0);
        for u in &mut c.updates {
            let mut op: LedgerOperation =
                deposits_core::TlvDecode::tlv_decode(&u.message[..]).unwrap();
            if let LedgerOperation::QuorumAddMember {
                service_response_blocks,
                ..
            } = &mut op
            {
                *service_response_blocks = blocks;
                u.message = deposits_core::TlvEncode::tlv_encode(&op);
            }
        }
        a.node.check_migration_terms(&c.updates)
    };
    assert_eq!(terms(None), Ok(()));
    assert_eq!(terms(Some(12)), Ok(()));
    assert!(terms(Some(11)).unwrap_err().contains("leave no time"));
}
