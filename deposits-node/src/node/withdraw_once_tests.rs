//! However a payment is interrupted, one transaction pays a withdrawal (withdraw_once.rs).

use super::acquisition_tests::{kp, with_vault};
use super::named_dispute_tests::state;
use super::test_net::{Chain, TestNet, TestNode};
use super::*;
use bitcoin::{ScriptBuf, Transaction};
use deposits_core::messages::LedgerOperation;
use deposits_core::types::{DescriptorWitness, OnChainWithdrawal, OnChainWithdrawalStatus as S};
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

const ID: [u8; 32] = [7; 32];
const SATS: u64 = 40_000;

struct Payer {
    net: TestNet,
    op: TestNode,
    ms: Vec<TestNode>,
    id: String,
    to: ScriptBuf,
    chain: Chain,
}

fn open_deposit(descriptor: String) -> LedgerOperation {
    LedgerOperation::DepositOpen {
        deposit_id: deposits_core::compute_deposit_id(&descriptor),
        descriptor,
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
    }
}

impl Payer {
    /// An operator whose ledger locks a withdrawal, with coins for several payments. Its quorum is silent.
    async fn new() -> Self {
        let net = TestNet::new(1010).await;
        let mut op = net.node(20).await;
        let ms = vec![net.node(10).await, net.node(11).await, net.node(12).await];
        let own = |t: &TestNode| Chain::open(&t.kp, "bcrt1qown", 0, 0);
        let quorum: Vec<_> = ms.iter().map(|m| (m.kp, hex::encode(own(m).id))).collect();
        let mut c = with_vault(
            &net,
            &op.kp,
            "bcrt1qpayer",
            &quorum,
            9000,
            100_000_000,
            100_000_000,
        );
        let descriptor = format!("pk({})", kp(99).public_key());
        let deposit_id = deposits_core::compute_deposit_id(&descriptor);
        let to = bitcoin::Address::p2wpkh(
            &bitcoin::CompressedPublicKey(kp(98).public_key()),
            bitcoin::Network::Regtest,
        );
        let signers: Vec<_> = quorum.iter().map(|(k, _)| k).collect();
        for (h, step) in [
            open_deposit(descriptor),
            LedgerOperation::OnchainCredit {
                txid: [9; 32],
                vout: 0,
                deposit_id,
                amount: 90_000_000,
                funding_address: "bcrt1qfund".into(),
                commitment: None,
            },
            LedgerOperation::OnchainLock {
                deposit_id,
                amount: SATS * 1000,
                fee_sats: 500,
                destination_address: to.to_string(),
                withdrawal_id: ID,
                nonce: 1,
                expiry: 5000,
                witness: DescriptorWitness { stack: vec![] },
                commitment: None,
            },
        ]
        .into_iter()
        .enumerate()
        {
            let h = 300 + h as u32;
            let step = state(&c).fill_balance_commitments_at(step, h);
            c.push(&op.kp, step, h, &signers);
        }
        for _ in 0..3 {
            let coin = net.chain.fund(
                op.node.wallet.get_new_address().unwrap().script_pubkey(),
                1_000_000,
            );
            let tx = net
                .chain
                .confirmed()
                .into_iter()
                .find(|(t, _)| t.compute_txid() == coin.txid);
            op.node.wallet.note_unconfirmed(&tx.unwrap().0);
        }
        op.hold(&c);
        op.start().await;
        let p = Self {
            id: hex::encode(c.id),
            to: to.script_pubkey(),
            chain: c,
            net,
            op,
            ms,
        };
        p.put(S::Locked {
            locked_at_block: 302,
            unpaid: true,
        });
        p
    }

    fn put(&self, status: S) {
        let LedgerOperation::OnchainLock {
            deposit_id,
            destination_address,
            ..
        } = self.chain.ops().pop().unwrap()
        else {
            panic!("the last is the lock")
        };
        let w = OnChainWithdrawal {
            withdrawal_id: ID,
            nonce: ID,
            deposit_id,
            destination_address,
            amount_sats: SATS,
            fee_sats: 500,
            requested_at_block: 302,
            memo: None,
            depositor_witness: DescriptorWitness { stack: vec![] },
        };
        self.op
            .node
            .update_withdrawals(|all| Ok(all.insert(ID, (w, status))))
            .unwrap();
    }

    /// The quorum wakes up.
    async fn wake(&mut self) {
        for m in &mut self.ms {
            let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
            let joined = LedgerOperation::QuorumJoin {
                operator_id: self.chain.opener,
                ledger_id: self.id.clone(),
                membership_expires: 90_000,
            };
            own.push(&m.kp, joined, 20, &[]);
            m.hold(&own);
            m.hold(&self.chain);
            m.start().await;
            m.node.subscribe_to_ledger(&self.id).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    /// The same data directory in another process, or after a restart.
    async fn another(&self) -> Arc<Node> {
        let n = Arc::new(Node::new(self.net.config(20)).await.unwrap());
        n.wallet.fetch_block_info().unwrap();
        n
    }

    fn payments(&self) -> Vec<Transaction> {
        self.net.chain.mine(1);
        let all = self.net.chain.confirmed().into_iter().map(|(t, _)| t);
        all.filter(|t| t.output.iter().any(|o| o.script_pubkey == self.to))
            .collect()
    }

    fn status(&self) -> S {
        Node::load_withdrawals(&self.op.node.data_dir).unwrap()[&ID]
            .1
            .clone()
    }

    fn fulfilled(&self) -> Vec<[u8; 32]> {
        let ops = super::test_net::ops(&self.op.ledger(&self.id).history);
        ops.iter()
            .filter_map(|o| match o {
                LedgerOperation::OnchainFulfill { txid, .. } => Some(*txid),
                _ => None,
            })
            .collect()
    }
}

/// The periodic task, cut off after `ms`.
async fn pass(node: &Node, ms: u64) {
    let _ = tokio::time::timeout(Duration::from_millis(ms), node.auto_complete_withdrawals()).await;
}

/// The quorum does not cosign, and each pass is cut off waiting for it; the node restarts. One payment;
/// once the quorum answers, the fulfilment names it, and nothing is paid after that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_quorum_is_not_paid_for_twice() {
    let mut p = Payer::new().await;
    for _ in 0..3 {
        pass(&p.op.node, 1500).await;
    }
    let paid = p.payments();
    assert_eq!(paid.len(), 1);
    assert!(matches!(p.status(), S::Signed { .. }));
    assert!(p.fulfilled().is_empty());
    let again = p.another().await;
    pass(&again, 1500).await;
    drop(again);
    assert_eq!(p.payments(), paid);

    p.wake().await;
    for _ in 0..10 {
        pass(&p.op.node, 10_000).await;
        if matches!(p.status(), S::Broadcast { .. }) {
            break;
        }
    }
    assert!(
        matches!(p.status(), S::Broadcast { tx: Some(_), .. }),
        "{:?}",
        p.status()
    );
    // what the cut-off passes asked for is not recorded as well, and does not hold up the ledger
    let other = open_deposit(format!("pk({})", kp(97).public_key()));
    let waited = std::time::Instant::now();
    p.op.node.commit_operation(&p.id, other).await.unwrap();
    assert!(
        waited.elapsed() < Duration::from_secs(30),
        "{:?}",
        waited.elapsed()
    );
    let txid = paid[0].compute_txid().to_string();
    assert_eq!(
        p.fulfilled(),
        [<[u8; 32]>::try_from(hex::decode(&txid).unwrap()).unwrap()]
    );

    // stopped after the fulfilment was recorded and before our file said so
    p.put(S::Signed {
        txid: txid.clone(),
        tx: bitcoin::consensus::encode::serialize_hex(&paid[0]),
        signed_at_block: 1010,
    });
    pass(&p.op.node, 10_000).await;
    assert!(matches!(p.status(), S::Broadcast { .. }));
    assert_eq!(p.fulfilled().len(), 1);
    assert_eq!(p.payments(), paid);
    p.net.mine(6, &[&p.op]);
    pass(&p.op.node, 1000).await;
    assert!(
        matches!(p.status(), S::Completed { .. }),
        "{:?}",
        p.status()
    );
}

/// Every member answers, and the answer is no. However often it is asked, one payment, and no fulfilment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quorum_that_refuses_is_not_paid_for_twice() {
    let p = Payer::new().await;
    let noes = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let mut refusing = Vec::new();
    for m in &p.ms {
        m.node.start().await.unwrap();
        m.node.subscribe_to_ledger(&p.id).await.unwrap();
        let (node, noes) = (m.node.clone(), noes.clone());
        refusing.push(tokio::spawn(async move {
            loop {
                let _ = node.nostr.process_events_with_timeout(10).await;
                while let Some(r) = node
                    .nostr
                    .try_recv_priority_request()
                    .or_else(|| node.nostr.try_recv_request())
                {
                    if r.action != "cosign_update" {
                        continue;
                    }
                    let no = Some("we do not cosign that".to_string());
                    let (nostr, to) = (&node.nostr, r.gift_wrap_sender.as_deref());
                    let sent = nostr.send_ledger_response(
                        &r.event_id,
                        &r.ledger_id,
                        &r.action,
                        false,
                        None,
                        no,
                        to,
                    );
                    sent.await.unwrap();
                    noes.fetch_add(1, Relaxed);
                }
            }
        }));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(p.op.node.complete_withdrawal(&p.id, &ID).await.is_err());
    assert!(noes.load(Relaxed) >= 3, "each of them answered");
    assert!(matches!(p.status(), S::Signed { .. }));
    let paid = p.payments();
    assert_eq!(paid.len(), 1);
    for _ in 0..3 {
        pass(&p.op.node, 1500).await;
    }
    assert_eq!(p.payments(), paid);
    assert!(matches!(p.status(), S::Signed { .. }));
    assert!(p.fulfilled().is_empty());
    for t in refusing {
        t.abort();
    }
}

/// Stopped between saving and broadcasting, or the broadcast fails, or the payment drops out of the pool:
/// the same transaction goes out again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_payment_on_file_is_the_only_one_broadcast() {
    let p = Payer::new().await;
    pass(&p.op.node, 1000).await;
    let S::Signed { tx, txid, .. } = p.status() else {
        panic!("{:?}", p.status())
    };
    let signed: Transaction = bitcoin::consensus::encode::deserialize_hex(&tx).unwrap();
    for restart in [false, true] {
        // never broadcast, or dropped: the network does not know it
        p.net.chain.forget(signed.compute_txid());
        assert!(p.payments().is_empty());
        if restart {
            let n = p.another().await;
            pass(&n, 1000).await;
        } else {
            pass(&p.op.node, 1000).await;
        }
        assert_eq!(p.payments(), [signed.clone()]);
    }
    // and after its fulfilment is recorded
    p.net.chain.forget(signed.compute_txid());
    p.put(S::Broadcast {
        txid,
        broadcast_at_block: 1010,
        tx: Some(tx),
    });
    pass(&p.op.node, 1000).await;
    assert_eq!(p.payments(), [signed]);
}

/// The broadcast is refused: the transaction stays on file, no fulfilment is asked for, and it goes out
/// when the network takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_broadcast_signs_nothing_else() {
    let p = Payer::new().await;
    let coins: Vec<_> = p
        .net
        .chain
        .confirmed()
        .into_iter()
        .map(|(t, _)| t)
        .collect();
    let ours =
        p.op.node
            .wallet
            .peek_unused_address()
            .unwrap()
            .script_pubkey();
    let ours = coins
        .iter()
        .filter(|t| t.output[0].value.to_sat() == 1_000_000 && ours != t.output[0].script_pubkey);
    let ours: Vec<_> = ours.cloned().collect();
    assert_eq!(ours.len(), 3);
    for t in &ours {
        p.net.chain.forget(t.compute_txid()); // it takes nothing that spends them
    }
    let e = p.op.node.complete_withdrawal(&p.id, &ID).await.unwrap_err();
    assert!(e.to_string().contains("missingorspent"), "{e}");
    let S::Signed { tx, .. } = p.status() else {
        panic!("{:?}", p.status())
    };
    assert!(p.fulfilled().is_empty());
    pass(&p.op.node, 1000).await;
    assert!(matches!(p.status(), S::Signed { tx: t, .. } if t == tx));
    for t in ours {
        p.net.chain.confirm(t);
    }
    pass(&p.op.node, 1000).await;
    let signed: Transaction = bitcoin::consensus::encode::deserialize_hex(&tx).unwrap();
    assert_eq!(p.payments(), [signed]);
}

/// Two passes at once, and the `withdraw` command beside the node: one pays, broadcasts once, and what
/// either wrote stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_at_once_pay_once() {
    let mut p = Payer::new().await;
    p.wake().await;
    let cli = p.another().await;
    tokio::join!(
        p.op.node.auto_complete_withdrawals(),
        p.op.node.auto_complete_withdrawals(),
        cli.auto_complete_withdrawals()
    );
    assert_eq!(p.net.chain.handed.lock().unwrap().len(), 1);
    // the command's copy is from before: it goes by the file
    cli.auto_complete_withdrawals().await;
    p.op.node.auto_complete_withdrawals().await;
    assert_eq!(p.net.chain.handed.lock().unwrap().len(), 1);
    assert_eq!(p.payments().len(), 1);
    assert_eq!(p.fulfilled().len(), 1);
    // and it cannot be cancelled any more, by either
    for n in [&cli, &p.op.node] {
        assert!(n.cancel_withdrawal(&ID, "no".into()).is_err());
    }
}

/// Where a pass is cut off.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cut {
    /// Its payment signed, and not on file: the file cannot be written.
    BeforeTheWrite,
    /// On file, and not broadcast: the process dies.
    BeforeTheBroadcast,
    /// Broadcast, and the process dies.
    AfterTheBroadcast,
    /// Broadcast, and dropped while it waits for the quorum.
    WaitingForTheQuorum,
}

/// Cut off at any point, the node restarted or not, the next pass goes on with the payment that is on
/// file: one transaction is ever handed to the network, however often, and one fulfilment names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_cut_off_anywhere_pays_once() {
    use Cut::*;
    for (cut, restarts) in [
        (BeforeTheWrite, false), // nothing is signed yet: a restart has nothing to go on from
        (BeforeTheBroadcast, true),
        (AfterTheBroadcast, true),
        (WaitingForTheQuorum, false),
        (WaitingForTheQuorum, true),
    ] {
        let mut p = Payer::new().await;
        let chain = p.net.chain.clone();
        let handed = || chain.handed.lock().unwrap().clone();
        let tmp = (p.op.node.data_dir.join("wallet")).join("withdrawals.json.tmp");
        match cut {
            BeforeTheWrite => std::fs::create_dir(&tmp).unwrap(),
            BeforeTheBroadcast => p.net.chain.dies.store(1, Relaxed),
            AfterTheBroadcast => p.net.chain.dies.store(2, Relaxed),
            WaitingForTheQuorum => {}
        }
        let (node, id) = (p.op.node.clone(), p.id.clone());
        let one = tokio::spawn(async move { node.complete_withdrawal(&id, &ID).await.map(|_| ()) });
        match cut {
            BeforeTheWrite => assert!(one.await.unwrap().is_err()),
            BeforeTheBroadcast | AfterTheBroadcast => assert!(one.await.unwrap_err().is_panic()),
            WaitingForTheQuorum => {
                while handed().is_empty() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                assert!(!one.is_finished());
                one.abort();
                assert!(one.await.unwrap_err().is_cancelled());
            }
        }
        // what it left on file, and how much of it the network has
        match (cut, p.status()) {
            (BeforeTheWrite, S::Locked { unpaid: true, .. }) => std::fs::remove_dir(&tmp).unwrap(),
            (BeforeTheBroadcast | AfterTheBroadcast | WaitingForTheQuorum, S::Signed { .. }) => {}
            (_, other) => panic!("{cut:?}: {other:?}"),
        }
        let sent = usize::from(matches!(cut, AfterTheBroadcast | WaitingForTheQuorum));
        assert_eq!(handed().len(), sent, "{cut:?}");
        let signed = match p.status() {
            S::Signed { txid, .. } => Some(txid),
            _ => None,
        };

        if restarts {
            // the quorum is silent still: another process goes on from the file, as far as it can
            let again = p.another().await;
            tokio::select! {
                e = again.complete_withdrawal(&p.id, &ID) => {
                    let sent = handed().len();
                    assert!(e.is_err() && sent > 0, "{cut:?}: {e:?}");
                }
                _ = async {
                    while handed().len() == sent {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                } => {}
            }
            assert_eq!(handed().len(), sent + 1, "{cut:?}");
        }
        p.wake().await;
        for _ in 0..10 {
            p.op.node.auto_complete_withdrawals().await;
            if matches!(p.status(), S::Broadcast { .. }) {
                break;
            }
        }
        let S::Broadcast { txid, .. } = p.status() else {
            panic!("{cut:?}: {:?}", p.status())
        };
        assert!(signed.is_none_or(|s| s == txid), "{cut:?}: signed anew");
        let handed: std::collections::HashSet<_> =
            handed().iter().map(|t| t.to_string()).collect();
        assert_eq!(handed, [txid.clone()].into(), "{cut:?}");
        assert_eq!(p.payments().len(), 1, "{cut:?}");
        let named: Vec<_> = (p.fulfilled().iter()).map(hex::encode).collect();
        assert_eq!(named, [txid], "{cut:?}");
    }
}

/// When the file cannot be written nothing is broadcast.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_broadcast_that_is_not_on_file() {
    let p = Payer::new().await;
    let tmp =
        p.op.node
            .data_dir
            .join("wallet")
            .join("withdrawals.json.tmp");
    std::fs::create_dir(&tmp).unwrap();
    assert!(p.op.node.complete_withdrawal(&p.id, &ID).await.is_err());
    assert!(p.payments().is_empty());
    std::fs::remove_dir(&tmp).unwrap();
    pass(&p.op.node, 1000).await;
    assert_eq!(p.payments().len(), 1);
}

/// One an older build left `Locked` may have been paid: not by us, until the operator says it was not.
/// Nor is one whose funds the ledger does not lock, and no second lock reuses an id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_may_have_been_paid_is_not_paid() {
    let p = Payer::new().await;
    let old: S = serde_json::from_str(r#"{"Locked":{"locked_at_block":302}}"#).unwrap();
    p.put(old);
    pass(&p.op.node, 1000).await;
    let e = p.op.node.complete_withdrawal(&p.id, &ID).await.unwrap_err();
    assert!(e.to_string().contains("may have paid it already"), "{e}");
    assert!(p.payments().is_empty());

    let w = DescriptorWitness { stack: vec![] };
    let again =
        p.op.node
            .lock_withdrawal(&p.id, [1; 16], "x".into(), 1, 1, ID, 2, 5000, w, None);
    assert!(again.await.unwrap_err().to_string().contains("used before"));

    p.op.node.withdrawal_never_paid(&ID).unwrap();
    let ledger = p.op.node.handler.ledgers.lock().unwrap()[&p.id].clone();
    let lock = ledger
        .write()
        .unwrap()
        .state
        .pending_withdrawals
        .remove(&ID);
    pass(&p.op.node, 1000).await;
    assert!(p.payments().is_empty(), "the ledger locks nothing for it");
    ledger
        .write()
        .unwrap()
        .state
        .pending_withdrawals
        .insert(ID, lock.unwrap());
    pass(&p.op.node, 1000).await;
    assert_eq!(p.payments().len(), 1);
}
