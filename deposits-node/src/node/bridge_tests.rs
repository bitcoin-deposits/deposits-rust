//! DEP-10 §Lightning on a whole bridge: the `deposits-bridge` binary's own `run`, on a relay,
//! against a real operator node and a fake LND. What one step does is tested beside the bridge
//! (`src/bin/bridge.rs`); here, that it reads the ledger's verified chain off a relay that also
//! carries a stranger's word, that a restart picks up where it was killed, and who ends up with
//! the money.

#[path = "../bin/bridge.rs"]
#[allow(dead_code)]
mod bridge;

use super::acquisition_tests::{kp, with_vault};
use super::ln_settle_tests::{fake_lnd, invoice_for, Lnd};
use super::test_net::{ask, ops, Chain, TestNet, TestNode};
use super::verified_inbound_tests::{publish_old, publisher};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Keypair, Secp256k1};
use deposits_core::messages::{BalanceCommitment, LedgerOperation};
use deposits_core::types::{DescriptorWitness, FeeStructure, TransferFeeSchedule};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const RES: u64 = 200_000_000;
pub(super) const START: u64 = 50_000_000;
const X: u64 = 4_000_000;
/// How long a step is waited for, in seconds: each is on disk first, here and at the operator's,
/// and one sync on a busy disk took 40 s.
pub(super) const SLOW_DISK: u64 = 240;

/// A bridge process: its own runtime, so that killing it stops everything it had running.
struct Bridge(Option<tokio::runtime::Runtime>);

impl Bridge {
    fn start(relay: &str, dir: &std::path::Path) -> Self {
        // A killed process writes nothing more. The one before this, killed by stopping its
        // runtime, has a writer that may still be at the disk: its state is free after that.
        let lock = std::fs::File::create(dir.join("bridge-state.lock")).unwrap();
        lock.lock().unwrap();
        drop(lock);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let args: Vec<String> = [
            "deposits-bridge",
            "--relay",
            relay,
            "--ledgers-relay",
            relay,
            "--network",
            "regtest",
            "--node",
            &format!("b:{}", dir.display()),
            "--api-port",
            "0",
        ]
        .map(String::from)
        .to_vec();
        let handle = rt.handle().clone();
        std::thread::spawn(move || {
            if let Err(e) = handle.block_on(bridge::run(&args)) {
                eprintln!("bridge: {e}");
            }
        });
        Bridge(Some(rt))
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            rt.shutdown_background();
        }
    }
}

struct World {
    net: TestNet,
    op: TestNode,
    _members: Vec<TestNode>,
    id: String,
    chain: Chain,
    wallet: Keypair,
    wallet_deposit: [u8; 16],
    bridge_deposit: [u8; 16],
    bridge_key: String,
    lnd: Arc<Mutex<Lnd>>,
    dir: PathBuf,
    _tmp: tempfile::TempDir,
}

pub(super) async fn until(what: &str, secs: u64, f: impl Fn() -> bool) {
    let end = std::time::Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(std::time::Instant::now() < end, "never: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// `c` with a deposit of `owner`'s that holds `START`, as its quorum cosigned it.
pub(super) fn funded(c: &mut Chain, by: &Keypair, owner: &Keypair, all: &[&Keypair]) -> [u8; 16] {
    let descriptor = format!("pk({})", owner.public_key());
    let deposit_id = deposits_core::compute_deposit_id(&descriptor);
    let after = |balance_after| {
        Some(BalanceCommitment {
            balance_after,
            locked_after: 0,
        })
    };
    let open = LedgerOperation::DepositOpen {
        deposit_id,
        descriptor,
        fees: Some(FeeStructure::default()),
        transfer_fees: Some(TransferFeeSchedule::default()),
        payment_hash: None,
        invoice: None,
        cosigner_guarantee_signature: None,
        receive_requires_sig: false,
        fee_change_after_blocks: None,
        fee_change_notice_blocks: None,
        fee_change_limit_bps: None,
        commitment: after(0),
    };
    c.push(by, open, 30, all);
    let credit = LedgerOperation::InvoiceCredit {
        payment_hash: [deposit_id[0]; 32],
        deposit_id,
        amount: START,
        invoice_id: hex::encode(deposit_id),
        sequence_number: 1,
        wallet_authorization: None,
        commitment: after(START),
    };
    c.push(by, credit, 30, all);
    deposit_id
}

impl World {
    /// A ledger under a quorum of three, all of them running, where the bridge and a wallet each
    /// hold `START`.
    async fn new(lnd: Arc<Mutex<Lnd>>) -> Self {
        let net = TestNet::new(100).await;
        let mut op = net.node(1).await;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let seed = [0x42u8; 32];
        std::fs::write(dir.join("seed.hex"), hex::encode(seed)).unwrap();
        let network = bitcoin::Network::Regtest;
        let sk = crate::agent::derive_secret_key_at_index(&seed, network, 0).unwrap();
        let bridge_kp = Keypair::from_secret_key(&Secp256k1::new(), &sk);
        let wallet = kp(99);

        let mut members = vec![net.node(10).await, net.node(11).await, net.node(12).await];
        members.sort_by_key(|m| m.pk().serialize());
        let own: Vec<Chain> = members
            .iter()
            .map(|m| Chain::open(&m.kp, "bcrt1qown", 0, 0))
            .collect();
        let quorum: Vec<_> = members
            .iter()
            .zip(&own)
            .map(|(m, c)| (m.kp, hex::encode(c.id)))
            .collect();
        let mut c = with_vault(&net, &op.kp, "bcrt1qopen", &quorum, 1000, RES, RES * 3 / 2);
        let all: Vec<&Keypair> = quorum.iter().map(|(k, _)| k).collect();
        let wallet_deposit = funded(&mut c, &op.kp, &wallet, &all);
        let bridge_deposit = funded(&mut c, &op.kp, &bridge_kp, &all);
        let id = hex::encode(c.id);
        std::fs::write(
            dir.join("deposits.json"),
            serde_json::json!([{
                "alias": "b", "ledger_id": id, "key_index": 0,
                "descriptor": format!("pk({})", bridge_kp.public_key()),
            }])
            .to_string(),
        )
        .unwrap();
        op.hold(&c);
        publish_old(&net, &c.updates).await;
        for (m, mut own) in members.iter_mut().zip(own) {
            let joined = LedgerOperation::QuorumJoin {
                operator_id: c.opener,
                ledger_id: id.clone(),
                membership_expires: 90_000,
            };
            own.push(&m.kp, joined, 20, &[]);
            m.hold(&own);
            m.hold(&c);
            m.start().await;
        }
        op.start().await;
        lnd.lock().unwrap().height = 100;
        let nostr = crate::agent::derive_secret_key(&seed, network).unwrap();
        World {
            net,
            op,
            _members: members,
            id,
            chain: c,
            wallet,
            wallet_deposit,
            bridge_deposit,
            bridge_key: hex::encode(nostr.x_only_public_key(&Secp256k1::new()).0.serialize()),
            lnd,
            dir,
            _tmp: tmp,
        }
    }

    fn bridge(&self) -> Bridge {
        Bridge::start(&self.net.relay, &self.dir)
    }

    /// (balance, locked).
    fn balance(&self, d: [u8; 16]) -> (u64, u64) {
        let l = self.op.ledger(&self.id);
        let d = &l.state.deposits[&d];
        (d.balance, d.locked_balance)
    }

    fn locks_from(&self, d: [u8; 16]) -> Vec<LedgerOperation> {
        ops(&self.op.ledger(&self.id).history)
            .into_iter()
            .filter(|o| {
                matches!(o, LedgerOperation::TransferLock { source_deposit_id, .. }
                    if *source_deposit_id == d)
            })
            .collect()
    }

    /// What the bridge answers, asked until it does (it may be starting).
    async fn ask_bridge(&self, action: &str, params: serde_json::Value) -> serde_json::Value {
        let t = crate::nostr::NostrTransport::new(
            self.wallet.secret_key(),
            vec![self.net.relay.clone()],
        )
        .await
        .unwrap();
        for _ in 0..SLOW_DISK / 3 {
            let id = t
                .send_agent_request_on_ledger(&self.bridge_key, &self.id, action, params.clone())
                .await
                .unwrap();
            if let Ok(r) = t.wait_for_response(&id, 3000).await {
                assert!(r.success, "{action}: {:?}", r.error);
                return r.result.unwrap();
            }
        }
        panic!("the bridge never answered {action}");
    }

    /// The operations of this ledger as `by` would sign and publish them on its current tip.
    async fn publish_by(&self, by: &Keypair, op: LedgerOperation) {
        let mut c = self.chain.clone();
        c.updates = self.op.ledger(&self.id).history.clone();
        c.push(by, op, 100, &[]);
        publisher(&self.net)
            .await
            .broadcast_ledger_update(c.updates.last().unwrap())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1500)).await;
    }

    fn wallet_lock(&self, hash: &str, amount: u64, timeout_height: u32) -> LedgerOperation {
        let fee = self.op.ledger(&self.id).state.deposits[&self.wallet_deposit]
            .transfer_fees
            .calculate_fee(amount);
        let op = LedgerOperation::TransferLock {
            transfer_nonce: [1; 32],
            source_deposit_id: self.wallet_deposit,
            destination_deposit_id: self.bridge_deposit,
            amount,
            fee,
            completion_script: format!("sha256({hash})"),
            timeout_height,
            transfer_id: [2; 32],
            nonce: 7,
            expiry: 200,
            witness: DescriptorWitness::new(),
            commitment: None,
        };
        deposits_core::signing::sign_op(op, &self.wallet.secret_key()).unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_pays_against_the_ledgers_lock_and_claims_it_across_a_restart() {
    let (lnd, _one) = fake_lnd().await;
    let w = World::new(lnd).await;
    let preimage = [7u8; 32];
    let hash = sha256::Hash::hash(&preimage);
    let b = w.bridge();
    let q = w
        .ask_bridge(
            "quote_invoice",
            serde_json::json!({
                "ledger_id": w.id, "bolt11": invoice_for(hash.to_byte_array(), X),
            }),
        )
        .await;
    assert_eq!(q["bridge_deposit_id"], hex::encode(w.bridge_deposit));
    let window = q["min_lock_window_blocks"].as_u64().unwrap() as u32;
    let service = q["service_fee_msats"].as_u64().unwrap();
    let lock = w.wallet_lock(&hash.to_string(), X + service, 100 + window);

    // The payee is the one who asked, and publishes a lock of its own making: signed as the
    // ledger by a stranger. (The bridge paid: it took any lock under the ledger's tag.)
    w.publish_by(&kp(66), lock.clone()).await;
    assert!(
        w.lnd.lock().unwrap().cltv_limits.is_empty(),
        "nothing is paid against a forged lock"
    );

    // The lock the operator takes.
    w.lnd
        .lock()
        .unwrap()
        .pays
        .entry(hash.to_string())
        .or_default()
        .becomes = Some("IN_FLIGHT");
    let LedgerOperation::TransferLock {
        fee,
        timeout_height,
        ref witness,
        ..
    } = lock
    else {
        unreachable!()
    };
    let params = serde_json::json!({
        "transfer_nonce": hex::encode([1; 32]), "transfer_id": hex::encode([2; 32]),
        "source_deposit_id": hex::encode(w.wallet_deposit),
        "destination_deposit_id": hex::encode(w.bridge_deposit),
        "amount": X + service, "fee": fee, "completion_script": format!("sha256({hash})"),
        "timeout_height": timeout_height, "op_nonce": 7, "op_expiry": 200,
        "signature": hex::encode(&witness.stack[0]),
    });
    let r = ask(
        &w.net,
        &w.wallet.secret_key(),
        &w.id,
        "transfer_lock",
        params,
        SLOW_DISK,
    )
    .await;
    assert!(r.as_ref().is_some_and(|r| r.success), "{r:?}");
    until("the invoice is paid", SLOW_DISK, || {
        !w.lnd.lock().unwrap().cltv_limits.is_empty()
    })
    .await;
    {
        let l = w.lnd.lock().unwrap();
        assert_eq!(l.cltv_limits, vec![Some(window as u64 - 18)]);
        assert_eq!(l.fee_limits, vec![Some(service.to_string())]);
    }

    // Killed with the payment out; the payee settles while it is down.
    drop(b);
    tokio::time::sleep(Duration::from_millis(500)).await;
    {
        let mut l = w.lnd.lock().unwrap();
        let p = l.pays.get_mut(&hash.to_string()).unwrap();
        p.listed = Some("SUCCEEDED");
        p.preimage = Some(preimage);
    }
    assert_eq!(w.balance(w.bridge_deposit), (START, 0));
    let _b = w.bridge();
    until("the lock is claimed", SLOW_DISK, || {
        w.balance(w.bridge_deposit).0 == START + X + service
    })
    .await;
    assert_eq!(
        w.lnd.lock().unwrap().cltv_limits.len(),
        1,
        "paid once across the restart"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_locks_once_for_a_held_htlc_and_settles_on_the_ledgers_reveal() {
    let (lnd, _one) = fake_lnd().await;
    let w = World::new(lnd).await;
    let preimage = [8u8; 32];
    let hash = sha256::Hash::hash(&preimage).to_string();
    let b = w.bridge();
    let inv = w
        .ask_bridge(
            "issue_hold_invoice",
            serde_json::json!({
                "ledger_id": w.id, "deposit_id": hex::encode(w.wallet_deposit),
                "amount_msats": X, "payment_hash": hash,
            }),
        )
        .await;
    let paid_in = X
        + inv["service_fee_msats"].as_u64().unwrap()
        + inv["transfer_fee_msats"].as_u64().unwrap();
    let bolt11: lightning_invoice::Bolt11Invoice = inv["bolt11"].as_str().unwrap().parse().unwrap();
    assert_eq!(bolt11.amount_milli_satoshis(), Some(paid_in));

    // The payer's HTLC is held. It expires at 230; LND lets go of it 18 blocks before that.
    let hold = |w: &World| w.lnd.lock().unwrap().holds[&hash].0;
    w.lnd
        .lock()
        .unwrap()
        .holds
        .insert(hash.clone(), ("ACCEPTED", 230));
    until("the bridge locks", SLOW_DISK, || {
        !w.locks_from(w.bridge_deposit).is_empty()
    })
    .await;
    let locks = w.locks_from(w.bridge_deposit);
    let LedgerOperation::TransferLock {
        transfer_id,
        amount,
        timeout_height,
        ..
    } = locks[0]
    else {
        unreachable!()
    };
    assert_eq!(
        (amount, timeout_height),
        (X, 206),
        "6 blocks before LND lets go"
    );

    // The payer, or the wallet, publishes a TransferFail of its own making: the HTLC stays held.
    // (It was released, and the wallet then completed the lock.)
    w.publish_by(
        &kp(66),
        LedgerOperation::TransferFail {
            transfer_id,
            block_hash: super::test_net::FakeChain::hash_at(206),
            reason: 1,
            commitment: None,
        },
    )
    .await;
    assert_eq!(hold(&w), "ACCEPTED");

    // Three blocks past the lock's timeout with no TransferFail: a late completion is still
    // valid, so the HTLC is still held. (It was cancelled at two.)
    w.lnd.lock().unwrap().height = 209;
    tokio::time::sleep(Duration::from_millis(4000)).await;
    assert_eq!(hold(&w), "ACCEPTED", "a height cancels nothing");

    // Killed; the wallet reveals while it is down.
    drop(b);
    let r = ask(
        &w.net,
        &w.wallet.secret_key(),
        &w.id,
        "transfer_complete",
        serde_json::json!({
            "transfer_id": hex::encode(transfer_id), "preimage": hex::encode(preimage),
        }),
        SLOW_DISK,
    )
    .await;
    assert!(r.as_ref().is_some_and(|r| r.success), "{r:?}");
    assert_eq!(w.balance(w.wallet_deposit).0, START + X);
    let _b = w.bridge();
    until("the HTLC is settled", SLOW_DISK, || hold(&w) == "SETTLED").await;
    assert_eq!(w.locks_from(w.bridge_deposit).len(), 1);
    assert_eq!(w.balance(w.bridge_deposit).1, 0);
}
