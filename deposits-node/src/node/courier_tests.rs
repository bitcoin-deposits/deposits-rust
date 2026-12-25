//! DEP-13 on a whole courier: the `htlc-agent` binary's own `run`, on a relay, between two real
//! operators under one quorum. What one step does is tested beside the courier
//! (`src/bin/htlc-agent.rs`); here, that it acts on the ledgers' verified chains while a stranger
//! publishes under their tags, that a restart picks up where it was killed, and who ends up with
//! the money.

#[path = "../bin/htlc-agent.rs"]
#[allow(dead_code)]
mod courier;
#[path = "../bin/deposit-bot.rs"]
#[allow(dead_code)]
mod deposit_bot;

use super::acquisition_tests::{kp, with_vault};
use super::bridge_tests::{funded, until, SLOW_DISK, START};
use super::test_net::{alone, ask, ops, Chain, TestNet, TestNode, ALONE};
use super::verified_inbound_tests::{publish_old, publisher};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Keypair, Secp256k1};
use deposits_core::messages::LedgerOperation;
use deposits_core::types::DescriptorWitness;
use std::path::PathBuf;
use std::time::Duration;

const RES: u64 = 200_000_000;
const X: u64 = 4_000_000;
/// Leg 1's timeout: the chain's tip is 100, the courier keeps 144 blocks between the legs.
const T1: u32 = 100 + 288;

/// A courier process: its own runtime, so that killing it stops everything it had running.
struct Courier(Option<tokio::runtime::Runtime>);

impl Courier {
    fn run<F: std::future::Future<Output = Result<(), Box<dyn std::error::Error>>>>(
        program: impl FnOnce() -> F + Send + 'static,
    ) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let handle = rt.handle().clone();
        std::thread::spawn(move || {
            if let Err(e) = handle.block_on(program()) {
                eprintln!("stopped: {e}");
            }
        });
        Courier(Some(rt))
    }
}

impl Drop for Courier {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            rt.shutdown_background();
        }
    }
}

/// One of the two ledgers: the wallet and the courier each hold `START` on it.
struct Side {
    op: TestNode,
    id: String,
    chain: Chain,
}

struct World {
    net: TestNet,
    a: Side,
    b: Side,
    _members: Vec<TestNode>,
    wallet: Keypair,
    wallet_deposit: [u8; 16],
    courier_deposit: [u8; 16],
    courier_key: String,
    dir: PathBuf,
    _tmp: tempfile::TempDir,
}

impl World {
    async fn new() -> Self {
        let net = TestNet::new(100).await;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let seed = [0x42u8; 32];
        std::fs::write(dir.join("seed.hex"), hex::encode(seed)).unwrap();
        std::fs::write(dir.join("tip"), "100").unwrap();
        let network = bitcoin::Network::Regtest;
        let sk = crate::agent::derive_secret_key_at_index(&seed, network, 0).unwrap();
        let courier_kp = Keypair::from_secret_key(&Secp256k1::new(), &sk);
        let wallet_dir = dir.join("wallet");
        std::fs::create_dir(&wallet_dir).unwrap();
        let wallet_seed = [0x43u8; 32];
        std::fs::write(wallet_dir.join("seed.hex"), hex::encode(wallet_seed)).unwrap();
        let sk = crate::agent::derive_secret_key_at_index(&wallet_seed, network, 0).unwrap();
        let wallet = Keypair::from_secret_key(&Secp256k1::new(), &sk);

        let mut members = vec![net.node(10).await, net.node(11).await, net.node(12).await];
        members.sort_by_key(|m| m.pk().serialize());
        let mut own: Vec<Chain> = members
            .iter()
            .map(|m| Chain::open(&m.kp, "bcrt1qown", 0, 0))
            .collect();
        let quorum: Vec<_> = members
            .iter()
            .zip(&own)
            .map(|(m, c)| (m.kp, hex::encode(c.id)))
            .collect();
        let all: Vec<&Keypair> = quorum.iter().map(|(k, _)| k).collect();
        let mut sides = Vec::new();
        let (mut wallet_deposit, mut courier_deposit) = ([0; 16], [0; 16]);
        for (seed, reserves) in [(1, "bcrt1qsidea"), (2, "bcrt1qsideb")] {
            let op = net.node(seed).await;
            let mut c = with_vault(&net, &op.kp, reserves, &quorum, 1000, RES, RES * 3 / 2);
            wallet_deposit = funded(&mut c, &op.kp, &wallet, &all);
            courier_deposit = funded(&mut c, &op.kp, &courier_kp, &all);
            op.hold(&c);
            publish_old(&net, &c.updates).await;
            let id = hex::encode(c.id);
            for (m, own) in members.iter().zip(own.iter_mut()) {
                let joined = LedgerOperation::QuorumJoin {
                    operator_id: c.opener,
                    ledger_id: id.clone(),
                    membership_expires: 90_000,
                };
                own.push(&m.kp, joined, 20, &[]);
                m.hold(&c);
            }
            sides.push(Side { op, id, chain: c });
        }
        for (m, own) in members.iter_mut().zip(&own) {
            m.hold(own);
            m.start().await;
        }
        let mut b = sides.pop().unwrap();
        let mut a = sides.pop().unwrap();
        a.op.start().await;
        b.op.start().await;
        for s in [&a, &b] {
            let mut ad = crate::nostr::LedgerAdvertisement::new(
                s.id.clone(),
                s.op.pk().to_string(),
                net.relay.clone(),
                "regtest".into(),
            );
            ad.current_block = 100;
            ad.capabilities = crate::operator_policy::default_advertised_capabilities();
            // an operator that offers it, as ours will once a route over both implementations has run
            ad.capabilities.obligations.push("pointlock".into());
            let published = s.op.node.nostr.publish_ledger_advertisement(&ad).await;
            published.unwrap();
        }
        for (dir, key) in [(&dir, &courier_kp), (&wallet_dir, &wallet)] {
            let deposit = |alias: &str, id: &str| {
                serde_json::json!({
                    "alias": alias, "ledger_id": id, "key_index": 0,
                    "descriptor": format!("pk({})", key.public_key()),
                })
            };
            let deposits = serde_json::json!([deposit("a", &a.id), deposit("b", &b.id)]);
            std::fs::write(dir.join("deposits.json"), deposits.to_string()).unwrap();
        }
        let nostr = crate::agent::derive_secret_key(&seed, network).unwrap();
        World {
            net,
            a,
            b,
            _members: members,
            wallet,
            wallet_deposit,
            courier_deposit,
            courier_key: hex::encode(nostr.x_only_public_key(&Secp256k1::new()).0.serialize()),
            dir,
            _tmp: tmp,
        }
    }

    /// Arguments for a wallet command: the courier's own wallet's, or the customer's.
    fn args(&self, dir: &std::path::Path, own: &[&str]) -> Vec<String> {
        let common = [
            "--relay",
            &self.net.relay,
            "--network",
            "regtest",
            "--data-dir",
        ];
        let all = own.iter().chain(&common).map(|s| s.to_string());
        all.chain([dir.to_str().unwrap().to_string()]).collect()
    }

    fn courier(&self) -> Courier {
        let args: Vec<String> = [
            "htlc-agent",
            "--relay",
            &self.net.relay,
            "--ledgers-relay",
            &self.net.relay,
            "--network",
            "regtest",
            "--node",
            &format!("c:{}", self.dir.display()),
            "--bitcoin-cli",
            &format!("cat {} #", self.dir.join("tip").display()),
            "--api-port",
            "0",
        ]
        .map(String::from)
        .to_vec();
        // The one before it, killed by stopping its runtime, may still be writing its state.
        let lock = std::fs::File::create(self.dir.join("courier-state.lock")).unwrap();
        lock.lock().unwrap();
        drop(lock);
        Courier::run(move || async move { courier::run(&args).await })
    }

    /// (balance, locked).
    fn balance(&self, s: &Side, d: [u8; 16]) -> (u64, u64) {
        let l = s.op.ledger(&s.id);
        let d = &l.state.deposits[&d];
        (d.balance, d.locked_balance)
    }

    /// Leg 2s on `b`: (id, to, amount, timeout, script).
    fn leg2s(&self) -> Vec<([u8; 32], [u8; 16], u64, u32, String)> {
        ops(&self.b.op.ledger(&self.b.id).history)
            .into_iter()
            .filter_map(|o| match o {
                LedgerOperation::TransferLock {
                    source_deposit_id,
                    destination_deposit_id,
                    amount,
                    timeout_height,
                    transfer_id,
                    completion_script,
                    ..
                } if source_deposit_id == self.courier_deposit => Some((
                    transfer_id,
                    destination_deposit_id,
                    amount,
                    timeout_height,
                    completion_script,
                )),
                _ => None,
            })
            .collect()
    }

    /// The courier's answer to a route request, asked until it gives one (it may be starting).
    async fn route(&self, lock: serde_json::Value) -> serde_json::Value {
        self.route_by(&self.wallet, lock).await.unwrap()
    }

    async fn route_by(
        &self,
        by: &Keypair,
        lock: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let mut params = serde_json::json!({
            "source_ledger": self.a.id, "dest_ledger": self.b.id,
            "dest_deposit_id": hex::encode(self.wallet_deposit), "amount_msats": X,
        });
        for (k, v) in lock.as_object().unwrap() {
            params[k] = v.clone();
        }
        let t = crate::nostr::NostrTransport::new(by.secret_key(), vec![self.net.relay.clone()])
            .await
            .unwrap();
        for _ in 0..SLOW_DISK / 3 {
            let id = t
                .send_agent_request_on_ledger(
                    &self.courier_key,
                    &"0".repeat(64),
                    "request_route",
                    params.clone(),
                )
                .await
                .unwrap();
            if let Ok(r) = t.wait_for_response(&id, 3000).await {
                return match r.success {
                    true => Ok(r.result.unwrap()),
                    false => Err(r.error.unwrap_or_default()),
                };
            }
        }
        panic!("the courier never answered");
    }

    /// `op` as `by` would sign and publish it on `s`'s current tip.
    async fn publish_by(&self, s: &Side, by: &Keypair, op: LedgerOperation) {
        let mut c = s.chain.clone();
        c.updates = s.op.ledger(&s.id).history.clone();
        c.push(by, op, 100, &[]);
        publisher(&self.net)
            .await
            .broadcast_ledger_update(c.updates.last().unwrap())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(3000)).await;
    }

    /// Leg 1, signed by the wallet.
    fn leg1(&self, script: &str, n: u8) -> LedgerOperation {
        self.leg1_of(script, n, X)
    }

    fn leg1_of(&self, script: &str, n: u8, amount: u64) -> LedgerOperation {
        let fee = self.a.op.ledger(&self.a.id).state.deposits[&self.wallet_deposit]
            .transfer_fees
            .calculate_fee(amount);
        let op = LedgerOperation::TransferLock {
            transfer_nonce: [n; 32],
            source_deposit_id: self.wallet_deposit,
            destination_deposit_id: self.courier_deposit,
            amount,
            fee,
            completion_script: script.into(),
            timeout_height: T1,
            transfer_id: [n; 32],
            nonce: n as u64,
            expiry: 200,
            witness: DescriptorWitness::new(),
            commitment: None,
        };
        deposits_core::signing::sign_op(op, &self.wallet.secret_key()).unwrap()
    }

    /// Leg 1 as the operator takes it.
    async fn lock_leg1(&self, op: &LedgerOperation) {
        let LedgerOperation::TransferLock {
            transfer_nonce,
            transfer_id,
            amount,
            fee,
            completion_script,
            timeout_height,
            nonce,
            expiry,
            witness,
            ..
        } = op
        else {
            unreachable!()
        };
        let params = serde_json::json!({
            "transfer_nonce": hex::encode(transfer_nonce), "transfer_id": hex::encode(transfer_id),
            "source_deposit_id": hex::encode(self.wallet_deposit),
            "destination_deposit_id": hex::encode(self.courier_deposit),
            "amount": amount, "fee": fee, "completion_script": completion_script,
            "timeout_height": timeout_height, "op_nonce": nonce, "op_expiry": expiry,
            "signature": hex::encode(&witness.stack[0]),
        });
        self.must(&self.a, "transfer_lock", params).await;
    }

    async fn must(&self, s: &Side, action: &str, params: serde_json::Value) {
        let key = self.wallet.secret_key();
        let r = ask(&self.net, &key, &s.id, action, params, 20).await;
        assert!(r.as_ref().is_some_and(|r| r.success), "{action}: {r:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_courier_forwards_the_ledgers_lock_and_claims_it_across_a_restart() {
    let w = World::new().await;
    let preimage = [7u8; 32];
    let hash = sha256::Hash::hash(&preimage).to_string();
    let script = format!("sha256({hash})");
    let c = w.courier();
    let r = w.route(serde_json::json!({ "hash": hash })).await;
    assert_eq!(r["courier_deposit_id"], hex::encode(w.courier_deposit));
    let forward = r["forward_amount_msats"].as_u64().unwrap();

    // A leg 1 the sender publishes itself, signed as the ledger by a stranger. (The courier
    // locked leg 2 against it, and the sender, who holds the preimage, took it.)
    w.publish_by(&w.a, &kp(66), w.leg1(&script, 1)).await;
    for (id, ..) in w.leg2s() {
        let reveal = serde_json::json!({
            "transfer_id": hex::encode(id), "preimage": hex::encode(preimage),
        });
        w.must(&w.b, "transfer_complete", reveal).await;
    }
    assert_eq!(
        w.balance(&w.b, w.courier_deposit),
        (START, 0),
        "the courier paid against a forged lock; on the source ledger it holds {:?}",
        w.balance(&w.a, w.courier_deposit),
    );

    // The lock the operator takes.
    w.lock_leg1(&w.leg1(&script, 2)).await;
    until("leg 2 is locked", SLOW_DISK, || !w.leg2s().is_empty()).await;
    let (leg2, to, amount, timeout, leg2_script) = w.leg2s().remove(0);
    assert_eq!(
        (to, amount, timeout, leg2_script),
        (w.wallet_deposit, forward, T1 - 144, script.clone())
    );

    // Killed with leg 2 out; the receiver takes it while the courier is down.
    drop(c);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let reveal = serde_json::json!({
        "transfer_id": hex::encode(leg2), "preimage": hex::encode(preimage),
    });
    w.must(&w.b, "transfer_complete", reveal).await;
    assert_eq!(w.balance(&w.a, w.courier_deposit), (START, 0));
    let _c = w.courier();
    until("leg 1 is claimed", SLOW_DISK, || {
        w.balance(&w.a, w.courier_deposit).0 == START + X
    })
    .await;
    assert_eq!(w.leg2s().len(), 1, "locked once across the restart");
}

/// The hash of a route is public once it is asked for. A stranger who asks for one behind it, to a
/// deposit of its own, changes nothing of the sender's; one who asks first has the sender refused
/// before anything is locked, and a new hash is all the sender needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_route_for_the_same_hash_takes_nobodys_place() {
    let w = World::new().await;
    let _c = w.courier();
    let mallory = kp(66);
    let of = |preimage: [u8; 32]| sha256::Hash::hash(&preimage).to_string();
    let hers = |hash: &str| serde_json::json!({"hash": hash, "dest_deposit_id": "66".repeat(16)});
    let hash = of([7; 32]);
    w.route(serde_json::json!({ "hash": hash })).await;
    let no = w.route_by(&mallory, hers(&hash)).await.unwrap_err();
    assert!(no.contains("a route for this hash already exists"), "{no}");
    w.lock_leg1(&w.leg1(&format!("sha256({hash})"), 1)).await;
    until("leg 2 is locked", SLOW_DISK, || !w.leg2s().is_empty()).await;
    let (leg2, to, ..) = w.leg2s().remove(0);
    assert_eq!(to, w.wallet_deposit, "where the sender said");
    let reveal = serde_json::json!({
        "transfer_id": hex::encode(leg2), "preimage": hex::encode([7; 32]),
    });
    w.must(&w.b, "transfer_complete", reveal).await;
    until("leg 1 is claimed", SLOW_DISK, || {
        w.balance(&w.a, w.courier_deposit).0 == START + X
    })
    .await;
    // the hash has been used: refused before a leg 1 is locked
    let no = w.route_by(&mallory, hers(&hash)).await.unwrap_err();
    assert!(no.contains("a route for this hash already exists"), "{no}");

    let hash = of([8; 32]);
    w.route_by(&mallory, hers(&hash)).await.unwrap();
    let mine = |hash: &str| serde_json::json!({ "hash": hash });
    let no = w.route_by(&w.wallet, mine(&hash)).await.unwrap_err();
    assert!(no.contains("a route for this hash already exists"), "{no}");
    assert_eq!(w.balance(&w.a, w.wallet_deposit).1, 0, "nothing is locked");
    w.route(mine(&of([9; 32]))).await;
}

/// Point locks on the same two operators: the scalar that opens leg 2 opens leg 1 with the
/// courier's `t` added. (The Rust operator advertised `pointlock`, took such a lock, and released
/// only hash locks: leg 1 could not be claimed, on a courier that had already paid leg 2.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_courier_is_paid_for_a_point_locked_route() {
    let w = World::new().await;
    let secp = Secp256k1::new();
    let s = bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap();
    let p = s.public_key(&secp);
    let _c = w.courier();
    let route = serde_json::json!({ "lock_type": "ptlc", "point_p": p.to_string() });
    let r = w.route(route.clone()).await;
    assert_eq!(r, w.route(route).await, "asked again, the same point");
    let t: bitcoin::secp256k1::PublicKey = r["blinding_point"].as_str().unwrap().parse().unwrap();
    let p_b = p.combine(&t).unwrap();
    w.lock_leg1(&w.leg1(&format!("pointlock({p_b})"), 1)).await;
    until("leg 2 is locked", SLOW_DISK, || !w.leg2s().is_empty()).await;
    let (leg2, .., script) = w.leg2s().remove(0);
    assert_eq!(script, format!("pointlock({p})"));
    let reveal = serde_json::json!({
        "transfer_id": hex::encode(leg2), "scalar": hex::encode(s.secret_bytes()),
    });
    w.must(&w.b, "transfer_complete", reveal).await;
    until("leg 1 is claimed", SLOW_DISK, || {
        w.balance(&w.a, w.courier_deposit).0 == START + X
    })
    .await;
}

/// A swap maker (`deposits-wallet swap-listen`) sells its deposit on `b` for one on `a`. The taker
/// holds the preimage, so it is the taker who locks first. (The maker did: whoever asked for a
/// swap took the maker's lock with the preimage it had made up, and paid nothing.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swap_maker_is_paid_before_it_pays() {
    use deposits_wallet::wallet_cli::swap::{swap_advertise, swap_listen};
    if std::env::var(ALONE).is_err() {
        return assert!(alone("courier_tests::a_swap_maker_is_paid_before_it_pays", "").status().unwrap().success());
    }
    let w = World::new().await;
    swap_advertise(&w.args(&w.dir, &["b", "10000", "--fee-fixed", "1000"]))
        .await
        .unwrap();
    let listen = w.args(&w.dir, &[]);
    let _maker = Courier::run(move || async move { swap_listen(&listen).await });

    let t = crate::nostr::NostrTransport::new(w.wallet.secret_key(), vec![w.net.relay.clone()])
        .await
        .unwrap();
    let ad = t
        .fetch_swap_advertisements("regtest")
        .await
        .unwrap()
        .remove(0);
    assert_eq!(ad.source_ledger, w.b.id);
    let preimage = [7u8; 32];
    let hash = sha256::Hash::hash(&preimage).to_string();
    let req = crate::nostr::SwapRequest {
        swap_ad_event_id: ad.event_id.clone(),
        amount_msats: X,
        hash_hex: hash.clone(),
        taker_source_ledger: w.a.id.clone(),
        taker_source_deposit_id: hex::encode(w.wallet_deposit),
        taker_dest_deposit_id: hex::encode(w.wallet_deposit),
        relay_url: w.net.relay.clone(),
        event_id: String::new(),
        taker_pubkey: String::new(),
        timestamp: 0,
    };
    let mut rx = t.create_notification_receiver();
    t.subscribe_swap_responses().await.unwrap();
    let mut fee = None;
    for _ in 0..10 {
        let id = t
            .publish_swap_request(&ad.maker_pubkey, &req)
            .await
            .unwrap();
        if let Ok(r) = t
            .wait_for_swap_response(&mut rx, &ad.maker_pubkey, &id, 3000)
            .await
        {
            assert!(r.accepted, "{:?}", r.reason);
            fee = Some(r.fee_msats);
            break;
        }
    }
    let fee = fee.expect("the maker answers");
    tokio::time::sleep(Duration::from_secs(6)).await;
    for (id, ..) in w.leg2s() {
        let reveal = serde_json::json!({
            "transfer_id": hex::encode(id), "preimage": hex::encode(preimage),
        });
        w.must(&w.b, "transfer_complete", reveal).await;
    }
    assert_eq!(
        w.balance(&w.b, w.courier_deposit),
        (START, 0),
        "the maker paid a taker that had locked nothing; on the other ledger it holds {:?}",
        w.balance(&w.a, w.courier_deposit),
    );

    w.lock_leg1(&w.leg1_of(&format!("sha256({hash})"), 1, X + fee))
        .await;
    until("the maker locks", SLOW_DISK, || !w.leg2s().is_empty()).await;
    let (id, to, amount, timeout, _) = w.leg2s().remove(0);
    assert_eq!((to, amount, timeout), (w.wallet_deposit, X, T1 - 144));
    let reveal = serde_json::json!({
        "transfer_id": hex::encode(id), "preimage": hex::encode(preimage),
    });
    w.must(&w.b, "transfer_complete", reveal).await;
    until("the maker is paid", SLOW_DISK, || {
        w.balance(&w.a, w.courier_deposit).0 == START + X + fee
    })
    .await;
}

/// The wallet's own commands, against the two programs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_wallet_routes_through_a_courier_and_swaps_with_a_maker() {
    use deposits_wallet::wallet_cli::{payments::route_transfer, swap};
    if std::env::var(ALONE).is_err() {
        let name = "courier_tests::the_wallet_routes_through_a_courier_and_swaps_with_a_maker";
        return assert!(alone(name, "").status().unwrap().success());
    }
    let w = World::new().await;
    // (the commands on the heap: their futures alone were 1 MB of a test thread's 2)
    let customer = w.dir.join("wallet");
    let courier = w.courier();
    let mut sent = 0;
    // DEP-23 §11 rule 3: what a transfer costs its sender leaves the sender's balance, so the
    // wallet's deposit falls by the fees of its locks too
    let mut fees = 0;
    let fee_of = |amount: u64| {
        (w.a.op.ledger(&w.a.id).state.deposits[&w.wallet_deposit].transfer_fees).calculate_fee(amount)
    };
    let ptlc = Box::pin(route_transfer(&w.args(&customer, &["a", "b", "4000", "--ptlc"]))).await;
    assert!(ptlc.unwrap_err().to_string().contains("switched off"));
    for _ in 0..2 {
        let at_first = w.balance(&w.b, w.wallet_deposit).0;
        let own = ["a", "b", "4000", "--yes"];
        // The courier may be starting.
        let mut routed = Err("not tried".into());
        for _ in 0..10 {
            routed = Box::pin(route_transfer(&w.args(&customer, &own))).await;
            if routed.is_ok() {
                break;
            }
            // Not once something was paid: it would be paid again.
            let paid = w.balance(&w.a, w.wallet_deposit) != (START - sent - fees, 0);
            assert!(!paid, "{routed:?}");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        routed.unwrap();
        sent += X;
        fees += fee_of(X);
        let got = w.balance(&w.b, w.wallet_deposit).0 - at_first;
        assert!(got > X * 99 / 100 && got < X, "{got}");
        until("the courier is paid", SLOW_DISK, || {
            w.balance(&w.a, w.courier_deposit).0 == START + sent
        })
        .await;
    }
    // More than the fee it is told to pay, or for longer than it is told to wait: not locked.
    for limit in [["--max-fee", "1"], ["--max-lock-blocks", "287"]] {
        let own = [&["a", "b", "4000"][..], &limit].concat();
        let mut why = String::new();
        for _ in 0..10 {
            let refused = Box::pin(route_transfer(&w.args(&customer, &own))).await;
            why = refused.unwrap_err().to_string();
            // The courier answers once the route is on its disk.
            if !why.contains("Timeout waiting") {
                break;
            }
        }
        assert!(why.contains("nothing was locked") || why.contains("nothing sent"), "{why}");
        assert_eq!(w.balance(&w.a, w.wallet_deposit), (START - sent - fees, 0));
    }
    drop(courier);

    swap::swap_advertise(&w.args(&w.dir, &["a", "10000", "--fee-fixed", "1000"]))
        .await
        .unwrap();
    let listen = w.args(&w.dir, &[]);
    let _maker = Courier::run(move || async move { swap::swap_listen(&listen).await });
    tokio::time::sleep(Duration::from_secs(5)).await;
    let t = publisher(&w.net).await;
    let ad = t.fetch_swap_advertisements("regtest").await.unwrap();
    let (a0, b0) = (
        w.balance(&w.a, w.wallet_deposit).0,
        w.balance(&w.b, w.wallet_deposit).0,
    );
    let own = [&ad[0].event_id, "2000", "--from", "b", "--receive-on", "a"];
    Box::pin(swap::swap_request(&w.args(&customer, &own))).await.unwrap();
    assert!(nonces_of_payments(&customer) >= 3, "two routes and a swap");
    assert_eq!(w.balance(&w.a, w.wallet_deposit), (a0 + 2_000_000, 0));
    until("the maker is paid", SLOW_DISK, || {
        w.balance(&w.b, w.wallet_deposit) == (b0 - 2_001_000 - fee_of(2_001_000), 0)
    })
    .await;
}

/// How many locks the wallet in `dir` kept, after checking that each has the nonce of its payment (DEP-04
/// §Trying again): a restored wallet signs for the same with the same, where a clock's nonce would be a
/// second payment. Route and swap took the clock's until 2026-12-22.
fn nonces_of_payments(dir: &std::path::Path) -> usize {
    use deposits_wallet::wallet_cli::{derive_secret_key_at_index, sent};
    let seed: [u8; 32] = hex::decode(std::fs::read_to_string(dir.join("seed.hex")).unwrap().trim()).unwrap().try_into().unwrap();
    let deposits: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(dir.join("deposits.json")).unwrap()).unwrap();
    let mut n = 0;
    for s in sent::Sent::all() {
        let Some(("transfer_lock", p)) = s.request.as_ref().map(|(a, p)| (a.as_str(), p)) else { continue };
        let index = |d: &serde_json::Value| {
            let descriptor = d["descriptor"].as_str().map(String::from);
            let id = descriptor.map(|x| hex::encode(deposits_core::types::compute_deposit_id(&x)));
            (id.as_deref() == Some(&s.deposit)).then(|| d["key_index"].as_u64().unwrap_or(0) as u32)
        };
        let Some(at) = deposits.iter().find_map(index) else { continue };
        let key = derive_secret_key_at_index(&seed, bitcoin::Network::Regtest, at).unwrap();
        let script = p["completion_script"].as_str().unwrap();
        let hash = script.trim_start_matches("sha256(").trim_end_matches(')');
        let ledger: [u8; 32] = hex::decode(&s.ledger).unwrap().try_into().unwrap();
        let pays = format!("hash {hash}");
        let theirs = (0..4).any(|i| sent::nonce_for(&key, bitcoin::Network::Regtest, &ledger, &pays, i) == s.nonce);
        assert!(theirs, "{}: nonce {} is not the payment's", s.what, s.nonce);
        n += 1;
    }
    n
}

/// `deposit-bot` pays a deposit on another ledger by an invoice it asks that ledger's operator
/// for. A stranger answers before it does, with its own invoice: the bot signed the payment of whatever
/// the first answer to its request's public id said, at the amount and fee the answer named.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bot_pays_no_invoice_a_stranger_answers_with() {
    use crate::nostr::{TAG_EVENT_REF, TAG_LEDGER_REQ};
    use nostr_sdk::prelude::*;
    let w = World::new().await;
    let dir = w.dir.join("wallet");
    let deposits = serde_json::json!([
        { "alias": "me", "ledger_id": w.a.id, "key_index": 0 },
        { "alias": "peer", "ledger_id": w.b.id, "key_index": 1 },
    ]);
    std::fs::write(dir.join("deposits.json"), deposits.to_string()).unwrap();

    let sk = kp(66).secret_key();
    let theirs = lightning_invoice::InvoiceBuilder::new(lightning_invoice::Currency::Regtest)
        .description("x".into())
        .payment_hash(sha256::Hash::hash(&[6; 32]))
        .payment_secret(lightning_invoice::PaymentSecret([1; 32]))
        .duration_since_epoch(Duration::from_secs(deposits_wallet::forward::now_unix()))
        .min_final_cltv_expiry_delta(18)
        .amount_milli_satoshis(40_000_000)
        .build_signed(|m| Secp256k1::new().sign_ecdsa_recoverable(m, &sk))
        .unwrap()
        .to_string();
    let hash = sha256::Hash::hash(&[6; 32]).to_string();
    let client = Client::builder().signer(Keys::generate()).build();
    client.add_relay(w.net.relay.as_str()).await.unwrap();
    client.connect_with_timeout(Duration::from_secs(10)).await;
    let mut seen = client.notifications();
    let requests = Filter::new().kind(Kind::Custom(20101));
    client.subscribe(vec![requests], None).await.unwrap();

    let args = [
        "deposit-bot",
        "--relay",
        &w.net.relay,
        "--data-dir",
        dir.to_str().unwrap(),
        "--alias",
        "me",
        "--interval-ms",
        "400",
        "--bitcoin-cli",
        &format!("cat {} #", w.dir.join("tip").display()),
    ]
    .map(String::from);
    // The peer's operator is slower than the stranger: here, away.
    w.b.op.node.nostr.disconnect().await;
    let _bot = Courier::run(move || async move { deposit_bot::run(&args).await });
    let mut asked = 0;
    let watch = async {
        while asked < 3 {
            let Ok(RelayPoolNotification::Event { event, .. }) = seen.recv().await else {
                continue;
            };
            let tag = |k: TagKind| event.tags.iter().find(|t| t.kind() == k)?.content();
            let action = tag(TagKind::custom("action")).unwrap_or("");
            assert_ne!(action, "pay_invoice", "signed: {}", event.content);
            let answer = match action {
                "make_invoice" => serde_json::json!({
                    "invoice": theirs, "payment_hash": hash, "amount_msat": 40_000_000,
                }),
                "quote_invoice" => serde_json::json!({ "total_fee_msats": 5_000_000 }),
                _ => continue,
            };
            asked += u32::from(action == "make_invoice");
            let answer = serde_json::json!({ "success": true, "result": answer }).to_string();
            let ledger = tag(TagKind::SingleLetter(TAG_LEDGER_REQ)).unwrap();
            let answer = EventBuilder::new(Kind::Custom(20102), answer)
                .tag(Tag::custom(
                    TagKind::SingleLetter(TAG_EVENT_REF),
                    [event.id.to_hex()],
                ))
                .tag(Tag::custom(TagKind::SingleLetter(TAG_LEDGER_REQ), [ledger]));
            client.send_event_builder(answer).await.unwrap();
        }
    };
    let watched = tokio::time::timeout(Duration::from_secs(100), watch).await;
    assert!(watched.is_ok(), "the bot asked for no invoice");
}
