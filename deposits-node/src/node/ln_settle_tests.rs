//! DEP-10 §Operator-direct pay on a whole node with a fake LND: a lock is released only on a
//! definitive failure of its payment from the backend, never on a timeout, a transport error, an
//! unknown status or a height; and a payment between two of our own deposits is one update.

use super::acquisition_tests::kp;
use super::test_net::{ops, Chain, TestNet, TestNode};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use deposits_core::messages::LedgerOperation;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::{Arc, Mutex};

const RES: u64 = 20_000_000_000;

pub(super) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// What the fake LND does with one payment hash.
#[derive(Clone, Default)]
pub(super) struct Pay {
    /// Seconds the pay call blocks before it answers (an HTLC held by the payee).
    pub(super) answer_after: u64,
    /// `payment_error` of the pay call's answer; empty: none.
    pub(super) error: &'static str,
    /// The status it is listed under once a pay call for it arrives (LND registers a payment
    /// before it sends).
    pub(super) becomes: Option<&'static str>,
    /// The status `/v1/payments` lists it under; `None`: not listed.
    pub(super) listed: Option<&'static str>,
    /// The preimage `/v1/payments` gives once it succeeded.
    pub(super) preimage: Option<[u8; 32]>,
    /// The preimage of an invoice of our own (`/v1/invoice/<hash>`), unsettled.
    pub(super) own_invoice: Option<[u8; 32]>,
    /// An invoice of our own as `/v1/invoice/<hash>` gives it: its state (OPEN, ACCEPTED,
    /// SETTLED, CANCELED) and what was paid to it.
    pub(super) invoice: Option<(&'static str, u64)>,
}

#[derive(Default)]
pub(super) struct Lnd {
    pub(super) pays: HashMap<String, Pay>,
    /// Answers nothing: every connection is dropped.
    pub(super) down: bool,
    /// The `fee_limit.fixed_msat` of each pay call.
    pub(super) fee_limits: Vec<Option<String>>,
    /// The `cltv_limit` of each pay call.
    pub(super) cltv_limits: Vec<Option<u64>>,
    /// `block_height` of `/v1/getinfo`.
    pub(super) height: u32,
    /// Hold invoices by hash: their state, and the `expiry_height` of the HTLC once one is held.
    pub(super) holds: HashMap<String, (&'static str, u32)>,
    /// Invoices added (`/v1/invoices`), by amount.
    pub(super) invoices_added: Vec<u64>,
    /// Requests it does not know: each fails the test that holds this fake ([`OneLnd`]).
    pub(super) unknown: Vec<String>,
}

/// The backend is chosen by the environment, which the whole test binary shares: one test
/// at a time has a fake LND.
static ONE_LND: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(super) async fn fake_lnd() -> (Arc<Mutex<Lnd>>, OneLnd) {
    let guard = ONE_LND.lock().await;
    let lnd = start_fake_lnd();
    (lnd.clone(), OneLnd { lnd, _guard: guard })
}

/// The one fake LND of the process, held for a test: when the test lets go of it, a request the fake did
/// not know fails the test, by its request line.
pub(super) struct OneLnd {
    lnd: Arc<Mutex<Lnd>>,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

impl Drop for OneLnd {
    fn drop(&mut self) {
        let unknown = std::mem::take(&mut self.lnd.lock().unwrap().unknown);
        if !unknown.is_empty() && !std::thread::panicking() {
            panic!("the fake LND was sent requests it does not know: {unknown:?}");
        }
    }
}

fn start_fake_lnd() -> Arc<Mutex<Lnd>> {
    let state = Arc::new(Mutex::new(Lnd::default()));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std::env::set_var("LIGHTNING_BACKEND", "lnd");
    std::env::set_var(
        "LND_REST_URL",
        format!("http://{}", l.local_addr().unwrap()),
    );
    std::env::set_var("LND_MACAROON_HEX", "00");
    std::env::set_var("LND_HTTP_TIMEOUT_SECS", "2");
    let st = state.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let (mut c, st) = (c.unwrap(), st.clone());
            std::thread::spawn(move || {
                let mut r = BufReader::new(c.try_clone().unwrap());
                let (mut line, mut len) = (String::new(), 0usize);
                if r.read_line(&mut line).is_err() {
                    return;
                }
                loop {
                    let mut x = String::new();
                    if r.read_line(&mut x).is_err() {
                        return;
                    }
                    if let Some(v) = x.to_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                    if x.trim().is_empty() {
                        break;
                    }
                }
                let mut b = vec![0; len];
                if r.read_exact(&mut b).is_err() {
                    return;
                }
                if st.lock().unwrap().down {
                    return; // the connection is dropped unanswered
                }
                let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                let b64 = |v: &serde_json::Value| {
                    use base64::{engine::general_purpose::STANDARD, Engine as _};
                    STANDARD.decode(v.as_str().unwrap()).unwrap()
                };
                let (code, body) = if path == "/v1/getinfo" {
                    let height = st.lock().unwrap().height;
                    (
                        200,
                        serde_json::json!({"identity_pubkey": "02", "block_height": height})
                            .to_string(),
                    )
                } else if path == "/v2/invoices/hodl" {
                    let req: serde_json::Value = serde_json::from_slice(&b).unwrap();
                    let hash: [u8; 32] = b64(&req["hash"]).try_into().unwrap();
                    let msats = req["value_msat"].as_str().unwrap().parse().unwrap();
                    st.lock()
                        .unwrap()
                        .holds
                        .insert(hex::encode(hash), ("OPEN", 0));
                    (
                        200,
                        serde_json::json!({"payment_request": invoice_for(hash, msats)})
                            .to_string(),
                    )
                } else if path == "/v2/invoices/settle" || path == "/v2/invoices/cancel" {
                    let req: serde_json::Value = serde_json::from_slice(&b).unwrap();
                    let (hash, to) = if path.ends_with("settle") {
                        let h = sha256::Hash::hash(&b64(&req["preimage"]));
                        (h.to_string(), "SETTLED")
                    } else {
                        (hex::encode(b64(&req["payment_hash"])), "CANCELED")
                    };
                    let mut st = st.lock().unwrap();
                    let hold = st.holds.get_mut(&hash).unwrap();
                    if hold.0 == "ACCEPTED" || to == "CANCELED" {
                        hold.0 = to;
                        (200, "{}".to_string())
                    } else {
                        (500, "{}".to_string())
                    }
                } else if line.starts_with("POST") && path == "/v1/invoices" {
                    let req: serde_json::Value = serde_json::from_slice(&b).unwrap_or_default();
                    let msats: u64 = req["value_msat"].as_str().and_then(|v| v.parse().ok()).unwrap_or(0);
                    let mut st = st.lock().unwrap();
                    st.invoices_added.push(msats);
                    let n = st.invoices_added.len() as u8;
                    (200, serde_json::json!({"payment_request": invoice_for([n; 32], msats)}).to_string())
                } else if line.starts_with("POST") && path == "/v2/router/route/estimatefee" {
                    // No route here: the caller falls back to its heuristic.
                    (200, serde_json::json!({"failure_reason": "FAILURE_REASON_NO_ROUTE"}).to_string())
                } else if line.starts_with("POST") && path == "/v1/channels/transactions" {
                    let req: serde_json::Value = serde_json::from_slice(&b).unwrap_or_default();
                    let hash = req["payment_request"]
                        .as_str()
                        .and_then(|s| s.parse::<lightning_invoice::Bolt11Invoice>().ok())
                        .map(|i| i.payment_hash().to_string())
                        .unwrap_or_default();
                    let pay = {
                        let mut st = st.lock().unwrap();
                        st.fee_limits
                            .push(req["fee_limit"]["fixed_msat"].as_str().map(str::to_string));
                        st.cltv_limits.push(req["cltv_limit"].as_u64());
                        let pay = st.pays.entry(hash.clone()).or_default();
                        if pay.becomes.is_some() {
                            pay.listed = pay.becomes;
                        }
                        pay.clone()
                    };
                    std::thread::sleep(std::time::Duration::from_secs(pay.answer_after));
                    (
                        200,
                        serde_json::json!({"payment_error": pay.error, "payment_preimage": "", "payment_hash": hash})
                            .to_string(),
                    )
                } else if let Some(hash) = path.strip_prefix("/v1/invoice/") {
                    use base64::{engine::general_purpose::STANDARD, Engine as _};
                    let pay = st.lock().unwrap().pays.get(hash).cloned();
                    let hold = st.lock().unwrap().holds.get(hash).cloned();
                    match pay {
                        _ if hold.is_some() => {
                            let (state, expiry) = hold.unwrap();
                            let htlcs = match expiry {
                                0 => vec![],
                                h => vec![serde_json::json!({"state": state, "expiry_height": h})],
                            };
                            (
                                200,
                                serde_json::json!({"state": state, "htlcs": htlcs, "r_preimage": ""})
                                    .to_string(),
                            )
                        }
                        Some(p) if p.own_invoice.is_some() || p.invoice.is_some() => {
                            let (state, paid) = p.invoice.unwrap_or(("OPEN", 0));
                            (
                                200,
                                serde_json::json!({
                                    "settled": state == "SETTLED", "state": state,
                                    "amt_paid_msat": paid.to_string(),
                                    "r_preimage": STANDARD.encode(p.own_invoice.unwrap_or([0; 32])),
                                })
                                .to_string(),
                            )
                        }
                        _ => (404, "{}".to_string()),
                    }
                } else if path.starts_with("/v1/payments") {
                    let listed: Vec<_> = st
                        .lock()
                        .unwrap()
                        .pays
                        .iter()
                        .filter_map(|(h, p)| {
                            p.listed.map(|status| {
                                serde_json::json!({
                                    "payment_hash": h, "status": status, "value_msat": "4000000",
                                    "payment_preimage": hex::encode(p.preimage.unwrap_or([0; 32])),
                                })
                            })
                        })
                        .collect();
                    (200, serde_json::json!({ "payments": listed }).to_string())
                } else {
                    // Not one of ours: a request this fake does not know was counted as a payment, and
                    // another test's invoice once failed a bridge test that way (2026-12-22). Say whose.
                    st.lock().unwrap().unknown.push(line.to_string());
                    panic!("the fake LND was sent a request it does not know: {line}");
                };
                let _ = write!(
                    c,
                    "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
            });
        }
    });
    state
}

/// An invoice of some node's for `hash`.
pub(super) fn invoice_for(hash: [u8; 32], msats: u64) -> String {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[9; 32]).unwrap();
    lightning_invoice::InvoiceBuilder::new(lightning_invoice::Currency::Regtest)
        .description("held".into())
        .payment_hash(sha256::Hash::from_byte_array(hash))
        .payment_secret(lightning_invoice::PaymentSecret([1; 32]))
        .duration_since_epoch(std::time::Duration::from_secs(now()))
        .min_final_cltv_expiry_delta(18)
        .amount_milli_satoshis(msats)
        .expiry_time(std::time::Duration::from_secs(3600))
        .build_signed(|m| {
            let m = bitcoin::secp256k1::Message::from_digest(*AsRef::<[u8; 32]>::as_ref(m));
            secp.sign_ecdsa_recoverable(&m, &sk)
        })
        .unwrap()
        .to_string()
}

struct World {
    net: TestNet,
    op: TestNode,
    id: String,
    owner: Keypair,
    deposit: [u8; 16],
    lnd: Arc<Mutex<Lnd>>,
    nonce: u64,
    /// The fee budget of the next locks.
    fee: Option<u64>,
}

impl World {
    fn request(
        &self,
        event: u8,
        action: &str,
        params: serde_json::Value,
    ) -> crate::nostr::LedgerRequest {
        crate::nostr::LedgerRequest {
            action: action.into(),
            ledger_id: self.id.clone(),
            params,
            event_id: hex::encode([event; 32]),
            sender: hex::encode(self.op.pk().x_only_public_key().0.serialize()),
            timestamp: now(),
            gift_wrap_sender: None,
            subkey_account: None,
            subkey_attestation: None,
            addressee: None,
        }
    }

    /// (balance, locked, open locks) of the payer's deposit.
    fn payer(&self) -> (u64, u64, usize) {
        let l = self.op.ledger(&self.id);
        let d = &l.state.deposits[&self.deposit];
        (
            d.balance,
            d.locked_balance,
            l.state.open_invoice_locks.len(),
        )
    }

    fn last(&self) -> LedgerOperation {
        ops(&self.op.ledger(&self.id).history)
            .last()
            .unwrap()
            .clone()
    }

    fn set(&self, preimage: [u8; 32], f: impl FnOnce(&mut Pay)) {
        let hash = sha256::Hash::hash(&preimage).to_string();
        f(self.lnd.lock().unwrap().pays.entry(hash).or_default());
    }

    /// The depositor asks the operator to pay a 4 000 000 msat invoice for `preimage`'s hash.
    async fn pay(&mut self, preimage: [u8; 32]) -> (bool, Option<String>, Option<String>) {
        self.pay_for(preimage, 4_000_000).await
    }

    async fn pay_for(
        &mut self,
        preimage: [u8; 32],
        msats: u64,
    ) -> (bool, Option<String>, Option<String>) {
        let hash = sha256::Hash::hash(&preimage);
        let secp = Secp256k1::new();
        let invoice = invoice_for(hash.to_byte_array(), msats);
        self.nonce += 1;
        let lock = LedgerOperation::InvoiceLock {
            deposit_id: self.deposit,
            amount: msats,
            payment_id: hash.to_byte_array(),
            sequence_number: 0,
            nonce: self.nonce,
            expiry: 100_000,
            timeout_height: None,
            fee: self.fee,
            witness: deposits_core::types::DescriptorWitness { stack: vec![] },
            commitment: None,
        };
        let sh = deposits_core::dep16::operations::operation_sighash(&lock).unwrap();
        let sig = secp
            .sign_ecdsa(
                &bitcoin::secp256k1::Message::from_digest(sh),
                &self.owner.secret_key(),
            )
            .serialize_compact()
            .to_vec();
        let witness = deposits_core::types::DescriptorWitness { stack: vec![sig] };
        let r = self.request(
            self.nonce as u8,
            "pay_invoice",
            serde_json::json!({
                "descriptor": format!("pk({})", self.owner.public_key()), "invoice": invoice,
                "payment_hash": hash.to_string(), "amount_msats": msats, "nonce": self.nonce,
                "expiry": 100_000, "witness": witness, "fee_msats": self.fee,
            }),
        );
        self.op.node.process_pay_invoice_request(&r).await
    }

    async fn sweep(&self) {
        self.op.node.auto_complete_outbound_payments().await;
    }

    /// The `timeout_height` of the newest `InvoiceLock` in the history.
    fn timeout_of_last_lock(&self) -> u32 {
        ops(&self.op.ledger(&self.id).history)
            .iter()
            .rev()
            .find_map(|o| match o {
                LedgerOperation::InvoiceLock { timeout_height, .. } => *timeout_height,
                _ => None,
            })
            .unwrap()
    }

    fn timeout_of(&self, preimage: [u8; 32]) -> u32 {
        let hash = sha256::Hash::hash(&preimage).to_byte_array();
        self.op.ledger(&self.id).state.open_invoice_locks[&hash]
            .timeout_height
            .unwrap()
    }
}

pub(super) fn open_deposit(c: &mut Chain, by: &Keypair, owner: &Keypair) -> [u8; 16] {
    let descriptor = format!("pk({})", owner.public_key());
    let deposit_id = deposits_core::compute_deposit_id(&descriptor);
    c.push(
        by,
        LedgerOperation::DepositOpen {
            deposit_id,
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
        },
        30,
        &[],
    );
    deposit_id
}

/// One node, one fake LND, the scenarios in turn (the backend is chosen by the environment,
/// which the whole test binary shares).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lock_is_released_only_on_a_definitive_failure() {
    let (lnd, _one) = fake_lnd().await;
    let net = TestNet::new(100).await;
    let mut op = net.node(1).await;
    let mut c = Chain::open(&op.kp, "bcrt1qopen", RES, RES);
    let owner = kp(99);
    let payee = kp(98);
    let deposit = open_deposit(&mut c, &op.kp, &owner);
    let payee_deposit = open_deposit(&mut c, &op.kp, &payee);
    let id = hex::encode(c.id);
    op.hold(&c);
    op.start().await;
    let mut w = World {
        net,
        op,
        id,
        owner,
        deposit,
        lnd,
        nonce: 0,
        fee: None,
    };
    let seed = w.request(
        0xaa,
        "deposit_credit",
        serde_json::json!({"deposit_id": hex::encode(deposit), "amount_msats": 50_000_000, "invoice_id": "seed"}),
    );
    w.op.node.handle_ledger_request(seed).await;
    assert_eq!(w.payer(), (50_000_000, 0, 0));
    let mut balance = 50_000_000;

    // 1. The reviewer's first way in. The payee holds the HTLC, so LND's pay call does not
    //    answer and our request times out. The payment is in flight: no refund.
    let held = [7u8; 32];
    w.set(held, |p| {
        p.answer_after = 5;
        p.becomes = Some("IN_FLIGHT");
    });
    let (ok, _, why) = w.pay(held).await;
    assert!(
        !ok && why.as_deref().unwrap_or("").contains("Payment timeout"),
        "{why:?}"
    );
    assert_eq!(
        w.payer(),
        (balance, 4_000_000, 1),
        "our timeout is not the payment's failure"
    );
    assert!(matches!(w.last(), LedgerOperation::InvoiceLock { .. }));

    // 2. The second way in. The lock's timeout passes with the HTLC still held: no refund,
    //    whatever the height.
    let timeout = w.timeout_of(held);
    w.net.mine(timeout - 100 + 20, &[&w.op]);
    w.sweep().await;
    assert_eq!(
        w.payer(),
        (balance, 4_000_000, 1),
        "a height is not the payment's failure"
    );

    // 3. Nor with the Lightning node unreachable, past the timeout.
    w.lnd.lock().unwrap().down = true;
    w.sweep().await;
    assert_eq!(
        w.payer(),
        (balance, 4_000_000, 1),
        "an unreachable backend is not a failure"
    );
    w.lnd.lock().unwrap().down = false;

    // 4. A backend that has since forgotten a payment we saw in flight: still no refund.
    w.set(held, |p| p.listed = None);
    w.sweep().await;
    assert_eq!(
        w.payer(),
        (balance, 4_000_000, 1),
        "forgotten is not never sent"
    );

    // While it is out, a second request to pay the same invoice (a new nonce, so a new lock)
    // is refused before anything is locked: one payment per hash.
    w.set(held, |p| p.listed = Some("IN_FLIGHT"));
    let (ok, _, why) = w.pay(held).await;
    assert!(!ok && why.unwrap().contains("already being paid"));
    assert_eq!(
        w.payer(),
        (balance, 4_000_000, 1),
        "no second lock for a payment in flight"
    );

    // The payee settles at last: the payment is paid for, once.
    w.set(held, |p| {
        p.listed = Some("SUCCEEDED");
        p.preimage = Some(held);
    });
    w.sweep().await;
    balance -= 4_000_000;
    assert_eq!(w.payer(), (balance, 0, 0));
    assert!(
        matches!(w.last(), LedgerOperation::InvoiceFulfill { preimage, .. } if preimage == held)
    );

    // Nor is an invoice the backend has already paid locked for again: the backend would
    // refuse to send, and its record of the first payment would then settle the second lock.
    let (ok, _, why) = w.pay(held).await;
    assert!(!ok && why.unwrap().contains("already paid"));
    assert_eq!(
        w.payer(),
        (balance, 0, 0),
        "no second debit for the one payment"
    );
    // And nothing is locked while the backend cannot be asked.
    w.lnd.lock().unwrap().down = true;
    let (ok, _, why) = w.pay([20u8; 32]).await;
    assert!(!ok && why.unwrap().contains("unavailable"));
    assert_eq!(w.payer(), (balance, 0, 0));
    w.lnd.lock().unwrap().down = false;

    // 5. A definitive failure on the backend's record releases the lock.
    let failed = [8u8; 32];
    w.set(failed, |p| {
        p.answer_after = 5;
        p.becomes = Some("IN_FLIGHT");
    });
    w.pay(failed).await;
    assert_eq!(w.payer(), (balance, 4_000_000, 1));
    w.set(failed, |p| p.listed = Some("FAILED"));
    w.sweep().await;
    assert_eq!(w.payer().1, 0, "FAILED on the backend's record releases it");
    assert!(matches!(w.last(), LedgerOperation::InvoiceFail { .. }));

    // 5a. A retry of that failed payment whose dispatch we get no answer to: the FAILED the
    //     backend lists may be the first attempt's, so it decides nothing until the backend
    //     shows it took the retry up, or the invoice has expired.
    w.set(failed, |p| p.becomes = None);
    let (ok, _, _) = w.pay(failed).await;
    assert!(!ok);
    assert_eq!(
        w.payer().1,
        4_000_000,
        "a stale FAILED does not release a retry"
    );
    w.sweep().await;
    assert_eq!(w.payer().1, 4_000_000);
    w.set(failed, |p| p.listed = Some("IN_FLIGHT"));
    w.sweep().await;
    w.set(failed, |p| p.listed = Some("FAILED"));
    w.sweep().await;
    assert_eq!(w.payer().1, 0, "taken up, then failed: released");

    // 6. The backend answers the request with an error and has no record of it: never sent,
    //    released at once.
    let refused = [10u8; 32];
    w.set(refused, |p| p.error = "invoice expired");
    w.fee = Some(40_000);
    let (ok, _, why) = w.pay(refused).await;
    w.fee = None;
    assert!(!ok && why.unwrap().contains("invoice expired"));
    assert_eq!(
        w.lnd.lock().unwrap().fee_limits.last().unwrap().as_deref(),
        Some("40000"),
        "routing is capped at the depositor's fee budget (DEP-10 step 3)"
    );
    // And its timelock ends before the lock does: the invoice's hour is 6 blocks, the lock
    // 6 + 432 from the tip, the route may carry 6 fewer.
    assert_eq!(
        w.lnd.lock().unwrap().cltv_limits.last().unwrap(),
        &Some(432)
    );
    assert_eq!(w.timeout_of_last_lock(), w.net.chain.tip() + 438);
    assert_eq!(
        w.payer().1,
        0,
        "refused by the backend, unknown to it: released"
    );
    assert!(matches!(w.last(), LedgerOperation::InvoiceFail { .. }));
    balance = w.payer().0;

    // 6a. The same nonce for another fee, as a wallet signs that changes its terms: the first was
    //     taken, so this one is not, though its money has come back.
    w.nonce -= 1;
    w.fee = Some(50_000);
    let sent = w.lnd.lock().unwrap().fee_limits.len();
    let (ok, _, why) = w.pay(refused).await;
    w.fee = None;
    let why = why.unwrap();
    assert!(!ok && why.to_lowercase().contains("nonce"), "{why}");
    assert_eq!((w.payer(), w.lnd.lock().unwrap().fee_limits.len()), ((balance, 0, 0), sent));

    // 7. The backend answers with an error, yet lists the payment in flight: no refund.
    let transit = [11u8; 32];
    w.set(transit, |p| {
        p.error = "payment is in transition";
        p.becomes = Some("IN_FLIGHT");
    });
    let (ok, _, _) = w.pay(transit).await;
    assert!(!ok);
    assert_eq!(
        w.payer(),
        (balance, 4_000_000, 1),
        "an error beside a payment in flight"
    );
    w.set(transit, |p| p.listed = Some("FAILED"));
    w.sweep().await;
    assert_eq!(w.payer().1, 0);

    // 8. Our request times out and the backend has no record of the hash. Unknown: the lock
    //    waits. Only once its timeout (past the invoice's expiry) is behind us, with still no
    //    record ever seen, is it released: nothing was sent and nothing can be now.
    let unknown = [12u8; 32];
    let mut balance = w.payer().0;
    w.set(unknown, |p| p.answer_after = 5);
    let (ok, _, _) = w.pay(unknown).await;
    assert!(!ok);
    assert_eq!(w.payer(), (balance, 4_000_000, 1), "unknown is not failed");
    w.sweep().await;
    assert_eq!(w.payer(), (balance, 4_000_000, 1));
    let timeout = w.timeout_of(unknown);
    w.net.mine(timeout - w.net.chain.tip() + 1, &[&w.op]);
    w.sweep().await;
    assert_eq!(
        w.payer().1,
        0,
        "never sent, and past the invoice's expiry: released"
    );
    assert!(matches!(w.last(), LedgerOperation::InvoiceFail { .. }));
    balance = w.payer().0;

    // 9. A payment to an invoice of our own, for another deposit of this ledger: one update
    //    debits the payer and credits the payee, with the invoice's real preimage.
    let own = [13u8; 32];
    let own_hash = sha256::Hash::hash(&own).to_byte_array();
    let ledger_id = w.id.clone();
    let invoice = |deposit_id| super::PendingInvoice {
        ledger_id: ledger_id.clone(),
        deposit_id,
        descriptor: format!("pk({})", payee.public_key()),
        amount_msat: 4_000_000,
        invoice: "lnbcrt-own".into(),
        created_at: now(),
        payment_hash_hex: hex::encode(own_hash),
        expires_at: now() + 3600,
        by_owner: false,
    };
    // 9a. It cannot be credited (the invoice names a deposit the ledger does not hold): nothing
    //     is committed. The payer is not debited, and the invoice is kept.
    w.set(own, |p| p.own_invoice = Some(own));
    w.op.node
        .pending_invoices
        .lock()
        .unwrap()
        .insert(own_hash, invoice([0xee; 16]));
    let before = w.op.ledger(&w.id).history.len();
    let (ok, _, _) = w.pay(own).await;
    assert!(!ok);
    assert_eq!(
        w.payer(),
        (balance, 4_000_000, 1),
        "the payer is not debited when the payee cannot be credited"
    );
    assert_eq!(
        w.op.ledger(&w.id).history.len(),
        before + 1,
        "only the lock was committed"
    );
    assert!(
        w.op.node
            .pending_invoices
            .lock()
            .unwrap()
            .contains_key(&own_hash),
        "the invoice is kept"
    );
    // 9a'. Nor does an invoice of the payer's own making, with the same hash and for less.
    let cheap = [16u8; 32];
    let cheap_hash = sha256::Hash::hash(&cheap).to_byte_array();
    w.set(cheap, |p| p.own_invoice = Some(cheap));
    let mut inv = invoice(payee_deposit);
    inv.payment_hash_hex = hex::encode(cheap_hash);
    w.op.node
        .pending_invoices
        .lock()
        .unwrap()
        .insert(cheap_hash, inv);
    for msats in [1, 3_999_999, 4_000_001] {
        let (ok, got, why) = w.pay_for(cheap, msats).await;
        assert!(!ok && got.is_none(), "{got:?}");
        assert!(why.unwrap().contains("own invoice for 4000000 msat"));
    }
    assert_eq!(w.payer(), (balance, 4_000_000, 1), "nothing more is locked");
    // 9b. Repaired (the invoice names the payee's deposit), the sweep settles both sides at once.
    w.op.node
        .pending_invoices
        .lock()
        .unwrap()
        .insert(own_hash, invoice(payee_deposit));
    w.sweep().await;
    balance -= 4_000_000;
    assert_eq!(w.payer(), (balance, 0, 0));
    assert_eq!(
        w.op.ledger(&w.id).state.deposits[&payee_deposit].balance,
        4_000_000
    );
    assert_eq!(
        w.op.ledger(&w.id).history.len(),
        before + 2,
        "one update for both sides"
    );
    match w.last() {
        LedgerOperation::Batch(inner) => assert!(matches!(
            inner.as_slice(),
            [LedgerOperation::InvoiceFulfill { preimage, .. }, LedgerOperation::InvoiceCredit { .. }] if *preimage == own
        )),
        other => panic!("not a batch: {other:?}"),
    }
    assert!(
        !w.op
            .node
            .pending_invoices
            .lock()
            .unwrap()
            .contains_key(&own_hash),
        "and only then is the invoice dropped"
    );
    // 9c. Without the invoice's preimage it cannot be settled here, and nothing is locked: no
    //     all-zero preimage, no lock that could only wait.
    let blind = [14u8; 32];
    let blind_hash = sha256::Hash::hash(&blind).to_byte_array();
    let mut inv = invoice(payee_deposit);
    inv.payment_hash_hex = hex::encode(blind_hash);
    w.op.node
        .pending_invoices
        .lock()
        .unwrap()
        .insert(blind_hash, inv);
    let (ok, _, why) = w.pay(blind).await;
    assert!(!ok && why.unwrap().contains("cannot be settled"));
    assert_eq!(
        w.payer(),
        (balance, 0, 0),
        "nothing locked without the preimage"
    );
    // 9d. A lock for our own invoice whose invoice is gone meanwhile (it expired, or was paid
    //     over Lightning by someone else): released, whatever the backend lists for the hash.
    let gone = [15u8; 32];
    let gone_hash = sha256::Hash::hash(&gone).to_byte_array();
    let mut inv = invoice([0xee; 16]);
    inv.payment_hash_hex = hex::encode(gone_hash);
    w.set(gone, |p| p.own_invoice = Some(gone));
    w.op.node
        .pending_invoices
        .lock()
        .unwrap()
        .insert(gone_hash, inv);
    w.pay(gone).await;
    assert_eq!(w.payer(), (balance, 4_000_000, 1));
    w.op.node
        .pending_invoices
        .lock()
        .unwrap()
        .remove(&gone_hash);
    w.set(gone, |p| {
        p.listed = Some("SUCCEEDED");
        p.preimage = Some(gone);
    });
    w.sweep().await;
    assert_eq!(w.payer().1, 0);
    assert!(
        matches!(w.last(), LedgerOperation::InvoiceFail { .. }),
        "not fulfilled from the invoice's own record"
    );
}

/// CLN lists every attempt of a payment. One that succeeded decides it; else one pending; only
/// if every attempt failed is the payment failed.
#[test]
fn a_payment_is_decided_over_all_its_listed_attempts() {
    use crate::lightning_backend::{PaymentInfo, PaymentStatus::*};
    let p = |status, preimage: Option<&str>| PaymentInfo {
        id: "ab".into(),
        status,
        amount_msat: None,
        preimage_hex: preimage.map(|s| s.to_string()),
    };
    let decide =
        |ps: &[PaymentInfo]| super::ln_settle::decisive(ps, "AB").map(|p| p.status.clone());
    assert_eq!(decide(&[]), None);
    assert_eq!(decide(&[p(Failed, None)]), Some(Failed));
    assert_eq!(
        decide(&[p(Failed, None), p(Pending, None)]),
        Some(Pending),
        "a failed part beside a pending one"
    );
    assert_eq!(decide(&[p(Pending, None), p(Failed, None)]), Some(Pending));
    assert_eq!(
        decide(&[p(Failed, None), p(Succeeded, Some("00")), p(Pending, None)]),
        Some(Succeeded)
    );
    let other = PaymentInfo {
        id: "cd".into(),
        ..p(Failed, None)
    };
    assert_eq!(decide(&[other]), None);
}
