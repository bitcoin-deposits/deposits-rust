//! deposits-bridge — LN ↔ ledger bridge daemon (DEP-10 §Lightning)
//!
//! Runs the two HTLC-bridge flows against a deposit the bridge holds on one
//! or more ledgers:
//!
//! 1. **Receive** (DEP-10 §Receive): wallet sends `issue_hold_invoice` with a
//!    payment hash H it controls the preimage for; we issue a BOLT-11 hold
//!    invoice for `X + service_fee + transfer_fee`; when the HTLC parks we
//!    MEASURE the hold window from the held HTLC's CLTV expiry and submit a
//!    `TransferLock` (sha256(H), timeout = htlc_expiry − Δ) to the wallet's
//!    deposit; the wallet's on-ledger reveal of `r` is read off the ledger's
//!    verified chain and used to settle the upstream HTLC.
//! 2. **Pay** (DEP-10 §Pay): wallet asks `quote_invoice` for an external
//!    BOLT-11; we quote a service fee; the wallet TransferLocks
//!    `invoice_amount + service_fee` to our deposit with the invoice's
//!    payment hash; we pay the invoice, learn `r`, and `TransferComplete`.
//!
//! The hold window is measured, never assumed (DEP-10 §"Hold windows"):
//! `T_ledger = htlc_expiry_height − BRIDGE_SETTLE_MARGIN_BLOCKS`.
//!
//! What the ledger says is read off its VERIFIED chain (`LedgerView`, the wallet's
//! reader) and nothing else: a relay carries whatever anyone publishes, and a
//! response is matched to its request by a public id. A forged `TransferLock`
//! must not make the bridge pay, nor a forged `TransferFail` make it release
//! an HTLC, nor a forged answer make it believe a claim landed. Every step
//! that cannot be taken back (a lock sent, an invoice paid) is on disk first.
//!
//! Usage:
//!   deposits-bridge \
//!     --relay ws://localhost:7801 \
//!     --ledgers-relay ws://localhost:17779 \
//!     --network regtest \
//!     --node bridge:~/.deposits-bridge
//!
//! Env: LIGHTNING_BACKEND (ldk|lnd|cln), BRIDGE_RECEIVE_FEE_FIXED_MSATS,
//! BRIDGE_RECEIVE_FEE_BPS, BRIDGE_PAY_FEE_FIXED_MSATS, BRIDGE_PAY_FEE_BPS,
//! BRIDGE_HOLD_WINDOW_BLOCKS, BRIDGE_API_PORT.

use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::secp256k1::rand::rngs::OsRng;
use bitcoin::secp256k1::rand::RngCore;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use deposits_core::types::PendingTransfer;
use deposits_core::{compute_deposit_id, LedgerOperation};
use deposits_node::lightning_backend::{self, HoldInvoiceState, LightningBackend};
use deposits_node::nostr::{
    NostrTransport, TAG_EVENT_REF, TAG_LEDGER_ID, TAG_LEDGER_REQ, TAG_PUBKEY, TAG_SEQUENCE,
};
use deposits_wallet::wallet_cli::view::LedgerView;
use nostr_sdk::prelude::*;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot};

const KIND_LEDGER_REQUEST: u16 = 20101;
const KIND_LEDGER_RESPONSE: u16 = 20102;
const KIND_LEDGER_ADVERTISE: u16 = 39100;
const KIND_BRIDGE_ADVERTISE: u16 = 39104; // 39103 is KIND_SWAP_ADVERTISE

/// Δ — the bridge's scrape-reveal-and-settle margin between the on-ledger
/// lock timeout and the measured HTLC expiry (DEP-10 §"Hold windows").
const BRIDGE_SETTLE_MARGIN_BLOCKS: u32 = 6;
/// Receive direction: a lock that would leave the wallet fewer blocks than this to reveal in is
/// not made (the wallet refuses to reveal into less), and the HTLC goes back to its payer.
const MIN_REVEAL_BLOCKS: u32 = 6;
/// Pay direction: the Lightning payment's timelock ends this many blocks before the lock's
/// `timeout_height`, so that its preimage or its failure is known while the lock can still
/// be claimed. An HTLC that is not resolved by its expiry is resolved on chain: the channel is
/// closed (2 blocks' grace), the commitment and then the timeout have to confirm, and until they
/// do the payee can still take it and reveal. BOLT 2 reckons 12 blocks for a transaction to
/// confirm and 2 for a reorganisation. (6 left a payee that went to chain at the expiry a few
/// blocks of slow confirmation away from the refund and the payment both.)
const PAY_RESOLVE_MARGIN_BLOCKS: u32 = 18;
/// Pay direction: a lock that leaves the route fewer blocks than this is not paid.
const MIN_PAY_CLTV_BLOCKS: u32 = 9;
/// Pay direction: the least window any lock must leave.
const MIN_LOCK_WINDOW_BLOCKS: u32 = PAY_RESOLVE_MARGIN_BLOCKS + MIN_PAY_CLTV_BLOCKS;
/// Pay direction: what a quote asks for the route's hops between us and the payee, beside the
/// invoice's own final delta (an LND hop asks 80, a CLN hop 34).
const ROUTE_BLOCKS: u32 = 80;
/// LND pads the final delta by this much.
const FINAL_DELTA_PAD: u32 = 3;
/// The longest window a quote may ask: the wallet pads it, and a quorum's default cap on a
/// transfer's timeout is 1008 blocks.
const MAX_LOCK_WINDOW_BLOCKS: u32 = 984;
/// How long a stored pay quote stays matchable against an inbound lock.
const QUOTE_RETENTION_SECS: u64 = 600;
/// `quote_expiry_secs` advertised to wallets in quote responses.
const QUOTE_VALID_SECS: u64 = 120;
/// Receive amount bounds advertised in the Kind 39104 ad and enforced on
/// `issue_hold_invoice` requests.
const RECEIVE_MIN_AMOUNT_MSATS: u64 = 1000;
const RECEIVE_MAX_AMOUNT_MSATS: u64 = 100_000_000;
/// BOLT-11 invoice expiry for hold invoices (payer's window to start paying).
const HOLD_INVOICE_EXPIRY_SECS: u32 = 3600;
/// How often the pay direction asks the node for a payment's outcome, and retries a claim.
const PAY_POLL: Duration = Duration::from_millis(if cfg!(test) { 20 } else { 2000 });
/// How often the ledgers we have something open on are read, and every receive is stepped.
const POLL_INTERVAL: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 3000 });
/// Ad republish interval.
const AD_REPUBLISH_SECS: u64 = 600;

// ─── Hex serde helpers ──────────────────────────────────────────────────────

mod hex32 {
    pub fn serialize<S: serde::Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s: String = serde::Deserialize::deserialize(d)?;
        let b = hex::decode(&s).map_err(serde::de::Error::custom)?;
        b.try_into()
            .map_err(|_| serde::de::Error::custom("expected 32 bytes"))
    }
}

mod hex16 {
    pub fn serialize<S: serde::Serializer>(v: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        let s: String = serde::Deserialize::deserialize(d)?;
        let b = hex::decode(&s).map_err(serde::de::Error::custom)?;
        b.try_into()
            .map_err(|_| serde::de::Error::custom("expected 16 bytes"))
    }
}

// ─── Data Types ─────────────────────────────────────────────────────────────

struct NodeConfig {
    name: String,
    seed: [u8; 32],
    data_dir: PathBuf,
}

#[derive(Clone)]
struct AgentDeposit {
    alias: String,
    ledger_id: String,
    deposit_id: [u8; 16],
    deposit_id_hex: String,
    keypair: Keypair,
    balance_msats: i64,
    /// Operator's transfer fee (bridge pays this on outbound locks)
    operator_fee_fixed_msats: u64,
    operator_fee_rate_bps: u16,
}

/// Bridge service fees (the bridge's own margin, captured via the BOLT-11
/// spread — DEP-10 §Lightning) plus the advertised typical hold window.
#[derive(Clone, Copy)]
struct BridgeFees {
    receive_fixed_msats: u64,
    receive_rate_bps: u64,
    pay_fixed_msats: u64,
    pay_rate_bps: u64,
    hold_window_blocks: u32,
}

/// Receive-direction state machine (DEP-10 §Receive). Persisted to the
/// bridge state file on every transition for crash recovery.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
enum ReceiveState {
    /// Hold invoice issued; waiting for the payer's HTLC to park.
    AwaitingHtlc,
    /// A `TransferLock` is signed and may have been sent: whether it is on the ledger is the
    /// ledger's to say. It is sent again as it stands until it is there. Never a second one:
    /// the one preimage opens them all. (A lost answer had the next poll lock again under a new
    /// transfer id, every three seconds, and the wallet's one reveal completed each.)
    Locking {
        #[serde(with = "hex32")]
        transfer_id: [u8; 32],
        t_ledger: u32,
        /// Past this height no ledger takes the operation.
        op_expiry: u32,
        /// The signed request.
        request: serde_json::Value,
    },
    /// TransferLock on the ledger; waiting for the wallet's reveal.
    Locked {
        #[serde(with = "hex32")]
        transfer_id: [u8; 32],
        t_ledger: u32,
        /// The ledger's `TransferFail` for this lock was seen: the wallet can no longer
        /// complete it, and the upstream HTLC goes back to the payer.
        #[serde(default)]
        failed_on_ledger: bool,
        /// What the wallet revealed: the ledger has paid it, and the settle is owed to us.
        #[serde(default)]
        preimage: Option<[u8; 32]>,
    },
    /// Preimage scraped off Kind 9100 and upstream HTLC settled.
    Settled,
    /// The lock failed on the ledger, or never was made; hold invoice canceled.
    Cancelled,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PendingReceive {
    #[serde(with = "hex32")]
    payment_hash: [u8; 32],
    ledger_id: String,
    #[serde(with = "hex16")]
    wallet_deposit_id: [u8; 16],
    /// X — what the wallet receives on-ledger.
    amount_x_msats: u64,
    service_fee_msats: u64,
    transfer_fee_msats: u64,
    bolt11: String,
    state: ReceiveState,
}

/// Pay-direction state machine (DEP-10 §Pay). Persisted alongside the
/// receive table: a crash between "paid the invoice" and "claimed the lock"
/// would otherwise eat the payment — the lock refunds, the sats are gone.
/// On restart, LockSeen/Paying entries are re-driven through `execute_pay`,
/// which checks for an existing preimage before paying (LN nodes dedup by
/// payment_hash, so the retry can't double-spend).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct QuotedPay {
    #[serde(with = "hex32")]
    payment_hash: [u8; 32],
    bolt11: String,
    ledger_id: String,
    invoice_amount_msats: u64,
    service_fee_msats: u64,
    /// Unix seconds (Instant doesn't survive a restart).
    quoted_at_unix: u64,
    /// The window the quote asked of the lock.
    #[serde(default = "min_lock_window")]
    min_window_blocks: u32,
    state: PayState,
}

fn min_lock_window() -> u32 {
    MIN_LOCK_WINDOW_BLOCKS
}

impl QuotedPay {
    fn age(&self) -> Duration {
        Duration::from_secs(now_unix().saturating_sub(self.quoted_at_unix))
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
enum PayState {
    Quoted,
    LockSeen {
        transfer_id: [u8; 32],
        amount_msats: u64,
        /// The lock's `timeout_height` (0 in a state file from before it was kept: such a
        /// pay is not sent again, only followed).
        #[serde(default)]
        timeout_height: u32,
    },
    Paying {
        transfer_id: [u8; 32],
        #[serde(default)]
        timeout_height: u32,
    },
    /// The invoice is paid: the claim is owed to us for as long as the lock is there.
    Claiming {
        transfer_id: [u8; 32],
        #[serde(default)]
        timeout_height: u32,
        preimage: [u8; 32],
    },
    Completed,
    Failed(String),
}

/// Where one of our transfers stands on its ledger's verified chain.
#[derive(Debug, Clone, PartialEq)]
enum LockOutcome {
    /// The chain cannot be read: nothing is known.
    Unread,
    /// Not on the chain as far as it was read.
    Absent,
    Pending,
    /// Completed, with what its witness revealed.
    Completed(Option<[u8; 32]>),
    /// Refunded to its sender.
    Failed,
}

/// The ledger side of a swap: what the verified chain says, and the two requests we send. The
/// answer to a request decides nothing: whether it landed is the chain's to say.
trait LedgerSide: Send + Sync + 'static {
    fn outcome(
        &self,
        ledger_id: &str,
        transfer_id: &[u8; 32],
    ) -> impl Future<Output = LockOutcome> + Send;
    /// A lock `source` ever made on the chain behind `sha256(hash)`. `Err`: it cannot be read.
    fn own_lock(
        &self,
        ledger_id: &str,
        source: &[u8; 16],
        hash: &[u8; 32],
    ) -> impl Future<Output = Result<Option<[u8; 32]>, String>> + Send;
    fn send_lock(
        &self,
        ledger_id: &str,
        request: serde_json::Value,
    ) -> impl Future<Output = Result<(), String>> + Send;
    fn send_complete(
        &self,
        ledger_id: &str,
        transfer_id: &[u8; 32],
        preimage: &[u8; 32],
    ) -> impl Future<Output = Result<(), String>> + Send;
}

struct Config {
    relay: String,
    ledgers_relay: String,
    network: bitcoin::Network,
    nodes: Vec<NodeConfig>,
    fees: BridgeFees,
    api_port: u16,
}

/// On-disk state file format (`<data_dir>/bridge-state.json`):
/// `{ "seen_hashes": [...], "receives": [...], "pays": [...] }`
/// (`pays` added later — default tolerates older files).
#[derive(serde::Serialize, serde::Deserialize, Default)]
struct PersistedState {
    seen_hashes: Vec<String>,
    receives: Vec<PendingReceive>,
    #[serde(default)]
    pays: Vec<QuotedPay>,
}

#[derive(Default)]
struct BridgeStats {
    receives_settled: std::sync::atomic::AtomicU64,
    receives_cancelled: std::sync::atomic::AtomicU64,
    pays_completed: std::sync::atomic::AtomicU64,
    pays_failed: std::sync::atomic::AtomicU64,
}

struct SharedState {
    deposits: Vec<AgentDeposit>,
    receives: Mutex<Vec<PendingReceive>>,
    pays: Mutex<HashMap<[u8; 32], QuotedPay>>,
    seen_hashes: Mutex<HashSet<[u8; 32]>>,
    state_file: PathBuf,
    writing: Mutex<()>,
    stats: BridgeStats,
    started_at: Instant,
    fees: BridgeFees,
    holds_supported: bool,
    /// Whether the Lightning backend can bound a payment's timelock: without it the pay
    /// direction is not offered (an unbounded payment can outlast the wallet's lock).
    pays_bounded: bool,
}

impl SharedState {
    /// Write the receive table + pay table + seen-hash set to the state
    /// file. Called on every state transition (crash recovery: reload +
    /// resume). Returns whether it is on disk: a step that cannot be taken
    /// back is not taken before it is.
    #[must_use]
    fn persist(&self) -> bool {
        // One writer at a time, and the snapshot inside: of two at once the older could land last.
        let _one = self.writing.lock().unwrap();
        let doc = PersistedState {
            seen_hashes: self
                .seen_hashes
                .lock()
                .unwrap()
                .iter()
                .map(hex::encode)
                .collect(),
            receives: self.receives.lock().unwrap().clone(),
            pays: self.pays.lock().unwrap().values().cloned().collect(),
        };
        let json = match serde_json::to_string_pretty(&doc) {
            Ok(j) => j,
            Err(e) => {
                eprintln!("[STATE] serialize failed: {}", e);
                return false;
            }
        };
        if let Err(e) = deposits_node::write_durably(&self.state_file, json.as_bytes()) {
            eprintln!(
                "[STATE] persist to {} failed: {}",
                self.state_file.display(),
                e
            );
            return false;
        }
        true
    }

    /// Whether a ledger has anything for us to look for on it.
    fn has_work(&self, ledger_id: &str) -> bool {
        self.receives.lock().unwrap().iter().any(|r| {
            r.ledger_id == ledger_id
                && !matches!(r.state, ReceiveState::Settled | ReceiveState::Cancelled)
        }) || self.pays.lock().unwrap().values().any(|q| {
            q.ledger_id == ledger_id
                && match q.state {
                    PayState::Quoted => !quote_expired(q.age()),
                    PayState::Completed | PayState::Failed(_) => false,
                    _ => true,
                }
        })
    }
}

/// The state file, or why it cannot be read. A bridge that started without the swaps it is in
/// the middle of would never settle or claim them, so a file that does not read is not passed over.
fn load_persisted_state(path: &PathBuf) -> Result<PersistedState, String> {
    if !path.exists() {
        return Ok(PersistedState::default());
    }
    std::fs::read_to_string(path)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str::<PersistedState>(&s).map_err(|e| e.to_string()))
        .map_err(|e| {
            format!(
                "cannot read {}: {e}. It holds the swaps in flight; repair it, or move it away \
                 if there are none",
                path.display()
            )
        })
}

// ─── Pure helpers (unit-tested below) ───────────────────────────────────────

/// Service fee = fixed + amount · bps / 10_000, computed in u128 to avoid
/// overflow on large amounts.
fn service_fee_msats(fixed_msats: u64, rate_bps: u64, amount_msats: u64) -> u64 {
    let proportional = (amount_msats as u128 * rate_bps as u128) / 10_000;
    fixed_msats.saturating_add(u64::try_from(proportional).unwrap_or(u64::MAX))
}

/// Derive the on-ledger lock timeout from the measured height at which the node lets the HTLC go
/// (DEP-10 §Receive step 3). A backend that does not say when that is gives nothing to lock
/// against: no lock is made. (It was guessed: the tip + 12.)
fn derive_t_ledger(htlc_expiry_height: u32) -> u32 {
    htlc_expiry_height.saturating_sub(BRIDGE_SETTLE_MARGIN_BLOCKS)
}

/// The window a quote asks of the lock: the payee's own final delta, room for the route before
/// it, and the margin after it. `None`: more than any ledger would take.
fn pay_window(min_final_cltv_expiry_delta: u64) -> Option<u32> {
    let window = u32::try_from(min_final_cltv_expiry_delta)
        .ok()?
        .checked_add(PAY_RESOLVE_MARGIN_BLOCKS + FINAL_DELTA_PAD + ROUTE_BLOCKS)?;
    (window <= MAX_LOCK_WINDOW_BLOCKS).then_some(window)
}

/// First-use registration of a payment hash. Returns false when the hash was
/// already seen — re-using H across invoices would let an old on-ledger
/// reveal settle a new HTLC (DEP-04 §"Bridge request envelopes").
fn register_payment_hash(seen: &mut HashSet<[u8; 32]>, hash: [u8; 32]) -> bool {
    seen.insert(hash)
}

/// Whether a stored pay quote is still matchable against an inbound lock.
fn quote_expired(age: Duration) -> bool {
    age >= Duration::from_secs(QUOTE_RETENTION_SECS)
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let b = hex::decode(s).ok()?;
    b.try_into().ok()
}

fn parse_hex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let b = hex::decode(s).ok()?;
    b.try_into().ok()
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

// ─── Transport (adapted from htlc-agent) ────────────────────────────────────

struct AgentTransport {
    client: Client,
    keys: Keys,
    pending_responses: Arc<Mutex<HashMap<String, oneshot::Sender<ResponseData>>>>,
}

#[derive(Debug, Clone)]
struct ResponseData {
    success: bool,
    error: Option<String>,
    result: Option<serde_json::Value>,
}

/// An issue_hold_invoice / quote_invoice request addressed to us.
#[derive(Debug)]
struct BridgeRequest {
    event_id: String,
    /// `#l` tag from the request — echoed on the response so wallets
    /// with a per-ledger response filter (relay-side `#l`) see it.
    ledger_id: String,
    action: String,
    params: serde_json::Value,
}

impl AgentTransport {
    async fn new(
        secret_key: SecretKey,
        relay_urls: &[String],
        ledger_ids: &[String],
    ) -> Result<(Self, mpsc::Receiver<BridgeRequest>), Box<dyn std::error::Error>> {
        let secret_bytes = secret_key.secret_bytes();
        let nostr_secret = nostr_sdk::SecretKey::from_slice(&secret_bytes)
            .map_err(|e| format!("Invalid key: {}", e))?;
        let keys = Keys::new(nostr_secret);

        let opts = Options::default().notification_channel_size(65536);
        let client = Client::builder().signer(keys.clone()).opts(opts).build();

        for url in relay_urls {
            client
                .add_relay(url.as_str())
                .await
                .map_err(|e| format!("Failed to add relay {}: {}", url, e))?;
        }
        client.connect_with_timeout(Duration::from_secs(10)).await;

        // Wait for at least one relay
        let start = Instant::now();
        loop {
            let relays = client.relays().await;
            if relays
                .values()
                .any(|r| r.status() == RelayStatus::Connected)
            {
                break;
            }
            if start.elapsed() > Duration::from_secs(10) {
                return Err("No relay connected after 10s".into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let mut filters = Vec::new();

        // Subscribe to Kind 20102 responses for our ledgers
        if !ledger_ids.is_empty() {
            let response_filter = Filter::new()
                .kind(Kind::Custom(KIND_LEDGER_RESPONSE))
                .custom_tag(TAG_LEDGER_REQ, ledger_ids.iter().map(|s| s.as_str()));
            filters.push(response_filter);
        }

        // Subscribe to Kind 20101 requests addressed to us (#p = our pubkey)
        let bridge_pubkey_hex = keys.public_key().to_hex();
        let request_filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_REQUEST))
            .custom_tag(TAG_PUBKEY, [bridge_pubkey_hex.as_str()]);
        filters.push(request_filter);

        client
            .subscribe(filters, None)
            .await
            .map_err(|e| format!("Failed to subscribe: {}", e))?;

        let pending: Arc<Mutex<HashMap<String, oneshot::Sender<ResponseData>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let (update_tx, update_rx) = mpsc::channel::<BridgeRequest>(1024);

        // Background dispatcher
        let pending_clone = pending.clone();
        let mut notification_rx = client.notifications();
        tokio::spawn(async move {
            loop {
                match notification_rx.recv().await {
                    Ok(RelayPoolNotification::Event { event, .. }) => {
                        let kind = event.kind.as_u16();
                        if kind == KIND_LEDGER_RESPONSE {
                            // Route response to waiting request
                            let request_id = event.tags.iter().find_map(|tag| {
                                if tag.kind() == TagKind::SingleLetter(TAG_EVENT_REF) {
                                    tag.content().map(|s| s.to_string())
                                } else {
                                    None
                                }
                            });
                            if let Some(req_id) = request_id {
                                let response: ResponseData =
                                    match serde_json::from_str::<serde_json::Value>(&event.content)
                                    {
                                        Ok(v) => ResponseData {
                                            success: v
                                                .get("success")
                                                .and_then(|s| s.as_bool())
                                                .unwrap_or(false),
                                            error: v
                                                .get("error")
                                                .and_then(|s| s.as_str())
                                                .map(|s| s.to_string()),
                                            result: v.get("result").cloned(),
                                        },
                                        Err(_) => continue,
                                    };
                                let sender = pending_clone.lock().unwrap().remove(&req_id);
                                if let Some(tx) = sender {
                                    let _ = tx.send(response);
                                }
                            }
                        } else if kind == KIND_LEDGER_REQUEST {
                            let action = event.tags.iter().find_map(|tag| {
                                if tag.kind() == TagKind::custom("action") {
                                    tag.content().map(|s| s.to_string())
                                } else {
                                    None
                                }
                            });
                            if let Some(action) = action {
                                if action == "issue_hold_invoice" || action == "quote_invoice" {
                                    let ledger_id = event
                                        .tags
                                        .iter()
                                        .find_map(|tag| {
                                            if tag.kind() == TagKind::SingleLetter(TAG_LEDGER_REQ) {
                                                tag.content().map(|s| s.to_string())
                                            } else {
                                                None
                                            }
                                        })
                                        .unwrap_or_default();
                                    if let Ok(params) =
                                        serde_json::from_str::<serde_json::Value>(&event.content)
                                    {
                                        let _ = update_tx
                                            .send(BridgeRequest {
                                                event_id: event.id.to_hex(),
                                                ledger_id,
                                                action,
                                                params,
                                            })
                                            .await;
                                    }
                                }
                            }
                        }
                    }
                    Ok(RelayPoolNotification::Shutdown) => break,
                    _ => {}
                }
            }
        });

        Ok((
            Self {
                client,
                keys,
                pending_responses: pending,
            },
            update_rx,
        ))
    }

    async fn send_request(
        &self,
        ledger_id: &str,
        action: &str,
        params: serde_json::Value,
    ) -> Result<(String, oneshot::Receiver<ResponseData>), Box<dyn std::error::Error + Send + Sync>>
    {
        let content = serde_json::to_string(&params)?;

        let event = EventBuilder::new(Kind::Custom(KIND_LEDGER_REQUEST), &content)
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_REQ),
                [ledger_id],
            ))
            .tag(Tag::custom(TagKind::custom("action"), [action]))
            .sign_with_keys(&self.keys)
            .map_err(|e| format!("Sign failed: {}", e))?;

        let event_id = event.id.to_hex();

        let (tx, rx) = oneshot::channel();
        self.pending_responses
            .lock()
            .unwrap()
            .insert(event_id.clone(), tx);

        let urls: Vec<_> = self.client.relays().await.keys().cloned().collect();
        self.client
            .send_msg_to(urls, ClientMessage::event(event))
            .await
            .map_err(|e| format!("Send failed: {}", e))?;

        Ok((event_id, rx))
    }

    /// Send a response to a request event (Kind 20102 with #e tag).
    ///
    /// Echoes the request's `#l` tag: wallets configure a per-ledger
    /// response filter (`subscribe_to_response` with relay-side `#l`),
    /// so an untagged response never reaches them.
    async fn send_response(
        &self,
        request_event_id: &str,
        ledger_id: &str,
        response: serde_json::Value,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let content = serde_json::to_string(&response)?;
        let mut builder = EventBuilder::new(Kind::Custom(KIND_LEDGER_RESPONSE), &content).tag(
            Tag::custom(TagKind::SingleLetter(TAG_EVENT_REF), [request_event_id]),
        );
        if !ledger_id.is_empty() {
            builder = builder.tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_REQ),
                [ledger_id],
            ));
        }
        let event = builder
            .sign_with_keys(&self.keys)
            .map_err(|e| format!("Sign failed: {}", e))?;

        let urls: Vec<_> = self.client.relays().await.keys().cloned().collect();
        self.client
            .send_msg_to(urls, ClientMessage::event(event))
            .await
            .map_err(|e| format!("Send failed: {}", e))?;

        Ok(())
    }
}

// ─── The ledgers, as their verified chains say ──────────────────────────────

/// Our requests go out through the agent transport; what became of them is read here.
struct Ledgers {
    agent: AgentTransport,
    /// Reads the chains. It signs nothing of ours.
    reader: NostrTransport,
    views: HashMap<String, tokio::sync::Mutex<LedgerView>>,
}

impl Ledgers {
    async fn read(
        agent: AgentTransport,
        relays: &[String],
        ledger_ids: &[String],
        data_dir: &std::path::Path,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let reader = NostrTransport::new(SecretKey::new(&mut OsRng), relays.to_vec())
            .await
            .map_err(|e| format!("reading transport: {e}"))?;
        let mut views = HashMap::new();
        for id in ledger_ids {
            let view = LedgerView::read(&reader, id, Some(data_dir)).await;
            eprintln!("  ledger {}...: {}", deposits_core::short(&id, 16), view.standing());
            views.insert(id.clone(), tokio::sync::Mutex::new(view));
        }
        Ok(Self {
            agent,
            reader,
            views,
        })
    }

    async fn refresh(&self, ledger_id: &str) {
        if let Some(v) = self.views.get(ledger_id) {
            v.lock().await.refresh(&self.reader).await;
        }
    }

    /// The transfers pending to `deposit` on the verified chain.
    async fn pending_to(&self, ledger_id: &str, deposit: &[u8; 16]) -> Vec<PendingTransfer> {
        let Some(v) = self.views.get(ledger_id) else {
            return Vec::new();
        };
        v.lock().await.verified().map_or(Vec::new(), |l| {
            l.state
                .pending_transfers
                .values()
                .filter(|t| t.destination_deposit_id == *deposit)
                .cloned()
                .collect()
        })
    }

    /// What the ledger charges `deposit` to send: (fixed msats, bps).
    async fn transfer_fees(&self, ledger_id: &str, deposit: &[u8; 16]) -> Option<(u64, u16)> {
        let view = self.views.get(ledger_id)?.lock().await;
        let fees = &view.verified()?.state.deposits.get(deposit)?.transfer_fees;
        Some((fees.fixed_msats, fees.rate_bps))
    }

    async fn ask(
        &self,
        ledger_id: &str,
        action: &str,
        params: serde_json::Value,
    ) -> Result<(), String> {
        let (_, rx) = self
            .agent
            .send_request(ledger_id, action, params)
            .await
            .map_err(|e| e.to_string())?;
        let resp = tokio::time::timeout(Duration::from_secs(30), rx)
            .await
            .map_err(|_| format!("{action}: no answer"))?
            .map_err(|_| "channel closed")?;
        if resp.success {
            Ok(())
        } else {
            Err(format!("{action}: {}", resp.error.unwrap_or_default()))
        }
    }
}

/// Where `transfer_id` stands on the chain `view` verified.
fn outcome_in(view: &LedgerView, transfer_id: &[u8; 32]) -> LockOutcome {
    let Some(ledger) = view.verified() else {
        return LockOutcome::Unread;
    };
    if ledger.state.pending_transfers.contains_key(transfer_id) {
        return LockOutcome::Pending;
    }
    view.ops()
        .into_iter()
        .rev()
        .find_map(|(_, op)| match op {
            LedgerOperation::TransferComplete {
                transfer_id: t,
                script_witness,
                ..
            } if t == *transfer_id => Some(LockOutcome::Completed(
                script_witness
                    .stack
                    .first()
                    .and_then(|b| b.as_slice().try_into().ok()),
            )),
            LedgerOperation::TransferFail { transfer_id: t, .. } if t == *transfer_id => {
                Some(LockOutcome::Failed)
            }
            _ => None,
        })
        .unwrap_or(LockOutcome::Absent)
}

impl LedgerSide for Ledgers {
    async fn outcome(&self, ledger_id: &str, transfer_id: &[u8; 32]) -> LockOutcome {
        match self.views.get(ledger_id) {
            Some(v) => outcome_in(&*v.lock().await, transfer_id),
            None => LockOutcome::Unread,
        }
    }

    async fn own_lock(
        &self,
        ledger_id: &str,
        source: &[u8; 16],
        hash: &[u8; 32],
    ) -> Result<Option<[u8; 32]>, String> {
        let Some(view) = self.views.get(ledger_id) else {
            return Err("not one of our ledgers".into());
        };
        let view = view.lock().await;
        if view.verified().is_none() {
            return Err(view.standing());
        }
        Ok(view.ops().into_iter().rev().find_map(|(_, op)| match op {
            LedgerOperation::TransferLock {
                source_deposit_id,
                completion_script,
                transfer_id,
                ..
            } if source_deposit_id == *source
                && extract_sha256_hash_from_script(&completion_script) == Some(*hash) =>
            {
                Some(transfer_id)
            }
            _ => None,
        }))
    }

    async fn send_lock(&self, ledger_id: &str, request: serde_json::Value) -> Result<(), String> {
        self.ask(ledger_id, "transfer_lock", request).await
    }

    async fn send_complete(
        &self,
        ledger_id: &str,
        transfer_id: &[u8; 32],
        preimage: &[u8; 32],
    ) -> Result<(), String> {
        let params = serde_json::json!({
            "transfer_id": hex::encode(transfer_id),
            "preimage": hex::encode(preimage),
        });
        self.ask(ledger_id, "transfer_complete", params).await
    }
}

/// `sha256(<64 hex>)` → the 32-byte hash. Anything else (pointlock, custom
/// descriptors) returns None and the lock flows past the bridge.
fn extract_sha256_hash_from_script(script: &str) -> Option<[u8; 32]> {
    let inner = script.strip_prefix("sha256(")?.strip_suffix(')')?;
    parse_hex32(inner)
}

// ─── Key Derivation (same as htlc-agent / transfer-simulator) ───────────────

pub(crate) fn derive_secret_key(
    seed: &[u8; 32],
    network: bitcoin::Network,
) -> Result<SecretKey, Box<dyn std::error::Error>> {
    use bitcoin::bip32::{DerivationPath, Xpriv};
    let xpriv = Xpriv::new_master(network, seed)?;
    let secp = Secp256k1::new();
    let path: DerivationPath = "m/44'/1237'/0'/0/0".parse()?;
    let child = xpriv.derive_priv(&secp, &path)?;
    Ok(child.private_key)
}

pub(crate) fn derive_secret_key_at_index(
    seed: &[u8; 32],
    network: bitcoin::Network,
    index: u32,
) -> Result<SecretKey, Box<dyn std::error::Error>> {
    use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv};
    let xpriv = Xpriv::new_master(network, seed)?;
    let secp = Secp256k1::new();
    let path: DerivationPath = "m/84'/0'/0'/0".parse()?;
    let parent = xpriv.derive_priv(&secp, &path)?;
    let child = parent.derive_priv(&secp, &[ChildNumber::from_normal_idx(index)?])?;
    Ok(child.private_key)
}

// ─── Deposit Loading (same wallet-format as htlc-agent) ─────────────────────

fn load_deposits(
    node: &NodeConfig,
    network: bitcoin::Network,
) -> Result<Vec<AgentDeposit>, Box<dyn std::error::Error>> {
    let secp = Secp256k1::new();
    let deposits_file = node.data_dir.join("deposits.json");
    if !deposits_file.exists() {
        return Ok(Vec::new());
    }

    let data = std::fs::read_to_string(&deposits_file)?;
    let entries: Vec<serde_json::Value> = serde_json::from_str(&data)?;

    let mut deposits = Vec::new();
    for entry in &entries {
        let alias = entry
            .get("alias")
            .and_then(|v| v.as_str())
            .unwrap_or("?")
            .to_string();
        let ledger_id = entry
            .get("ledger_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        // Source of identity: prefer the explicit `descriptor` (new format),
        // fall back to pk(<deposit_pubkey>) for legacy records.
        let descriptor = match entry.get("descriptor").and_then(|v| v.as_str()) {
            Some(d) if !d.is_empty() => d.to_string(),
            _ => {
                let pk = entry
                    .get("deposit_pubkey")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if pk.is_empty() {
                    continue;
                }
                format!("pk({})", pk)
            }
        };
        let key_index = entry.get("key_index").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let balance_msats = entry
            .get("balance_msats")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);

        if ledger_id.is_empty() {
            continue;
        }

        let deposit_id = compute_deposit_id(&descriptor);

        let secret_key = derive_secret_key_at_index(&node.seed, network, key_index)?;
        let keypair = Keypair::from_secret_key(&secp, &secret_key);

        deposits.push(AgentDeposit {
            alias,
            ledger_id,
            deposit_id,
            deposit_id_hex: hex::encode(deposit_id),
            keypair,
            balance_msats,
            operator_fee_fixed_msats: 0,
            operator_fee_rate_bps: 0,
        });
    }

    eprintln!(
        "  Loaded {} deposits from {}",
        deposits.len(),
        deposits_file.display()
    );
    Ok(deposits)
}

// ─── Operator Advertisement Fetching ────────────────────────────────────────

struct OperatorAdInfo {
    relay_url: String,
    transfer_fee_fixed_msats: u64,
    transfer_fee_rate_bps: u16,
}

async fn fetch_advertisements(
    relay_url: &str,
) -> Result<HashMap<String, OperatorAdInfo>, Box<dyn std::error::Error>> {
    let keys = Keys::generate();
    let client = Client::builder().signer(keys).build();

    client
        .add_relay(relay_url)
        .await
        .map_err(|e| format!("Failed to add relay: {}", e))?;
    client.connect_with_timeout(Duration::from_secs(10)).await;

    let filter = Filter::new().kind(Kind::Custom(KIND_LEDGER_ADVERTISE));

    let events = client
        .fetch_events(vec![filter], Some(Duration::from_secs(10)))
        .await
        .map_err(|e| format!("Relay fetch failed: {}", e))?;

    let mut ledger_map: HashMap<String, OperatorAdInfo> = HashMap::new();

    for event in events.iter() {
        let ad: serde_json::Value = match serde_json::from_str(&event.content) {
            Ok(v) => v,
            Err(_) => continue,
        };

        let ledger_id = event
            .tags
            .iter()
            .find_map(|tag| {
                if tag.kind() == TagKind::SingleLetter(TAG_LEDGER_ID) {
                    tag.content().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .or_else(|| {
                ad.get("ledger_id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            });

        let ledger_id = match ledger_id {
            Some(id) if id.len() == 64 && id.chars().all(|c| c.is_ascii_hexdigit()) => id,
            _ => continue,
        };

        let relay = ad
            .get("relay_url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let fee_fixed = ad
            .get("transfer_fee_fixed_msats")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let fee_bps = ad
            .get("transfer_fee_rate_bps")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u16;

        if !relay.is_empty() {
            ledger_map.insert(
                ledger_id,
                OperatorAdInfo {
                    relay_url: relay,
                    transfer_fee_fixed_msats: fee_fixed,
                    transfer_fee_rate_bps: fee_bps,
                },
            );
        }
    }

    let _ = client.disconnect().await;
    Ok(ledger_map)
}

// ─── Bridge Advertisement (Kind 39104, DEP-04 §"Bridge Advertisements") ─────

async fn publish_bridge_advertisement(
    keys: &Keys,
    ledgers_relay: &str,
    deposits: &[AgentDeposit],
    fees: &BridgeFees,
    network: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::builder().signer(keys.clone()).build();
    client
        .add_relay(ledgers_relay)
        .await
        .map_err(|e| format!("Failed to add relay: {}", e))?;
    client.connect_with_timeout(Duration::from_secs(10)).await;

    let bridge_pubkey = keys.public_key().to_hex();

    let ledger_entries: Vec<serde_json::Value> = deposits
        .iter()
        .map(|d| {
            serde_json::json!({
                "ledger_id": d.ledger_id,
                "deposit_id": d.deposit_id_hex,
                "balance_msats": d.balance_msats,
                "lock_type": ["htlc"],
                "receive": {
                    "fee_fixed_msats": fees.receive_fixed_msats,
                    "fee_rate_bps": fees.receive_rate_bps,
                    "min_amount_msats": RECEIVE_MIN_AMOUNT_MSATS,
                    "max_amount_msats": RECEIVE_MAX_AMOUNT_MSATS,
                    "hold_window_blocks": fees.hold_window_blocks,
                },
                "pay": {
                    "fee_fixed_msats": fees.pay_fixed_msats,
                    "fee_rate_bps": fees.pay_rate_bps,
                    "quote_endpoint": "quote_invoice",
                },
            })
        })
        .collect();

    let content = serde_json::json!({
        "bridge_pubkey": bridge_pubkey,
        "network": network,
        "ledgers": ledger_entries,
    });

    // Query existing ad timestamp so we can set a strictly newer one
    let existing_ts = {
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_BRIDGE_ADVERTISE))
            .custom_tag(TAG_LEDGER_ID, [&bridge_pubkey])
            .limit(1);
        let events = client
            .fetch_events(vec![filter], Some(std::time::Duration::from_secs(5)))
            .await
            .ok();
        events
            .and_then(|evs| evs.iter().next().map(|e| e.created_at.as_u64()))
            .unwrap_or(0)
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let ts = std::cmp::max(now, existing_ts + 1);

    // NIP-33: #d tag = bridge pubkey, #n tag = network
    let event = EventBuilder::new(Kind::Custom(KIND_BRIDGE_ADVERTISE), content.to_string())
        .custom_created_at(Timestamp::from(ts))
        .tag(Tag::custom(
            TagKind::SingleLetter(TAG_LEDGER_ID),
            [&bridge_pubkey],
        ))
        .tag(Tag::custom(TagKind::SingleLetter(TAG_SEQUENCE), [network]));

    let signed = event
        .sign_with_keys(keys)
        .map_err(|e| format!("Failed to sign advertisement: {}", e))?;
    eprintln!(
        "  [AD] kind={} ts={} (old={}) ledgers={}",
        KIND_BRIDGE_ADVERTISE,
        ts,
        existing_ts,
        deposits.len()
    );
    let output = client
        .send_event(signed)
        .await
        .map_err(|e| format!("Failed to publish advertisement: {}", e))?;
    if !output.failed.is_empty() {
        eprintln!("  [AD] publish failures: {:?}", output.failed);
    }

    tokio::time::sleep(Duration::from_secs(2)).await;
    let _ = client.disconnect().await;
    Ok(())
}

// ─── The receive direction's TransferLock ───────────────────────────────────

/// Sign a TransferLock from our deposit to the wallet's (receive path): the state that says it
/// may be out, holding the request to send. `bridge_bolt11` rides as an extra aux param in the
/// request JSON so cosigners that implement the when-supplied BOLT-11 checks (DEP-10
/// §"Bridge cosigner rules") can verify the timeout ordering; operators that
/// don't recognize it ignore it.
///
/// The operation expires no later than the lock's own timeout: one held back by an operator and
/// put on the ledger once the HTLC is gone would be completed at our cost.
fn sign_receive_lock(
    source: &AgentDeposit,
    rcv: &PendingReceive,
    t_ledger: u32,
    tip: u32,
) -> Result<ReceiveState, String> {
    let mut rng = OsRng;
    let mut transfer_nonce = [0u8; 32];
    rng.fill_bytes(&mut transfer_nonce);
    let mut transfer_id = [0u8; 32];
    rng.fill_bytes(&mut transfer_id);

    let completion_script = format!("sha256({})", hex::encode(rcv.payment_hash));
    let op_nonce = deposits_core::signing::fresh_op_nonce();
    let op_expiry = deposits_core::types::op_expiry_for(tip, None).min(t_ledger);
    let proto = LedgerOperation::TransferLock {
        transfer_nonce,
        source_deposit_id: source.deposit_id,
        destination_deposit_id: rcv.wallet_deposit_id,
        amount: rcv.amount_x_msats,
        fee: rcv.transfer_fee_msats,
        completion_script: completion_script.clone(),
        timeout_height: t_ledger,
        transfer_id,
        nonce: op_nonce,
        expiry: op_expiry,
        witness: deposits_core::types::DescriptorWitness::new(),
        commitment: None,
    };
    let signed = deposits_core::signing::sign_op(proto, &source.keypair.secret_key())
        .ok_or("sign_op failed: unsignable variant")?;
    let signature_bytes = match &signed {
        LedgerOperation::TransferLock { witness, .. } => witness.stack[0].clone(),
        _ => unreachable!("sign_op preserves variant"),
    };

    Ok(ReceiveState::Locking {
        transfer_id,
        t_ledger,
        op_expiry,
        request: serde_json::json!({
            "transfer_nonce": hex::encode(transfer_nonce),
            "source_deposit_id": hex::encode(source.deposit_id),
            "destination_deposit_id": hex::encode(rcv.wallet_deposit_id),
            "amount": rcv.amount_x_msats,
            "fee": rcv.transfer_fee_msats,
            "completion_script": completion_script,
            "timeout_height": t_ledger,
            "transfer_id": hex::encode(transfer_id),
            "op_nonce": op_nonce,
            "op_expiry": op_expiry,
            "signature": hex::encode(&signature_bytes),
            "bridge_bolt11": rcv.bolt11,
        }),
    })
}

// ─── Request Handlers ───────────────────────────────────────────────────────

fn err_response(msg: impl Into<String>) -> serde_json::Value {
    serde_json::json!({ "success": false, "error": msg.into() })
}

/// Handle `issue_hold_invoice` (DEP-04 §"Bridge request envelopes",
/// receive direction). Validates, issues the hold invoice, and registers a
/// PendingReceive in AwaitingHtlc for the poll loop to drive.
async fn handle_issue_hold_invoice(
    state: &Arc<SharedState>,
    ln: &Arc<dyn LightningBackend>,
    params: &serde_json::Value,
) -> serde_json::Value {
    let ledger_id = match params["ledger_id"].as_str() {
        Some(s) => s.to_string(),
        None => return err_response("missing ledger_id"),
    };
    let wallet_deposit_id = match params["deposit_id"].as_str().and_then(parse_hex16) {
        Some(d) => d,
        None => return err_response("deposit_id must be 32 hex chars"),
    };
    let amount_x_msats = match params["amount_msats"].as_u64() {
        Some(a) if a > 0 => a,
        _ => return err_response("missing or zero amount_msats"),
    };

    match params["lock_type"].as_str().unwrap_or("htlc") {
        "htlc" => {}
        "ptlc" => {
            return err_response(
                "ptlc unsupported: hold-invoice PTLC needs LN-side support that doesn't exist yet",
            )
        }
        other => return err_response(format!("unknown lock_type {:?}", other)),
    }

    let payment_hash = match params["payment_hash"].as_str().and_then(parse_hex32) {
        Some(h) => h,
        None => return err_response("payment_hash must be 64 hex chars"),
    };

    let deposit = match state.deposits.iter().find(|d| d.ledger_id == ledger_id) {
        Some(d) => d.clone(),
        None => return err_response("bridge holds no deposit on that ledger"),
    };

    if !(RECEIVE_MIN_AMOUNT_MSATS..=RECEIVE_MAX_AMOUNT_MSATS).contains(&amount_x_msats) {
        return err_response(format!(
            "amount_msats out of range [{}, {}]",
            RECEIVE_MIN_AMOUNT_MSATS, RECEIVE_MAX_AMOUNT_MSATS
        ));
    }

    if !state.holds_supported {
        return err_response("bridge's Lightning backend does not support hold invoices");
    }

    // One swap per hash, whichever way it goes.
    if state.pays.lock().unwrap().contains_key(&payment_hash) {
        return err_response("payment_hash belongs to an invoice quoted here");
    }

    // Refuse hashes we've seen before: re-using H across invoices would let
    // an old on-ledger reveal settle a new HTLC.
    if !register_payment_hash(&mut state.seen_hashes.lock().unwrap(), payment_hash) {
        return err_response("payment_hash already seen — generate a fresh preimage");
    }

    let service_fee_msats = service_fee_msats(
        state.fees.receive_fixed_msats,
        state.fees.receive_rate_bps,
        amount_x_msats,
    );
    // Operator transfer fee on the upcoming TransferLock (TransferFeeSchedule
    // math — same as htlc-agent's execute paths).
    let transfer_fee_msats = deposits_core::types::TransferFeeSchedule::new(
        deposit.operator_fee_fixed_msats,
        deposit.operator_fee_rate_bps,
    )
    .calculate_fee(amount_x_msats);

    let invoice_amount = amount_x_msats
        .saturating_add(service_fee_msats)
        .saturating_add(transfer_fee_msats);
    let hash_hex = hex::encode(payment_hash);

    let ln_c = ln.clone();
    let hash_hex_c = hash_hex.clone();
    let created = tokio::task::spawn_blocking(move || {
        ln_c.create_hold_invoice(
            invoice_amount,
            &hash_hex_c,
            "deposits-bridge",
            HOLD_INVOICE_EXPIRY_SECS,
            None,
        )
    })
    .await;

    let bolt11 = match created {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => {
            // No invoice exists for this hash; let the wallet retry with it.
            state.seen_hashes.lock().unwrap().remove(&payment_hash);
            return err_response(format!("create_hold_invoice failed: {}", e));
        }
        Err(e) => {
            state.seen_hashes.lock().unwrap().remove(&payment_hash);
            return err_response(format!("create_hold_invoice task failed: {}", e));
        }
    };

    state.receives.lock().unwrap().push(PendingReceive {
        payment_hash,
        ledger_id,
        wallet_deposit_id,
        amount_x_msats,
        service_fee_msats,
        transfer_fee_msats,
        bolt11: bolt11.clone(),
        state: ReceiveState::AwaitingHtlc,
    });
    if !state.persist() {
        // The payer must not be handed an invoice we would not know after a restart.
        state
            .receives
            .lock()
            .unwrap()
            .retain(|r| r.payment_hash != payment_hash);
        return err_response("the bridge cannot write its state: no invoice");
    }

    eprintln!(
        "[RECEIVE] hold invoice issued: hash={}... X={} sf={} tf={}",
        deposits_core::short(&hash_hex, 16),
        amount_x_msats,
        service_fee_msats,
        transfer_fee_msats
    );

    serde_json::json!({
        "success": true,
        "result": {
            "bolt11": bolt11,
            "service_fee_msats": service_fee_msats,
            "transfer_fee_msats": transfer_fee_msats,
            "hold_window_blocks": state.fees.hold_window_blocks,
        }
    })
}

/// Handle `quote_invoice` (pay direction). Decodes the BOLT-11, quotes a
/// service fee, and stores the quote keyed by payment hash so the inbound
/// lock can be matched later.
fn handle_quote_invoice(state: &Arc<SharedState>, params: &serde_json::Value) -> serde_json::Value {
    let ledger_id = match params["ledger_id"].as_str() {
        Some(s) => s.to_string(),
        None => return err_response("missing ledger_id"),
    };
    let bolt11 = match params["bolt11"].as_str() {
        Some(s) => s.to_string(),
        None => return err_response("missing bolt11"),
    };
    if !state.pays_bounded {
        return err_response(
            "this bridge's Lightning backend cannot bound a payment's timelock: it does not pay invoices",
        );
    }

    let deposit = match state.deposits.iter().find(|d| d.ledger_id == ledger_id) {
        Some(d) => d,
        None => return err_response("bridge holds no deposit on that ledger"),
    };

    let invoice = match lightning_invoice::Bolt11Invoice::from_str(&bolt11) {
        Ok(i) => i,
        Err(e) => return err_response(format!("invalid bolt11: {}", e)),
    };
    let mut payment_hash = [0u8; 32];
    payment_hash.copy_from_slice(invoice.payment_hash().as_ref());
    let invoice_amount_msats = match invoice.amount_milli_satoshis() {
        Some(a) if a > 0 => a,
        _ => {
            return err_response("amountless invoices not supported — bolt11 must carry an amount")
        }
    };

    if invoice.would_expire(Duration::from_secs(now_unix())) {
        return err_response("the invoice has expired");
    }
    let Some(min_window_blocks) = pay_window(invoice.min_final_cltv_expiry_delta()) else {
        return err_response("the invoice asks a longer timelock than a lock here can cover");
    };
    if state.seen_hashes.lock().unwrap().contains(&payment_hash) {
        return err_response("the invoice is one of this bridge's own");
    }

    let service_fee_msats = service_fee_msats(
        state.fees.pay_fixed_msats,
        state.fees.pay_rate_bps,
        invoice_amount_msats,
    );

    {
        let mut pays = state.pays.lock().unwrap();
        // Evict stale quotes, and finished entries past retention. Never a pay in flight: the
        // claim is owed to us however long the payee holds. (Every entry went at ten minutes,
        // so any quote asked then, and a restart, lost a payment that was out.)
        pays.retain(|_, q| {
            matches!(
                q.state,
                PayState::LockSeen { .. } | PayState::Paying { .. } | PayState::Claiming { .. }
            ) || !quote_expired(q.age())
        });
        // One pay per hash, and its entry is not a later request's to replace. (It was: a quote
        // asked again while the first was being paid forgot the payment, and a second lock was
        // then claimed with the first one's preimage.)
        match pays.get(&payment_hash) {
            Some(q) if q.state == PayState::Quoted && q.bolt11 != bolt11 => {
                return err_response("another invoice with this payment_hash is quoted");
            }
            Some(q) if !matches!(q.state, PayState::Quoted | PayState::Failed(_)) => {
                return err_response("this invoice is being paid, or was paid, here");
            }
            _ => {}
        }
        pays.insert(
            payment_hash,
            QuotedPay {
                payment_hash,
                bolt11,
                ledger_id,
                invoice_amount_msats,
                service_fee_msats,
                quoted_at_unix: now_unix(),
                min_window_blocks,
                state: PayState::Quoted,
            },
        );
    }
    // (A quote lost in a crash costs nothing: the lock finds none and is refunded.)
    let _ = state.persist();

    eprintln!(
        "[PAY] quoted: hash={}... amount={} sf={}",
        deposits_core::short(&hex::encode(payment_hash), 16),
        invoice_amount_msats,
        service_fee_msats
    );

    serde_json::json!({
        "success": true,
        "result": {
            "bridge_deposit_id": deposit.deposit_id_hex,
            "service_fee_msats": service_fee_msats,
            "quote_expiry_secs": QUOTE_VALID_SECS,
            "min_lock_window_blocks": min_window_blocks,
        }
    })
}

// ─── LN backend async wrappers ──────────────────────────────────────────────
//
// The LightningBackend trait is synchronous (it blocks on subprocesses /
// HTTP); wrap each call in spawn_blocking so the bridge's event loop and
// poll loop stay responsive.

async fn ln_lookup_hold_invoice(
    ln: &Arc<dyn LightningBackend>,
    hash_hex: String,
) -> Result<HoldInvoiceState, String> {
    let ln = ln.clone();
    tokio::task::spawn_blocking(move || ln.lookup_hold_invoice(&hash_hex))
        .await
        .map_err(|e| format!("join: {}", e))?
        .map_err(|e| e.to_string())
}

async fn ln_settle_hold_invoice(
    ln: &Arc<dyn LightningBackend>,
    preimage_hex: String,
) -> Result<(), String> {
    let ln = ln.clone();
    tokio::task::spawn_blocking(move || ln.settle_hold_invoice(&preimage_hex))
        .await
        .map_err(|e| format!("join: {}", e))?
        .map_err(|e| e.to_string())
}

async fn ln_cancel_hold_invoice(
    ln: &Arc<dyn LightningBackend>,
    hash_hex: String,
) -> Result<(), String> {
    let ln = ln.clone();
    tokio::task::spawn_blocking(move || ln.cancel_hold_invoice(&hash_hex))
        .await
        .map_err(|e| format!("join: {}", e))?
        .map_err(|e| e.to_string())
}

async fn ln_get_payment_preimage(
    ln: &Arc<dyn LightningBackend>,
    payment_id_hex: String,
) -> Result<Option<[u8; 32]>, String> {
    let ln = ln.clone();
    tokio::task::spawn_blocking(move || ln.get_payment_preimage(&payment_id_hex))
        .await
        .map_err(|e| format!("join: {}", e))?
        .map_err(|e| e.to_string())
}

/// Best block height from the LN backend's chain view. None when the
/// backend is unsynced or the call fails.
async fn ln_tip(ln: &Arc<dyn LightningBackend>) -> Option<u32> {
    let ln = ln.clone();
    tokio::task::spawn_blocking(move || ln.get_node_info())
        .await
        .ok()?
        .ok()?
        .current_best_block_height
}

/// What the node says of an outgoing payment, and its preimage if it gives one that opens the
/// hash (a node may answer wrongly, and a claim with a wrong preimage only fails).
async fn ln_payment(
    ln: &Arc<dyn LightningBackend>,
    payment_hash: [u8; 32],
) -> Result<(Option<lightning_backend::PaymentStatus>, Option<[u8; 32]>), String> {
    use lightning_backend::PaymentStatus;
    let hash_hex = hex::encode(payment_hash);
    let payments = {
        let ln = ln.clone();
        tokio::task::spawn_blocking(move || ln.list_payments())
            .await
            .map_err(|e| format!("join: {}", e))?
            .map_err(|e| e.to_string())?
    };
    let status = payment_status(&payments, &hash_hex);
    if status != Some(PaymentStatus::Succeeded) {
        return Ok((status, None));
    }
    let opens = |p: &[u8; 32]| sha256_of(p) == payment_hash;
    let listed = payments
        .iter()
        .filter(|p| p.id.eq_ignore_ascii_case(&hash_hex))
        .find_map(|p| parse_hex32(p.preimage_hex.as_deref()?).filter(opens));
    if listed.is_some() {
        return Ok((status, listed));
    }
    let asked = ln_get_payment_preimage(ln, hash_hex).await.ok().flatten();
    Ok((status, asked.filter(opens)))
}

// ─── Ledger Loop ────────────────────────────────────────────────────────────

/// Every POLL_INTERVAL: read each ledger we have something open on, take up the locks that
/// answer a quote, and drive every receive one step.
async fn run_ledger_loop(
    state: Arc<SharedState>,
    ledgers: Arc<Ledgers>,
    ln: Arc<dyn LightningBackend>,
) {
    let mut refused: HashSet<([u8; 32], String)> = HashSet::new();
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        let ids: BTreeSet<String> = state.deposits.iter().map(|d| d.ledger_id.clone()).collect();
        for ledger_id in ids.iter().filter(|id| state.has_work(id)) {
            ledgers.refresh(ledger_id).await;
        }
        let tip = ln_tip(&ln).await;

        for d in &state.deposits {
            if !state.has_work(&d.ledger_id) {
                continue;
            }
            for t in ledgers.pending_to(&d.ledger_id, &d.deposit_id).await {
                match accept_lock(&state, tip, &d.ledger_id, &t) {
                    Ok(Some(job)) => {
                        eprintln!(
                            "[PAY] lock {}... accepted from {} — paying invoice",
                            hex::encode(&t.transfer_id[..8]),
                            hex::encode(t.source_deposit_id)
                        );
                        tokio::spawn(drive_pay(state.clone(), ln.clone(), ledgers.clone(), job));
                    }
                    Ok(None) => {}
                    Err(why) => {
                        // Said once: a pending lock is read again at every pass.
                        if refused.insert((t.transfer_id, why.clone())) {
                            eprintln!(
                                "  [REFUSE] lock {}...: {}",
                                hex::encode(&t.transfer_id[..8]),
                                why
                            );
                        }
                    }
                }
            }
        }

        let open: Vec<PendingReceive> = state
            .receives
            .lock()
            .unwrap()
            .iter()
            .filter(|r| !matches!(r.state, ReceiveState::Settled | ReceiveState::Cancelled))
            .cloned()
            .collect();
        for rcv in open {
            step_receive(&state, &ln, &*ledgers, tip, rcv).await;
        }
    }
}

// ─── Receive ────────────────────────────────────────────────────────────────

/// One receive, one step: from what the node says of the hold invoice and what the ledger's
/// chain says of the lock. Everything it acts on is read again at the next step, so a crash, a
/// lost answer or an unreachable node costs a step and no more.
async fn step_receive<L: LedgerSide>(
    state: &Arc<SharedState>,
    ln: &Arc<dyn LightningBackend>,
    ledger: &L,
    tip: Option<u32>,
    rcv: PendingReceive,
) {
    let hash_hex = hex::encode(rcv.payment_hash);
    let tag = deposits_core::short(&hash_hex, 16);
    match &rcv.state {
        ReceiveState::AwaitingHtlc => lock_for_held_htlc(state, ln, ledger, tip, &rcv).await,
        ReceiveState::Locking {
            transfer_id,
            t_ledger,
            op_expiry,
            request,
        } => {
            match ledger.outcome(&rcv.ledger_id, transfer_id).await {
                LockOutcome::Absent => {
                    if tip.is_some_and(|t| t <= *op_expiry) {
                        // The same signed operation: an operator that has it answers as it did.
                        if let Err(e) = ledger.send_lock(&rcv.ledger_id, request.clone()).await {
                            eprintln!("[RETRY] transfer_lock for {tag}...: {e}");
                        }
                    }
                    // Not cancelled, whatever the height: a chain we are behind on may hold it.
                    close_if_released(state, ln, &rcv).await;
                }
                LockOutcome::Unread => close_if_released(state, ln, &rcv).await,
                _ => {
                    eprintln!(
                        "[LOCKED] {tag}... transfer {}... t_ledger={t_ledger}",
                        hex::encode(&transfer_id[..8])
                    );
                    set_receive_state(
                        state,
                        &rcv.payment_hash,
                        ReceiveState::Locked {
                            transfer_id: *transfer_id,
                            t_ledger: *t_ledger,
                            failed_on_ledger: false,
                            preimage: None,
                        },
                    );
                }
            }
        }
        ReceiveState::Locked {
            preimage: Some(p), ..
        } => settle_once(state, ln, &rcv, *p).await,
        // The hold invoice is cancelled only when the ledger's `TransferFail` for the lock was
        // seen. Not by height: no rule voids a `TransferComplete` after `timeout_height` (DEP-09
        // only forbids the fail before it), so an operator that took a late completion after we
        // had cancelled left us paying on the ledger with nothing from Lightning. Until the fail
        // is seen the HTLC stays held, a late reveal still settles it, and the node releases it
        // by itself near the HTLC's own expiry, which we then read off the invoice.
        ReceiveState::Locked {
            failed_on_ledger: true,
            ..
        } => cancel_once(state, ln, &rcv).await,
        ReceiveState::Locked {
            transfer_id,
            t_ledger,
            ..
        } => match ledger.outcome(&rcv.ledger_id, transfer_id).await {
            LockOutcome::Completed(Some(p)) if sha256_of(&p) == rcv.payment_hash => {
                eprintln!("[WITNESS] {tag}... preimage revealed on the ledger — settling");
                set_receive_state(
                    state,
                    &rcv.payment_hash,
                    ReceiveState::Locked {
                        transfer_id: *transfer_id,
                        t_ledger: *t_ledger,
                        failed_on_ledger: false,
                        preimage: Some(p),
                    },
                );
                settle_once(state, ln, &rcv, p).await;
            }
            LockOutcome::Failed => {
                eprintln!("[FAILED] {tag}... failed on the ledger — releasing the upstream HTLC");
                set_receive_state(
                    state,
                    &rcv.payment_hash,
                    ReceiveState::Locked {
                        transfer_id: *transfer_id,
                        t_ledger: *t_ledger,
                        failed_on_ledger: true,
                        preimage: None,
                    },
                );
                cancel_once(state, ln, &rcv).await;
            }
            _ => close_if_released(state, ln, &rcv).await,
        },
        ReceiveState::Settled | ReceiveState::Cancelled => {}
    }
}

/// `AwaitingHtlc`: nothing was ever locked for this hash. When the payer's HTLC is held, sign
/// the one lock there will be, write it down, and send it.
async fn lock_for_held_htlc<L: LedgerSide>(
    state: &Arc<SharedState>,
    ln: &Arc<dyn LightningBackend>,
    ledger: &L,
    tip: Option<u32>,
    rcv: &PendingReceive,
) {
    let hash_hex = hex::encode(rcv.payment_hash);
    let tag = deposits_core::short(&hash_hex, 16);
    let expiry = match ln_lookup_hold_invoice(ln, hash_hex.clone()).await {
        Ok(HoldInvoiceState::Open) => return,
        Ok(HoldInvoiceState::Accepted { htlc_expiry_height }) => htlc_expiry_height,
        Ok(HoldInvoiceState::Canceled) => {
            eprintln!("[POLL] {tag}... canceled/expired with no HTLC — dropping");
            return finish_receive(state, &rcv.payment_hash, ReceiveState::Cancelled);
        }
        Ok(HoldInvoiceState::Settled) => {
            // Shouldn't happen pre-lock (we never handed out r), but
            // record it rather than poll forever.
            eprintln!("[POLL] {tag}... unexpectedly settled pre-lock");
            return finish_receive(state, &rcv.payment_hash, ReceiveState::Settled);
        }
        Err(e) => return eprintln!("[POLL] lookup {tag}... failed: {e}"),
    };
    let Some(expiry) = expiry else {
        return eprintln!(
            "[WARN] {tag}... HTLC held, but the node does not say until when — not locking"
        );
    };
    let Some(tip) = tip else {
        return eprintln!("[POLL] {tag}... HTLC held but no LN tip available — deferring lock");
    };
    let Some(dep) = state.deposits.iter().find(|d| d.ledger_id == rcv.ledger_id) else {
        return eprintln!("[POLL] {tag}... no deposit on its ledger — cannot lock");
    };
    // The chain has the last word on "nothing was ever locked": a state file put back from a
    // copy, or one from before the lock was written down first, does not know of it.
    match ledger
        .own_lock(&rcv.ledger_id, &dep.deposit_id, &rcv.payment_hash)
        .await
    {
        Err(why) => return eprintln!("[POLL] {tag}... ledger not readable ({why}) — not locking"),
        Ok(Some(transfer_id)) => {
            eprintln!("[RECOVER] {tag}... our lock is on the ledger already");
            set_receive_state(
                state,
                &rcv.payment_hash,
                ReceiveState::Locked {
                    transfer_id,
                    t_ledger: derive_t_ledger(expiry),
                    failed_on_ledger: false,
                    preimage: None,
                },
            );
            return;
        }
        Ok(None) => {}
    }
    let t_ledger = derive_t_ledger(expiry);
    if t_ledger < tip.saturating_add(MIN_REVEAL_BLOCKS) {
        eprintln!(
            "[REFUSE] {tag}... the HTLC is held until {expiry} only (tip {tip}): no time to lock \
             and reveal — returning it"
        );
        return cancel_once(state, ln, rcv).await;
    }
    let locking = match sign_receive_lock(dep, rcv, t_ledger, tip) {
        Ok(l) => l,
        Err(e) => return eprintln!("[FAIL] {tag}... {e}"),
    };
    let ReceiveState::Locking { request, .. } = &locking else {
        unreachable!("sign_receive_lock signs a lock")
    };
    let request = request.clone();
    eprintln!(
        "[HTLC-PARKED] {tag}... expiry={expiry} T_ledger={t_ledger} → locking {} msats to {}",
        rcv.amount_x_msats,
        hex::encode(rcv.wallet_deposit_id)
    );
    if !set_receive_state(state, &rcv.payment_hash, locking) {
        // Sent and then forgotten, it would be made a second time.
        eprintln!("[FAIL] {tag}... cannot write the lock down — not sending it");
        set_receive_state(state, &rcv.payment_hash, ReceiveState::AwaitingHtlc);
        return;
    }
    if let Err(e) = ledger.send_lock(&rcv.ledger_id, request).await {
        eprintln!("[RETRY] transfer_lock for {tag}...: {e}");
    }
}

/// What the node did by itself meanwhile: released the HTLC (its expiry), and the receive is over.
async fn close_if_released(
    state: &Arc<SharedState>,
    ln: &Arc<dyn LightningBackend>,
    rcv: &PendingReceive,
) {
    let hash_hex = hex::encode(rcv.payment_hash);
    match ln_lookup_hold_invoice(ln, hash_hex.clone()).await {
        Ok(HoldInvoiceState::Canceled) => {
            eprintln!(
                "[POLL] {}... the node released the HTLC (its expiry) — closing",
                deposits_core::short(&hash_hex, 16)
            );
            finish_receive(state, &rcv.payment_hash, ReceiveState::Cancelled);
        }
        Ok(_) => {}
        Err(e) => eprintln!("[POLL] lookup {}... failed: {}", deposits_core::short(&hash_hex, 16), e),
    }
}

/// Cancel the hold invoice: the HTLC goes back to its payer. Tried again at the next step if the
/// node cannot be reached.
async fn cancel_once(
    state: &Arc<SharedState>,
    ln: &Arc<dyn LightningBackend>,
    rcv: &PendingReceive,
) {
    let hash_hex = hex::encode(rcv.payment_hash);
    match ln_cancel_hold_invoice(ln, hash_hex.clone()).await {
        Ok(()) => finish_receive(state, &rcv.payment_hash, ReceiveState::Cancelled),
        Err(e) => {
            eprintln!(
                "[FAIL] cancel_hold_invoice {}...: {} (will retry)",
                deposits_core::short(&hash_hex, 16),
                e
            );
            // Done already, and the answer lost.
            close_if_released(state, ln, rcv).await;
        }
    }
}

/// The wallet revealed `r` on-ledger: the on-ledger credit has landed, and this claim is all
/// that pays for it. Tried at every step until it lands or the node no longer holds the HTLC.
/// (It gave up after five attempts, about 15 s: a node briefly unreachable cost the payment.)
async fn settle_once(
    state: &Arc<SharedState>,
    ln: &Arc<dyn LightningBackend>,
    rcv: &PendingReceive,
    preimage: [u8; 32],
) {
    let hash_hex = hex::encode(rcv.payment_hash);
    let preimage_hex = hex::encode(preimage);
    let Err(e) = ln_settle_hold_invoice(ln, preimage_hex.clone()).await else {
        eprintln!("[SETTLED] {}... upstream HTLC claimed", deposits_core::short(&hash_hex, 16));
        return finish_receive(state, &rcv.payment_hash, ReceiveState::Settled);
    };
    match ln_lookup_hold_invoice(ln, hash_hex.clone()).await {
        // Landed, and the answer lost.
        Ok(HoldInvoiceState::Settled) => {
            finish_receive(state, &rcv.payment_hash, ReceiveState::Settled)
        }
        Ok(HoldInvoiceState::Canceled) => {
            eprintln!(
                "[CRITICAL] {}... the hold invoice is cancelled: the HTLC is gone and the \
                 on-ledger credit is unpaid. Preimage {}.",
                deposits_core::short(&hash_hex, 16),
                preimage_hex
            );
            finish_receive(state, &rcv.payment_hash, ReceiveState::Cancelled)
        }
        _ => eprintln!(
            "[CRITICAL] settle_hold_invoice {}... failed: {} — on-ledger credit landed but LN \
             claim has not; FUNDS AT RISK (preimage {}); will retry",
            deposits_core::short(&hash_hex, 16),
            e,
            preimage_hex
        ),
    }
}

/// Transition a receive entry and persist the state file: whether it is on disk.
fn set_receive_state(
    state: &Arc<SharedState>,
    payment_hash: &[u8; 32],
    new_state: ReceiveState,
) -> bool {
    if let Some(r) = state
        .receives
        .lock()
        .unwrap()
        .iter_mut()
        .find(|r| r.payment_hash == *payment_hash)
    {
        r.state = new_state;
    }
    state.persist()
}

/// [`set_receive_state`] to an end state, counted.
fn finish_receive(state: &Arc<SharedState>, payment_hash: &[u8; 32], end: ReceiveState) {
    let count = if end == ReceiveState::Settled {
        &state.stats.receives_settled
    } else {
        &state.stats.receives_cancelled
    };
    count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    set_receive_state(state, payment_hash, end);
}

// ─── Pay ────────────────────────────────────────────────────────────────────

/// A lock taken up: what there is to pay and to claim.
struct PayJob {
    payment_hash: [u8; 32],
    bolt11: String,
    ledger_id: String,
    transfer_id: [u8; 32],
    timeout_height: u32,
    /// The most the route may cost: our own fee. (It was left to the node, whose default for LND
    /// is 5% of the amount: a payee with a channel of its own in the route took that from us.)
    max_fee_msats: u64,
    /// Taken up from the state file, where it said the payment may be out.
    may_be_out: bool,
    /// The preimage, where the state file has it.
    preimage: Option<[u8; 32]>,
}

impl PayJob {
    /// What is left to do of an entry of the state file.
    fn resumed(q: &QuotedPay) -> Option<Self> {
        let (transfer_id, timeout_height, may_be_out, preimage) = match q.state {
            PayState::LockSeen {
                transfer_id,
                timeout_height,
                ..
            } => (transfer_id, timeout_height, false, None),
            PayState::Paying {
                transfer_id,
                timeout_height,
            } => (transfer_id, timeout_height, true, None),
            PayState::Claiming {
                transfer_id,
                timeout_height,
                preimage,
            } => (transfer_id, timeout_height, true, Some(preimage)),
            _ => return None,
        };
        Some(PayJob {
            payment_hash: q.payment_hash,
            bolt11: q.bolt11.clone(),
            ledger_id: q.ledger_id.clone(),
            transfer_id,
            timeout_height,
            max_fee_msats: q.service_fee_msats,
            may_be_out,
            preimage,
        })
    }
}

/// A transfer pending to us on `ledger_id`'s verified chain: the pay it asks for, `None` when it
/// asks for none (no quote for its hash is waiting), or why it is not served. The quote is
/// matched and taken in one step, so one quote serves one lock.
fn accept_lock(
    state: &Arc<SharedState>,
    tip: Option<u32>,
    ledger_id: &str,
    t: &PendingTransfer,
) -> Result<Option<PayJob>, String> {
    // HTLC-only: `sha256(<64 hex>)`. The bridge doesn't service
    // pointlock(...) locks (no LN-side PTLC support yet).
    let Some(hash) = extract_sha256_hash_from_script(&t.completion_script) else {
        return Ok(None);
    };
    // A hash that belongs to a receive flow never triggers the pay path (DEP-10).
    if state.seen_hashes.lock().unwrap().contains(&hash) {
        return Err("its hash belongs to a receive of ours".into());
    }
    let job = {
        let mut pays = state.pays.lock().unwrap();
        let Some(q) = pays
            .get_mut(&hash)
            .filter(|q| q.state == PayState::Quoted && !quote_expired(q.age()))
        else {
            return Ok(None);
        };
        if q.ledger_id != ledger_id {
            return Err(format!(
                "it is on ledger {}..., the quote was for {}...",
                deposits_core::short(&ledger_id, 16),
                deposits_core::short(&q.ledger_id, 16)
            ));
        }
        let required = q.invoice_amount_msats.saturating_add(q.service_fee_msats);
        if t.amount < required {
            return Err(format!(
                "amount {} < invoice {} + service fee {}",
                t.amount, q.invoice_amount_msats, q.service_fee_msats
            ));
        }
        let Some(tip) = tip else {
            return Err("LN tip unavailable — cannot verify the lock's window".into());
        };
        let window = q.min_window_blocks.max(MIN_LOCK_WINDOW_BLOCKS);
        if t.timeout_height < tip.saturating_add(window) {
            return Err(format!(
                "window too short: timeout {} < tip + {window}",
                t.timeout_height
            ));
        }
        q.state = PayState::LockSeen {
            transfer_id: t.transfer_id,
            amount_msats: t.amount,
            timeout_height: t.timeout_height,
        };
        PayJob::resumed(q).expect("a lock just seen")
    };
    // (Not on disk: nothing is paid before `Paying` is.)
    let _ = state.persist();
    Ok(Some(job))
}

/// What the node's records say of an outgoing payment: decided over every entry it lists
/// for the hash (one that succeeded, else one still out, else failed), `None` with no entry.
fn payment_status(
    payments: &[lightning_backend::PaymentInfo],
    hash_hex: &str,
) -> Option<lightning_backend::PaymentStatus> {
    use lightning_backend::PaymentStatus::*;
    let has = |s| {
        payments
            .iter()
            .any(|p| p.id.eq_ignore_ascii_case(hash_hex) && p.status == s)
    };
    if has(Succeeded) {
        Some(Succeeded)
    } else if has(Pending) {
        Some(Pending)
    } else if has(Failed) {
        Some(Failed)
    } else {
        None
    }
}

fn set_pay_state(state: &Arc<SharedState>, payment_hash: &[u8; 32], new_state: PayState) -> bool {
    if let Some(q) = state.pays.lock().unwrap().get_mut(payment_hash) {
        q.state = new_state;
    }
    state.persist()
}

/// Pay the invoice a lock asks for, and claim the lock with the preimage.
async fn drive_pay<L: LedgerSide>(
    state: Arc<SharedState>,
    ln: Arc<dyn LightningBackend>,
    ledger: Arc<L>,
    job: PayJob,
) {
    let tag = hex::encode(&job.payment_hash[..8]);
    let end = match pay_and_claim(&state, &ln, &*ledger, &job).await {
        Ok(()) => {
            eprintln!(
                "[PAY-DONE] {tag}... lock {}... claimed",
                hex::encode(&job.transfer_id[..8])
            );
            state
                .stats
                .pays_completed
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            PayState::Completed
        }
        Err(reason) => {
            eprintln!(
                "[PAY-FAIL] {tag}...: {reason} — lock times out on its own; wallet refunded per \
                 DEP-09"
            );
            state
                .stats
                .pays_failed
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            PayState::Failed(reason)
        }
    };
    set_pay_state(&state, &job.payment_hash, end);
}

/// The wallet's lock ends at `timeout_height`; past it the ledger refunds the wallet. So:
/// - the payment goes out with its timelock ending `PAY_RESOLVE_MARGIN_BLOCKS` before that,
///   and not at all through a backend that cannot bound it, or into a window too short;
/// - nothing but the node's own record ends the wait for its outcome (it gave up after 30 s:
///   a payee that settled later was paid for nothing);
/// - the claim is retried until the ledger's chain says the lock is completed or refunded.
async fn pay_and_claim<L: LedgerSide>(
    state: &Arc<SharedState>,
    ln: &Arc<dyn LightningBackend>,
    ledger: &L,
    job: &PayJob,
) -> Result<(), String> {
    let preimage = match job.preimage {
        Some(p) => p,
        None => {
            let follow = send_payment(state, ln, ledger, job).await?;
            // Test hook: simulate the worst-case crash window — invoice paid,
            // lock not yet claimed. Used by the restart drill.
            if std::env::var("BRIDGE_CRASH_AFTER_PAY").is_ok() {
                eprintln!(
                    "[CRASH-HOOK] BRIDGE_CRASH_AFTER_PAY set — exiting after pay, before claim"
                );
                std::process::exit(42);
            }
            match follow_payment(ln, ledger, job, follow).await? {
                Some(p) => p,
                // Somebody else revealed it, and the ledger has credited us.
                None => return Ok(()),
            }
        }
    };

    // The invoice IS paid: the claim is all that pays us back.
    set_pay_state(
        state,
        &job.payment_hash,
        PayState::Claiming {
            transfer_id: job.transfer_id,
            timeout_height: job.timeout_height,
            preimage,
        },
    );
    let tag = hex::encode(&job.payment_hash[..8]);
    let mut backoff = PAY_POLL;
    loop {
        match ledger.outcome(&job.ledger_id, &job.transfer_id).await {
            LockOutcome::Completed(_) => return Ok(()),
            LockOutcome::Failed => {
                return Err(format!(
                    "[CRITICAL] the invoice was paid and the lock is refunded (preimage {})",
                    hex::encode(preimage)
                ))
            }
            _ => {}
        }
        if let Err(e) = ledger
            .send_complete(&job.ledger_id, &job.transfer_id, &preimage)
            .await
        {
            eprintln!(
                "[CRITICAL] {tag}... invoice paid but not yet claimed: {e} (preimage {}) — retrying",
                hex::encode(preimage)
            );
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

/// What [`follow_payment`] is told of the payment it follows.
struct Follow {
    /// Whether the node is known to have had the payment.
    sent: bool,
    /// Whether the node's FAILED for this hash is this attempt's: not when we sent a retry of
    /// a failed payment and got no answer.
    failure_is_ours: bool,
}

/// Send the payment, unless the node already holds it for this lock. `Err`: nothing is out.
async fn send_payment<L: LedgerSide>(
    state: &Arc<SharedState>,
    ln: &Arc<dyn LightningBackend>,
    ledger: &L,
    job: &PayJob,
) -> Result<Follow, String> {
    use lightning_backend::PaymentStatus;
    let tag = hex::encode(&job.payment_hash[..8]);
    let before = loop {
        match ln_payment(ln, job.payment_hash).await {
            Ok((Some(PaymentStatus::Pending | PaymentStatus::Succeeded), _)) => {
                if job.may_be_out {
                    return Ok(Follow {
                        sent: true,
                        failure_is_ours: true,
                    });
                }
                // We had sent nothing for this lock. Its preimage would claim it, and the wallet
                // would have paid for an invoice that somebody else did.
                return Err("the node already holds a payment for this hash".into());
            }
            Ok((before, _)) => break before,
            // The node cannot be asked. Nothing is sent blind, and if this is a resumed pay its
            // payment may be out.
            Err(e) => eprintln!("[PAY] {tag}... cannot read payments ({e}): waiting"),
        }
        if !job.may_be_out {
            if let LockOutcome::Completed(_) | LockOutcome::Failed =
                ledger.outcome(&job.ledger_id, &job.transfer_id).await
            {
                return Err("not paid: the lock has ended".into());
            }
        }
        tokio::time::sleep(PAY_POLL).await;
    };
    // Of a resumed pay the node may have lost the record: it is watched for till the lock ends.
    let unsure = job.may_be_out && before.is_none();
    let not_sent = |why: String| {
        if unsure {
            eprintln!("[PAY] {tag}... not sent again ({why}): watching for it");
            Ok(Follow {
                sent: false,
                failure_is_ours: true,
            })
        } else {
            Err(format!("not paid: {why}"))
        }
    };
    if !ln.bounds_timelock() {
        return not_sent(
            "this Lightning backend cannot bound a payment's timelock, and an unbounded payment \
             can outlast the lock"
                .into(),
        );
    }
    // The lock has to be there now. (Just restarted, the chain may not have been read yet.)
    loop {
        match ledger.outcome(&job.ledger_id, &job.transfer_id).await {
            LockOutcome::Pending => break,
            LockOutcome::Completed(_) | LockOutcome::Failed => {
                return not_sent("the lock has ended".into())
            }
            LockOutcome::Unread | LockOutcome::Absent => {
                if ln_tip(ln).await.is_some_and(|t| t >= job.timeout_height) {
                    return not_sent("the lock has ended, unseen".into());
                }
                tokio::time::sleep(PAY_POLL).await;
            }
        }
    }
    let Some(tip) = ln_tip(ln).await else {
        return not_sent("LN tip unavailable".into());
    };
    let limit = job
        .timeout_height
        .saturating_sub(tip.saturating_add(PAY_RESOLVE_MARGIN_BLOCKS));
    if limit < MIN_PAY_CLTV_BLOCKS {
        return not_sent(format!(
            "the lock ends at {}, tip {tip}: no room for a payment that resolves \
             {PAY_RESOLVE_MARGIN_BLOCKS} blocks before it",
            job.timeout_height
        ));
    }
    // On disk BEFORE paying: past this point a restart must know the payment may be out.
    let paying = PayState::Paying {
        transfer_id: job.transfer_id,
        timeout_height: job.timeout_height,
    };
    if !set_pay_state(state, &job.payment_hash, paying) {
        return not_sent("the bridge cannot write its state".into());
    }
    let (ln2, invoice, max_fee) = (ln.clone(), job.bolt11.clone(), job.max_fee_msats);
    let paid = tokio::task::spawn_blocking(move || {
        ln2.pay_invoice_bounded(&invoice, Some(max_fee), limit)
    })
    .await
    .map_err(|e| format!("join: {}", e))
    .and_then(|r| r.map_err(|e| e.to_string()));
    let Err(e) = paid else {
        return Ok(Follow {
            sent: true,
            failure_is_ours: true,
        });
    };
    // The node's own answer, and no payment on its record: nothing was sent.
    let refused = e.contains(lightning_backend::REFUSED);
    let now = ln_payment(ln, job.payment_hash).await.map(|(s, _)| s);
    if refused && matches!(now, Ok(None) | Ok(Some(PaymentStatus::Failed))) {
        return Err(format!("pay_invoice failed: {e}"));
    }
    // Anything else (our timeout, a dropped connection, "in flight") leaves the
    // payment possibly out: its record decides.
    eprintln!("[PAY] {tag}... pay_invoice says '{e}' — following the node's record");
    Ok(Follow {
        sent: false,
        failure_is_ours: refused || before != Some(PaymentStatus::Failed),
    })
}

/// The outcome, from the node's record and nothing else. With the timelock bounded this ends
/// before the lock does: the preimage, or the HTLC failed back (`Err`). `None`: the lock was
/// completed meanwhile by another who knew the preimage, and the credit is ours.
async fn follow_payment<L: LedgerSide>(
    ln: &Arc<dyn LightningBackend>,
    ledger: &L,
    job: &PayJob,
    mut f: Follow,
) -> Result<Option<[u8; 32]>, String> {
    use lightning_backend::PaymentStatus;
    let tag = hex::encode(&job.payment_hash[..8]);
    loop {
        let seen = ln_payment(ln, job.payment_hash).await;
        let past_timeout = ln_tip(ln).await.is_some_and(|t| t >= job.timeout_height);
        match seen {
            Ok((_, Some(p))) => return Ok(Some(p)),
            Ok((Some(PaymentStatus::Failed), _)) if f.failure_is_ours || past_timeout => {
                return Err("the payment failed".into());
            }
            Ok((Some(status @ (PaymentStatus::Pending | PaymentStatus::Succeeded)), _)) => {
                if status == PaymentStatus::Succeeded {
                    eprintln!(
                        "[CRITICAL] {tag}... the node calls it paid and gives no preimage that \
                         opens the hash"
                    );
                }
                f.sent = true;
                f.failure_is_ours = true;
            }
            // Never on the node's record, and the lock has ended: nothing went out.
            Ok((None, _)) if !f.sent && past_timeout => {
                return Err("never sent, and the lock has ended".into());
            }
            Ok(_) => {}
            Err(e) => eprintln!("[PAY] {tag}... cannot read payments: {e}"),
        }
        if let LockOutcome::Completed(_) = ledger.outcome(&job.ledger_id, &job.transfer_id).await {
            return Ok(None);
        }
        tokio::time::sleep(PAY_POLL).await;
    }
}

// ─── HTTP Status API ────────────────────────────────────────────────────────

async fn run_api_server(port: u16, state: Arc<SharedState>) {
    let listener = match tokio::net::TcpListener::bind(format!("127.0.0.1:{}", port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[API] failed to bind port {}: {}", port, e);
            return;
        }
    };
    eprintln!("[API] listening on http://127.0.0.1:{}", port);

    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(_) => continue,
        };
        let state = state.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let n = match tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await {
                Ok(n) if n > 0 => n,
                _ => return,
            };
            let request = String::from_utf8_lossy(&buf[..n]);
            let path = request.split_whitespace().nth(1).unwrap_or("/");

            let (status, body) = if path == "/status" {
                let (recv_active, recv_settled_total, recv_cancelled_total) = {
                    let receives = state.receives.lock().unwrap();
                    let active = receives
                        .iter()
                        .filter(|r| {
                            matches!(
                                r.state,
                                ReceiveState::AwaitingHtlc
                                    | ReceiveState::Locking { .. }
                                    | ReceiveState::Locked { .. }
                            )
                        })
                        .count();
                    let settled = receives
                        .iter()
                        .filter(|r| r.state == ReceiveState::Settled)
                        .count();
                    let cancelled = receives
                        .iter()
                        .filter(|r| r.state == ReceiveState::Cancelled)
                        .count();
                    (active, settled, cancelled)
                };
                let (quotes_open, pays_active) = {
                    let pays = state.pays.lock().unwrap();
                    let quotes = pays
                        .values()
                        .filter(|q| q.state == PayState::Quoted)
                        .count();
                    let active = pays
                        .values()
                        .filter(|q| {
                            matches!(
                                q.state,
                                PayState::LockSeen { .. }
                                    | PayState::Paying { .. }
                                    | PayState::Claiming { .. }
                            )
                        })
                        .count();
                    (quotes, active)
                };
                use std::sync::atomic::Ordering::Relaxed;
                let json = serde_json::json!({
                    "uptime_secs": state.started_at.elapsed().as_secs(),
                    "deposits": state.deposits.len(),
                    "holds_supported": state.holds_supported,
                    "receives_active": recv_active,
                    "receives_settled": state.stats.receives_settled.load(Relaxed),
                    "receives_cancelled": state.stats.receives_cancelled.load(Relaxed),
                    "receives_settled_in_table": recv_settled_total,
                    "receives_cancelled_in_table": recv_cancelled_total,
                    "quotes_open": quotes_open,
                    "pays_active": pays_active,
                    "pays_completed": state.stats.pays_completed.load(Relaxed),
                    "pays_failed": state.stats.pays_failed.load(Relaxed),
                    "receive_fee": {
                        "fixed_msats": state.fees.receive_fixed_msats,
                        "rate_bps": state.fees.receive_rate_bps,
                    },
                    "pay_fee": {
                        "fixed_msats": state.fees.pay_fixed_msats,
                        "rate_bps": state.fees.pay_rate_bps,
                    },
                    "hold_window_blocks": state.fees.hold_window_blocks,
                });
                ("200 OK", serde_json::to_string_pretty(&json).unwrap())
            } else {
                let json = serde_json::json!({ "endpoints": ["/status"] });
                (
                    "404 Not Found",
                    serde_json::to_string_pretty(&json).unwrap(),
                )
            };

            let response = format!(
                "HTTP/1.1 {}\r\n\
                 Content-Type: application/json\r\n\
                 Access-Control-Allow-Origin: *\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{}",
                status,
                body.len(),
                body,
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
    }
}

// ─── CLI Parsing ────────────────────────────────────────────────────────────

fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}

fn load_or_generate_seed(data_dir: &PathBuf) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    std::fs::create_dir_all(data_dir)?;
    let seed_file = data_dir.join("seed.hex");
    if seed_file.exists() {
        let hex_str = std::fs::read_to_string(&seed_file)?.trim().to_string();
        let bytes = hex::decode(&hex_str)?;
        if bytes.len() != 32 {
            return Err(format!("Seed must be 32 bytes, got {}", bytes.len()).into());
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        eprintln!("  Loaded seed from {}", seed_file.display());
        Ok(seed)
    } else {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        std::fs::write(&seed_file, hex::encode(seed))?;
        eprintln!("  Generated new seed at {}", seed_file.display());
        Ok(seed)
    }
}

fn parse_args(args: &[String]) -> Result<Config, Box<dyn std::error::Error>> {
    let mut config = Config {
        relay: "ws://localhost:7801".to_string(),
        ledgers_relay: std::env::var("RELAY_LEDGERS")
            .unwrap_or_else(|_| "ws://localhost:17779".to_string()),
        network: bitcoin::Network::Regtest,
        nodes: Vec::new(),
        fees: BridgeFees {
            receive_fixed_msats: env_u64("BRIDGE_RECEIVE_FEE_FIXED_MSATS", 100),
            receive_rate_bps: env_u64("BRIDGE_RECEIVE_FEE_BPS", 30),
            pay_fixed_msats: env_u64("BRIDGE_PAY_FEE_FIXED_MSATS", 200),
            pay_rate_bps: env_u64("BRIDGE_PAY_FEE_BPS", 50),
            hold_window_blocks: env_u64("BRIDGE_HOLD_WINDOW_BLOCKS", 18) as u32,
        },
        api_port: env_u64("BRIDGE_API_PORT", 9740) as u16,
    };

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--relay" => {
                i += 1;
                config.relay = args[i].clone();
            }
            "--ledgers-relay" | "--slow-relay" => {
                i += 1;
                config.ledgers_relay = args[i].clone();
            }
            "--network" => {
                i += 1;
                config.network = match args[i].as_str() {
                    "regtest" => bitcoin::Network::Regtest,
                    "testnet" | "testnet3" => bitcoin::Network::Testnet,
                    "bitcoin" | "mainnet" => bitcoin::Network::Bitcoin,
                    "signet" => bitcoin::Network::Signet,
                    _ => return Err(format!("Unknown network: {}", args[i]).into()),
                };
            }
            "--node" => {
                i += 1;
                let parts: Vec<&str> = args[i].splitn(2, ':').collect();
                if parts.len() != 2 {
                    return Err(format!("--node must be name:data_dir, got: {}", args[i]).into());
                }
                let data_dir = expand_tilde(parts[1]);
                let seed = load_or_generate_seed(&data_dir)?;
                config.nodes.push(NodeConfig {
                    name: parts[0].to_string(),
                    seed,
                    data_dir,
                });
            }
            "--api-port" => {
                i += 1;
                config.api_port = args[i].parse()?;
            }
            "--help" | "-h" => {
                eprintln!("Usage: deposits-bridge [OPTIONS]");
                eprintln!();
                eprintln!("Options:");
                eprintln!(
                    "  --relay <url>              Primary relay (default: ws://localhost:7801)"
                );
                eprintln!("  --ledgers-relay <url>      Durable relay for advertisements (default: $RELAY_LEDGERS or ws://localhost:17779)");
                eprintln!("  --network <net>            Network (default: regtest)");
                eprintln!("  --node <name:data_dir>     Bridge identity and data directory (seed.hex + deposits.json)");
                eprintln!("  --api-port <port>          HTTP status port (default: $BRIDGE_API_PORT or 9740)");
                eprintln!();
                eprintln!("Env:");
                eprintln!("  LIGHTNING_BACKEND               ldk|lnd|cln (default ldk)");
                eprintln!(
                    "  BRIDGE_RECEIVE_FEE_FIXED_MSATS  receive service fee, fixed (default 100)"
                );
                eprintln!(
                    "  BRIDGE_RECEIVE_FEE_BPS          receive service fee, bps (default 30)"
                );
                eprintln!("  BRIDGE_PAY_FEE_FIXED_MSATS      pay service fee, fixed (default 200)");
                eprintln!("  BRIDGE_PAY_FEE_BPS              pay service fee, bps (default 50)");
                eprintln!(
                    "  BRIDGE_HOLD_WINDOW_BLOCKS       advertised typical hold window (default 18)"
                );
                std::process::exit(0);
            }
            other => return Err(format!("Unknown option: {}", other).into()),
        }
        i += 1;
    }

    if config.nodes.is_empty() {
        return Err("At least one --node is required".into());
    }

    Ok(config)
}

// ─── Helpers ────────────────────────────────────────────────────────────────

fn sha256_of(bytes: &[u8; 32]) -> [u8; 32] {
    let mut e = sha256::Hash::engine();
    e.input(bytes);
    sha256::Hash::from_engine(e).to_byte_array()
}

fn network_str(network: bitcoin::Network) -> &'static str {
    match network {
        bitcoin::Network::Bitcoin => "bitcoin",
        bitcoin::Network::Testnet => "testnet",
        bitcoin::Network::Signet => "signet",
        bitcoin::Network::Regtest => "regtest",
        _ => "unknown",
    }
}

// ─── Main ───────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    run(&args).await
}

/// The bridge, as its command line starts it.
pub(crate) async fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let config = parse_args(args)?;

    eprintln!("=== deposits-bridge ===");
    eprintln!("Relay:         {}", config.relay);
    eprintln!("Ledgers relay: {}", config.ledgers_relay);
    eprintln!(
        "Receive fee:   {} msats + {} bps",
        config.fees.receive_fixed_msats, config.fees.receive_rate_bps
    );
    eprintln!(
        "Pay fee:       {} msats + {} bps",
        config.fees.pay_fixed_msats, config.fees.pay_rate_bps
    );
    eprintln!(
        "Hold window:   {} blocks (advertised; actual is measured per-HTLC)",
        config.fees.hold_window_blocks
    );
    eprintln!("Settle margin: {} blocks (Δ)", BRIDGE_SETTLE_MARGIN_BLOCKS);
    eprintln!();

    // Load deposits from all nodes
    let mut deposits: Vec<AgentDeposit> = Vec::new();
    for node in &config.nodes {
        let node_deposits = load_deposits(node, config.network)?;
        deposits.extend(node_deposits);
    }
    if deposits.is_empty() {
        return Err("No deposits found. Create deposits first using the wallet.".into());
    }

    let ledger_ids: Vec<String> = {
        let mut ids: Vec<String> = deposits.iter().map(|d| d.ledger_id.clone()).collect();
        ids.sort();
        ids.dedup();
        ids
    };

    eprintln!(
        "Deposits: {} across {} ledgers",
        deposits.len(),
        ledger_ids.len()
    );
    for d in &deposits {
        eprintln!(
            "  {} — ledger {}... deposit {}...",
            d.alias,
            deposits_core::short(&d.ledger_id, 16),
            deposits_core::short(&d.deposit_id_hex, 16)
        );
    }
    eprintln!();

    // Lightning backend (env-selected). Construction happens off the async
    // runtime: the blocking HTTP client inside (reqwest::blocking) creates
    // and drops its own mini-runtime, which panics inside a tokio context.
    let ln: Arc<dyn LightningBackend> =
        tokio::task::spawn_blocking(|| Arc::from(lightning_backend::from_env())).await?;
    let holds_supported = {
        let ln_c = ln.clone();
        tokio::task::spawn_blocking(move || ln_c.supports_hold_invoices())
            .await
            .unwrap_or(false)
    };
    eprintln!(
        "Lightning backend: hold invoices {}",
        if holds_supported {
            "supported"
        } else {
            "NOT supported — receive direction disabled"
        }
    );

    // Discover relay routing and operator fees from advertisements
    eprintln!("Fetching operator advertisements...");
    let ledger_ad_map = fetch_advertisements(&config.ledgers_relay).await?;
    let mut relay_urls: Vec<String> = vec![config.relay.clone()];
    for info in ledger_ad_map.values() {
        if !relay_urls.contains(&info.relay_url) {
            relay_urls.push(info.relay_url.clone());
        }
    }
    eprintln!("Connected to {} relays", relay_urls.len());

    // The state file, and nobody else on it: two bridges on one state would each lock for the
    // same HTLC.
    let state_file = config.nodes[0].data_dir.join("bridge-state.json");
    let lock_file = std::fs::File::create(state_file.with_extension("lock"))?;
    if lock_file.try_lock().is_err() {
        return Err(format!("another bridge runs on {}", state_file.display()).into());
    }
    let persisted = load_persisted_state(&state_file)?;

    // Transport, and the ledgers as their verified chains say
    let nostr_key = derive_secret_key(&config.nodes[0].seed, config.network)?;
    let (agent, mut request_rx) = AgentTransport::new(nostr_key, &relay_urls, &ledger_ids).await?;
    let bridge_keys = agent.keys.clone();
    eprintln!("bridge pubkey: {}", bridge_keys.public_key().to_hex());
    let ledgers =
        Arc::new(Ledgers::read(agent, &relay_urls, &ledger_ids, &config.nodes[0].data_dir).await?);

    // Apply operator transfer fees: what the ledger charges our deposit, else what an
    // advertisement says (anyone can publish one); fall back to the protocol default
    // schedule when the advertisement omits them (same as htlc-agent).
    let default_fee = deposits_core::types::TransferFeeSchedule::default();
    for d in &mut deposits {
        let recorded = ledgers.transfer_fees(&d.ledger_id, &d.deposit_id).await;
        let (fixed, rate) = recorded.unwrap_or_else(|| match ledger_ad_map.get(&d.ledger_id) {
            Some(info) if info.transfer_fee_fixed_msats > 0 || info.transfer_fee_rate_bps > 0 => {
                (info.transfer_fee_fixed_msats, info.transfer_fee_rate_bps)
            }
            _ => (default_fee.fixed_msats, default_fee.rate_bps),
        });
        d.operator_fee_fixed_msats = fixed;
        d.operator_fee_rate_bps = rate;
        eprintln!(
            "  {} operator transfer fee: {} msats + {} bps",
            d.alias, fixed, rate
        );
    }

    // Persisted receive state (crash recovery: resume polling)
    let resumable = persisted
        .receives
        .iter()
        .filter(|r| {
            matches!(
                r.state,
                ReceiveState::AwaitingHtlc
                    | ReceiveState::Locking { .. }
                    | ReceiveState::Locked { .. }
            )
        })
        .count();
    if resumable > 0 {
        eprintln!(
            "Resuming {} in-flight receive(s) from {}",
            resumable,
            state_file.display()
        );
    }
    let seen_hashes: HashSet<[u8; 32]> = persisted
        .seen_hashes
        .iter()
        .filter_map(|s| parse_hex32(s))
        .collect();

    let pays_map: HashMap<[u8; 32], QuotedPay> = persisted
        .pays
        .into_iter()
        .filter(|q| {
            // Drop quotes that expired while we were down; keep everything
            // in-flight or finished (retention pruning handles the rest).
            !(q.state == PayState::Quoted && quote_expired(q.age()))
        })
        .map(|q| (q.payment_hash, q))
        .collect();
    let recoverable: Vec<PayJob> = pays_map.values().filter_map(PayJob::resumed).collect();
    if !recoverable.is_empty() {
        eprintln!(
            "Resuming {} in-flight pay(s) from {}",
            recoverable.len(),
            state_file.display()
        );
    }

    let shared = Arc::new(SharedState {
        deposits: deposits.clone(),
        receives: Mutex::new(persisted.receives),
        pays: Mutex::new(pays_map),
        seen_hashes: Mutex::new(seen_hashes),
        state_file,
        writing: Mutex::new(()),
        stats: BridgeStats::default(),
        started_at: Instant::now(),
        fees: config.fees,
        holds_supported,
        pays_bounded: ln.bounds_timelock(),
    });

    // HTTP status endpoint
    tokio::spawn(run_api_server(config.api_port, shared.clone()));

    // Crash recovery for in-flight pays: the node's record says whether the
    // payment went out, and what was sent is followed, not sent again.
    for job in recoverable {
        eprintln!(
            "[RECOVER] pay {}... — resuming",
            deposits_core::short(&hex::encode(job.payment_hash), 16)
        );
        tokio::spawn(drive_pay(shared.clone(), ln.clone(), ledgers.clone(), job));
    }

    // Kind 39104 advertisement, now + every AD_REPUBLISH_SECS
    let net = network_str(config.network);
    match publish_bridge_advertisement(
        &bridge_keys,
        &config.ledgers_relay,
        &deposits,
        &config.fees,
        net,
    )
    .await
    {
        Ok(()) => eprintln!("Published bridge advertisement to {}", config.ledgers_relay),
        Err(e) => eprintln!("Warning: failed to publish advertisement: {}", e),
    }
    {
        let ad_keys = bridge_keys.clone();
        let ad_relay = config.ledgers_relay.clone();
        let ad_deposits = deposits.clone();
        let ad_fees = config.fees;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(AD_REPUBLISH_SECS)).await;
                if let Err(e) =
                    publish_bridge_advertisement(&ad_keys, &ad_relay, &ad_deposits, &ad_fees, net)
                        .await
                {
                    eprintln!("Warning: ad republish failed: {}", e);
                }
            }
        });
    }

    // Inbound locks and receives
    tokio::spawn(run_ledger_loop(shared.clone(), ledgers.clone(), ln.clone()));

    eprintln!("Listening for bridge requests...\n");

    // Main event loop
    while let Some(BridgeRequest {
        event_id,
        ledger_id,
        action,
        params,
    }) = request_rx.recv().await
    {
        eprintln!("[REQ] {} from event {}...", action, deposits_core::short(&event_id, 16));
        let (state, ln, ledgers) = (shared.clone(), ln.clone(), ledgers.clone());
        tokio::spawn(async move {
            let response = match action.as_str() {
                "issue_hold_invoice" => handle_issue_hold_invoice(&state, &ln, &params).await,
                "quote_invoice" => handle_quote_invoice(&state, &params),
                _ => err_response(format!("unknown action {:?}", action)),
            };
            if let Err(e) = ledgers
                .agent
                .send_response(&event_id, &ledger_id, response)
                .await
            {
                eprintln!("  Failed to send response: {}", e);
            }
        });
    }
    eprintln!("Request channel closed, shutting down");
    Ok(())
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_fee_matches_dep04_ad_defaults() {
        // Receive defaults: 100 fixed + 30 bps. 1_000_000 msats → 100 + 3000.
        assert_eq!(service_fee_msats(100, 30, 1_000_000), 3_100);
        // Pay defaults: 200 fixed + 50 bps. 2_000_000 msats → 200 + 10_000.
        assert_eq!(service_fee_msats(200, 50, 2_000_000), 10_200);
        // Zero amount → fixed only.
        assert_eq!(service_fee_msats(100, 30, 0), 100);
        // No u64 overflow on huge amounts (u128 intermediate).
        let huge = service_fee_msats(0, 10_000, u64::MAX);
        assert_eq!(huge, u64::MAX); // 100% of u64::MAX
    }

    #[test]
    fn t_ledger_is_measured_expiry_minus_delta() {
        // Measured hold window: T_ledger = htlc_expiry − Δ (Δ = 6).
        assert_eq!(derive_t_ledger(120), 114);
        // Saturates instead of wrapping for absurdly low expiries.
        assert_eq!(derive_t_ledger(3), 0);
    }

    #[test]
    fn seen_hashes_are_refused_on_reuse() {
        let mut seen = HashSet::new();
        let h1 = [1u8; 32];
        let h2 = [2u8; 32];
        assert!(register_payment_hash(&mut seen, h1), "first use accepted");
        assert!(
            !register_payment_hash(&mut seen, h1),
            "re-use of H must be refused — an old on-ledger reveal would settle a new HTLC"
        );
        assert!(register_payment_hash(&mut seen, h2), "fresh hash accepted");
    }

    #[test]
    fn quote_expiry_boundaries() {
        assert!(!quote_expired(Duration::from_secs(0)));
        assert!(!quote_expired(Duration::from_secs(
            QUOTE_RETENTION_SECS - 1
        )));
        assert!(quote_expired(Duration::from_secs(QUOTE_RETENTION_SECS)));
        // The advertised validity window is tighter than the retention window
        // (a wallet locking slightly late is still served).
        assert!(QUOTE_VALID_SECS < QUOTE_RETENTION_SECS);
    }

    #[test]
    fn sha256_script_extraction() {
        let h = [0xabu8; 32];
        let script = format!("sha256({})", hex::encode(h));
        assert_eq!(extract_sha256_hash_from_script(&script), Some(h));
        // Pointlock and malformed scripts are not bridge business.
        assert_eq!(
            extract_sha256_hash_from_script(&format!("pointlock({})", hex::encode([2u8; 33]))),
            None
        );
        assert_eq!(extract_sha256_hash_from_script("sha256(zz)"), None);
        assert_eq!(extract_sha256_hash_from_script("sha256(abcd)"), None);
    }

    #[test]
    fn state_file_roundtrip() {
        let doc = PersistedState {
            seen_hashes: vec![hex::encode([7u8; 32])],
            receives: vec![
                PendingReceive {
                    payment_hash: [1u8; 32],
                    ledger_id: "aa".repeat(32),
                    wallet_deposit_id: [2u8; 16],
                    amount_x_msats: 250_000,
                    service_fee_msats: 175,
                    transfer_fee_msats: 502,
                    bolt11: "lnbcrt...".to_string(),
                    state: ReceiveState::AwaitingHtlc,
                },
                PendingReceive {
                    payment_hash: [3u8; 32],
                    ledger_id: "bb".repeat(32),
                    wallet_deposit_id: [4u8; 16],
                    amount_x_msats: 1_000_000,
                    service_fee_msats: 3_100,
                    transfer_fee_msats: 2_002,
                    bolt11: "lnbcrt1...".to_string(),
                    state: ReceiveState::Locked {
                        transfer_id: [5u8; 32],
                        t_ledger: 114,
                        failed_on_ledger: true,
                        preimage: None,
                    },
                },
            ],
            pays: vec![QuotedPay {
                payment_hash: [6u8; 32],
                bolt11: "lnbcrt9...".to_string(),
                ledger_id: "cc".repeat(32),
                invoice_amount_msats: 1_000_000,
                service_fee_msats: 5_200,
                quoted_at_unix: 1_700_000_000,
                min_window_blocks: 181,
                state: PayState::Paying {
                    transfer_id: [8u8; 32],
                    timeout_height: 777,
                },
            }],
        };
        let json = serde_json::to_string(&doc).unwrap();
        // Byte arrays persist as hex strings.
        assert!(json.contains(&hex::encode([1u8; 32])));
        assert!(json.contains(&hex::encode([5u8; 32])));
        let back: PersistedState = serde_json::from_str(&json).unwrap();
        assert_eq!(back.receives.len(), 2);
        assert_eq!(back.pays.len(), 1);
        assert_eq!(back.pays[0].payment_hash, [6u8; 32]);
        assert_eq!(
            back.pays[0].state,
            PayState::Paying {
                transfer_id: [8u8; 32],
                timeout_height: 777
            }
        );
        // A state file from before the lock's timeout and the fail were kept still loads.
        let old = serde_json::to_string(&doc.pays[0])
            .unwrap()
            .replace(r#","timeout_height":777"#, "");
        assert!(!old.contains("timeout_height"));
        let old: QuotedPay = serde_json::from_str(&old).unwrap();
        assert_eq!(
            old.state,
            PayState::Paying {
                transfer_id: [8u8; 32],
                timeout_height: 0
            }
        );
        // Older state files (no `pays` key) still load.
        let legacy: PersistedState =
            serde_json::from_str(r#"{"seen_hashes":[],"receives":[]}"#).unwrap();
        assert!(legacy.pays.is_empty());
        assert_eq!(back.receives[0].payment_hash, [1u8; 32]);
        assert_eq!(back.receives[0].state, ReceiveState::AwaitingHtlc);
        assert_eq!(
            back.receives[1].state,
            ReceiveState::Locked {
                transfer_id: [5u8; 32],
                t_ledger: 114,
                failed_on_ledger: true,
                preimage: None,
            }
        );
        assert_eq!(back.seen_hashes, vec![hex::encode([7u8; 32])]);
    }

    #[test]
    fn preimage_hash_check() {
        let preimage = [9u8; 32];
        let hash = sha256_of(&preimage);
        assert_ne!(hash, preimage);
        assert_eq!(sha256_of(&preimage), hash, "deterministic");
    }

    // ─── A mock Lightning node and a mock ledger, and the two directions on them ─────

    use deposits_node::lightning_backend::{
        Balances, ChannelInfo, NodeInfo, PaymentInfo, PaymentStatus,
    };
    use deposits_node::Error;

    #[derive(Default)]
    struct MockLnState {
        tip: u32,
        /// What `list_payments` answers; `None`: an error.
        payments: Vec<PaymentInfo>,
        unreadable: bool,
        /// Every pay call: the invoice, the fee cap and the CLTV limit it carried.
        pays: Vec<(String, Option<u64>, u32)>,
        /// A payment the mock registers as in flight when a pay call arrives.
        registers: Option<String>,
        bounded: bool,
        hold: Option<HoldInvoiceState>,
        cancelled: bool,
        settled: bool,
        /// Settles that fail before one lands; `lost`: it lands and the answer does not arrive.
        settle_errors: u32,
        lost: bool,
    }
    #[derive(Default)]
    struct MockLn(Mutex<MockLnState>);
    impl MockLn {
        /// The payment of `hash` is now `status`, with `preimage`.
        fn record(&self, hash: &[u8; 32], status: PaymentStatus, preimage: Option<[u8; 32]>) {
            let mut m = self.0.lock().unwrap();
            m.payments.clear();
            m.payments.push(PaymentInfo {
                id: hex::encode(hash),
                status,
                amount_msat: None,
                preimage_hex: preimage.map(hex::encode),
            });
        }
    }
    fn no<T>() -> Result<T, Error> {
        Err(Error::Wallet("mock".into()))
    }
    impl LightningBackend for MockLn {
        fn get_node_info(&self) -> Result<NodeInfo, Error> {
            Ok(NodeInfo {
                node_id: String::new(),
                current_best_block_height: Some(self.0.lock().unwrap().tip),
                current_best_block_hash: None,
            })
        }
        fn get_balances(&self) -> Result<Balances, Error> {
            no()
        }
        fn create_invoice(&self, _: u64, _: &str) -> Result<String, Error> {
            no()
        }
        fn create_invoice_with_desc_hash(&self, _: u64, _: &str) -> Result<String, Error> {
            no()
        }
        fn create_invoice_any_amount(&self, _: &str) -> Result<String, Error> {
            no()
        }
        fn pay_invoice(&self, _: &str) -> Result<String, Error> {
            panic!("paid with no bound")
        }
        fn pay_invoice_with_amount(&self, _: &str, _: u64) -> Result<String, Error> {
            panic!("paid with no bound")
        }
        fn bounds_timelock(&self) -> bool {
            self.0.lock().unwrap().bounded
        }
        fn pay_invoice_bounded(
            &self,
            invoice: &str,
            fee: Option<u64>,
            limit: u32,
        ) -> Result<String, Error> {
            let mut m = self.0.lock().unwrap();
            m.pays.push((invoice.to_string(), fee, limit));
            if let Some(h) = m.registers.clone() {
                m.payments.push(PaymentInfo {
                    id: h,
                    status: PaymentStatus::Pending,
                    amount_msat: None,
                    preimage_hex: None,
                });
            }
            Ok(String::new())
        }
        fn list_channels(&self) -> Result<Vec<ChannelInfo>, Error> {
            Ok(vec![])
        }
        fn list_payments(&self) -> Result<Vec<PaymentInfo>, Error> {
            let m = self.0.lock().unwrap();
            if m.unreadable {
                return no();
            }
            Ok(m.payments.clone())
        }
        fn get_payment_preimage(&self, _: &str) -> Result<Option<[u8; 32]>, Error> {
            Ok(None)
        }
        fn lookup_hold_invoice(&self, _: &str) -> Result<HoldInvoiceState, Error> {
            let m = self.0.lock().unwrap();
            Ok(if m.cancelled {
                HoldInvoiceState::Canceled
            } else if m.settled {
                HoldInvoiceState::Settled
            } else {
                m.hold.clone().unwrap_or(HoldInvoiceState::Open)
            })
        }
        fn settle_hold_invoice(&self, _: &str) -> Result<(), Error> {
            let mut m = self.0.lock().unwrap();
            if m.cancelled {
                return Err(Error::Wallet("invoice is cancelled".into()));
            }
            if m.settle_errors > 0 {
                m.settle_errors -= 1;
                return Err(Error::Wallet("node unreachable".into()));
            }
            m.settled = true;
            if m.lost {
                return no();
            }
            Ok(())
        }
        fn cancel_hold_invoice(&self, _: &str) -> Result<(), Error> {
            let mut m = self.0.lock().unwrap();
            m.cancelled = true;
            if m.lost {
                return no();
            }
            Ok(())
        }
    }

    /// A ledger that holds at most what it was told to: where each transfer stands, and every
    /// request it was sent.
    #[derive(Default)]
    struct MockLedgerState {
        at: HashMap<[u8; 32], LockOutcome>,
        /// What any transfer not in `at` answers.
        unread: bool,
        own: Option<[u8; 32]>,
        /// Locks asked for; whether one lands, and whether its answer is lost.
        locks: Vec<serde_json::Value>,
        takes_locks: bool,
        /// Completes asked for, and how many are lost before one lands.
        completes: Vec<([u8; 32], [u8; 32])>,
        completes_lost: usize,
    }
    #[derive(Default)]
    struct MockLedger(Mutex<MockLedgerState>);
    impl LedgerSide for MockLedger {
        async fn outcome(&self, _: &str, tid: &[u8; 32]) -> LockOutcome {
            let m = self.0.lock().unwrap();
            if m.unread {
                return LockOutcome::Unread;
            }
            m.at.get(tid).cloned().unwrap_or(LockOutcome::Absent)
        }
        async fn own_lock(
            &self,
            _: &str,
            _: &[u8; 16],
            _: &[u8; 32],
        ) -> Result<Option<[u8; 32]>, String> {
            let m = self.0.lock().unwrap();
            if m.unread {
                return Err("unread".into());
            }
            Ok(m.own)
        }
        async fn send_lock(&self, _: &str, request: serde_json::Value) -> Result<(), String> {
            let mut m = self.0.lock().unwrap();
            if m.takes_locks {
                let tid = parse_hex32(request["transfer_id"].as_str().unwrap()).unwrap();
                m.at.insert(tid, LockOutcome::Pending);
            }
            m.locks.push(request);
            Err("no answer".into()) // always lost: it decides nothing
        }
        async fn send_complete(
            &self,
            _: &str,
            tid: &[u8; 32],
            preimage: &[u8; 32],
        ) -> Result<(), String> {
            let mut m = self.0.lock().unwrap();
            m.completes.push((*tid, *preimage));
            if m.completes.len() > m.completes_lost {
                m.at.insert(*tid, LockOutcome::Completed(Some(*preimage)));
            }
            Ok(()) // whatever became of it: a forged answer says so too
        }
    }

    const LEDGER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TID: [u8; 32] = [9; 32];

    fn shared() -> (Arc<SharedState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let sk = SecretKey::from_slice(&[5; 32]).unwrap();
        let state = Arc::new(SharedState {
            deposits: vec![AgentDeposit {
                alias: "b".into(),
                ledger_id: LEDGER.into(),
                deposit_id: [3; 16],
                deposit_id_hex: hex::encode([3; 16]),
                keypair: Keypair::from_secret_key(&Secp256k1::new(), &sk),
                balance_msats: 0,
                operator_fee_fixed_msats: 0,
                operator_fee_rate_bps: 0,
            }],
            receives: Mutex::new(vec![]),
            pays: Mutex::new(HashMap::new()),
            seen_hashes: Mutex::new(HashSet::new()),
            state_file: dir.path().join("bridge-state.json"),
            writing: Mutex::new(()),
            stats: BridgeStats::default(),
            started_at: Instant::now(),
            fees: BridgeFees {
                receive_fixed_msats: 0,
                receive_rate_bps: 0,
                pay_fixed_msats: 200,
                pay_rate_bps: 50,
                hold_window_blocks: 0,
            },
            holds_supported: true,
            pays_bounded: true,
        });
        (state, dir)
    }

    /// The state file made unwritable: its directory is gone.
    fn break_disk(dir: tempfile::TempDir) {
        dir.close().unwrap();
    }

    struct Pay {
        state: Arc<SharedState>,
        ln: Arc<MockLn>,
        ledger: Arc<MockLedger>,
        hash: [u8; 32],
        dir: Option<tempfile::TempDir>,
    }

    impl Pay {
        /// A quote for a 4 000 000 msat invoice taken up by lock `TID`, pending on the ledger
        /// until `timeout`, on a node at height 100.
        fn new(preimage: [u8; 32], timeout: u32) -> Self {
            let hash = sha256_of(&preimage);
            let (state, dir) = shared();
            state.pays.lock().unwrap().insert(
                hash,
                QuotedPay {
                    payment_hash: hash,
                    bolt11: "lnbcrt-held".into(),
                    ledger_id: LEDGER.into(),
                    invoice_amount_msats: 4_000_000,
                    service_fee_msats: 20_200,
                    quoted_at_unix: now_unix(),
                    min_window_blocks: MIN_LOCK_WINDOW_BLOCKS,
                    state: PayState::LockSeen {
                        transfer_id: TID,
                        amount_msats: 4_020_200,
                        timeout_height: timeout,
                    },
                },
            );
            let ln = Arc::new(MockLn::default());
            {
                let mut m = ln.0.lock().unwrap();
                m.tip = 100;
                m.bounded = true;
                m.registers = Some(hex::encode(hash));
            }
            let ledger = Arc::new(MockLedger::default());
            ledger
                .0
                .lock()
                .unwrap()
                .at
                .insert(TID, LockOutcome::Pending);
            Pay {
                state,
                ln,
                ledger,
                hash,
                dir: Some(dir),
            }
        }

        fn is(&self, s: PayState) {
            self.state
                .pays
                .lock()
                .unwrap()
                .get_mut(&self.hash)
                .unwrap()
                .state = s;
        }

        fn now(&self) -> PayState {
            self.state.pays.lock().unwrap()[&self.hash].state.clone()
        }

        /// Drive the pay as a restart finds it, to its end.
        async fn run(&self) {
            let job = PayJob::resumed(&self.state.pays.lock().unwrap()[&self.hash]).unwrap();
            let ln: Arc<dyn LightningBackend> = self.ln.clone();
            drive_pay(self.state.clone(), ln, self.ledger.clone(), job).await;
        }

        fn sent(&self) -> usize {
            self.ln.0.lock().unwrap().pays.len()
        }

        /// The payee does `f` a while after the payment is out, if it has yet to go: on a loaded
        /// host it answered first, and the test waited for good.
        fn later(&self, ms: u64, f: impl FnOnce(&MockLn) + Send + 'static) {
            let ln = self.ln.clone();
            let unpaid = matches!(self.now(), PayState::LockSeen { .. });
            tokio::spawn(async move {
                while unpaid && ln.0.lock().unwrap().pays.is_empty() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                tokio::time::sleep(Duration::from_millis(ms)).await;
                f(&ln);
            });
        }
    }

    fn failed(s: PayState, why: &str) {
        assert!(
            matches!(&s, PayState::Failed(r) if r.contains(why)),
            "{s:?}"
        );
    }

    /// DEP-10 §Pay. The payment goes out with its timelock ending before the wallet's lock
    /// does and its routing capped at our fee; a payee that holds it is waited for, not given up
    /// on; the claim is made until the ledger's chain shows it, whatever the answers say.
    /// (Before: no bound on the payment, 30 s of waiting, one claim. A payee that settled
    /// after the lock's timeout took the refund on the ledger and the payment.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pay_is_bounded_by_its_lock_and_followed_to_its_end() {
        let preimage = [7u8; 32];
        let w = Pay::new(preimage, 200);
        w.ledger.0.lock().unwrap().completes_lost = 3;
        let hash = w.hash;
        // The payee holds the HTLC for a while (many polls), then settles.
        w.later(1500, move |ln| {
            ln.record(&hash, PaymentStatus::Succeeded, Some(preimage))
        });
        let started = Instant::now();
        w.run().await;
        assert!(
            started.elapsed() >= Duration::from_millis(1500),
            "it waited for the payee"
        );
        assert_eq!(
            w.ln.0.lock().unwrap().pays,
            vec![("lnbcrt-held".to_string(), Some(20_200), 82)],
            "one payment, its timelock ending 18 blocks before the lock's timeout \
             (200 - 100 - 18), its routing within our fee"
        );
        assert_eq!(
            w.ledger.0.lock().unwrap().completes,
            vec![(TID, preimage); 4],
            "an answer that says it landed is not the ledger's word"
        );
        assert_eq!(w.now(), PayState::Completed);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pay_that_cannot_be_bounded_is_not_sent() {
        // A backend that cannot bound the timelock (LDK through its sidecar): refused.
        let w = Pay::new([1; 32], 200);
        w.ln.0.lock().unwrap().bounded = false;
        w.run().await;
        assert_eq!(w.sent(), 0, "nothing was paid");
        failed(w.now(), "cannot bound");
        // A lock too close to its end to leave a route any room: refused.
        let w = Pay::new([2; 32], 126);
        w.run().await;
        assert_eq!(w.sent(), 0);
        failed(w.now(), "no room");
        // A state file from before the timeout was kept (0): not sent either.
        let w = Pay::new([3; 32], 0);
        w.run().await;
        assert_eq!(w.sent(), 0);
        // The state cannot be written: after a crash nobody would claim. Not sent.
        let mut w = Pay::new([4; 32], 200);
        break_disk(w.dir.take().unwrap());
        w.run().await;
        assert_eq!(w.sent(), 0);
        failed(w.now(), "cannot write");
    }

    /// Only a lock the ledger's chain holds now is paid against.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lock_that_is_not_on_the_chain_is_not_paid_against() {
        for ended in [LockOutcome::Failed, LockOutcome::Completed(None)] {
            let w = Pay::new([1; 32], 200);
            w.ledger.0.lock().unwrap().at.insert(TID, ended);
            w.run().await;
            assert_eq!(w.sent(), 0);
            failed(w.now(), "ended");
        }
        // Restarted, the chain not read yet: it waits for it.
        let w = Pay::new([2; 32], 200);
        w.ledger.0.lock().unwrap().unread = true;
        let _ = tokio::time::timeout(Duration::from_millis(500), w.run()).await;
        assert_eq!(w.sent(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pay_ends_only_on_the_nodes_record() {
        // The node records the payment as failed: the pay fails, nothing is claimed.
        let w = Pay::new([4; 32], 200);
        let hash = w.hash;
        w.later(300, move |ln| ln.record(&hash, PaymentStatus::Failed, None));
        w.run().await;
        assert!(w.ledger.0.lock().unwrap().completes.is_empty());
        failed(w.now(), "the payment failed");

        // The node calls it paid with a preimage that does not open the hash, and then with the
        // one that does: only that one is taken to the ledger.
        let preimage = [6u8; 32];
        let w = Pay::new(preimage, 200);
        let hash = w.hash;
        w.later(100, move |ln| {
            ln.record(&hash, PaymentStatus::Succeeded, Some([0xee; 32]))
        });
        w.later(500, move |ln| {
            ln.record(&hash, PaymentStatus::Succeeded, Some(preimage))
        });
        w.run().await;
        assert_eq!(w.ledger.0.lock().unwrap().completes, vec![(TID, preimage)]);
        assert_eq!(w.now(), PayState::Completed);
    }

    /// Killed at each point and started again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_restart_neither_pays_twice_nor_forgets_a_claim() {
        let paying = |timeout_height| PayState::Paying {
            transfer_id: TID,
            timeout_height,
        };
        // With the payment out, and the lock's timeout long past (the operator has not refunded
        // it): followed, not paid a second time, and claimed when the payee settles.
        let preimage = [5u8; 32];
        let w = Pay::new(preimage, 130);
        let hash = w.hash;
        w.is(paying(130));
        w.ln.record(&hash, PaymentStatus::Pending, None);
        w.ln.0.lock().unwrap().tip = 500;
        w.later(300, move |ln| {
            ln.record(&hash, PaymentStatus::Succeeded, Some(preimage))
        });
        w.run().await;
        assert_eq!(w.sent(), 0, "no second payment");
        assert_eq!(w.now(), PayState::Completed);

        // With the payment out and the node unreachable at first: the pay is not given up.
        let w = Pay::new(preimage, 200);
        w.is(paying(200));
        w.ln.record(&hash, PaymentStatus::Succeeded, Some(preimage));
        w.ln.0.lock().unwrap().unreadable = true;
        w.later(300, |ln| ln.0.lock().unwrap().unreadable = false);
        w.run().await;
        assert_eq!((w.sent(), w.now()), (0, PayState::Completed));

        // Written down, and killed before the node had it: sent now.
        let w = Pay::new(preimage, 200);
        w.is(paying(200));
        w.later(300, move |ln| {
            ln.record(&hash, PaymentStatus::Succeeded, Some(preimage))
        });
        w.run().await;
        assert_eq!((w.sent(), w.now()), (1, PayState::Completed));

        // With the claim owed: made, though the node has forgotten the payment. And for as long
        // as the lock is there (it was given up 144 blocks past the timeout).
        let w = Pay::new(preimage, 130);
        w.is(PayState::Claiming {
            transfer_id: TID,
            timeout_height: 130,
            preimage,
        });
        w.ln.0.lock().unwrap().tip = 2_000;
        w.ledger.0.lock().unwrap().completes_lost = 2;
        w.run().await;
        assert_eq!(w.sent(), 0);
        assert_eq!(w.ledger.0.lock().unwrap().completes.len(), 3);
        assert_eq!(w.now(), PayState::Completed);
    }

    /// A payment the node already holds for the hash is another's: its preimage claims no lock
    /// that came after it. (It did: the wallet's lock was taken for an invoice paid before.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lock_for_an_invoice_paid_before_is_not_claimed() {
        for status in [PaymentStatus::Succeeded, PaymentStatus::Pending] {
            let preimage = [5u8; 32];
            let w = Pay::new(preimage, 200);
            w.ln.record(&w.hash, status, Some(preimage));
            w.run().await;
            assert_eq!(w.sent(), 0);
            assert!(w.ledger.0.lock().unwrap().completes.is_empty());
            failed(w.now(), "already holds a payment");
        }
    }

    fn invoice(preimage: [u8; 32], msats: u64, age_secs: u64, final_delta: u64) -> String {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[9; 32]).unwrap();
        lightning_invoice::InvoiceBuilder::new(lightning_invoice::Currency::Regtest)
            .description("x".into())
            .payment_hash(sha256::Hash::hash(&preimage))
            .payment_secret(lightning_invoice::PaymentSecret([1; 32]))
            .duration_since_epoch(Duration::from_secs(now_unix() - age_secs))
            .min_final_cltv_expiry_delta(final_delta)
            .amount_milli_satoshis(msats)
            .expiry_time(Duration::from_secs(3600))
            .build_signed(|m| {
                let m = bitcoin::secp256k1::Message::from_digest(*AsRef::<[u8; 32]>::as_ref(m));
                secp.sign_ecdsa_recoverable(&m, &sk)
            })
            .unwrap()
            .to_string()
    }

    fn quote(state: &Arc<SharedState>, bolt11: &str) -> serde_json::Value {
        handle_quote_invoice(
            state,
            &serde_json::json!({ "ledger_id": LEDGER, "bolt11": bolt11 }),
        )
    }

    fn pending(tid: u8, hash: [u8; 32], amount: u64, timeout_height: u32) -> PendingTransfer {
        PendingTransfer {
            transfer_id: [tid; 32],
            nonce: [tid; 32],
            source_deposit_id: [1; 16],
            destination_deposit_id: [3; 16],
            amount,
            fee: 0,
            completion_script: format!("sha256({})", hex::encode(hash)),
            timeout_height,
        }
    }

    /// One pay per payment hash: while one is out, neither another quote nor another lock
    /// touches its entry, and no age makes it go.
    #[test]
    fn a_pay_in_flight_is_not_another_requests_to_replace() {
        let (state, _dir) = shared();
        let preimage = [7u8; 32];
        let hash = sha256_of(&preimage);
        let b = invoice(preimage, 4_000_000, 0, 80);
        let q = quote(&state, &b);
        assert_eq!(q["success"], true, "{q}");
        assert_eq!(
            q["result"]["min_lock_window_blocks"], 181,
            "the payee's final delta and its padding, a hop, and the margin: 80 + 3 + 80 + 18"
        );
        // Another invoice for the same hash does not take the quote's place.
        assert_eq!(
            quote(&state, &invoice(preimage, 1000, 0, 80))["success"],
            false
        );
        assert_eq!(quote(&state, &b)["success"], true, "the same one may");

        let t = |tid, amount, timeout| pending(tid, hash, amount, timeout);
        let take = |t: &PendingTransfer, tip| accept_lock(&state, tip, LEDGER, t);
        // A lock a msat too small, a block too short, on another ledger, or with no tip to
        // measure it by.
        assert!(take(&t(1, 4_020_199, 400), Some(100)).is_err());
        assert!(take(&t(1, 4_020_200, 280), Some(100)).is_err());
        assert!(accept_lock(&state, Some(100), &"bb".repeat(32), &t(1, 4_020_200, 400)).is_err());
        assert!(take(&t(1, 4_020_200, 400), None).is_err());
        // A script that only mentions the hash, and a hash nobody quoted.
        let mut other = t(1, 4_020_200, 400);
        other.completion_script = format!("or(sha256({}),pk(02ff))", hex::encode(hash));
        assert!(take(&other, Some(100)).unwrap().is_none());
        assert!(take(&pending(1, [1; 32], 4_020_200, 400), Some(100))
            .unwrap()
            .is_none());
        let job = take(&t(1, 4_020_200, 281), Some(100)).unwrap().unwrap();
        assert_eq!((job.transfer_id, job.max_fee_msats), ([1; 32], 20_200));
        // Its quote is spent: a second lock for the hash is not taken up.
        assert!(take(&t(2, 4_020_200, 400), Some(100)).unwrap().is_none());

        let paying = PayState::Paying {
            transfer_id: [1; 32],
            timeout_height: 281,
        };
        // Made once: an invoice is stamped with the second it was made in, and a second one for a
        // hash already quoted is refused.
        let other_invoice = invoice([8; 32], 5000, 0, 18);
        for busy in [
            paying.clone(),
            PayState::Claiming {
                transfer_id: [1; 32],
                timeout_height: 281,
                preimage,
            },
        ] {
            {
                let mut pays = state.pays.lock().unwrap();
                let q = pays.get_mut(&hash).unwrap();
                q.state = busy.clone();
                q.quoted_at_unix = 0; // held for days
            }
            assert_eq!(quote(&state, &b)["success"], false, "asked again");
            assert_eq!(quote(&state, &other_invoice)["success"], true);
            assert_eq!(state.pays.lock().unwrap()[&hash].state, busy);
            let kept = load_persisted_state(&state.state_file).unwrap();
            assert!(kept.pays.iter().any(|q| q.state == busy), "and on disk");
        }
        // Nor is an invoice quoted that has expired, or that asks more than a lock can cover.
        assert_eq!(
            quote(&state, &invoice([9; 32], 5000, 3601, 18))["success"],
            false
        );
        assert_eq!(
            quote(&state, &invoice([9; 32], 5000, 0, 2000))["success"],
            false
        );
    }

    /// A state file that does not read is said, not started over: it holds the swaps in flight.
    #[test]
    fn a_state_file_that_does_not_read_stops_the_bridge() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bridge-state.json");
        assert!(load_persisted_state(&path).unwrap().receives.is_empty());
        std::fs::write(&path, "{\"seen_hashes\":[").unwrap();
        assert!(load_persisted_state(&path).is_err());
    }

    struct Receive {
        state: Arc<SharedState>,
        ln: Arc<MockLn>,
        ledger: MockLedger,
        dir: Option<tempfile::TempDir>,
    }

    impl Receive {
        /// A receive of 4 000 000 msat for `preimage`'s hash, its HTLC held by the node, which
        /// lets it go at 206.
        fn new(preimage: [u8; 32], at: ReceiveState) -> Self {
            let (state, dir) = shared();
            state.receives.lock().unwrap().push(PendingReceive {
                payment_hash: sha256_of(&preimage),
                ledger_id: LEDGER.into(),
                wallet_deposit_id: [2; 16],
                amount_x_msats: 4_000_000,
                service_fee_msats: 0,
                transfer_fee_msats: 0,
                bolt11: "lnbcrt-hold".into(),
                state: at,
            });
            let ln = Arc::new(MockLn::default());
            ln.0.lock().unwrap().hold = Some(HoldInvoiceState::Accepted {
                htlc_expiry_height: Some(206),
            });
            Receive {
                state,
                ln,
                ledger: MockLedger::default(),
                dir: Some(dir),
            }
        }

        fn locked() -> ReceiveState {
            ReceiveState::Locked {
                transfer_id: TID,
                t_ledger: 200,
                failed_on_ledger: false,
                preimage: None,
            }
        }

        async fn step(&self, tip: u32) {
            let ln: Arc<dyn LightningBackend> = self.ln.clone();
            let rcv = self.state.receives.lock().unwrap()[0].clone();
            step_receive(&self.state, &ln, &self.ledger, Some(tip), rcv).await;
        }

        fn now(&self) -> ReceiveState {
            self.state.receives.lock().unwrap()[0].state.clone()
        }

        fn ledger(&self) -> std::sync::MutexGuard<'_, MockLedgerState> {
            self.ledger.0.lock().unwrap()
        }

        fn ln(&self) -> std::sync::MutexGuard<'_, MockLnState> {
            self.ln.0.lock().unwrap()
        }
    }

    /// One lock per HTLC, whatever is lost on the way. (Every poll that got no answer locked
    /// again under a new transfer id, and the one preimage completes them all.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lost_answer_does_not_lock_twice() {
        let preimage = [8u8; 32];
        let r = Receive::new(preimage, ReceiveState::AwaitingHtlc);
        r.step(100).await;
        r.step(100).await;
        r.step(101).await;
        {
            let l = r.ledger();
            assert!(l.locks.len() >= 2, "sent again until it is on the ledger");
            assert!(
                l.locks.iter().all(|x| *x == l.locks[0]),
                "the same signed operation each time"
            );
            assert_eq!(l.locks[0]["timeout_height"], 200);
            assert_eq!(
                l.locks[0]["op_expiry"], 200,
                "no ledger takes it once the HTLC it is backed by may be gone"
            );
        }
        // Killed here: what is on disk is the lock that may be out.
        let on_disk = load_persisted_state(&r.state.state_file).unwrap().receives;
        let ReceiveState::Locking { transfer_id, .. } = on_disk[0].state else {
            panic!("{:?}", on_disk[0].state)
        };
        // It lands, unheard; the wallet reveals before we look.
        r.ledger().takes_locks = true;
        r.step(101).await;
        r.ledger()
            .at
            .insert(transfer_id, LockOutcome::Completed(Some(preimage)));
        r.step(101).await;
        r.step(101).await;
        assert!(r.ln().settled);
        assert_eq!(r.now(), ReceiveState::Settled);
        let ids: HashSet<String> = r
            .ledger()
            .locks
            .iter()
            .map(|l| l["transfer_id"].to_string())
            .collect();
        assert_eq!(ids.len(), 1);

        // Past the operation's expiry it is not sent again.
        let r = Receive::new(preimage, ReceiveState::AwaitingHtlc);
        r.step(100).await;
        let sent = r.ledger().locks.len();
        r.step(201).await;
        assert_eq!(r.ledger().locks.len(), sent);
        assert!(!r.ln().cancelled, "it may yet be there, unread");

        // A state file that lost the lock: the chain knows of it.
        let r = Receive::new(preimage, ReceiveState::AwaitingHtlc);
        r.ledger().own = Some([4; 32]);
        r.step(100).await;
        assert!(r.ledger().locks.is_empty());
        assert!(
            matches!(r.now(), ReceiveState::Locked { transfer_id, .. } if transfer_id == [4; 32])
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_lock_is_made_that_the_htlc_may_not_outlast() {
        // The node does not say until when it holds the HTLC. (The tip + 12 was assumed.)
        let r = Receive::new([8; 32], ReceiveState::AwaitingHtlc);
        r.ln().hold = Some(HoldInvoiceState::Accepted {
            htlc_expiry_height: None,
        });
        r.step(100).await;
        assert!(r.ledger().locks.is_empty());
        // Too late to lock and reveal (the bridge was down): the HTLC goes back.
        let r = Receive::new([8; 32], ReceiveState::AwaitingHtlc);
        r.step(195).await;
        assert!(r.ledger().locks.is_empty());
        assert_eq!((r.ln().cancelled, r.now()), (true, ReceiveState::Cancelled));
        // The ledger cannot be read, so whether a lock is out is not known.
        let r = Receive::new([8; 32], ReceiveState::AwaitingHtlc);
        r.ledger().unread = true;
        r.step(100).await;
        assert!(r.ledger().locks.is_empty() && !r.ln().cancelled);
        // The lock cannot be written down.
        let mut r = Receive::new([8; 32], ReceiveState::AwaitingHtlc);
        break_disk(r.dir.take().unwrap());
        r.step(100).await;
        assert!(r.ledger().locks.is_empty());
    }

    /// DEP-10 §Receive. The hold invoice is cancelled on the ledger's `TransferFail`, not by
    /// height. (Before: cancelled two blocks past the lock's timeout; an operator that then
    /// took a late `TransferComplete` left the bridge paying on the ledger for nothing.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hold_invoice_is_cancelled_on_the_transfer_fail_only() {
        let preimage = [8u8; 32];
        let r = Receive::new(preimage, Receive::locked());
        r.ledger().at.insert(TID, LockOutcome::Pending);
        // Three blocks past the lock's timeout, no TransferFail on the ledger. Nor is a chain
        // we cannot read, or that does not show the lock, a TransferFail.
        r.step(203).await;
        r.ledger().unread = true;
        r.step(203).await;
        r.ledger().unread = false;
        r.ledger().at.clear();
        r.step(203).await;
        assert!(!r.ln().cancelled, "a height cancels nothing");
        assert_eq!(r.now(), Receive::locked());
        // The operator takes a late completion: the reveal settles the HTLC we still hold,
        // through a node that cannot be reached at first (it gave up after five attempts).
        r.ledger()
            .at
            .insert(TID, LockOutcome::Completed(Some(preimage)));
        r.ln().settle_errors = 7;
        r.step(203).await;
        // Killed here: the preimage is on disk, and the settle is made whatever the relays say.
        r.ledger().unread = true;
        let on_disk = load_persisted_state(&r.state.state_file).unwrap().receives;
        assert!(
            matches!(on_disk[0].state, ReceiveState::Locked { preimage: Some(p), .. } if p == preimage)
        );
        for _ in 0..7 {
            r.step(203).await;
        }
        assert!(r.ln().settled, "the late completion is paid for");
        assert_eq!(r.now(), ReceiveState::Settled);

        // The ledger's TransferFail: the HTLC goes back to its payer. The answer is lost.
        let r = Receive::new([6; 32], Receive::locked());
        r.ledger().at.insert(TID, LockOutcome::Failed);
        r.ln().lost = true;
        r.step(203).await;
        assert_eq!((r.ln().cancelled, r.now()), (true, ReceiveState::Cancelled));

        // A settle that landed, its answer lost.
        let r = Receive::new(preimage, Receive::locked());
        r.ledger()
            .at
            .insert(TID, LockOutcome::Completed(Some(preimage)));
        r.ln().lost = true;
        r.step(150).await;
        assert_eq!(r.now(), ReceiveState::Settled);

        // The node released the HTLC by itself (its expiry): read off the invoice.
        let r = Receive::new([5; 32], Receive::locked());
        r.ln().hold = Some(HoldInvoiceState::Canceled);
        r.step(207).await;
        assert_eq!(r.now(), ReceiveState::Cancelled);
    }
}
