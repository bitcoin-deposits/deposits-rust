//! What the programs that act with their own money on two or more ledgers share: the Lightning
//! bridge (`deposits-bridge`) and the courier (`htlc-agent`).
//!
//! A relay carries whatever anyone publishes under a ledger's tag, and an answer is matched to
//! its request by an id that is public. So such a program asks through [`AgentTransport`] and
//! learns what came of it from [`Ledgers`], the chains it verified itself; an answer is a thing
//! to log.

use crate::nostr::{NostrTransport, TAG_EVENT_REF, TAG_LEDGER_ID, TAG_LEDGER_REQ, TAG_PUBKEY};
use bitcoin::secp256k1::rand::rngs::OsRng;
use bitcoin::secp256k1::rand::RngCore;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use deposits_core::types::PendingTransfer;
use deposits_core::{compute_deposit_id, LedgerOperation};
use deposits_wallet::wallet_cli::view::LedgerView;
use nostr_sdk::prelude::*;
use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

const KIND_LEDGER_REQUEST: u16 = 20101;
const KIND_LEDGER_RESPONSE: u16 = 20102;
const KIND_LEDGER_ADVERTISE: u16 = 39100;

pub struct NodeConfig {
    pub name: String,
    pub seed: [u8; 32],
    pub data_dir: PathBuf,
}

#[derive(Clone)]
pub struct AgentDeposit {
    pub alias: String,
    pub ledger_id: String,
    pub deposit_id: [u8; 16],
    pub deposit_id_hex: String,
    pub keypair: Keypair,
    pub balance_msats: i64,
    /// Operator's transfer fee (we pay it on outbound locks)
    pub operator_fee_fixed_msats: u64,
    pub operator_fee_rate_bps: u16,
}

/// Where one of our transfers stands on its ledger's verified chain.
#[derive(Debug, Clone, PartialEq)]
pub enum LockOutcome {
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

/// What opens a lock: the preimage of a `sha256(..)`, the scalar of a `pointlock(..)`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Opening {
    Preimage([u8; 32]),
    Scalar([u8; 32]),
}

/// The ledger side of a swap: what the verified chain says, and the two requests we send. The
/// answer to a request decides nothing: whether it landed is the chain's to say.
pub trait LedgerSide: Send + Sync + 'static {
    fn outcome(
        &self,
        ledger_id: &str,
        transfer_id: &[u8; 32],
    ) -> impl Future<Output = LockOutcome> + Send;
    /// A lock `source` ever made on the chain behind `script`. `Err`: it cannot be read.
    fn own_lock(
        &self,
        ledger_id: &str,
        source: &[u8; 16],
        script: &str,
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
        opening: Opening,
    ) -> impl Future<Output = Result<(), String>> + Send;
}

pub struct AgentTransport {
    pub client: Client,
    pub keys: Keys,
    pub pending_responses: Arc<Mutex<HashMap<String, oneshot::Sender<ResponseData>>>>,
}

#[derive(Debug, Clone)]
pub struct ResponseData {
    pub success: bool,
    pub error: Option<String>,
    pub result: Option<serde_json::Value>,
}

/// A request addressed to us.
#[derive(Debug)]
pub struct AgentRequest {
    pub event_id: String,
    /// `#l` tag from the request — echoed on the response so wallets
    /// with a per-ledger response filter (relay-side `#l`) see it.
    pub ledger_id: String,
    pub action: String,
    pub params: serde_json::Value,
}

impl AgentTransport {
    pub async fn new(
        secret_key: SecretKey,
        relay_urls: &[String],
        ledger_ids: &[String],
        // The requests we answer.
        actions: &'static [&'static str],
    ) -> Result<(Self, mpsc::Receiver<AgentRequest>), Box<dyn std::error::Error>> {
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
        let our_pubkey_hex = keys.public_key().to_hex();
        let request_filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_REQUEST))
            .custom_tag(TAG_PUBKEY, [our_pubkey_hex.as_str()]);
        filters.push(request_filter);

        client
            .subscribe(filters, None)
            .await
            .map_err(|e| format!("Failed to subscribe: {}", e))?;

        let pending: Arc<Mutex<HashMap<String, oneshot::Sender<ResponseData>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let (update_tx, update_rx) = mpsc::channel::<AgentRequest>(1024);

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
                                if actions.contains(&action.as_str()) {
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
                                            .send(AgentRequest {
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

    pub async fn send_request(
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
    pub async fn send_response(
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

/// Our requests go out through the agent transport; what became of them is read here.
pub struct Ledgers {
    pub agent: AgentTransport,
    /// Reads the chains. It signs nothing of ours.
    pub reader: NostrTransport,
    pub views: HashMap<String, tokio::sync::Mutex<LedgerView>>,
}

impl Ledgers {
    pub async fn read(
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
            eprintln!("  ledger {}...: {}", &id[..16], view.standing());
            views.insert(id.clone(), tokio::sync::Mutex::new(view));
        }
        Ok(Self {
            agent,
            reader,
            views,
        })
    }

    pub async fn refresh(&self, ledger_id: &str) {
        if let Some(v) = self.views.get(ledger_id) {
            v.lock().await.refresh(&self.reader).await;
        }
    }

    /// The transfers pending to `deposit` on the verified chain.
    pub async fn pending_to(&self, ledger_id: &str, deposit: &[u8; 16]) -> Vec<PendingTransfer> {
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
    pub async fn transfer_fees(&self, ledger_id: &str, deposit: &[u8; 16]) -> Option<(u64, u16)> {
        let view = self.views.get(ledger_id)?.lock().await;
        let fees = &view.verified()?.state.deposits.get(deposit)?.transfer_fees;
        Some((fees.fixed_msats, fees.rate_bps))
    }

    /// What `deposit` may still lock or send.
    pub async fn available(&self, ledger_id: &str, deposit: &[u8; 16]) -> Option<u64> {
        let view = self.views.get(ledger_id)?.lock().await;
        let d = view.verified()?.state.deposits.get(deposit)?;
        Some(d.available_balance())
    }

    /// Whether the ledger's operator, as its chain names it, advertises a lock primitive.
    pub async fn advertises(&self, ledger_id: &str, obligation: &str) -> bool {
        let operator = match self.views.get(ledger_id) {
            Some(v) => v.lock().await.operator(),
            None => None,
        };
        let Some(operator) = operator else {
            return false;
        };
        let key = deposits_wallet::wallet_cli::view::nostr_key(&operator);
        let ad = self
            .reader
            .fetch_ledger_advertisement_by(ledger_id, key)
            .await;
        ad.is_ok_and(|ad| ad.is_some_and(|ad| ad.capabilities.supports_obligation(obligation)))
    }

    pub async fn ask(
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
pub fn outcome_in(view: &LedgerView, transfer_id: &[u8; 32]) -> LockOutcome {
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
        script: &str,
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
            } if source_deposit_id == *source && completion_script == script => Some(transfer_id),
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
        opening: Opening,
    ) -> Result<(), String> {
        let (field, opening) = match opening {
            Opening::Preimage(p) => ("preimage", p),
            Opening::Scalar(s) => ("scalar", s),
        };
        let params = serde_json::json!({
            "transfer_id": hex::encode(transfer_id),
            field: hex::encode(opening),
        });
        self.ask(ledger_id, "transfer_complete", params).await
    }
}

/// A TransferLock of ours, signed: what to watch for on the chain and the request to send, which
/// may be sent again as it stands.
pub struct SignedLock {
    pub transfer_id: [u8; 32],
    pub op_expiry: u32,
    pub request: serde_json::Value,
}

/// Sign a lock of `amount` (and the operator's `fee`) from `source` to `to` behind `script`.
///
/// `when` is the chain's tip and the last height the operation may land at. It expires no later
/// than the lock's own timeout either: one held back by an operator and put on the ledger once
/// its other leg is gone would be completed at our cost.
pub fn sign_lock(
    source: &AgentDeposit,
    to: [u8; 16],
    amount: u64,
    fee: u64,
    script: String,
    timeout_height: u32,
    (tip, last): (u32, u32),
) -> Result<SignedLock, String> {
    let (mut transfer_nonce, mut transfer_id) = ([0u8; 32], [0u8; 32]);
    OsRng.fill_bytes(&mut transfer_nonce);
    OsRng.fill_bytes(&mut transfer_id);
    let nonce = deposits_core::signing::fresh_op_nonce();
    let op_expiry = deposits_core::types::op_expiry_for(tip, None)
        .min(last)
        .min(timeout_height);
    let op = LedgerOperation::TransferLock {
        transfer_nonce,
        source_deposit_id: source.deposit_id,
        destination_deposit_id: to,
        amount,
        fee,
        completion_script: script.clone(),
        timeout_height,
        transfer_id,
        nonce,
        expiry: op_expiry,
        witness: deposits_core::types::DescriptorWitness::new(),
        commitment: None,
    };
    let Some(LedgerOperation::TransferLock { witness, .. }) =
        deposits_core::signing::sign_op(op, &source.keypair.secret_key())
    else {
        return Err("the lock cannot be signed".into());
    };
    Ok(SignedLock {
        transfer_id,
        op_expiry,
        request: serde_json::json!({
            "transfer_nonce": hex::encode(transfer_nonce),
            "source_deposit_id": hex::encode(source.deposit_id),
            "destination_deposit_id": hex::encode(to),
            "amount": amount,
            "fee": fee,
            "completion_script": script,
            "timeout_height": timeout_height,
            "transfer_id": hex::encode(transfer_id),
            "op_nonce": nonce,
            "op_expiry": op_expiry,
            "signature": hex::encode(&witness.stack[0]),
        }),
    })
}

// ─── State on disk ──────────────────────────────────────────────────────────

/// Take `path` for this process alone (two on one state would each lock for the same swap), and
/// read it: `None` when there is none yet. One that cannot be read stops the program: started
/// without the swaps it is in the middle of, it would never settle or claim them. The state is
/// ours for as long as the returned file is open.
pub fn open_state<T: serde::de::DeserializeOwned>(
    path: &std::path::Path,
) -> Result<(std::fs::File, Option<T>), String> {
    let lock = std::fs::File::create(path.with_extension("lock"))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if lock.try_lock().is_err() {
        return Err(format!("another process runs on {}", path.display()));
    }
    Ok((lock, read_state(path)?))
}

/// The state in `path`, or why it cannot be read ([`open_state`]).
pub fn read_state<T: serde::de::DeserializeOwned>(
    path: &std::path::Path,
) -> Result<Option<T>, String> {
    if !path.exists() {
        return Ok(None);
    }
    std::fs::read_to_string(path)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
        .map(Some)
        .map_err(|e| {
            format!(
                "cannot read {}: {e}. It holds the swaps in flight; repair it, or move it away \
                 if there are none",
                path.display()
            )
        })
}

/// Write `state` to `path` and say whether it is on disk: a step that cannot be taken back is
/// not taken before it is. The caller makes the snapshot and calls this under one lock, or of
/// two at once the older could land last.
#[must_use]
pub fn write_state<T: serde::Serialize>(path: &std::path::Path, state: &T) -> bool {
    let written = serde_json::to_string_pretty(state)
        .map_err(std::io::Error::other)
        .and_then(|json| crate::write_durably(path, json.as_bytes()));
    if let Err(e) = &written {
        eprintln!("[STATE] persist to {} failed: {e}", path.display());
    }
    written.is_ok()
}

// ─── Keys and deposits, as the wallet keeps them ─────────────────────────────

pub fn derive_secret_key(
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

pub fn derive_secret_key_at_index(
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

pub fn load_deposits(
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

pub struct OperatorAdInfo {
    pub relay_url: String,
    pub transfer_fee_fixed_msats: u64,
    pub transfer_fee_rate_bps: u16,
}

pub async fn fetch_advertisements(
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

pub fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}

pub fn load_or_generate_seed(data_dir: &PathBuf) -> Result<[u8; 32], Box<dyn std::error::Error>> {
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
