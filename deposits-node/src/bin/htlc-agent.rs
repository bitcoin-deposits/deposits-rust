//! The courier (DEP-13): carries a transfer from a deposit on one ledger to a deposit on another.
//!
//! It holds a deposit on each ledger it serves. The sender asks for a route and locks to the
//! courier on the source ledger (leg 1); the courier locks the forward amount to the receiver on
//! the destination ledger (leg 2), behind the same hash or a point it can open leg 1 with; the
//! receiver's reveal on leg 2 is what claims leg 1.
//!
//! What it risks is its own money on leg 2, so it decides nothing on an event or an answer a
//! relay carries. It acts on each ledger's verified chain ([`Ledgers`]): leg 2 is locked only
//! against a leg 1 pending there, and a leg is completed or failed when the chain says so. Every
//! step that cannot be taken back is on disk first, so it can be stopped at any moment and go on
//! from there, and leg 1 is claimed until the chain shows it completed or refunded.
//!
//! Usage:
//!   htlc-agent \
//!     --relay ws://localhost:7801 \
//!     --ledgers-relay ws://localhost:17779 \
//!     --node sim:~/.deposits-wallet \
//!     --margin-fixed 100 --margin-bps 10

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::rand::rngs::OsRng;
use bitcoin::secp256k1::{PublicKey, Scalar, Secp256k1, SecretKey};
use deposits_core::types::PendingTransfer;
use deposits_node::agent::{
    derive_secret_key, expand_tilde, fetch_advertisements, load_deposits, load_or_generate_seed,
    open_state, sign_lock, write_state, AgentDeposit, AgentRequest, AgentTransport, LedgerSide,
    Ledgers, LockOutcome, NodeConfig, Opening,
};
use deposits_node::nostr::{TAG_LEDGER_ID, TAG_SEQUENCE};
use nostr_sdk::prelude::*;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

const KIND_AGENT_ADVERTISE: u16 = 39102;
/// How long a route waits for its leg 1 (DEP-13 §Route Request Protocol).
const ROUTE_VALID_SECS: u64 = 600;
/// How long a finished route is kept to be looked at.
const ROUTE_KEPT_SECS: u64 = 7 * 86_400;
/// Routes waiting for a leg 1, at most: anyone may ask, and each is kept on disk.
const MAX_REQUESTED: usize = 1000;
/// Leg 2 is open at least this long when it is signed. A receiver reveals only against a lock
/// with some blocks left (the wallets ask for 6), so a shorter one only ties our money up.
const MIN_LEG2_BLOCKS: u32 = 12;
/// Leg 2 goes on the ledger within this many blocks of being signed or not at all: the sender
/// waits a minute or two, and one that lands later is a lock nobody opens.
const LEG2_LANDS_WITHIN: u32 = 6;
/// Between two looks at the ledgers.
const POLL_INTERVAL: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 3000 });
/// Before a request is sent again; doubled each time, to [`RESEND_MOST`].
const RESEND_FIRST: Duration = Duration::from_millis(if cfg!(test) { 100 } else { 10_000 });
const RESEND_MOST: Duration = Duration::from_secs(120);

// ─── Data Types ─────────────────────────────────────────────────────────────

/// Per-ledger directional fees advertised to wallets.
/// Total route cost from A to B = fee_in(A, amount) + fee_out(B, amount).
#[derive(Clone, serde::Serialize)]
struct LedgerFees {
    /// Fee for the agent to receive on this ledger (agent margin)
    fee_in_fixed_msats: u64,
    fee_in_rate_bps: u64,
    /// Fee for the agent to send from this ledger (operator transfer fee + agent margin)
    fee_out_fixed_msats: u64,
    fee_out_rate_bps: u64,
}

struct Config {
    relay: String,
    ledgers_relay: String,
    network: bitcoin::Network,
    nodes: Vec<NodeConfig>,
    /// Agent's own margin, applied to each side of a route
    margin_fixed_msats: u64,
    margin_rate_bps: u64,
    timeout_margin_blocks: u32,
    bitcoin_cli: String,
    api_port: u16,
}

/// What both legs are locked behind.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
enum RouteLock {
    /// `sha256(hash)` on both.
    Htlc { hash: [u8; 32] },
    /// `pointlock(P + G·t)` on leg 1, `pointlock(P)` on leg 2. Leg 2's opening `s` gives leg 1's,
    /// `s + t`; `t` is never told to anyone (DEP-13 §Courier PTLC pattern).
    Ptlc { point_p: String, t: [u8; 32] },
}

impl RouteLock {
    /// `P + G·t`.
    fn point_b(point_p: &str, t: &[u8; 32]) -> Option<PublicKey> {
        let p: PublicKey = point_p.parse().ok()?;
        let t = SecretKey::from_slice(t).ok()?;
        p.combine(&t.public_key(&Secp256k1::new())).ok()
    }

    fn leg1_script(&self) -> Option<String> {
        Some(match self {
            RouteLock::Htlc { hash } => format!("sha256({})", hex::encode(hash)),
            RouteLock::Ptlc { point_p, t } => format!("pointlock({})", Self::point_b(point_p, t)?),
        })
    }

    fn leg2_script(&self) -> String {
        match self {
            RouteLock::Htlc { hash } => format!("sha256({})", hex::encode(hash)),
            RouteLock::Ptlc { point_p, .. } => format!("pointlock({point_p})"),
        }
    }

    /// What opens leg 1, given what leg 2 revealed.
    fn leg1_opening(&self, revealed: &[u8; 32]) -> Option<Opening> {
        match self {
            RouteLock::Htlc { hash } => (sha256::Hash::hash(revealed).to_byte_array() == *hash)
                .then_some(Opening::Preimage(*revealed)),
            RouteLock::Ptlc { point_p, t } => {
                let s = SecretKey::from_slice(revealed).ok()?;
                let opening = s.add_tweak(&Scalar::from_be_bytes(*t).ok()?).ok()?;
                (opening.public_key(&Secp256k1::new()) == Self::point_b(point_p, t)?)
                    .then(|| Opening::Scalar(opening.secret_bytes()))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
enum RouteState {
    /// Told to the sender; leg 1 has not been seen.
    Requested,
    /// Leg 2 is signed and may be out. `request` is what is sent, again as it stands if need be.
    Forwarding {
        leg1: [u8; 32],
        leg2: [u8; 32],
        op_expiry: u32,
        request: serde_json::Value,
    },
    /// Leg 2 is paid out: leg 1 is owed to us for as long as it is there.
    Claiming {
        leg1: [u8; 32],
        leg2: [u8; 32],
        revealed: [u8; 32],
    },
    Done,
    Failed(String),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Route {
    source: String,
    dest: String,
    dest_deposit: [u8; 16],
    /// What leg 1 must carry, what we keep of it, and what leg 2's operator takes from us.
    amount_msats: u64,
    fee_msats: u64,
    leg2_fee_msats: u64,
    lock: RouteLock,
    created_at: u64,
    state: RouteState,
}

impl Route {
    fn forward_msats(&self) -> u64 {
        self.amount_msats - self.fee_msats
    }

    fn age_secs(&self) -> u64 {
        now_unix().saturating_sub(self.created_at)
    }

    /// Whether there is still something to look for on its ledgers.
    fn live(&self) -> bool {
        match self.state {
            RouteState::Requested => self.age_secs() < ROUTE_VALID_SECS,
            RouteState::Forwarding { .. } | RouteState::Claiming { .. } => true,
            RouteState::Done | RouteState::Failed(_) => false,
        }
    }

    /// As the status API lists it. Nothing in it opens a lock.
    fn shown(&self) -> serde_json::Value {
        let (status, leg1, leg2) = match &self.state {
            RouteState::Requested => ("Pending".into(), None, None),
            RouteState::Forwarding { leg1, leg2, .. } => {
                ("OutboundLocked".into(), Some(leg1), Some(leg2))
            }
            RouteState::Claiming { leg1, leg2, .. } => {
                ("Completing".into(), Some(leg1), Some(leg2))
            }
            RouteState::Done => ("Done".into(), None, None),
            RouteState::Failed(why) => (serde_json::json!({ "Failed": why }), None, None),
        };
        let status: serde_json::Value = status;
        serde_json::json!({
            "kind": match self.lock {
                RouteLock::Htlc { .. } => "cross_ledger_htlc",
                RouteLock::Ptlc { .. } => "cross_ledger_ptlc",
            },
            "status": status,
            "inbound_ledger": &self.source[..16],
            "inbound_transfer_id": leg1.map(hex::encode),
            "amount_msats": self.amount_msats,
            "outbound_ledger": &self.dest[..16],
            "outbound_transfer_id": leg2.map(hex::encode),
            "age_secs": self.age_secs(),
        })
    }
}

/// By the script its leg 1 must carry.
type Routes = HashMap<String, Route>;

struct SharedState {
    deposits: Vec<AgentDeposit>,
    routes: Mutex<Routes>,
    state_file: PathBuf,
    writing: Mutex<()>,
    started_at: Instant,
    margin_fixed_msats: u64,
    margin_rate_bps: u64,
    timeout_margin_blocks: u32,
    /// Per-ledger directional fees
    ledger_fees: HashMap<String, LedgerFees>,
    /// When each route's request was last sent, and how often.
    sent: Mutex<HashMap<String, (Instant, u32)>>,
}

impl SharedState {
    /// Put the routes on disk. A step that cannot be taken back is not taken before they are.
    #[must_use]
    fn persist(&self) -> bool {
        let _one = self.writing.lock().unwrap();
        let routes = self.routes.lock().unwrap().clone();
        write_state(&self.state_file, &routes)
    }

    /// Move a route on, and say whether that is on disk.
    #[must_use]
    fn set(&self, key: &str, state: RouteState) -> bool {
        if let Some(r) = self.routes.lock().unwrap().get_mut(key) {
            r.state = state;
        }
        self.sent.lock().unwrap().remove(key);
        self.persist()
    }

    /// Whether it is time to send a route's request (again), counted as sent if so.
    fn may_send(&self, key: &str) -> bool {
        let mut sent = self.sent.lock().unwrap();
        let (at, times) = sent.get(key).copied().unwrap_or((Instant::now(), 0));
        let wait = RESEND_FIRST * 2u32.pow(times.saturating_sub(1).min(16));
        if times > 0 && at.elapsed() < wait.min(RESEND_MOST) {
            return false;
        }
        sent.insert(key.into(), (Instant::now(), times + 1));
        true
    }

    fn deposit_on(&self, ledger_id: &str) -> Option<&AgentDeposit> {
        self.deposits.iter().find(|d| d.ledger_id == ledger_id)
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn deposits_shown(deposits: &[AgentDeposit]) -> Vec<serde_json::Value> {
    let shown = |d: &AgentDeposit| {
        serde_json::json!({
            "alias": d.alias, "ledger_id": d.ledger_id, "deposit_id": d.deposit_id_hex,
            "balance_msats": d.balance_msats,
        })
    };
    deposits.iter().map(shown).collect()
}

/// Current chain tip via the configured `bitcoin-cli` (None if unavailable).
async fn chain_tip_height(bitcoin_cli: &str) -> Option<u32> {
    let out = tokio::process::Command::new("sh")
        .args(["-c", &format!("{bitcoin_cli} getblockcount")])
        .output()
        .await
        .ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

// ─── The route request ──────────────────────────────────────────────────────

/// What the verified chains say of our side of a route.
struct Standing {
    /// What we may still lock on the destination ledger.
    available_msats: u64,
    /// What its operator charges us to send.
    fee_fixed_msats: u64,
    fee_rate_bps: u16,
}

/// Take up a route request: register the route, on disk, and say where to lock.
fn take_route(
    state: &SharedState,
    params: &serde_json::Value,
    standing: Standing,
) -> Result<serde_json::Value, String> {
    let text = |name: &str| params[name].as_str().ok_or(format!("missing {name}"));
    let (source, dest) = (text("source_ledger")?, text("dest_ledger")?);
    let dest_deposit: [u8; 16] = hex::decode(text("dest_deposit_id")?)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("dest_deposit_id must be 32 hex chars")?;
    let amount_msats = params["amount_msats"]
        .as_u64()
        .filter(|a| *a > 0)
        .ok_or("missing or zero amount_msats")?;
    if source == dest {
        return Err("source_ledger and dest_ledger are the same".into());
    }
    let ours = state
        .deposit_on(source)
        .ok_or("agent has no deposit on source_ledger")?;
    let fees = |id: &str| state.ledger_fees.get(id).ok_or("no fees set for a ledger");
    let (fee_in, fee_out) = (fees(source)?, fees(dest)?);
    let fee = |fixed: u64, bps: u64| {
        let part = amount_msats as u128 * bps as u128 / 10_000;
        fixed.saturating_add(part.try_into().unwrap_or(u64::MAX))
    };
    let fee_msats = fee(fee_in.fee_in_fixed_msats, fee_in.fee_in_rate_bps)
        .saturating_add(fee(fee_out.fee_out_fixed_msats, fee_out.fee_out_rate_bps));
    if amount_msats <= fee_msats {
        return Err("amount too small to cover fees".into());
    }
    let forward = amount_msats - fee_msats;
    let leg2_fee_msats = standing.fee_fixed_msats.saturating_add(
        (forward as u128 * standing.fee_rate_bps as u128 / 10_000)
            .try_into()
            .unwrap_or(u64::MAX),
    );
    if leg2_fee_msats > fee_msats {
        return Err("the destination ledger's transfer fee exceeds this route's".into());
    }
    if forward.saturating_add(leg2_fee_msats) > standing.available_msats {
        return Err("insufficient courier liquidity on the destination ledger".into());
    }

    let mut routes = state.routes.lock().unwrap();
    routes.retain(|_, r| match r.state {
        RouteState::Requested => r.age_secs() < ROUTE_VALID_SECS,
        RouteState::Done | RouteState::Failed(_) => r.age_secs() < ROUTE_KEPT_SECS,
        _ => true,
    });
    // Asked again in the same terms (an answer lost on a relay), it is the same route.
    let same = |r: &Route| {
        r.source == source
            && r.dest == dest
            && r.dest_deposit == dest_deposit
            && r.amount_msats == amount_msats
            && r.fee_msats == fee_msats
            && r.state == RouteState::Requested
    };
    let lock = match params["lock_type"].as_str().unwrap_or("htlc") {
        "htlc" => RouteLock::Htlc {
            hash: hex::decode(text("hash")?)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or("hash must be 64 hex chars")?,
        },
        "ptlc" => {
            let p: PublicKey = text("point_p")?
                .parse()
                .map_err(|e| format!("point_p is not a compressed point: {e}"))?;
            let point_p = p.to_string();
            let before = routes.values().find(|r| {
                same(r) && matches!(&r.lock, RouteLock::Ptlc { point_p: q, .. } if *q == point_p)
            });
            before.map_or_else(
                || RouteLock::Ptlc {
                    point_p: point_p.clone(),
                    t: SecretKey::new(&mut OsRng).secret_bytes(),
                },
                |r| r.lock.clone(),
            )
        }
        other => {
            return Err(format!(
                "unknown lock_type {other:?} (expected \"htlc\" or \"ptlc\")"
            ))
        }
    };
    let key = lock.leg1_script().ok_or("P + T is no point")?;
    match routes.get(&key) {
        // The hash is public once asked for: a second request must not redirect the first, and
        // a hash whose route has run is not locked behind again.
        Some(r) if !same(r) => return Err("a route for this hash already exists".into()),
        Some(_) => {}
        None => {
            let waiting = |r: &&Route| r.state == RouteState::Requested;
            if routes.values().filter(waiting).count() >= MAX_REQUESTED {
                return Err("too many routes are waiting; try again later".into());
            }
            routes.insert(
                key.clone(),
                Route {
                    source: source.into(),
                    dest: dest.into(),
                    dest_deposit,
                    amount_msats,
                    fee_msats,
                    leg2_fee_msats,
                    lock: lock.clone(),
                    created_at: now_unix(),
                    state: RouteState::Requested,
                },
            );
        }
    }
    drop(routes);
    // Before the sender is told to lock: after a restart we must still know where it goes.
    if !state.persist() {
        state.routes.lock().unwrap().remove(&key);
        return Err("the route could not be recorded".into());
    }
    eprintln!(
        "  Route registered: {}... to {}..., {amount_msats} msats, fee={fee_msats}, \
         forward={forward}",
        &source[..8],
        &dest[..8]
    );

    let mut result = serde_json::json!({
        "courier_deposit_id": ours.deposit_id_hex,
        "fee_msats": fee_msats,
        "forward_amount_msats": forward,
    });
    match lock {
        RouteLock::Htlc { hash } => {
            result["lock_type"] = "htlc".into();
            result["hash"] = hex::encode(hash).into();
        }
        RouteLock::Ptlc { point_p, t } => {
            let t = SecretKey::from_slice(&t).map_err(|e| e.to_string())?;
            result["lock_type"] = "ptlc".into();
            result["point_p"] = point_p.into();
            result["blinding_point"] = t.public_key(&Secp256k1::new()).to_string().into();
        }
    }
    Ok(result)
}

/// The answer to `request_route`.
async fn answer_route(
    state: &SharedState,
    ledgers: &Ledgers,
    params: &serde_json::Value,
) -> serde_json::Value {
    let answer = async {
        let dest = params["dest_ledger"].as_str().unwrap_or("");
        let source = params["source_ledger"].as_str().unwrap_or("");
        let ours = state
            .deposit_on(dest)
            .ok_or("agent has no deposit on dest_ledger")?;
        if params["lock_type"] == "ptlc" {
            // An operator that does not release a point lock would keep leg 1 from us.
            for id in [source, dest] {
                if !ledgers.advertises(id, "pointlock").await {
                    return Err(format!(
                        "the operator of ledger {}... does not advertise `pointlock`",
                        id.get(..16).unwrap_or(id)
                    ));
                }
            }
        }
        let (fee_fixed_msats, fee_rate_bps) =
            ledgers
                .transfer_fees(dest, &ours.deposit_id)
                .await
                .ok_or("the destination ledger's chain cannot be read")?;
        let standing = Standing {
            available_msats: ledgers.available(dest, &ours.deposit_id).await.unwrap_or(0),
            fee_fixed_msats,
            fee_rate_bps,
        };
        take_route(state, params, standing)
    };
    match answer.await {
        Ok(result) => serde_json::json!({ "success": true, "result": result }),
        Err(e) => serde_json::json!({ "success": false, "error": e }),
    }
}

// ─── Carrying a route ───────────────────────────────────────────────────────

/// Leg 2 for `route`, if `t`, pending to us on the source ledger's verified chain, is its leg 1.
/// Leg 2 ends `timeout_margin_blocks` before leg 1 does, so that whatever opens it opens leg 1 in
/// time; a leg 1 that leaves no room for both is not forwarded, and goes back to its sender.
fn leg2_for(
    state: &SharedState,
    route: &Route,
    t: &PendingTransfer,
    tip: Option<u32>,
) -> Result<RouteState, String> {
    if t.amount < route.amount_msats {
        return Err(format!("carries {} of {}", t.amount, route.amount_msats));
    }
    let tip = tip.ok_or("the chain's tip is unknown")?;
    let timeout = t.timeout_height.saturating_sub(state.timeout_margin_blocks);
    if timeout < tip + MIN_LEG2_BLOCKS {
        return Err(format!(
            "its timeout {} is {} blocks off; we need {}",
            t.timeout_height,
            t.timeout_height.saturating_sub(tip),
            state.timeout_margin_blocks + MIN_LEG2_BLOCKS
        ));
    }
    let ours = state.deposit_on(&route.dest).ok_or("no deposit there")?;
    let lock = sign_lock(
        ours,
        route.dest_deposit,
        route.forward_msats(),
        route.leg2_fee_msats,
        route.lock.leg2_script(),
        timeout,
        (tip, tip + LEG2_LANDS_WITHIN),
    )?;
    Ok(RouteState::Forwarding {
        leg1: t.transfer_id,
        leg2: lock.transfer_id,
        op_expiry: lock.op_expiry,
        request: lock.request,
    })
}

/// Take `route` one step further, as the two ledgers' chains stand.
async fn step<L: LedgerSide>(
    state: &SharedState,
    ledgers: &L,
    key: &str,
    route: &Route,
    leg1s: &[PendingTransfer],
    tip: Option<u32>,
) -> Result<(), String> {
    let mut now = route.state.clone();
    if now == RouteState::Requested {
        // Any that will do: the hash is public, and a stranger may lock a little behind it too.
        let mut leg1 = Ok(None);
        for t in leg1s.iter().filter(|t| t.completion_script == key) {
            leg1 = leg2_for(state, route, t, tip).map(|leg2| Some((t, leg2)));
            if leg1.is_ok() {
                break;
            }
        }
        let Some((t, leg2)) = leg1? else {
            return Ok(());
        };
        now = leg2;
        if !state.set(key, now.clone()) {
            // Not on disk, so not sent: after a restart we would lock a second time.
            let _ = state.set(key, RouteState::Requested);
            return Err("leg 2 could not be recorded, and is not sent".into());
        }
        eprintln!(
            "[LEG 1] {}... is on ledger {}...; locking {} msats on {}...",
            hex::encode(&t.transfer_id[..8]),
            &route.source[..16],
            route.forward_msats(),
            &route.dest[..16]
        );
    }
    if let RouteState::Forwarding {
        leg1,
        leg2,
        op_expiry,
        request,
    } = &now
    {
        match ledgers.outcome(&route.dest, leg2).await {
            LockOutcome::Pending | LockOutcome::Unread => return Ok(()),
            LockOutcome::Failed => {
                let _ = state.set(key, RouteState::Failed("leg 2 was never claimed".into()));
                return Ok(());
            }
            LockOutcome::Absent if tip.is_some_and(|t| t <= *op_expiry) => {
                if state.may_send(key) {
                    ledgers.send_lock(&route.dest, request.clone()).await?;
                }
                return Ok(());
            }
            // Too late for it to land, unless its operator back-dates: watched for as long as
            // there is a leg 1 to claim.
            LockOutcome::Absent => {
                let leg1 = ledgers.outcome(&route.source, leg1).await;
                if let LockOutcome::Failed | LockOutcome::Completed(_) = leg1 {
                    let _ = state.set(key, RouteState::Failed("leg 2 never landed".into()));
                }
                return Ok(());
            }
            LockOutcome::Completed(revealed) => {
                let revealed = revealed
                    .filter(|r| route.lock.leg1_opening(r).is_some())
                    .ok_or("leg 2 was completed by something that does not open leg 1")?;
                eprintln!("[LEG 2] {}... is claimed", hex::encode(&leg2[..8]));
                now = RouteState::Claiming {
                    leg1: *leg1,
                    leg2: *leg2,
                    revealed,
                };
                // The claim can always be sent: the chain keeps what was revealed.
                let _ = state.set(key, now.clone());
            }
        }
    }
    if let RouteState::Claiming { leg1, revealed, .. } = &now {
        match ledgers.outcome(&route.source, leg1).await {
            LockOutcome::Completed(_) => {
                eprintln!("[DONE] leg 1 {}... is ours", hex::encode(&leg1[..8]));
                let _ = state.set(key, RouteState::Done);
            }
            LockOutcome::Failed => {
                eprintln!(
                    "[LOST] leg 1 {}... was refunded while we claimed it: {} msats",
                    hex::encode(&leg1[..8]),
                    route.forward_msats()
                );
                let why = "leg 1 was refunded while we claimed it";
                let _ = state.set(key, RouteState::Failed(why.into()));
            }
            _ if state.may_send(key) => {
                let opening = route.lock.leg1_opening(revealed).ok_or("no opening")?;
                ledgers.send_complete(&route.source, leg1, opening).await?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Every POLL_INTERVAL: read each ledger a live route runs over, and take every route a step on.
async fn run_ledger_loop(state: Arc<SharedState>, ledgers: Arc<Ledgers>, bitcoin_cli: String) {
    let busy: Arc<Mutex<HashSet<String>>> = Default::default();
    let said: Arc<Mutex<HashSet<(String, String)>>> = Default::default();
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        let live: Vec<(String, Route)> = state
            .routes
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, r)| r.live())
            .map(|(k, r)| (k.clone(), r.clone()))
            .collect();
        if live.is_empty() {
            said.lock().unwrap().clear();
            continue;
        }
        let ids: BTreeSet<&str> = live
            .iter()
            .flat_map(|(_, r)| [r.source.as_str(), r.dest.as_str()])
            .collect();
        nostr_sdk::async_utility::futures_util::future::join_all(
            ids.iter().map(|id| ledgers.refresh(id)),
        )
        .await;
        let tip = chain_tip_height(&bitcoin_cli).await;
        let mut leg1s: HashMap<&str, Vec<PendingTransfer>> = HashMap::new();
        for id in ids {
            if let Some(d) = state.deposit_on(id) {
                leg1s.insert(id, ledgers.pending_to(id, &d.deposit_id).await);
            }
        }
        for (key, _) in &live {
            // One step of a route at a time; a step waits for an answer.
            if !busy.lock().unwrap().insert(key.clone()) {
                continue;
            }
            // As it stands now: the copy above is from before the ledgers were read.
            let Some(route) = state.routes.lock().unwrap().get(key).cloned() else {
                busy.lock().unwrap().remove(key);
                continue;
            };
            let to_us = leg1s
                .get(route.source.as_str())
                .cloned()
                .unwrap_or_default();
            let (state, ledgers, key) = (state.clone(), ledgers.clone(), key.clone());
            let (busy, said) = (busy.clone(), said.clone());
            tokio::spawn(async move {
                if let Err(why) = step(&state, &*ledgers, &key, &route, &to_us, tip).await {
                    if said.lock().unwrap().insert((key.clone(), why.clone())) {
                        eprintln!("  [WAIT] {}...: {why}", &key[..24.min(key.len())]);
                    }
                }
                busy.lock().unwrap().remove(&key);
            });
        }
    }
}

// ─── Agent Advertisement ────────────────────────────────────────────────────

async fn publish_agent_advertisement(
    keys: &Keys,
    ledgers_relay: &str,
    deposits: &[AgentDeposit],
    ledger_fees: &HashMap<String, LedgerFees>,
    network: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::builder().signer(keys.clone()).build();
    client
        .add_relay(ledgers_relay)
        .await
        .map_err(|e| format!("Failed to add relay: {}", e))?;
    client.connect_with_timeout(Duration::from_secs(10)).await;

    // Build per-ledger deposit info with directional fees
    let ledger_entries: Vec<serde_json::Value> = deposits
        .iter()
        .map(|d| {
            let fees = ledger_fees.get(&d.ledger_id);
            serde_json::json!({
                "ledger_id": d.ledger_id,
                "deposit_id": d.deposit_id_hex,
                "balance_msats": d.balance_msats,
                "fee_in_fixed_msats": fees.map(|f| f.fee_in_fixed_msats).unwrap_or(0),
                "fee_in_rate_bps": fees.map(|f| f.fee_in_rate_bps).unwrap_or(0),
                "fee_out_fixed_msats": fees.map(|f| f.fee_out_fixed_msats).unwrap_or(0),
                "fee_out_rate_bps": fees.map(|f| f.fee_out_rate_bps).unwrap_or(0),
            })
        })
        .collect();

    let agent_pubkey = keys.public_key().to_hex();

    // The courier binary supports both htlc_routing and ptlc_routing as
    // courier-side capabilities. Per-hop operator capability for `pointlock`
    // is the wallet's responsibility to verify against Kind 39100 ads
    // (DEP-04 §"Capabilities"). A `services` list in content lets newer
    // wallets discover the full set in one read; the legacy `service` field
    // remains for back-compat with wallets that only look for the string.
    let content = serde_json::json!({
        "courier_pubkey": agent_pubkey,
        "agent_pubkey": agent_pubkey, // what a wallet from before DEP-13 named it looks for
        "service": "htlc_routing",
        "services": ["htlc_routing", "ptlc_routing"],
        "ledgers": ledger_entries,
        "network": network,
    });

    // Query existing ad timestamp so we can set a strictly newer one
    let existing_ts = {
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_AGENT_ADVERTISE))
            .custom_tag(TAG_LEDGER_ID, [&agent_pubkey])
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

    // NIP-33: use #d tag as the stable identifier (agent pubkey)
    let event = EventBuilder::new(Kind::Custom(KIND_AGENT_ADVERTISE), content.to_string())
        .custom_created_at(Timestamp::from(ts))
        .tag(Tag::custom(
            TagKind::SingleLetter(TAG_LEDGER_ID),
            [&agent_pubkey],
        ))
        .tag(Tag::custom(TagKind::custom("service"), ["htlc_routing"]))
        .tag(Tag::custom(TagKind::custom("service"), ["ptlc_routing"]))
        .tag(Tag::custom(TagKind::SingleLetter(TAG_SEQUENCE), [network]));

    let signed = event
        .sign_with_keys(keys)
        .map_err(|e| format!("Failed to sign advertisement: {}", e))?;
    eprintln!(
        "  Ad: kind={} ts={} (old={}) ledgers={}",
        KIND_AGENT_ADVERTISE,
        ts,
        existing_ts,
        deposits.len()
    );
    let output = client
        .send_event(signed)
        .await
        .map_err(|e| format!("Failed to publish advertisement: {}", e))?;
    if !output.failed.is_empty() {
        eprintln!("  Ad publish failures: {:?}", output.failed);
    }

    // Allow time for the relay to process the event before disconnecting
    tokio::time::sleep(Duration::from_secs(2)).await;
    let _ = client.disconnect().await;
    Ok(())
}

// ─── CLI Parsing ────────────────────────────────────────────────────────────

fn parse_args(args: &[String]) -> Result<Config, Box<dyn std::error::Error>> {
    let mut config = Config {
        relay: "ws://localhost:7801".to_string(),
        ledgers_relay: std::env::var("RELAY_LEDGERS")
            .unwrap_or_else(|_| "ws://localhost:17779".to_string()),
        network: bitcoin::Network::Regtest,
        nodes: Vec::new(),
        margin_fixed_msats: 100,
        margin_rate_bps: 10,
        timeout_margin_blocks: 144,
        bitcoin_cli: "docker exec bitcoind bitcoin-cli -regtest -rpcuser=user -rpcpassword=pass"
            .to_string(),
        api_port: 3200,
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
            "--fee-fixed" | "--margin-fixed" => {
                i += 1;
                config.margin_fixed_msats = args[i].parse()?;
            }
            "--fee-bps" | "--margin-bps" => {
                i += 1;
                config.margin_rate_bps = args[i].parse()?;
            }
            "--timeout-margin" => {
                i += 1;
                config.timeout_margin_blocks = args[i].parse()?;
            }
            "--bitcoin-cli" => {
                i += 1;
                config.bitcoin_cli = args[i].clone();
            }
            "--api-port" => {
                i += 1;
                config.api_port = args[i].parse()?;
            }
            "--help" | "-h" => {
                eprintln!("Usage: htlc-agent [OPTIONS]");
                eprintln!();
                eprintln!("Options:");
                eprintln!(
                    "  --relay <url>              Primary relay (default: ws://localhost:7801)"
                );
                eprintln!("  --ledgers-relay <url>      Durable relay for advertisements (default: $RELAY_LEDGERS or ws://localhost:17779)");
                eprintln!("  --network <net>            Network (default: regtest)");
                eprintln!("  --node <name:data_dir>     Node identity and data directory");
                eprintln!(
                    "  --margin-fixed <msats>     Agent margin per route in msats (default: 100)"
                );
                eprintln!(
                    "  --margin-bps <bps>         Agent margin per route in bps (default: 10)"
                );
                eprintln!("  --timeout-margin <blocks>  Safety margin for outbound timeout (default: 144)");
                eprintln!("  --bitcoin-cli <cmd>        bitcoin-cli command");
                eprintln!("  --api-port <port>          HTTP API port (default: 3200)");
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

// ─── HTTP API Server ─────────────────────────────────────────────────────────

async fn run_api_server(port: u16, state: Arc<SharedState>) {
    let listener = match tokio::net::TcpListener::bind(format!("127.0.0.1:{}", port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("API server failed to bind to port {}: {}", port, e);
            return;
        }
    };
    eprintln!("API server listening on http://127.0.0.1:{}", port);

    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(_) => continue,
        };
        let state = state.clone();
        tokio::spawn(async move {
            // Read request — may arrive in multiple chunks for POST bodies
            let mut buf = vec![0u8; 16384];
            let mut total = 0;
            loop {
                match tokio::io::AsyncReadExt::read(&mut stream, &mut buf[total..]).await {
                    Ok(0) => break,
                    Ok(n) => {
                        total += n;
                        // Check if we have the full request (headers + body)
                        let s = std::str::from_utf8(&buf[..total]).unwrap_or("");
                        if let Some(hdr_end) = s.find("\r\n\r\n") {
                            // Extract Content-Length if present
                            let headers = &s[..hdr_end];
                            let content_len = headers
                                .lines()
                                .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                                .and_then(|l| l.split(':').nth(1)?.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            let body_start = hdr_end + 4;
                            if total >= body_start + content_len {
                                break;
                            }
                        }
                        if total >= buf.len() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if total == 0 {
                return;
            }
            let request = String::from_utf8_lossy(&buf[..total]);
            let method = request.split_whitespace().next().unwrap_or("GET");
            let path = request.split_whitespace().nth(1).unwrap_or("/");

            // CORS preflight
            if method == "OPTIONS" {
                let resp = "HTTP/1.1 204 No Content\r\n\
                    Access-Control-Allow-Origin: *\r\n\
                    Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
                    Access-Control-Allow-Headers: Content-Type\r\n\
                    Content-Length: 0\r\n\
                    Connection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
                return;
            }

            let (status, body) = match (method, path) {
                (_, "/status") => {
                    let (mut active, mut completed, mut failed) = (0, 0, 0);
                    for r in state.routes.lock().unwrap().values() {
                        match r.state {
                            RouteState::Requested => {}
                            RouteState::Done => completed += 1,
                            RouteState::Failed(_) => failed += 1,
                            _ => active += 1,
                        }
                    }
                    let uptime = state.started_at.elapsed().as_secs();
                    let json = serde_json::json!({
                        "uptime_secs": uptime,
                        "deposits": state.deposits.len(),
                        "routes_active": active,
                        "routes_completed": completed,
                        "routes_failed": failed,
                        "margin_fixed_msats": state.margin_fixed_msats,
                        "margin_rate_bps": state.margin_rate_bps,
                        "ledger_fees": state.ledger_fees,
                    });
                    ("200 OK", serde_json::to_string_pretty(&json).unwrap())
                }
                (_, "/deposits") => {
                    let json =
                        serde_json::to_string_pretty(&deposits_shown(&state.deposits)).unwrap();
                    ("200 OK", json)
                }
                (_, "/routes") => {
                    let snapshots: Vec<serde_json::Value> = state
                        .routes
                        .lock()
                        .unwrap()
                        .values()
                        .map(Route::shown)
                        .collect();
                    let json = serde_json::to_string_pretty(&snapshots).unwrap();
                    ("200 OK", json)
                }
                _ => {
                    let json = serde_json::json!({
                        "endpoints": ["/status", "/deposits", "/routes"]
                    });
                    (
                        "404 Not Found",
                        serde_json::to_string_pretty(&json).unwrap(),
                    )
                }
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

// ─── CLI Client ──────────────────────────────────────────────────────────────

async fn cli_command(cmd: &str, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    let endpoint = match cmd {
        "status" => "/status",
        "deposits" => "/deposits",
        "routes" => "/routes",
        _ => {
            eprintln!("Unknown command: {}", cmd);
            eprintln!("Commands: status, deposits, routes");
            std::process::exit(1);
        }
    };

    let stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", port))
        .await
        .map_err(|_| format!("Cannot connect to agent on port {} — is it running?", port))?;

    let (mut reader, mut writer) = stream.into_split();
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        endpoint
    );
    writer.write_all(request.as_bytes()).await?;
    writer.shutdown().await?;

    let mut response = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut response).await?;
    let response = String::from_utf8_lossy(&response);

    // Strip HTTP headers
    if let Some(body_start) = response.find("\r\n\r\n") {
        let body = &response[body_start + 4..];

        match cmd {
            "status" => print_status(body),
            "deposits" => print_deposits(body),
            "routes" => print_routes(body),
            _ => println!("{}", body),
        }
    } else {
        eprintln!("Invalid response from agent");
    }
    Ok(())
}

fn print_status(body: &str) {
    let v: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            println!("{}", body);
            return;
        }
    };
    let uptime = v["uptime_secs"].as_u64().unwrap_or(0);
    let h = uptime / 3600;
    let m = (uptime % 3600) / 60;
    let s = uptime % 60;

    println!("HTLC Agent Status");
    println!("  Uptime:     {}h {}m {}s", h, m, s);
    println!("  Deposits:   {}", v["deposits"]);
    println!(
        "  Margin:     {} msats + {} bps",
        v["margin_fixed_msats"], v["margin_rate_bps"]
    );
    println!();
    println!("Routes:");
    println!("  Active:     {}", v["routes_active"]);
    println!("  Completed:  {}", v["routes_completed"]);
    println!("  Failed:     {}", v["routes_failed"]);

    if let Some(fees) = v["ledger_fees"].as_object() {
        println!();
        println!("Ledger fees:");
        for (lid, f) in fees {
            let short = &lid[..16.min(lid.len())];
            println!(
                "  {}...  in: {} + {}bps  out: {} + {}bps",
                short,
                f["fee_in_fixed_msats"],
                f["fee_in_rate_bps"],
                f["fee_out_fixed_msats"],
                f["fee_out_rate_bps"]
            );
        }
    }
}

fn print_deposits(body: &str) {
    let deposits: Vec<serde_json::Value> = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            println!("{}", body);
            return;
        }
    };
    if deposits.is_empty() {
        println!("No deposits.");
        return;
    }
    println!("Deposits ({}):", deposits.len());
    for d in &deposits {
        let alias = d["alias"].as_str().unwrap_or("?");
        let lid = d["ledger_id"].as_str().unwrap_or("?");
        let did = d["deposit_id"].as_str().unwrap_or("?");
        let bal = d["balance_msats"].as_i64().unwrap_or(0);
        println!(
            "  {:16}  ledger {}...  deposit {}...  {} msats",
            alias,
            &lid[..16.min(lid.len())],
            &did[..16.min(did.len())],
            bal
        );
    }
}

fn print_routes(body: &str) {
    let routes: Vec<serde_json::Value> = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            println!("{}", body);
            return;
        }
    };
    if routes.is_empty() {
        println!("No active routes.");
        return;
    }
    println!("Routes ({}):", routes.len());
    for r in &routes {
        let kind = r["kind"].as_str().unwrap_or("?");
        let status = &r["status"];
        let status_str = if status.is_string() {
            status.as_str().unwrap().to_string()
        } else if let Some(obj) = status.as_object() {
            obj.keys()
                .next()
                .map(|k| format!("Failed: {}", obj[k]))
                .unwrap_or("?".into())
        } else {
            "?".into()
        };
        let amount = r["amount_msats"].as_u64().unwrap_or(0);
        let age = r["age_secs"].as_u64().unwrap_or(0);
        let inbound = r["inbound_ledger"].as_str().unwrap_or("?");
        let outbound = r["outbound_ledger"].as_str().unwrap_or("-");

        println!(
            "  {} | {} msats | {} → {} | {} | {}s",
            kind, amount, inbound, outbound, status_str, age
        );
    }
}

// ─── Main ───────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    run(&args).await
}

/// The courier, as its command line starts it.
pub(crate) async fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    // CLI subcommands: htlc-agent status|deposits|routes [--api-port PORT]
    if args.len() >= 2 && !args[1].starts_with('-') {
        let cmd = &args[1];
        let mut port: u16 = 3200;
        let mut i = 2;
        while i < args.len() {
            if args[i] == "--api-port" && i + 1 < args.len() {
                port = args[i + 1].parse().unwrap_or(3200);
                i += 2;
            } else {
                i += 1;
            }
        }
        return cli_command(cmd, port).await;
    }

    let config = parse_args(args)?;

    eprintln!("=== HTLC Agent ===");
    eprintln!("Relay:         {}", config.relay);
    eprintln!("Ledgers relay: {}", config.ledgers_relay);
    eprintln!(
        "Agent margin:  {} msats + {} bps",
        config.margin_fixed_msats, config.margin_rate_bps
    );
    eprintln!("Timeout margin: {} blocks", config.timeout_margin_blocks);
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

    let ledger_ids: Vec<String> = deposits
        .iter()
        .map(|d| d.ledger_id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    eprintln!(
        "Deposits: {} across {} ledgers",
        deposits.len(),
        ledger_ids.len()
    );
    for d in &deposits {
        eprintln!(
            "  {} — ledger {}... deposit {}...",
            d.alias,
            &d.ledger_id[..16],
            &d.deposit_id_hex[..16]
        );
    }
    eprintln!();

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

    // Transport, the state no one else is on, and the ledgers as their verified chains say
    let state_file = config.nodes[0].data_dir.join("courier-state.json");
    let (_ours, routes) = open_state::<Routes>(&state_file)?;
    let nostr_key = derive_secret_key(&config.nodes[0].seed, config.network)?;
    let (agent, mut request_rx) =
        AgentTransport::new(nostr_key, &relay_urls, &ledger_ids, &["request_route"]).await?;
    let agent_keys = agent.keys.clone();
    let ledgers =
        Arc::new(Ledgers::read(agent, &relay_urls, &ledger_ids, &config.nodes[0].data_dir).await?);

    // What each ledger charges us to send: its chain's word, else the protocol's default.
    let default_fee = deposits_core::types::TransferFeeSchedule::default();
    for d in &mut deposits {
        (d.operator_fee_fixed_msats, d.operator_fee_rate_bps) = ledgers
            .transfer_fees(&d.ledger_id, &d.deposit_id)
            .await
            .unwrap_or((default_fee.fixed_msats, default_fee.rate_bps));
        if let Some(available) = ledgers.available(&d.ledger_id, &d.deposit_id).await {
            d.balance_msats = available as i64;
        }
    }

    // Compute per-ledger directional fees:
    //   fee_in  = agent margin (receiving costs the agent nothing, this is pure margin)
    //   fee_out = operator transfer fee + agent margin (agent pays operator to send)
    let mut ledger_fees: HashMap<String, LedgerFees> = HashMap::new();
    for d in &deposits {
        ledger_fees
            .entry(d.ledger_id.clone())
            .or_insert_with(|| LedgerFees {
                fee_in_fixed_msats: config.margin_fixed_msats,
                fee_in_rate_bps: config.margin_rate_bps,
                fee_out_fixed_msats: d.operator_fee_fixed_msats + config.margin_fixed_msats,
                fee_out_rate_bps: (d.operator_fee_rate_bps as u64) + config.margin_rate_bps,
            });
    }

    for d in &deposits {
        let fees = ledger_fees.get(&d.ledger_id).unwrap();
        eprintln!(
            "  {} fees: in={}/{}bps out={}/{}bps (operator={}/{}bps)",
            d.alias,
            fees.fee_in_fixed_msats,
            fees.fee_in_rate_bps,
            fees.fee_out_fixed_msats,
            fees.fee_out_rate_bps,
            d.operator_fee_fixed_msats,
            d.operator_fee_rate_bps
        );
    }

    let routes = routes.unwrap_or_default();
    let open = routes.values().filter(|r| r.live()).count();
    if open > 0 {
        eprintln!("Resuming {open} route(s) from {}", state_file.display());
    }
    let shared = Arc::new(SharedState {
        deposits: deposits.clone(),
        routes: Mutex::new(routes),
        state_file,
        writing: Mutex::new(()),
        started_at: Instant::now(),
        margin_fixed_msats: config.margin_fixed_msats,
        margin_rate_bps: config.margin_rate_bps,
        timeout_margin_blocks: config.timeout_margin_blocks,
        ledger_fees: ledger_fees.clone(),
        sent: Mutex::new(HashMap::new()),
    });
    tokio::spawn(run_api_server(config.api_port, shared.clone()));
    tokio::spawn(run_ledger_loop(
        shared.clone(),
        ledgers.clone(),
        config.bitcoin_cli.clone(),
    ));

    // Publish agent advertisement
    let network_str = match config.network {
        bitcoin::Network::Bitcoin => "bitcoin",
        bitcoin::Network::Testnet => "testnet",
        bitcoin::Network::Signet => "signet",
        bitcoin::Network::Regtest => "regtest",
        _ => "unknown",
    };
    match publish_agent_advertisement(
        &agent_keys,
        &config.ledgers_relay,
        &deposits,
        &ledger_fees,
        network_str,
    )
    .await
    {
        Ok(()) => eprintln!("Published agent advertisement to {}", config.ledgers_relay),
        Err(e) => eprintln!("Warning: failed to publish advertisement: {}", e),
    }

    // Re-advertise periodically (every 30 minutes)
    let ad_keys = agent_keys.clone();
    let ad_relay = config.ledgers_relay.clone();
    let ad_deposits = deposits.clone();
    let ad_fees = ledger_fees.clone();
    let ad_network = network_str.to_string();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1800)).await;
            let _ = publish_agent_advertisement(
                &ad_keys,
                &ad_relay,
                &ad_deposits,
                &ad_fees,
                &ad_network,
            )
            .await;
        }
    });

    eprintln!("Listening for route requests...\n");
    while let Some(AgentRequest {
        event_id,
        ledger_id,
        params,
        ..
    }) = request_rx.recv().await
    {
        eprintln!("[ROUTE-REQ] from event {}...", &event_id[..16]);
        let (state, ledgers) = (shared.clone(), ledgers.clone());
        tokio::spawn(async move {
            let answer = answer_route(&state, &ledgers, &params).await;
            let sent = ledgers.agent.send_response(&event_id, &ledger_id, answer);
            if let Err(e) = sent.await {
                eprintln!("  Failed to send route response: {e}");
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
    use deposits_node::agent::read_state;

    const TIP: u32 = 1000;
    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const LEG1: [u8; 32] = [1; 32];
    const PREIMAGE: [u8; 32] = [7; 32];

    /// Two ledgers that answer nothing: what lands is told by `at` alone.
    #[derive(Default)]
    struct Chains {
        at: HashMap<[u8; 32], LockOutcome>,
        locks: Vec<serde_json::Value>,
        takes_locks: bool,
        completes: Vec<([u8; 32], Opening)>,
        takes_completes: bool,
    }
    #[derive(Default)]
    struct Mock(Mutex<Chains>);
    impl LedgerSide for Mock {
        async fn outcome(&self, _: &str, tid: &[u8; 32]) -> LockOutcome {
            let at = &self.0.lock().unwrap().at;
            at.get(tid).cloned().unwrap_or(LockOutcome::Absent)
        }
        async fn own_lock(
            &self,
            _: &str,
            _: &[u8; 16],
            _: &str,
        ) -> Result<Option<[u8; 32]>, String> {
            Ok(None)
        }
        async fn send_lock(&self, ledger: &str, request: serde_json::Value) -> Result<(), String> {
            assert_eq!(ledger, B);
            let mut m = self.0.lock().unwrap();
            if m.takes_locks {
                m.at.insert(id(&request), LockOutcome::Pending);
            }
            m.locks.push(request);
            Err("no answer".into())
        }
        async fn send_complete(
            &self,
            ledger: &str,
            tid: &[u8; 32],
            opening: Opening,
        ) -> Result<(), String> {
            assert_eq!(ledger, A);
            let mut m = self.0.lock().unwrap();
            m.completes.push((*tid, opening));
            if m.takes_completes {
                m.at.insert(*tid, LockOutcome::Completed(None));
            }
            Ok(()) // whatever became of it: a forged answer says so too
        }
    }

    fn id(request: &serde_json::Value) -> [u8; 32] {
        let id = hex::decode(request["transfer_id"].as_str().unwrap()).unwrap();
        id.try_into().unwrap()
    }

    fn state() -> (SharedState, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let sk = SecretKey::from_slice(&[0x11; 32]).unwrap();
        let deposit = |ledger: &str| AgentDeposit {
            alias: "a".into(),
            ledger_id: ledger.into(),
            deposit_id: [0xc0; 16],
            deposit_id_hex: hex::encode([0xc0; 16]),
            keypair: sk.keypair(&Secp256k1::new()),
            balance_msats: 0,
            operator_fee_fixed_msats: 2,
            operator_fee_rate_bps: 20,
        };
        let fees = LedgerFees {
            fee_in_fixed_msats: 100,
            fee_in_rate_bps: 10,
            fee_out_fixed_msats: 102,
            fee_out_rate_bps: 30,
        };
        let state = SharedState {
            deposits: vec![deposit(A), deposit(B)],
            routes: Default::default(),
            state_file: dir.path().join("courier-state.json"),
            writing: Mutex::new(()),
            started_at: Instant::now(),
            margin_fixed_msats: 100,
            margin_rate_bps: 10,
            timeout_margin_blocks: 144,
            ledger_fees: [(A.to_string(), fees.clone()), (B.to_string(), fees)].into(),
            sent: Default::default(),
        };
        (state, dir)
    }

    fn hash() -> String {
        hex::encode(sha256::Hash::hash(&PREIMAGE).to_byte_array())
    }

    fn params(to: u8, amount: u64) -> serde_json::Value {
        serde_json::json!({
            "source_ledger": A, "dest_ledger": B, "dest_deposit_id": hex::encode([to; 16]),
            "amount_msats": amount, "hash": hash(),
        })
    }

    fn ask(
        state: &SharedState,
        params: &serde_json::Value,
        available_msats: u64,
    ) -> Result<serde_json::Value, String> {
        let standing = Standing {
            available_msats,
            fee_fixed_msats: 2,
            fee_rate_bps: 20,
        };
        take_route(state, params, standing)
    }

    fn leg1(id: [u8; 32], amount: u64, timeout_height: u32) -> PendingTransfer {
        PendingTransfer {
            transfer_id: id,
            nonce: [0; 32],
            source_deposit_id: [0x99; 16],
            destination_deposit_id: [0xc0; 16],
            amount,
            fee: 0,
            completion_script: format!("sha256({})", hash()),
            timeout_height,
        }
    }

    /// A pass over the one route `state` holds, after a wait long enough to send again.
    async fn pass(
        state: &SharedState,
        m: &Mock,
        leg1s: &[PendingTransfer],
        tip: Option<u32>,
    ) -> (RouteState, Result<(), String>) {
        let one = |state: &SharedState| {
            let routes = state.routes.lock().unwrap();
            let (k, r) = routes.iter().next().unwrap();
            (k.clone(), r.clone())
        };
        let (key, route) = one(state);
        for (at, _) in state.sent.lock().unwrap().values_mut() {
            *at = Instant::now() - RESEND_MOST;
        }
        let r = step(state, m, &key, &route, leg1s, tip).await;
        (one(state).1.state, r)
    }

    #[test]
    fn a_route_is_taken_once_and_not_redirected() {
        let (state, _dir) = state();
        let r = ask(&state, &params(5, 1_000_000), u64::MAX).unwrap();
        // in 100 + 10 bps, out 102 + 30 bps
        assert_eq!(r["fee_msats"], 4202);
        assert_eq!(r["forward_amount_msats"], 995_798);
        assert_eq!(ask(&state, &params(5, 1_000_000), u64::MAX).unwrap(), r);
        assert!(
            ask(&state, &params(6, 1_000_000), u64::MAX).is_err(),
            "to another"
        );
        assert!(
            ask(&state, &params(5, 2_000_000), u64::MAX).is_err(),
            "another amount"
        );
        // On disk before the sender is told to lock.
        let kept: Routes = read_state(&state.state_file).unwrap().unwrap();
        let kept = kept.values().next().unwrap();
        assert_eq!(
            (kept.dest_deposit, kept.forward_msats()),
            ([5; 16], 995_798)
        );
        // A finished one is not run again: its preimage is public.
        let key = format!("sha256({})", hash());
        assert!(state.set(&key, RouteState::Done));
        assert!(ask(&state, &params(5, 1_000_000), u64::MAX).is_err());
    }

    #[test]
    fn a_route_we_cannot_pay_is_refused() {
        let (state, _dir) = state();
        // 995,798 forwarded and 1,993 for the operator.
        assert!(ask(&state, &params(5, 1_000_000), 997_790).is_err());
        assert!(ask(&state, &params(5, 1_000_000), 997_791).is_ok());
        assert!(ask(&state, &params(5, 202), u64::MAX).is_err(), "all fees");
        assert!(ask(&state, &params(5, u64::MAX), u64::MAX).is_err());
        let mut same = params(5, 1_000_000);
        same["dest_ledger"] = A.into();
        assert!(ask(&state, &same, u64::MAX).is_err());
        // Unrecorded, it is not offered.
        let (mut state, _dir) = self::state();
        state.state_file = "/nonexistent/courier-state.json".into();
        assert!(ask(&state, &params(5, 1_000_000), u64::MAX).is_err());
        assert!(state.routes.lock().unwrap().is_empty());
    }

    #[test]
    fn a_point_lock_opens_with_the_blinding_added() {
        let secp = Secp256k1::new();
        let s = SecretKey::from_slice(&[3; 32]).unwrap();
        let lock = RouteLock::Ptlc {
            point_p: s.public_key(&secp).to_string(),
            t: [4; 32],
        };
        let Some(Opening::Scalar(sum)) = lock.leg1_opening(&[3; 32]) else {
            panic!("no scalar")
        };
        let opened = SecretKey::from_slice(&sum).unwrap().public_key(&secp);
        assert_eq!(lock.leg1_script().unwrap(), format!("pointlock({opened})"));
        assert_eq!(lock.leg1_opening(&[5; 32]), None);
        let hash = sha256::Hash::hash(&PREIMAGE).to_byte_array();
        let lock = RouteLock::Htlc { hash };
        assert_eq!(
            lock.leg1_opening(&PREIMAGE),
            Some(Opening::Preimage(PREIMAGE))
        );
        assert_eq!(lock.leg1_opening(&[8; 32]), None);
    }

    /// Leg 2 is locked only for a leg 1 that carries the amount and outlasts it by the margin.
    #[tokio::test]
    async fn a_leg_1_that_does_not_cover_leg_2_is_not_forwarded() {
        let (state, _dir) = state();
        ask(&state, &params(5, 1_000_000), u64::MAX).unwrap();
        let m = Mock::default();
        let enough = TIP + 144 + MIN_LEG2_BLOCKS;
        for (leg1, tip) in [
            (leg1(LEG1, 999_999, enough), Some(TIP)),
            (leg1(LEG1, 1_000_000, enough - 1), Some(TIP)),
            (leg1(LEG1, 1_000_000, 10), Some(TIP)),
            (leg1(LEG1, 1_000_000, enough), None),
        ] {
            let (now, r) = pass(&state, &m, &[leg1], tip).await;
            assert_eq!(now, RouteState::Requested);
            assert!(r.is_err());
        }
        // Behind some other hash, it is not this route's.
        let mut other = leg1(LEG1, 1_000_000, enough);
        other.completion_script = format!("sha256({})", hex::encode([9; 32]));
        let (now, _) = pass(&state, &m, &[other], Some(TIP)).await;
        assert_eq!(now, RouteState::Requested);
        assert!(m.0.lock().unwrap().locks.is_empty());

        let ok = [leg1([2; 32], 1, 2000), leg1(LEG1, 1_000_000, enough)];
        pass(&state, &m, &ok, Some(TIP)).await.1.unwrap_err(); // no answer
        let sent = m.0.lock().unwrap().locks[0].clone();
        assert_eq!(sent["amount"], 995_798);
        assert_eq!(sent["timeout_height"], TIP + MIN_LEG2_BLOCKS);
        assert_eq!(sent["op_expiry"], TIP + LEG2_LANDS_WITHIN);
        assert_eq!(sent["destination_deposit_id"], hex::encode([5; 16]));
    }

    /// An answer is lost, the courier restarts, the sender locks a second leg 1: one leg 2.
    #[tokio::test]
    async fn leg_2_is_signed_once() {
        let (mut state, _dir) = state();
        ask(&state, &params(5, 1_000_000), u64::MAX).unwrap();
        let m = Mock::default();
        let leg1s = [leg1(LEG1, 1_000_000, 2000), leg1([2; 32], 1_000_000, 2000)];
        let mut sent = Vec::new();
        for _ in 0..3 {
            let (now, _) = pass(&state, &m, &leg1s, Some(TIP)).await;
            let on_disk: Routes = read_state(&state.state_file).unwrap().unwrap();
            assert_eq!(on_disk.values().next().unwrap().state, now);
            state.routes = Mutex::new(on_disk); // as after a restart
            sent = m.0.lock().unwrap().locks.clone();
        }
        assert_eq!(sent.len(), 3);
        assert!(sent.iter().all(|s| *s == sent[0]), "the same operation");
        // Past its expiry it is not sent any more, but still watched: it may have been held back.
        let (now, _) = pass(&state, &m, &leg1s, Some(TIP + 7)).await;
        assert!(matches!(now, RouteState::Forwarding { .. }));
        assert_eq!(m.0.lock().unwrap().locks.len(), 3);
        m.0.lock()
            .unwrap()
            .at
            .insert(id(&sent[0]), LockOutcome::Completed(Some(PREIMAGE)));
        pass(&state, &m, &leg1s, Some(TIP + 7)).await.1.unwrap();
        assert_eq!(
            m.0.lock().unwrap().completes,
            vec![(LEG1, Opening::Preimage(PREIMAGE))]
        );
    }

    /// Not on disk, not sent: a courier that forgets the lock it sent locks a second time.
    #[tokio::test]
    async fn an_unrecorded_leg_2_is_not_sent() {
        let (mut state, _dir) = state();
        ask(&state, &params(5, 1_000_000), u64::MAX).unwrap();
        state.state_file = "/nonexistent/courier-state.json".into();
        let m = Mock::default();
        let leg1s = [leg1(LEG1, 1_000_000, 2000)];
        let (now, r) = pass(&state, &m, &leg1s, Some(TIP)).await;
        assert_eq!(now, RouteState::Requested);
        assert!(r.is_err());
        assert!(m.0.lock().unwrap().locks.is_empty());
    }

    /// Leg 1 is claimed until its chain shows it: not until an answer says so, not for a while.
    #[tokio::test]
    async fn leg_1_is_claimed_until_the_chain_says_so() {
        for end in ["claimed", "refunded"] {
            let (state, _dir) = state();
            ask(&state, &params(5, 1_000_000), u64::MAX).unwrap();
            let m = Mock::default();
            m.0.lock().unwrap().takes_locks = true;
            let leg1s = [leg1(LEG1, 1_000_000, 2000)];
            let _ = pass(&state, &m, &leg1s, Some(TIP)).await;
            let leg2 = id(&m.0.lock().unwrap().locks[0]);
            // Something is on the chain that does not open leg 1: nothing is claimed with it.
            let set = |tid, o| m.0.lock().unwrap().at.insert(tid, o);
            set(leg2, LockOutcome::Completed(Some([8; 32])));
            assert!(pass(&state, &m, &[], Some(TIP)).await.1.is_err());
            assert!(m.0.lock().unwrap().completes.is_empty());

            set(LEG1, LockOutcome::Pending);
            set(leg2, LockOutcome::Completed(Some(PREIMAGE)));
            for n in 1..=5 {
                // long past leg 1's timeout, with no tip to be had
                let (now, _) = pass(&state, &m, &[], None).await;
                assert!(matches!(now, RouteState::Claiming { .. }));
                assert_eq!(m.0.lock().unwrap().completes.len(), n);
            }
            if end == "claimed" {
                m.0.lock().unwrap().takes_completes = true;
                pass(&state, &m, &[], None).await.1.unwrap();
                assert_eq!(pass(&state, &m, &[], None).await.0, RouteState::Done);
            } else {
                set(LEG1, LockOutcome::Failed);
                let (now, _) = pass(&state, &m, &[], None).await;
                assert!(matches!(now, RouteState::Failed(_)));
            }
        }
    }

    #[test]
    fn a_state_file_that_does_not_read_stops_the_courier() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("courier-state.json");
        let (ours, none) = open_state::<Routes>(&path).unwrap();
        assert!(none.is_none());
        assert!(open_state::<Routes>(&path).is_err(), "one at a time");
        drop(ours);
        std::fs::write(&path, "{").unwrap();
        assert!(open_state::<Routes>(&path).is_err());
    }
}
