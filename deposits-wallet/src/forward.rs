//! Forwarding a payment from one ledger to another with one's own money: a courier (DEP-13)
//! does, and a swap maker.
//!
//! The sender locks to us on the source ledger (leg 1); we lock to the receiver on the
//! destination ledger (leg 2), behind the same hash or a point we can open leg 1 with; what the
//! receiver reveals on leg 2 claims leg 1.
//!
//! Leg 2 is our own money, so nothing is decided on an event or an answer a relay carries, only
//! on each ledger's verified chain ([`super::wallet_cli::view`]): leg 2 is locked against a leg 1
//! pending there, and a leg is completed or failed when the chain says so. Every step that cannot
//! be taken back is on disk first, so we can be stopped at any moment and go on from there, and
//! leg 1 is claimed until the chain shows it completed or refunded.

use crate::wallet_cli::kept::Ended;
use crate::wallet_cli::view::LedgerView;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::rand::{rngs::OsRng, RngCore};
use bitcoin::secp256k1::{Keypair, PublicKey, Scalar, Secp256k1, SecretKey};
use deposits_core::ledger::Ledger;
use deposits_core::messages::LedgerOperation;
use deposits_core::types::PendingTransfer;
use deposits_nostr::NostrTransport;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a route waits for its leg 1 (DEP-13 §Route Request Protocol).
pub const ROUTE_VALID_SECS: u64 = 600;
/// How long a finished route is kept, to be looked at and so that its hash is not used again: a
/// sender must hear it before it locks leg 1. Members refuse our leg 2 to a hash we have paid for
/// 1008 blocks (DEP-09), and leg 2 may be claimed 1008 after the request; this is twice as long as
/// those take. (In days: our chain's height is read only while a route is on its way.)
pub const ROUTE_KEPT_SECS: u64 = 28 * 86_400;
/// Routes waiting for a leg 1, at most: anyone may ask, and each is kept on disk.
pub const MAX_REQUESTED: usize = 1000;
/// Leg 2 is open at least this long when it is signed. A receiver reveals only against a lock
/// with some blocks left (the wallets ask for 6), so a shorter one only ties our money up.
pub const MIN_LEG2_BLOCKS: u32 = 12;
/// Leg 2 goes on the ledger within this many blocks of being signed or not at all: the sender
/// waits a minute or two, and one that lands later is a lock nobody opens.
pub const LEG2_LANDS_WITHIN: u32 = 6;
/// Between two looks at the ledgers.
pub const POLL_INTERVAL: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 3000 });
/// Before a request is sent again; doubled each time, to [`RESEND_MOST`].
pub const RESEND_FIRST: Duration = Duration::from_millis(if cfg!(test) { 100 } else { 10_000 });
pub const RESEND_MOST: Duration = Duration::from_secs(120);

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

/// A [`LedgerSide`] that is read afresh on demand.
pub trait Chains: LedgerSide {
    fn refresh(&self, ledger_id: &str) -> impl Future<Output = ()> + Send;
    /// The transfers pending to `deposit` on the verified chain.
    fn pending_to(
        &self,
        ledger_id: &str,
        deposit: &[u8; 16],
    ) -> impl Future<Output = Vec<PendingTransfer>> + Send;
}

/// The verified chains of the ledgers a program of ours works on. One that is being read for the
/// first time since the start is none of it yet: what is asked about it has no answer, at once, and
/// the work on the others goes on.
pub struct Views(HashMap<String, Arc<tokio::sync::OnceCell<tokio::sync::Mutex<LedgerView>>>>);

/// How long a start waits for the ledgers to be read: that of one read before takes a second, the
/// first time a long one is read many minutes.
const START_WAITS: std::time::Duration = std::time::Duration::from_secs(20);

impl Views {
    /// Read them, side by side. Returns when all are read, or after [`START_WAITS`]: the rest go on
    /// being read.
    pub async fn read(
        reader: &Arc<NostrTransport>,
        ledger_ids: &[String],
        data_dir: &std::path::Path,
    ) -> Self {
        let (mut views, mut reading) = (HashMap::new(), tokio::task::JoinSet::new());
        for id in ledger_ids {
            let cell = Arc::new(tokio::sync::OnceCell::new());
            if views.insert(id.clone(), cell.clone()).is_some() {
                continue; // named twice
            }
            let (reader, id, dir) = (reader.clone(), id.clone(), data_dir.to_path_buf());
            reading.spawn(async move {
                let view = LedgerView::read(&reader, &id, Some(&dir)).await;
                let short = &id[..16.min(id.len())];
                eprintln!("  ledger {short}...: {}", view.standing());
                let _ = cell.set(tokio::sync::Mutex::new(view));
            });
        }
        let all = async { while reading.join_next().await.is_some() {} };
        if tokio::time::timeout(START_WAITS, all).await.is_err() {
            eprintln!("  {} ledger(s) still being read; going on with the others", reading.len());
        }
        reading.detach_all();
        Self(views)
    }

    fn view(&self, ledger_id: &str) -> Option<&tokio::sync::Mutex<LedgerView>> {
        self.0.get(ledger_id)?.get()
    }

    /// What `f` makes of the ledger, if its chain is verified to its end.
    async fn of<T>(&self, ledger_id: &str, f: impl FnOnce(&Ledger) -> Option<T>) -> Option<T> {
        let view = self.view(ledger_id)?.lock().await;
        f(view.verified().filter(|_| view.goes_on().is_none())?)
    }

    pub async fn refresh(&self, reader: &NostrTransport, ledger_id: &str) {
        if let Some(v) = self.view(ledger_id) {
            v.lock().await.refresh(reader).await;
        }
    }

    /// What the ledger charges `deposit` to send: (fixed msats, bps).
    pub async fn transfer_fees(&self, ledger_id: &str, deposit: &[u8; 16]) -> Option<(u64, u16)> {
        self.of(ledger_id, |l| {
            let fees = &l.state.deposits.get(deposit)?.transfer_fees;
            Some((fees.fixed_msats, fees.rate_bps))
        })
        .await
    }

    /// What `deposit` may still lock or send.
    pub async fn available(&self, ledger_id: &str, deposit: &[u8; 16]) -> Option<u64> {
        self.of(ledger_id, |l| {
            Some(l.state.deposits.get(deposit)?.available_balance())
        })
        .await
    }

    /// The ledger's operator, as its chain names it.
    pub async fn operator(&self, ledger_id: &str) -> Option<PublicKey> {
        self.view(ledger_id)?.lock().await.operator()
    }

    pub async fn pending_to(&self, ledger_id: &str, deposit: &[u8; 16]) -> Vec<PendingTransfer> {
        self.of(ledger_id, |l| {
            let all = l.state.pending_transfers.values();
            let to_us = all.filter(|t| t.destination_deposit_id == *deposit);
            Some(to_us.cloned().collect())
        })
        .await
        .unwrap_or_default()
    }

    pub async fn outcome(&self, ledger_id: &str, transfer_id: &[u8; 32]) -> LockOutcome {
        match self.view(ledger_id) {
            Some(v) => outcome_in(&*v.lock().await, transfer_id),
            None => LockOutcome::Unread,
        }
    }

    /// See [`LedgerSide::own_lock`].
    pub async fn own_lock(
        &self,
        ledger_id: &str,
        source: &[u8; 16],
        script: &str,
    ) -> Result<Option<[u8; 32]>, String> {
        let Some(view) = self.view(ledger_id) else {
            return Err("not one of our ledgers, or still being read".into());
        };
        let view = view.lock().await;
        match view.lock_behind(source, script) {
            Some(transfer) => Ok(Some(transfer)),
            None if view.verified().is_some() && view.goes_on().is_none() => Ok(None),
            None => Err(view.standing()),
        }
    }
}

/// The parameters of a `transfer_complete` request.
pub fn complete_request(transfer_id: &[u8; 32], opening: Opening) -> serde_json::Value {
    let (field, opening) = match opening {
        Opening::Preimage(p) => ("preimage", p),
        Opening::Scalar(s) => ("scalar", s),
    };
    serde_json::json!({
        "transfer_id": hex::encode(transfer_id),
        field: hex::encode(opening),
    })
}

/// Where `transfer_id` stands on the chain `view` verified.
fn outcome_in(view: &LedgerView, transfer_id: &[u8; 32]) -> LockOutcome {
    let Some(ledger) = view.verified() else {
        return LockOutcome::Unread;
    };
    match view.ended(transfer_id) {
        Some(Ended::Completed(revealed)) => LockOutcome::Completed(revealed),
        Some(Ended::Failed) => LockOutcome::Failed,
        // It goes on, and we cannot read how: a lock we do not see may be there, and one that was
        // pending may have ended. "Pending" would have a bridge pay an invoice against it. What we
        // claim, we claim on "unread" too.
        None if view.goes_on().is_some() => LockOutcome::Unread,
        None if ledger.state.pending_transfers.contains_key(transfer_id) => LockOutcome::Pending,
        None => LockOutcome::Absent,
    }
}

/// Replace `path` with `bytes` so that a crash or power cut leaves the old file or the new one,
/// never part of either: a temporary file beside it, synced, renamed over it, and the directory
/// synced. Returns once it is on disk.
pub fn write_durably(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// A TransferLock of ours, signed: what to watch for on the chain and the request to send, which
/// may be sent again as it stands.
pub struct SignedLock {
    pub transfer_id: [u8; 32],
    pub op_expiry: u32,
    pub request: serde_json::Value,
    pub op: LedgerOperation,
}

/// Sign a lock of `amount` (and the operator's `fee`) from `source` to `to` behind `script`.
///
/// `when` is the chain's tip and the last height the operation may land at. It expires no later
/// than the lock's own timeout either: one held back by an operator and put on the ledger once
/// its other leg is gone would be completed at our cost.
///
/// `bill`: what it may cost us, where another named the price. `nonce`: the operation's; a wallet's
/// comes from the payment ([`crate::wallet_cli::sent::fresh_nonce`]).
pub fn sign_lock(
    key: &Keypair,
    source: [u8; 16],
    to: [u8; 16],
    amount: u64,
    fee: u64,
    script: String,
    timeout_height: u32,
    (tip, last): (u32, u32),
    bill: Option<&crate::wallet_cli::Bill<'_>>,
    nonce: u64,
) -> Result<SignedLock, String> {
    let (mut transfer_nonce, mut transfer_id) = ([0u8; 32], [0u8; 32]);
    OsRng.fill_bytes(&mut transfer_nonce);
    OsRng.fill_bytes(&mut transfer_id);
    let op_expiry = deposits_core::types::op_expiry_for(tip, None)
        .min(last)
        .min(timeout_height);
    let op = LedgerOperation::TransferLock {
        transfer_nonce,
        source_deposit_id: source,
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
    let op = match bill {
        Some(bill) => bill.sign(op, &key.secret_key())?,
        None => deposits_core::signing::sign_op(op, &key.secret_key())
            .ok_or("the lock cannot be signed")?,
    };
    let LedgerOperation::TransferLock { witness, .. } = &op else {
        return Err("the lock cannot be signed".into());
    };
    Ok(SignedLock {
        transfer_id,
        op_expiry,
        request: serde_json::json!({
            "transfer_nonce": hex::encode(transfer_nonce),
            "source_deposit_id": hex::encode(source),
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
        op,
    })
}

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

/// A state file, written by a thread of its own, the newest state last.
///
/// A disk can take a minute over a sync (one did). Only a step that cannot be taken back waits
/// for it ([`Disk::written`]); a claim or a settlement never does: it can be made again from what
/// the ledger and the node have on record, and waiting could cost the money it is for. And no
/// wait is on a thread the other swaps run on.
pub struct Disk {
    shared: Arc<DiskShared>,
}

struct DiskShared {
    path: PathBuf,
    next: Mutex<NextWrite>,
    wake: std::sync::Condvar,
    done: tokio::sync::watch::Sender<Written>,
    /// Held while a write is under way.
    writing: Mutex<()>,
    /// `path` is this process's for as long as this is open ([`open_state`]).
    _ours: Option<std::fs::File>,
}

#[derive(Default)]
struct NextWrite {
    number: u64,
    state: Option<String>,
    closed: bool,
}

/// The last state tried, and the last one that is on disk.
#[derive(Clone, Copy, Default)]
struct Written {
    tried: u64,
    kept: u64,
}

/// A state given to [`Disk::write`].
#[derive(Debug, Clone, Copy)]
pub struct Ticket(u64);

impl Disk {
    /// `ours`: what [`open_state`] gave for `path`.
    pub fn new(path: PathBuf, ours: Option<std::fs::File>) -> Self {
        let shared = Arc::new(DiskShared {
            path,
            next: Mutex::default(),
            wake: std::sync::Condvar::new(),
            done: tokio::sync::watch::Sender::new(Written::default()),
            writing: Mutex::new(()),
            _ours: ours,
        });
        let writer = shared.clone();
        std::thread::spawn(move || writer.run());
        Self { shared }
    }

    /// Have the state `snapshot` takes written. It is taken here, in turn: of two at once the
    /// older cannot land last.
    pub fn write<T: serde::Serialize>(&self, snapshot: impl FnOnce() -> T) -> Ticket {
        let mut next = self.shared.next.lock().unwrap();
        next.state = Some(serde_json::to_string_pretty(&snapshot()).expect("a state serializes"));
        next.number += 1;
        self.shared.wake.notify_one();
        Ticket(next.number)
    }

    /// Wait until `t`, or a later state, was written: whether it is on disk.
    pub async fn written(&self, t: Ticket) -> bool {
        let mut done = self.shared.done.subscribe();
        let last = done.wait_for(|w| w.tried >= t.0).await;
        last.is_ok_and(|w| w.kept >= t.0)
    }

    /// Wait until everything given to [`Disk::write`] so far was tried.
    pub async fn idle(&self) {
        let last = self.shared.next.lock().unwrap().number;
        self.written(Ticket(last)).await;
    }

    pub fn path(&self) -> &std::path::Path {
        &self.shared.path
    }

    /// No write ends while this is held: a disk that has stopped.
    #[doc(hidden)]
    pub fn stall(&self) -> std::sync::MutexGuard<'_, ()> {
        self.shared.writing.lock().unwrap()
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        self.shared.next.lock().unwrap().closed = true;
        self.shared.wake.notify_one();
    }
}

impl DiskShared {
    fn run(&self) {
        loop {
            let (number, state) = {
                let mut next = self.next.lock().unwrap();
                loop {
                    if let Some(state) = next.state.take() {
                        break (next.number, state);
                    }
                    if next.closed {
                        return;
                    }
                    next = self.wake.wait(next).unwrap();
                }
            };
            let began = Instant::now();
            let written = {
                let _one = self.writing.lock().unwrap();
                write_durably(&self.path, state.as_bytes())
            };
            if began.elapsed() > Duration::from_secs(5) {
                eprintln!(
                    "[STATE] writing {} took {} s: new swaps wait for this disk",
                    self.path.display(),
                    began.elapsed().as_secs()
                );
            }
            if let Err(e) = &written {
                eprintln!("[STATE] persist to {} failed: {e}", self.path.display());
            }
            self.done.send_modify(|w| {
                w.tried = number;
                if written.is_ok() {
                    w.kept = number;
                }
            });
        }
    }
}

// ─── A route ────────────────────────────────────────────────────────────────

/// What both legs are locked behind.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum RouteLock {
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

    pub fn leg1_script(&self) -> Option<String> {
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
pub enum RouteState {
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
pub struct Route {
    pub source: String,
    pub dest: String,
    /// Our deposits: the one leg 1 pays, and the one leg 2 is paid from.
    pub ours_in: [u8; 16],
    pub ours_out: [u8; 16],
    pub dest_deposit: [u8; 16],
    /// What leg 1 must carry, what we keep of it, and what leg 2's operator takes from us.
    pub amount_msats: u64,
    pub fee_msats: u64,
    pub leg2_fee_msats: u64,
    pub lock: RouteLock,
    pub created_at: u64,
    pub state: RouteState,
}

impl Route {
    pub fn forward_msats(&self) -> u64 {
        self.amount_msats - self.fee_msats
    }

    pub fn age_secs(&self) -> u64 {
        now_unix().saturating_sub(self.created_at)
    }

    /// Whether this route, not yet begun, is what `other` asks for too.
    fn same_terms(&self, other: &Route) -> bool {
        self.state == RouteState::Requested
            && self.lock.leg2_script() == other.lock.leg2_script()
            && (&self.source, &self.dest) == (&other.source, &other.dest)
            && (self.ours_in, self.ours_out, self.dest_deposit)
                == (other.ours_in, other.ours_out, other.dest_deposit)
            && (self.amount_msats, self.fee_msats) == (other.amount_msats, other.fee_msats)
    }

    /// Whether there is still something to look for on its ledgers.
    pub fn live(&self) -> bool {
        match self.state {
            RouteState::Requested => self.age_secs() < ROUTE_VALID_SECS,
            RouteState::Forwarding { .. } | RouteState::Claiming { .. } => true,
            RouteState::Done | RouteState::Failed(_) => false,
        }
    }

    /// As the status API lists it. Nothing in it opens a lock.
    pub fn shown(&self) -> serde_json::Value {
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
pub type Routes = HashMap<String, Route>;

/// The routes we are carrying, on disk.
pub struct Forwarder {
    pub routes: Mutex<Routes>,
    /// The keys of the deposits we pay from, by ledger and deposit.
    keys: HashMap<(String, [u8; 16]), Keypair>,
    /// Between the timeouts of leg 2 and of leg 1.
    margin_blocks: u32,
    pub disk: Disk,
    /// When each route's request was last sent, and how often.
    sent: Mutex<HashMap<String, (Instant, u32)>>,
}

impl Forwarder {
    /// Take up the routes in `state_file`, for this process alone ([`open_state`]).
    pub fn open(
        state_file: PathBuf,
        margin_blocks: u32,
        keys: HashMap<(String, [u8; 16]), Keypair>,
    ) -> Result<Self, String> {
        let (ours, routes) = open_state::<Routes>(&state_file)?;
        Ok(Self {
            routes: Mutex::new(routes.unwrap_or_default()),
            keys,
            margin_blocks,
            disk: Disk::new(state_file, Some(ours)),
            sent: Mutex::new(HashMap::new()),
        })
    }

    /// Take up `route`, on disk, before its sender is told to lock: after a restart we must
    /// still know where it goes. Asked again in the same terms (an answer lost on a relay) it is
    /// the route there already is, which is returned.
    pub async fn register(&self, route: Route) -> Result<Route, String> {
        let key = route.lock.leg1_script().ok_or("P + T is no point")?;
        let known = {
            let mut routes = self.routes.lock().unwrap();
            routes.retain(|_, r| match r.state {
                RouteState::Requested => r.age_secs() < ROUTE_VALID_SECS,
                RouteState::Done | RouteState::Failed(_) => r.age_secs() < ROUTE_KEPT_SECS,
                _ => true,
            });
            let known = routes.values().find(|r| r.same_terms(&route)).cloned();
            if known.is_none() {
                // The hash is public once asked for: a second request must not redirect the
                // first, and a hash whose route has run is not locked behind again.
                if routes.contains_key(&key) {
                    return Err("a route for this hash already exists".into());
                }
                let waiting = |r: &&Route| r.state == RouteState::Requested;
                if routes.values().filter(waiting).count() >= MAX_REQUESTED {
                    return Err("too many routes are waiting; try again later".into());
                }
                routes.insert(key.clone(), route.clone());
            }
            known
        };
        // Asked again while the first is still being written: its answer waits for the disk too.
        if !self.disk.written(self.persist()).await {
            if known.is_none() {
                self.routes.lock().unwrap().remove(&key);
            }
            return Err("the route could not be recorded".into());
        }
        Ok(known.unwrap_or(route))
    }

    /// The routes there is still something to do for.
    pub fn live(&self) -> Vec<(String, Route)> {
        let routes = self.routes.lock().unwrap();
        let live = routes.iter().filter(|(_, r)| r.live());
        live.map(|(k, r)| (k.clone(), r.clone())).collect()
    }

    /// Have the routes written. A step that cannot be taken back waits until they are.
    fn persist(&self) -> Ticket {
        self.disk.write(|| self.routes.lock().unwrap().clone())
    }

    /// Move a route on, and have that written.
    fn set(&self, key: &str, state: RouteState) -> Ticket {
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
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// ─── Carrying a route ───────────────────────────────────────────────────────

/// Leg 2 for `route`, if `t`, pending to us on the source ledger's verified chain, is its leg 1.
/// Leg 2 ends `margin_blocks` before leg 1 does, so that whatever opens it opens leg 1 in
/// time; a leg 1 that leaves no room for both is not forwarded, and goes back to its sender.
fn leg2_for(
    state: &Forwarder,
    route: &Route,
    t: &PendingTransfer,
    tip: Option<u32>,
) -> Result<RouteState, String> {
    if t.amount < route.amount_msats {
        return Err(format!("carries {} of {}", t.amount, route.amount_msats));
    }
    let tip = tip.ok_or("the chain's tip is unknown")?;
    let timeout = t.timeout_height.saturating_sub(state.margin_blocks);
    if timeout < tip + MIN_LEG2_BLOCKS {
        return Err(format!(
            "its timeout {} is {} blocks off; we need {}",
            t.timeout_height,
            t.timeout_height.saturating_sub(tip),
            state.margin_blocks + MIN_LEG2_BLOCKS
        ));
    }
    let ours = (route.dest.clone(), route.ours_out);
    let key = state.keys.get(&ours).ok_or("no key for our deposit")?;
    let lock = sign_lock(
        key,
        route.ours_out,
        route.dest_deposit,
        route.forward_msats(),
        route.leg2_fee_msats,
        route.lock.leg2_script(),
        timeout,
        (tip, tip + LEG2_LANDS_WITHIN),
        None,
        // The courier keeps this request with its route (`persist`) and sends it again as it is.
        deposits_core::signing::fresh_op_nonce(),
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
    state: &Forwarder,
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
        if !state.disk.written(state.set(key, now.clone())).await {
            // Not on disk, so not sent: after a restart we would lock a second time.
            state.set(key, RouteState::Requested);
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
                state.set(key, RouteState::Failed("leg 2 was never claimed".into()));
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
                    state.set(key, RouteState::Failed("leg 2 never landed".into()));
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
                // The claim does not wait for the disk: the chain keeps what was revealed.
                state.set(key, now.clone());
            }
        }
    }
    if let RouteState::Claiming { leg1, revealed, .. } = &now {
        match ledgers.outcome(&route.source, leg1).await {
            LockOutcome::Completed(_) => {
                eprintln!("[DONE] leg 1 {}... is ours", hex::encode(&leg1[..8]));
                state.set(key, RouteState::Done);
            }
            LockOutcome::Failed => {
                eprintln!(
                    "[LOST] leg 1 {}... was refunded while we claimed it: {} msats",
                    hex::encode(&leg1[..8]),
                    route.forward_msats()
                );
                let why = "leg 1 was refunded while we claimed it";
                state.set(key, RouteState::Failed(why.into()));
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

/// Every POLL_INTERVAL, for good: read each ledger a live route runs over, and take every route
/// a step on. `tip` is the chain's height, if it can be had; it is given the ledgers.
pub async fn carry_routes<L: Chains, F: Future<Output = Option<u32>> + Send>(
    state: Arc<Forwarder>,
    ledgers: Arc<L>,
    tip: impl Fn(Vec<String>) -> F,
) {
    let busy: Arc<Mutex<HashSet<String>>> = Default::default();
    let said: Arc<Mutex<HashSet<(String, String)>>> = Default::default();
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        let live = state.live();
        if live.is_empty() {
            said.lock().unwrap().clear();
            continue;
        }
        let ids: BTreeSet<String> = live
            .iter()
            .flat_map(|(_, r)| [r.source.clone(), r.dest.clone()])
            .collect();
        // All at once: one relay or ledger that is slow does not add to the others'.
        let mut reads = tokio::task::JoinSet::new();
        for id in ids.iter().cloned() {
            let ledgers = ledgers.clone();
            reads.spawn(async move { ledgers.refresh(&id).await });
        }
        while reads.join_next().await.is_some() {}
        let tip = tip(ids.into_iter().collect()).await;
        for (key, _) in live {
            // One step of a route at a time; a step waits for an answer.
            if !busy.lock().unwrap().insert(key.clone()) {
                continue;
            }
            // As it stands now: the copy above is from before the ledgers were read.
            let Some(route) = state.routes.lock().unwrap().get(&key).cloned() else {
                busy.lock().unwrap().remove(&key);
                continue;
            };
            let (state, ledgers) = (state.clone(), ledgers.clone());
            let (busy, said) = (busy.clone(), said.clone());
            tokio::spawn(async move {
                let to_us = ledgers.pending_to(&route.source, &route.ours_in).await;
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

#[cfg(test)]
mod tests {
    use super::*;

    const TIP: u32 = 1000;

    /// A ledger still being read has no answer yet, and is not waited for: "no such lock" would have
    /// us pay twice, and waiting would hold up the work on the others.
    #[tokio::test]
    async fn a_ledger_still_being_read_is_unread() {
        let views = Views([("l".to_string(), Arc::default())].into());
        let key = SecretKey::from_slice(&[9; 32]).unwrap();
        let reader = NostrTransport::new(key, vec![]).await.unwrap();
        views.refresh(&reader, "l").await;
        assert_eq!(views.outcome("l", &LEG1).await, LockOutcome::Unread);
        assert!(views.own_lock("l", &[1; 16], "s").await.is_err());
        assert_eq!(views.available("l", &[1; 16]).await, None);
        assert_eq!(views.transfer_fees("l", &[1; 16]).await, None);
    }
    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const LEG1: [u8; 32] = [1; 32];
    const PREIMAGE: [u8; 32] = [7; 32];

    /// Two ledgers that answer nothing: what lands is told by `at` alone.
    #[derive(Default)]
    struct Two {
        at: HashMap<[u8; 32], LockOutcome>,
        locks: Vec<serde_json::Value>,
        takes_locks: bool,
        completes: Vec<([u8; 32], Opening)>,
        takes_completes: bool,
    }
    #[derive(Default)]
    struct Mock(Mutex<Two>);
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

    fn state() -> (Forwarder, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let key = Keypair::from_seckey_slice(&Secp256k1::new(), &[0x11; 32]).unwrap();
        let keys = [((B.to_string(), [0xc0; 16]), key)].into();
        let state = Forwarder::open(dir.path().join("state.json"), 144, keys).unwrap();
        (state, dir)
    }

    fn hash() -> String {
        hex::encode(sha256::Hash::hash(&PREIMAGE).to_byte_array())
    }

    fn route() -> Route {
        Route {
            source: A.into(),
            dest: B.into(),
            ours_in: [0xc0; 16],
            ours_out: [0xc0; 16],
            dest_deposit: [5; 16],
            amount_msats: 1_000_000,
            fee_msats: 4202,
            leg2_fee_msats: 1993,
            lock: RouteLock::Htlc {
                hash: sha256::Hash::hash(&PREIMAGE).to_byte_array(),
            },
            created_at: now_unix(),
            state: RouteState::Requested,
        }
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
        state: &Forwarder,
        m: &Mock,
        leg1s: &[PendingTransfer],
        tip: Option<u32>,
    ) -> (RouteState, Result<(), String>) {
        let one = |state: &Forwarder| {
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
        state.register(route()).await.unwrap();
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
        state.register(route()).await.unwrap();
        let m = Mock::default();
        let leg1s = [leg1(LEG1, 1_000_000, 2000), leg1([2; 32], 1_000_000, 2000)];
        let mut sent = Vec::new();
        for _ in 0..3 {
            let (now, _) = pass(&state, &m, &leg1s, Some(TIP)).await;
            state.disk.idle().await;
            let on_disk: Routes = read_state(state.disk.path()).unwrap().unwrap();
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
        state.register(route()).await.unwrap();
        state.disk = Disk::new("/nonexistent/courier-state.json".into(), None);
        let m = Mock::default();
        let leg1s = [leg1(LEG1, 1_000_000, 2000)];
        let (now, r) = pass(&state, &m, &leg1s, Some(TIP)).await;
        assert_eq!(now, RouteState::Requested);
        assert!(r.is_err());
        assert!(m.0.lock().unwrap().locks.is_empty());
    }

    /// A disk that has stopped keeps a new leg 2 back, and never a claim.
    #[tokio::test]
    async fn a_claim_does_not_wait_for_the_disk() {
        let (state, _dir) = state();
        state.register(route()).await.unwrap();
        let m = Mock::default();
        let leg1s = [leg1(LEG1, 1_000_000, 2000)];
        let soon = Duration::from_secs(2);
        {
            let _stopped = state.disk.stall();
            let locking = pass(&state, &m, &leg1s, Some(TIP));
            assert!(tokio::time::timeout(soon, locking).await.is_err());
            assert!(
                m.0.lock().unwrap().locks.is_empty(),
                "not on disk, not sent"
            );
        }
        let _ = pass(&state, &m, &leg1s, Some(TIP)).await;
        let leg2 = id(&m.0.lock().unwrap().locks[0]);
        let revealed = LockOutcome::Completed(Some(PREIMAGE));
        m.0.lock().unwrap().at.insert(leg2, revealed);
        let _stopped = state.disk.stall();
        let claiming = pass(&state, &m, &leg1s, Some(TIP));
        let claimed = tokio::time::timeout(Duration::from_secs(60), claiming).await;
        claimed.expect("the claim waits for the disk").1.unwrap();
        assert_eq!(m.0.lock().unwrap().completes.len(), 1);
    }

    /// Leg 1 is claimed until its chain shows it: not until an answer says so, not for a while.
    #[tokio::test]
    async fn leg_1_is_claimed_until_the_chain_says_so() {
        for end in ["claimed", "refunded"] {
            let (state, _dir) = state();
            state.register(route()).await.unwrap();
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
                // also while its ledger has a gap, or is not read yet
                set(LEG1, if n % 2 == 0 { LockOutcome::Pending } else { LockOutcome::Unread });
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
    fn a_state_file_that_does_not_read_stops_the_program() {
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
