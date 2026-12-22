//! What became of what we signed.
//!
//! A request that goes unanswered is not a payment that failed: the operator may have taken it, or
//! may yet. So the wallet keeps each payment it signs, before it asks, and `sent` reads the
//! ledger's verified chain for it. It ends as one of paid or not paid, at the latest when the
//! operation has expired, and until then the user is told not to send it again.
//!
//! Nor does the wallet. A second lock behind one payment hash is a second payment: one preimage opens
//! both. Whoever tries again ([`earlier`]) sends the request that was signed the first time, which a
//! ledger takes once; another is signed only when the chain shows that the first has come to nothing.
//! While the ledger has not taken it, the terms can change all the same ([`Earlier::replaces`]): the new
//! request has the nonce and the expiry of the first, and no ledger that keeps the rules takes two
//! operations of a deposit with one nonce before the first has expired (DEP-17 §nonce and expiry). An
//! update that breaks this convicts the operator and the members that signed it.
//!
//! That list can be lost, and the chain a relay serves can end before our lock. So the nonce comes from the
//! payment itself ([`nonce_for`]): whoever signs for it again from the same key uses the same one. And
//! nothing new is signed on a chain that ends before the one its operator has ([`current_view`]).

use super::locks::AgreedLock;
use super::view::LedgerView;
use bitcoin::secp256k1::rand::{rngs::OsRng, RngCore};
use bitcoin::secp256k1::{Parity, Secp256k1, SecretKey};
use bitcoin::Network;
use deposits_core::messages::LedgerOperation as Op;
use deposits_nostr::{LedgerResponse, NostrTransport};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime};

type Failed = Box<dyn std::error::Error>;

/// A payment we signed. `deposit` and `nonce` name its operation on the ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sent {
    pub ledger: String,
    pub deposit: String,
    pub nonce: u64,
    /// When, in unix seconds.
    pub at: u64,
    /// No ledger takes it past this height.
    pub expiry: u32,
    pub what: String,
    /// Until when a lock it makes holds the money.
    pub held_until: Option<u32>,
    /// Whether nobody but us knows what completes it, and we have told no one. Such a payment is not
    /// made whatever becomes of its lock.
    pub secret: bool,
    /// What it pays: a payment hash, or words for a payment that has none. Two with the same are one.
    #[serde(default)]
    pub pays: Option<String>,
    /// The action and the parameters of the request, to send again as they are.
    #[serde(default)]
    pub request: Option<(String, serde_json::Value)>,
    /// What it buys from another, where that takes a secret of ours.
    #[serde(default)]
    pub plan: Option<Plan>,
}

/// The second half of a courier's or a maker's service: their lock to us, and the secret that opens it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub ledger: String,
    pub lock: AgreedLock,
    pub preimage: [u8; 32],
    /// When the secret was made.
    pub made: SystemTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Paid,
    /// Not paid, and it cannot be any more.
    NotPaid(String),
    /// Not known yet, or on its way.
    Open(String),
}

/// Where the payments are kept, if not in the wallet's data directory (for tests).
pub static KEPT_IN: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

fn file() -> Option<std::path::PathBuf> {
    Some(KEPT_IN.get().or(super::DATA_DIR.get())?.join("sent.jsonl"))
}

/// The deposit, nonce and expiry `op` was signed with.
fn signed(op: &Op) -> Option<([u8; 16], u64, u32)> {
    match op {
        Op::TransferLock {
            source_deposit_id: d,
            nonce,
            expiry,
            ..
        }
        | Op::OnchainLock {
            deposit_id: d,
            nonce,
            expiry,
            ..
        }
        | Op::InvoiceLock {
            deposit_id: d,
            nonce,
            expiry,
            ..
        }
        | Op::ExitRequest {
            deposit_id: d,
            nonce,
            expiry,
            ..
        } => Some((*d, *nonce, *expiry)),
        _ => None,
    }
}

/// The payments on `view`'s chain and what ended them, oldest first. Where the relay lacks updates it is
/// the chain before the gap: what is missing may have more.
fn payments(view: &LedgerView) -> std::io::Result<Vec<Op>> {
    let ends = |op: &Op| {
        matches!(
            op,
            Op::TransferComplete { .. } | Op::TransferFail { .. }
                | Op::OnchainFulfill { .. } | Op::OnchainFail { .. }
                | Op::InvoiceFulfill { .. } | Op::InvoiceFail { .. }
        )
    };
    let one = |op: &Op| signed(op).is_some() || ends(op);
    let updates = view.updates_where(|op| op.leaves().into_iter().any(one))?;
    Ok(updates.iter().flat_map(|(_, op)| op.leaves()).filter(|op| one(op)).cloned().collect())
}

/// The right to sign a payment, one command at a time: from looking whether it was signed before until
/// it is on disk.
pub struct Turn(#[allow(dead_code)] Option<std::fs::File>);

impl Turn {
    pub async fn take() -> Result<Turn, Failed> {
        let Some(path) = file() else { return Ok(Turn(None)) };
        let lock = std::fs::File::create(path.with_extension("lock"))?;
        for n in 0.. {
            match lock.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if n < 3000 => {
                    if n == 10 {
                        println!("Another command of this wallet is paying; waiting for it...");
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await
                }
                Err(e) => return Err(format!("nothing sent: {}: {e}", path.display()).into()),
            }
        }
        Ok(Turn(Some(lock)))
    }
}

impl Sent {
    /// Keep `op`, signed for `ledger`. Called before the request leaves.
    pub fn keep(
        ledger: &str,
        op: &Op,
        what: String,
        secret: bool,
    ) -> std::io::Result<Option<Sent>> {
        let Some(sent) = Sent::of(ledger, op, what, secret) else {
            return Ok(None);
        };
        sent.write()?;
        Ok(Some(sent))
    }

    /// Keep a payment of `pays` with its request, so that another try is the same one.
    #[allow(clippy::too_many_arguments)]
    pub fn keep_request(
        ledger: &str,
        op: &Op,
        what: String,
        pays: &str,
        action: &str,
        params: serde_json::Value,
        plan: Option<Plan>,
    ) -> Result<Sent, Failed> {
        let sent = Sent::of(ledger, op, what, plan.is_some()).ok_or("not a payment")?;
        let sent = Sent {
            pays: Some(pays.into()),
            request: Some((action.into(), params)),
            plan,
            ..sent
        };
        sent.write()?;
        Ok(sent)
    }

    fn of(ledger: &str, op: &Op, what: String, secret: bool) -> Option<Sent> {
        let (deposit, nonce, expiry) = signed(op)?;
        Some(Sent {
            ledger: ledger.into(),
            deposit: hex::encode(deposit),
            nonce,
            at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            expiry,
            what,
            held_until: match op {
                Op::TransferLock { timeout_height, .. } => Some(*timeout_height),
                _ => None,
            },
            secret,
            pays: None,
            request: None,
            plan: None,
        })
    }

    /// We are about to tell what completes it.
    pub fn told(mut self) -> std::io::Result<()> {
        self.secret = false;
        self.write()
    }

    /// [`Sent::told`], keeping it.
    pub fn told_now(mut self) -> std::io::Result<Sent> {
        self.secret = false;
        self.write()?;
        Ok(self)
    }

    /// Only our own secret completes it, and nobody has been told it.
    pub fn ours(mut self) -> std::io::Result<Sent> {
        self.secret = true;
        self.write()?;
        Ok(self)
    }

    /// Send the kept request, and wait for the answer.
    pub async fn send(
        &self,
        transport: &NostrTransport,
        timeout_ms: u64,
    ) -> Result<LedgerResponse, String> {
        use super::WalletRequests;
        let (action, params) = self.request.clone().ok_or("the request was not kept")?;
        let id = transport.request(&self.ledger, &action, params).await;
        let id = id.map_err(|e| e.to_string())?;
        let mut answer = (transport.wait_for_response(&id, timeout_ms).await).map_err(|e| format!("no answer: {e}"))?;
        // "nonce replayed", "NonceReplay", as the node has it.
        if let Some(why) = answer.error.as_mut().filter(|w| w.to_ascii_lowercase().contains("nonce")) {
            why.push_str(
                ". The ledger has taken a request of ours for this payment already, and took nothing now. \
                 The relay asked may be behind: look at `deposits-wallet balance`, and ask another relay",
            );
        }
        Ok(answer)
    }

    /// The transfer it locks, if it is the lock of `msats` to `to`; another is not the same payment,
    /// though it may be behind the same hash.
    pub fn locks(&self, to: &[u8; 16], msats: u64) -> Result<[u8; 32], String> {
        let p = self.request.as_ref().map(|(_, p)| p);
        let field = |k: &str| Some(p?[k].as_str()?.to_string());
        let same = field("destination_deposit_id") == Some(hex::encode(to))
            && p.and_then(|p| p["amount"].as_u64()) == Some(msats);
        let id = field("transfer_id").and_then(|id| hex::decode(id).ok()?.try_into().ok());
        id.filter(|_| same).ok_or_else(|| {
            let what = &self.what;
            format!("nothing sent: another lock behind this hash is not settled ({what}). One secret opens both.")
        })
    }

    /// Whether the ledger has taken it, or may have: what was kept of its chain cannot be read.
    pub fn taken(&self, view: &LedgerView) -> bool {
        payments(view).map_or(true, |ops| ops.iter().any(|op| self.is(op)))
    }

    fn is(&self, op: &Op) -> bool {
        signed(op).is_some_and(|(d, n, _)| n == self.nonce && hex::encode(d) == self.deposit)
    }

    /// Paid, or over and done with; `None` while it may still be either. A secret we have kept makes
    /// no difference: the money is out until the ledger returns it.
    pub fn settled(&self, view: &LedgerView) -> Option<Outcome> {
        let it = Sent { secret: false, ..self.clone() };
        Some(it.outcome(view)).filter(|o| !matches!(o, Outcome::Open(_)))
    }

    fn write(&self) -> std::io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let Some(path) = file() else { return Ok(()) };
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        // Secrets are in it. On a line of its own, whatever a crash left of the one before.
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        writeln!(f, "\n{}", serde_json::to_string(self)?)?;
        f.sync_data()
    }

    /// Every payment kept, oldest first; of two rows for one the later.
    pub fn all() -> Vec<Sent> {
        let text = (file().and_then(|p| std::fs::read_to_string(p).ok())).unwrap_or_default();
        let mut all: Vec<Sent> = Vec::new();
        for row in text.lines() {
            let Ok(sent) = serde_json::from_str::<Sent>(row) else {
                continue;
            };
            match all.iter_mut().find(|s| {
                (&s.ledger, &s.deposit, s.nonce) == (&sent.ledger, &sent.deposit, sent.nonce)
            }) {
                Some(had) => *had = sent,
                None => all.push(sent),
            }
        }
        all
    }

    /// What the ledger's chain says of it.
    pub fn outcome(&self, view: &LedgerView) -> Outcome {
        let no = |s: String| Outcome::NotPaid(s);
        let open = |s: String| Outcome::Open(s);
        if view.verified().is_none() {
            return open("the ledger's chain could not be read; ask again".into());
        }
        let Ok(leaves) = payments(view) else {
            return open("what was kept of the ledger's chain could not be read; ask again".into());
        };
        let Some(at) = leaves.iter().position(|op| self.is(op)) else {
            // A member signs an update up to 6 blocks off its own tip.
            if view.height() > self.expiry.saturating_add(6) && view.of_custody() {
                // what the relays do not show may be missing from them
                return open(UNSEEN.into());
            }
            if view.height() > self.expiry.saturating_add(6) {
                return no(format!(
                    "the ledger never took it, and takes it no more since block {}",
                    self.expiry
                ));
            }
            let by = format!(
                "the ledger has not taken it, and can until block {}",
                self.expiry
            );
            return match self.secret {
                true => no(format!(
                    "{by}. If it does, the money is held until block {} and returned",
                    self.held_until.unwrap_or(0)
                )),
                false => open(format!("{by}: do not send it again before that")),
            };
        };
        match ended(&leaves[at..]) {
            Some(true) => return Outcome::Paid,
            Some(false) => return no("returned".into()),
            None => {}
        }
        match &leaves[at] {
            Op::TransferLock { timeout_height, .. } => match self.secret {
                true => no(format!(
                    "the money is held until block {timeout_height}, and returned after it"
                )),
                false => open(format!(
                    "it is held: paid, or returned after block {timeout_height}"
                )),
            },
            Op::OnchainLock { .. } => {
                open("the ledger took it, and the operator has yet to pay it on chain".into())
            }
            Op::InvoiceLock { .. } => open("it is held while the operator pays the invoice".into()),
            _ => open("the ledger took it, and pays it with its operator's next rotation".into()),
        }
    }
}

/// What a custody reading says of a payment past its expiry that it does not find.
const UNSEEN: &str = "it is not among what the relays show of this deposit, and an update may be missing \
                      from them: `deposits-wallet sent` reads the whole chain to tell";

/// The view of `ledger` that has what `deposits` paid since `since` (unix seconds): a custody reading
/// reads that apart.
pub async fn view_of(
    transport: &NostrTransport,
    ledger: &str,
    deposits: &[String],
    since: u64,
) -> LedgerView {
    let mut view = super::ledger_view(transport, ledger).await;
    for d in deposits {
        if let Some(d) = hex::decode(d).ok().and_then(|d| d.try_into().ok()) {
            view.watch(transport, super::view::Watch::From(d, since)).await;
        }
    }
    view
}

/// The view of the ledger `plan` is to be paid on, looking for its lock to us.
async fn view_for(transport: &NostrTransport, plan: &Plan) -> LedgerView {
    let mut view = super::ledger_view(transport, &plan.ledger).await;
    view.watch(transport, super::view::Watch::To(plan.lock.to)).await;
    view
}

fn paid_from() -> u64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    now.map_or(0, |d| d.as_secs()).saturating_sub(super::view::PAID_FROM)
}

impl Sent {
    /// The view of its ledger that has what its deposit paid since it was signed.
    pub async fn view(&self, transport: &NostrTransport) -> LedgerView {
        view_of(transport, &self.ledger, std::slice::from_ref(&self.deposit), self.at).await
    }

    /// What became of it, as [`Self::outcome`]; where a custody reading does not find it past its
    /// expiry, off the whole chain.
    pub async fn look(&self, transport: &NostrTransport, view: &LedgerView) -> Outcome {
        let said = self.outcome(view);
        if !matches!(&said, Outcome::Open(why) if why == UNSEEN) {
            return said;
        }
        eprintln!("Reading the whole of ledger {}...", &self.ledger[..16.min(self.ledger.len())]);
        let dir = super::DATA_DIR.get().map(|p| p.as_path());
        self.outcome(&LedgerView::read(transport, &self.ledger, dir).await)
    }
}

/// How the lock at the head of `leaves` ended, by the operations after it: paid (`true`), or returned.
/// An invoice's carries the sequence number its operator gave it, not the lock's, but a payment hash has
/// one lock at a time: the first that ends one is this one's.
fn ended(leaves: &[Op]) -> Option<bool> {
    let (lock, after) = leaves.split_first()?;
    after.iter().find_map(|op| match (lock, op) {
        (Op::TransferLock { transfer_id: a, .. }, Op::TransferComplete { transfer_id: b, .. })
        | (Op::OnchainLock { withdrawal_id: a, .. }, Op::OnchainFulfill { withdrawal_id: b, .. })
        | (Op::InvoiceLock { payment_id: a, .. }, Op::InvoiceFulfill { payment_id: b, .. })
            if a == b =>
        {
            Some(true)
        }
        (Op::TransferLock { transfer_id: a, .. }, Op::TransferFail { transfer_id: b, .. })
        | (Op::OnchainLock { withdrawal_id: a, .. }, Op::OnchainFail { withdrawal_id: b, .. })
        | (Op::InvoiceLock { payment_id: a, .. }, Op::InvoiceFail { payment_id: b, .. })
            if a == b =>
        {
            Some(false)
        }
        _ => None,
    })
}

/// What to add to a payment that did not go through as far as we know.
pub const AGAIN: &str = "It is not known to have failed: `deposits-wallet sent` tells. Trying again sends this same request, not a second payment.";

/// A payment signed before that is not settled.
pub struct Earlier {
    pub sent: Sent,
    /// Its ledger holds the money for it: nothing can take its place any more.
    pub taken: bool,
}

impl Earlier {
    /// The nonce and the expiry for a request to take its place, from `deposit` on `ledger`; a transfer
    /// keeps its id too, so that whichever of the two the ledger takes is the one we look for.
    pub fn replaces(&self, ledger: &str, deposit: &[u8; 16]) -> Option<Instead> {
        let here = self.sent.ledger == ledger && self.sent.deposit == hex::encode(deposit);
        (here && !self.taken).then(|| Instead {
            nonce: self.sent.nonce,
            expiry: self.sent.expiry,
            transfer_id: (self.sent.request.as_ref())
                .and_then(|(_, p)| hex::decode(p["transfer_id"].as_str()?).ok()?.try_into().ok()),
        })
    }

    /// The kept request's `field`, if it left by `action`.
    pub fn asked(&self, action: &str, field: &str) -> Option<&serde_json::Value> {
        let (a, p) = self.sent.request.as_ref()?;
        (a == action).then(|| &p[field])
    }
}

/// See [`Earlier::replaces`].
pub struct Instead {
    pub nonce: u64,
    pub expiry: u32,
    pub transfer_id: Option<[u8; 32]>,
}

/// The nonce of the `n`th request of a deposit's key that pays `pays` ([`Paying`]), the same in both wallets
/// (vector `wallet_nonce.json`). The key is secret, so nobody else can tell it, or use it up before us.
pub fn nonce_for(key: &SecretKey, network: Network, ledger: &[u8; 32], pays: &str, n: u32) -> u64 {
    use bitcoin::hashes::{sha256, Hash, HashEngine, Hmac, HmacEngine};
    let mut key = *key;
    if key.x_only_public_key(&Secp256k1::new()).1 == Parity::Odd {
        key = key.negate();
    }
    let mut mac = HmacEngine::<sha256::Hash>::new(&key.secret_bytes());
    mac.input(b"deposits/wallet-nonce/v1");
    mac.input(network.to_string().as_bytes());
    mac.input(&[0]);
    mac.input(ledger);
    mac.input(&n.to_be_bytes());
    mac.input(pays.as_bytes());
    let mac = Hmac::<sha256::Hash>::from_engine(mac).to_byte_array();
    u64::from_be_bytes(mac[..8].try_into().expect("8 bytes")) >> 1
}

/// The secret of the `n`th further payment (0: the first) of `msats` to the deposit `to` that the wallet
/// makes up itself, from the deposit's key (`key`): the same for the same payment, list or no list, so that
/// the same command run again is that payment and not a second one. The payee learns the secret of the
/// payments it was paid, and nothing of another's: that takes the key. The same in both wallets (vector
/// `wallet_secret.json`).
pub fn secret_for(key: &SecretKey, network: Network, ledger: &[u8; 32], to: &[u8; 16], msats: u64, n: u32) -> [u8; 32] {
    use bitcoin::hashes::{sha256, Hash, HashEngine, Hmac, HmacEngine};
    let mut key = *key;
    if key.x_only_public_key(&Secp256k1::new()).1 == Parity::Odd {
        key = key.negate();
    }
    let mut mac = HmacEngine::<sha256::Hash>::new(&key.secret_bytes());
    mac.input(b"deposits/wallet-secret/v1");
    mac.input(network.to_string().as_bytes());
    mac.input(&[0]);
    mac.input(ledger);
    mac.input(to);
    mac.input(&msats.to_be_bytes());
    mac.input(&n.to_be_bytes());
    Hmac::<sha256::Hash>::from_engine(mac).to_byte_array()
}

/// What a request pays, as its nonce has it.
pub enum Paying<'a> {
    /// What opens behind this payment hash (hex), by whatever kind of lock.
    Hash(&'a str),
    /// A withdrawal of so many msats to an address.
    Withdrawal(u64, &'a str),
    /// An exit of so many msats to a script.
    Exit(u64, &'a [u8]),
}

impl Paying<'_> {
    /// Whether `view` has a withdrawal or an exit like this one from `deposit` that is not over. (Of what
    /// has a hash [`earlier`] asks.)
    fn open(&self, view: &LedgerView, deposit: &[u8; 16], leaves: &[Op]) -> bool {
        match self {
            Self::Hash(_) => false,
            Self::Withdrawal(msats, to) => (leaves.iter().enumerate()).any(|(at, op)| {
                matches!(op, Op::OnchainLock { deposit_id, amount, destination_address, .. }
                    if deposit_id == deposit && amount == msats && destination_address == to)
                    && ended(&leaves[at..]).is_none()
            }),
            // A custody reading has no pending exits: an exit request it read stands for one.
            Self::Exit(msats, to) if view.of_custody() => leaves.iter().any(|op| {
                matches!(op, Op::ExitRequest { deposit_id, amount, exit_address, .. }
                    if deposit_id == deposit && amount == msats && exit_address.as_slice() == *to)
            }),
            Self::Exit(msats, to) => view.verified().is_some_and(|l| {
                (l.state.pending_exits.values())
                    .any(|e| e.deposit_id == *deposit && e.amount == *msats && e.exit_address == *to)
            }),
        }
    }
}

impl std::fmt::Display for Paying<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Hash(hash) => write!(f, "hash {}", hash.to_ascii_lowercase()),
            Self::Withdrawal(msats, to) => write!(f, "withdraw {msats} {to}"),
            Self::Exit(msats, to) => write!(f, "exit {msats} {}", hex::encode(to)),
        }
    }
}

/// The nonce to sign with for `paying`, which nothing signed before stands in the way of: the first of its
/// nonces that neither the chain nor a kept request has. The chain has those of locks that were returned,
/// and of withdrawals like this one. One whose chain is cut short gives a nonce used before, which the
/// ledger refuses. A withdrawal or an exit like an open one is refused, unless `again` asks for it.
pub async fn fresh_nonce(
    transport: &NostrTransport,
    network: Network,
    ledger: &str,
    deposit: &[u8; 16],
    key: &SecretKey,
    paying: Paying<'_>,
    again: bool,
) -> Result<u64, String> {
    let id = hex::encode(deposit);
    let view = current_view(transport, ledger, std::slice::from_ref(&id)).await?;
    let chain = payments(&view).map_err(|e| format!("nothing sent: the kept chain of the ledger does not read: {e}"))?;
    if !again && paying.open(&view, deposit, &chain) {
        return Err("nothing sent: the ledger has the same one open already. --again makes another".into());
    }
    let mut used: std::collections::HashSet<u64> = (Sent::all().iter())
        .filter(|s| s.ledger == ledger && s.deposit == id && s.settled(&view).is_none())
        .map(|s| s.nonce)
        .collect();
    used.extend(chain.iter().filter_map(signed).filter(|(d, ..)| d == deposit).map(|(_, n, _)| n));
    let ledger: [u8; 32] = (hex::decode(ledger).ok().and_then(|b| b.try_into().ok())).ok_or("not a ledger id")?;
    let pays = paying.to_string();
    let nonce = (0..).map(|n| nonce_for(key, network, &ledger, &pays, n)).find(|n| !used.contains(n));
    Ok(nonce.expect("a chain is shorter than that"))
}

/// The chain of `ledger`, no shorter than the one its operator has. A relay can serve a chain that ends
/// where it likes, and a lock of ours may come after that: the operator says in its signed answer to our
/// question how far it goes. One that gives no `sequence` yet is asked what `deposits` hold instead. Its
/// answer convicts nobody. An operator that lies here, about a payment still within its expiry, has to
/// commit two operations with one nonce to gain by it.
pub async fn current_view(
    transport: &NostrTransport,
    ledger: &str,
    deposits: &[String],
) -> Result<LedgerView, String> {
    use super::WalletRequests;
    let short = &ledger[..16.min(ledger.len())];
    let refuse = |why: String| {
        format!("nothing sent: {why}, so what was paid from ledger {short}... before cannot be told")
    };
    for last in [false, false, true] {
        let mut told = Vec::new();
        for id in deposits {
            // A question of its own, that no answer given before fits.
            let mut ask = [0u8; 16];
            OsRng.fill_bytes(&mut ask);
            let params = serde_json::json!({ "deposit_id": id, "ask": hex::encode(ask) });
            let ask = transport.request(ledger, "balance_query", params).await.map_err(|e| e.to_string())?;
            let answer = transport.wait_for_response(&ask, 10_000).await;
            let answer = answer.map_err(|_| refuse("its operator does not say how far its chain goes".into()))?;
            told.push((id, answer.result.unwrap_or_default()));
            if told[0].1["chain_hash"].is_string() {
                break;
            }
        }
        let view = view_of(transport, ledger, deposits, paid_from()).await;
        if view.of_custody() && told.iter().any(|(_, answer)| !answer["chain_hash"].is_string()) {
            return Err(refuse(
                "its operator names no update of its chain, and a reading of its custody has no \
                 balances to set against what it says"
                    .into(),
            ));
        }
        let ledger = view.require("pay: whether this was paid from it before cannot be told");
        let state = &ledger.map_err(|e| e.to_string())?.state;
        let there = told.iter().all(|(id, answer)| match answer["chain_hash"].as_str() {
            Some(hash) => view.reaches(hash),
            None => {
                let held = state.deposits.iter().find(|(d, _)| hex::encode(d) == **id);
                let held = held.map_or((0, 0), |(_, d)| (d.balance, d.locked_balance));
                let said = |k: &str| answer[k].as_u64().unwrap_or(0);
                held == (said("balance_msats"), said("locked_msats"))
            }
        });
        if there {
            return Ok(view);
        }
        if last {
            let seq = state.sequence;
            return Err(refuse(format!(
                "the relays' chain of it ends at update {seq}, and its operator has another end"
            )));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    unreachable!("the last round returns")
}

/// What `pays` was signed for before and is not settled. `None`: nothing, or it has come to nothing.
/// Refused where it was paid, or where something else holds money for it. Take a [`Turn`] first.
/// `action`: how the request would leave; one that left by another is refused, unless the caller can
/// replace it (`from`, the deposit paid from) and it can be replaced.
///
/// For a payment hash the ledgers are read too: a wallet that was restored has no list of what it sent.
/// `ledger` is the one it would be paid from.
pub async fn earlier(
    transport: &NostrTransport,
    config: &super::WalletConfig,
    ledger: &str,
    pays: &str,
    action: &str,
    from: Option<&[u8; 16]>,
) -> Result<Option<Earlier>, Failed> {
    let all = Sent::all();
    let is_hash = pays.len() == 64 && pays.bytes().all(|b| b.is_ascii_hexdigit());
    let same = |s: &&Sent| {
        s.pays.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(pays))
            || (is_hash && s.what.contains(&pays.to_ascii_lowercase()))
    };
    for sent in all.iter().filter(same) {
        let view = sent.view(transport).await;
        match sent.settled(&view) {
            Some(Outcome::Paid) if is_hash => {
                return Err(format!("nothing sent: this is paid already ({})", sent.what).into())
            }
            Some(_) => continue,
            None => {}
        }
        let earlier = Earlier { sent: sent.clone(), taken: sent.taken(&view) };
        let replaced = from.is_some_and(|d| earlier.replaces(ledger, d).is_some());
        if replaced || sent.request.as_ref().is_some_and(|(a, _)| a == action) {
            return Ok(Some(earlier));
        }
        return Err(format!(
            "nothing sent: an earlier payment of this is not settled ({}); `deposits-wallet sent` tells \
             what becomes of it",
            sent.what
        )
        .into());
    }
    if !is_hash {
        return Ok(None);
    }
    let file = std::fs::read_to_string(config.data_dir.join("deposits.json")).unwrap_or_default();
    let deposits: Vec<serde_json::Value> = serde_json::from_str(&file).unwrap_or_default();
    let mut ours = std::collections::BTreeMap::<String, Vec<String>>::new();
    for d in &deposits {
        let (Some(at), Some((_, id))) = (d["ledger_id"].as_str(), super::deposit_record_identity(d)) else {
            continue;
        };
        ours.entry(at.into()).or_default().push(id);
    }
    // Where a list was kept it names every other ledger a payment went out on.
    if !all.is_empty() {
        ours.retain(|at, _| at == ledger);
    }
    for (at, deposits) in ours {
        let view = current_view(transport, &at, &deposits).await?;
        if let Some(why) = held_for(&view, &deposits, pays) {
            return Err(format!("nothing sent: {why} (ledger {}...)", &at[..16.min(at.len())]).into());
        }
    }
    Ok(None)
}

/// Our own lock on `view`'s chain that is still held, of the payment of `msats` from `deposit` to `to` behind
/// `hash`, whose secret is the wallet's and can be made again: every term is the payment's, and its nonce
/// one of the payment's own (`nonce_for`), so a lock that merely shares the hash, or the terms but not the fee, is not it. Its transfer id
/// and timeout. What a wallet without its list goes on with, to the reveal.
#[allow(clippy::too_many_arguments)]
pub fn own_lock(
    view: &LedgerView,
    key: &SecretKey,
    network: Network,
    ledger: &str,
    deposit: &[u8; 16],
    to: &[u8; 16],
    msats: u64,
    fee: u64,
    hash: &str,
) -> Option<([u8; 32], u32)> {
    let ledger_bytes: [u8; 32] = hex::decode(ledger).ok()?.try_into().ok()?;
    let pays = Paying::Hash(hash).to_string();
    let ours = |nonce: u64| (0..64).any(|n| nonce_for(key, network, &ledger_bytes, &pays, n) == nonce);
    let script = format!("sha256({hash})");
    let leaves = payments(view).ok()?;
    leaves.iter().enumerate().find_map(|(at, op)| match op {
        Op::TransferLock { source_deposit_id, destination_deposit_id, amount, fee: f, completion_script, timeout_height, transfer_id, nonce, .. }
            if source_deposit_id == deposit && destination_deposit_id == to && *amount == msats && *f == fee
                && completion_script.eq_ignore_ascii_case(&script) && ours(*nonce) && ended(&leaves[at..]).is_none() =>
        {
            Some((*transfer_id, *timeout_height))
        }
        _ => None,
    })
}

/// Whether `view`'s chain has a lock of one of our `deposits` behind `hash` that was paid or still may be.
pub fn held_for(view: &LedgerView, deposits: &[String], hash: &str) -> Option<String> {
    let ours = |d: &[u8; 16]| deposits.contains(&hex::encode(d));
    let script = format!("sha256({hash})");
    let Ok(leaves) = payments(view) else {
        return Some("what was kept of the ledger's chain does not read".into());
    };
    for (at, lock) in leaves.iter().enumerate() {
        let until = match lock {
            Op::TransferLock { source_deposit_id: d, completion_script, timeout_height, .. }
                if ours(d) && completion_script.eq_ignore_ascii_case(&script) =>
            {
                format!(" until block {timeout_height}")
            }
            Op::InvoiceLock { deposit_id: d, payment_id, .. }
                if ours(d) && hex::encode(payment_id).eq_ignore_ascii_case(hash) =>
            {
                String::new()
            }
            _ => continue,
        };
        match ended(&leaves[at..]) {
            Some(true) => return Some("the ledger shows that this was paid already".into()),
            Some(false) => {}
            None => return Some(format!("the ledger holds money of ours for this very payment{until}")),
        }
    }
    None
}

/// Carry what we bought from a courier or a maker to its end: our lock on the ledger, theirs on the
/// other, then the secret. It may be begun again wherever it stopped.
pub async fn finish(transport: &NostrTransport, sent: Sent, wait: Duration) -> Result<(), Failed> {
    let plan = sent.plan.clone().ok_or("nothing to finish")?;
    transport.set_response_ledger_filter(vec![sent.ledger.clone(), plan.ledger.clone()]);
    transport.clear_response_subscription();
    let ours = sent.view(transport).await;
    if !sent.taken(&ours) {
        let answer = sent.send(transport, 30_000).await;
        match answer {
            Ok(r) if r.success => println!("  Locked."),
            Ok(r) => return Err(format!("Lock failed: {}. {AGAIN}", r.error.unwrap_or_default()).into()),
            // It may be on the ledger all the same; if it is not, nobody locks to us.
            Err(e) => println!("  {e}; waiting for the other lock all the same"),
        }
    }
    println!("Waiting for the lock to us on {}...", &plan.ledger[..12.min(plan.ledger.len())]);
    let deadline = tokio::time::Instant::now() + wait;
    let mut theirs = view_for(transport, &plan).await;
    let id = loop {
        if let Some(id) = theirs.pending_lock(|t| plan.lock.accepts(t)) {
            break id;
        }
        if tokio::time::Instant::now() >= deadline {
            let held = sent.held_until.unwrap_or(0);
            return Err(format!(
                "there is no lock to us yet ({}). The secret was not given, so ours pays nobody and comes \
                 back after block {held}. The same command goes on waiting; --again starts another.",
                theirs.standing()
            )
            .into());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        eprint!(".");
        theirs.refresh(transport).await;
    };
    // Once it is out there is nothing to keep back: all that is left is to collect.
    if sent.secret {
        super::may_reveal(transport, &theirs, &id, Some(plan.made)).await?;
    }
    sent.clone().told()?;
    println!("Revealing the secret...");
    use super::WalletRequests;
    let params = serde_json::json!({
        "transfer_id": hex::encode(id),
        "preimage": hex::encode(plan.preimage),
    });
    let mut said = String::new();
    for _ in 0..3 {
        match transport.request(&plan.ledger, "transfer_complete", params.clone()).await {
            Ok(request) => match transport.wait_for_response(&request, 15_000).await {
                Ok(r) if r.success => said = "the operator says it is done".into(),
                Ok(r) => said = r.error.unwrap_or_default(),
                Err(e) => said = format!("no answer: {e}"),
            },
            Err(e) => said = e.to_string(),
        }
        for _ in 0..5 {
            theirs.refresh(transport).await;
            if theirs.revealed(&id).is_some() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    Err(format!(
        "the secret was given and the ledger does not show the money yet ({said}). Run the same command \
         again soon: it asks again. The lock is open until block {}.",
        theirs.lock(&id).map_or(0, |l| l.timeout_height)
    )
    .into())
}

/// Before another route or swap: one whose secret is out and whose money has not been collected comes
/// first, and one for the same thing that is not settled is gone on with. Whether it was the latter.
pub async fn go_on(transport: &NostrTransport, pays: &str, wait: Duration) -> Result<bool, Failed> {
    let mut same = false;
    for sent in Sent::all() {
        let Some(plan) = &sent.plan else { continue };
        let theirs = view_for(transport, plan).await;
        let waiting = theirs.pending_lock(|t| plan.lock.accepts(t)).is_some();
        let uncollected = !sent.secret && waiting;
        let this = sent.pays.as_deref() == Some(pays);
        let unsettled = sent.secret
            && this
            && sent.settled(&sent.view(transport).await).is_none();
        if uncollected || unsettled {
            println!("Going on with an earlier one: {}", sent.what);
            finish(transport, sent.clone(), wait).await?;
            transport.set_response_ledger_filter(Vec::new());
            transport.clear_response_subscription();
            same |= this;
        }
    }
    Ok(same)
}

/// Take `--again` out of `args`: the user wants another, though one for the same is under way.
pub fn take_again(args: &[String]) -> (bool, Vec<String>) {
    let rest: Vec<String> = args.iter().filter(|a| *a != "--again").cloned().collect();
    (rest.len() < args.len(), rest)
}

/// What to add to a request nobody answered.
pub const ASK: &str = "The ledger may have taken it or may yet: `deposits-wallet sent` tells, and until it says NOT PAID do not send it again.";

/// Usage: deposits-wallet sent [--all] --relay <url>
pub async fn sent(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let config = super::parse_config(args)?;
    let all = Sent::all();
    let from = match args.iter().any(|a| a == "--all") {
        true => 0,
        false => all.len().saturating_sub(10),
    };
    let transport = super::NostrTransportBuilder::new(config.nostr_key()?)
        .relay(
            config
                .relays
                .first()
                .ok_or("No relay specified. Use --relay <url>")?,
        )
        .build()
        .await?;
    let mut views = std::collections::HashMap::new();
    for sent in &all[from..] {
        if !views.contains_key(&sent.ledger) {
            views.insert(
                sent.ledger.clone(),
                super::ledger_view(&transport, &sent.ledger).await,
            );
        }
        let view = views.get_mut(&sent.ledger).expect("just put there");
        if let Some(d) = hex::decode(&sent.deposit).ok().and_then(|d| d.try_into().ok()) {
            view.watch(&transport, super::view::Watch::From(d, sent.at)).await;
        }
        let said = match sent.look(&transport, view).await {
            Outcome::Paid => "PAID".to_string(),
            Outcome::NotPaid(why) => format!("NOT PAID: {why}"),
            Outcome::Open(why) => format!("NOT KNOWN YET: {why}"),
        };
        println!("{} {}  {said}", sent.nonce, sent.what);
    }
    if all.is_empty() {
        println!("Nothing sent.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The secret of a payment the wallet makes up, as both wallets have it. `WRITE_WALLET_SECRET=<file>`
    /// fills in the vector's `secret` and `hash`.
    #[test]
    fn a_payments_secret_is_the_vectors() {
        use bitcoin::hashes::{sha256, Hash};
        let text = std::env::var("WRITE_WALLET_SECRET").ok();
        let v = match &text {
            Some(f) => std::fs::read_to_string(f).unwrap(),
            None => include_str!("../../../deposits-node/tests/vectors/wallet_secret.json").to_string(),
        };
        let mut v: serde_json::Value = serde_json::from_str(&v).unwrap();
        for c in v["cases"].as_array_mut().unwrap() {
            let s = |k: &str| c[k].as_str().unwrap().to_string();
            let key = SecretKey::from_slice(&hex::decode(s("key")).unwrap()).unwrap();
            let ledger = hex::decode(s("ledger_id")).unwrap().try_into().unwrap();
            let to = hex::decode(s("to")).unwrap().try_into().unwrap();
            let n = c["n"].as_u64().unwrap() as u32;
            let secret = secret_for(&key, s("network").parse().unwrap(), &ledger, &to, c["msats"].as_u64().unwrap(), n);
            let hash = hex::encode(sha256::Hash::hash(&secret).to_byte_array());
            if text.is_some() {
                c["secret"] = hex::encode(secret).into();
                c["hash"] = hash.into();
            } else {
                assert_eq!((hex::encode(secret), hash), (s("secret"), s("hash")), "{}", s("name"));
            }
        }
        if let Some(f) = text {
            std::fs::write(f, serde_json::to_string_pretty(&v).unwrap().replace("  ", " ") + "\n").unwrap();
        }
        let all: std::collections::HashSet<String> = (v["cases"].as_array().unwrap().iter()).map(|c| c["secret"].to_string()).collect();
        assert_eq!(all.len(), 7, "the odd key and its negation are one; every other case its own");
    }

    #[test]
    fn both_wallets_sign_a_payment_with_one_nonce() {
        let v = include_str!("../../../deposits-node/tests/vectors/wallet_nonce.json");
        let v: serde_json::Value = serde_json::from_str(v).unwrap();
        for c in v["cases"].as_array().unwrap() {
            let text = |k: &str| c[k].as_str().unwrap();
            let key = SecretKey::from_slice(&hex::decode(text("key")).unwrap()).unwrap();
            let ledger = hex::decode(text("ledger_id")).unwrap().try_into().unwrap();
            let n = c["n"].as_u64().unwrap() as u32;
            let nonce = nonce_for(&key, text("network").parse().unwrap(), &ledger, text("pays"), n);
            assert_eq!(nonce.to_string(), text("nonce"), "{}", text("name"));
        }
        let to = hex::decode("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        assert_eq!(Paying::Exit(25_000_000, &to).to_string(), v["cases"][8]["pays"]);
        let to = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
        assert_eq!(Paying::Withdrawal(25_000_000, to).to_string(), v["cases"][7]["pays"]);
        assert_eq!(Paying::Hash(&"C7".repeat(32)).to_string(), v["cases"][0]["pays"]);
    }
}
