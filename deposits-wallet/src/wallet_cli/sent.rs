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

use super::locks::AgreedLock;
use super::view::LedgerView;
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
        (transport.wait_for_response(&id, timeout_ms).await).map_err(|e| format!("no answer: {e}"))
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

    /// Whether the ledger has taken it.
    pub fn taken(&self, view: &LedgerView) -> bool {
        (view.ops().iter()).any(|(_, op)| op.leaves().iter().any(|op| self.is(op)))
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
        let ops = view.ops();
        let leaves: Vec<&Op> = ops.iter().flat_map(|(_, op)| op.leaves()).collect();
        let Some(at) = leaves.iter().position(|op| self.is(op)) else {
            // A member signs an update up to 6 blocks off its own tip.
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
        match leaves[at] {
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

/// How the lock at the head of `leaves` ended, by the operations after it: paid (`true`), or returned.
/// An invoice's carries the sequence number its operator gave it, not the lock's, but a payment hash has
/// one lock at a time: the first that ends one is this one's.
fn ended(leaves: &[&Op]) -> Option<bool> {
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

/// What `pays` was signed for before and is not settled, to send again: its request leaves by `action`.
/// `None`: nothing, or it has come to nothing. Refused where it was paid, or where something else holds
/// money for it. Take a [`Turn`] first.
///
/// For a payment hash the ledgers are read too: a wallet that was restored has no list of what it sent.
/// `ledger` is the one it would be paid from.
pub async fn earlier(
    transport: &NostrTransport,
    config: &super::WalletConfig,
    ledger: &str,
    pays: &str,
    action: &str,
) -> Result<Option<Sent>, Failed> {
    let all = Sent::all();
    let is_hash = pays.len() == 64 && pays.bytes().all(|b| b.is_ascii_hexdigit());
    let same = |s: &&Sent| {
        s.pays.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(pays))
            || (is_hash && s.what.contains(&pays.to_ascii_lowercase()))
    };
    for sent in all.iter().filter(same) {
        let view = super::ledger_view(transport, &sent.ledger).await;
        match sent.settled(&view) {
            Some(Outcome::Paid) if is_hash => {
                return Err(format!("nothing sent: this is paid already ({})", sent.what).into())
            }
            Some(_) => continue,
            None => {}
        }
        if sent.request.as_ref().is_some_and(|(a, _)| a == action) {
            return Ok(Some(sent.clone()));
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
        let view = super::ledger_view(transport, &at).await;
        view.require("pay: whether this was paid from it before cannot be told")?;
        if let Some(why) = held_for(&view, &deposits, pays) {
            return Err(format!("nothing sent: {why} (ledger {}...)", &at[..16.min(at.len())]).into());
        }
    }
    Ok(None)
}

/// Whether `view`'s chain has a lock of one of our `deposits` behind `hash` that was paid or still may be.
pub fn held_for(view: &LedgerView, deposits: &[String], hash: &str) -> Option<String> {
    let ours = |d: &[u8; 16]| deposits.contains(&hex::encode(d));
    let script = format!("sha256({hash})");
    let ops = view.ops();
    let leaves: Vec<&Op> = ops.iter().flat_map(|(_, op)| op.leaves()).collect();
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
    let ours = super::ledger_view(transport, &sent.ledger).await;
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
    let mut theirs = super::ledger_view(transport, &plan.ledger).await;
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
        let theirs = super::ledger_view(transport, &plan.ledger).await;
        let waiting = theirs.pending_lock(|t| plan.lock.accepts(t)).is_some();
        let uncollected = !sent.secret && waiting;
        let this = sent.pays.as_deref() == Some(pays);
        let unsettled = sent.secret
            && this
            && sent.settled(&super::ledger_view(transport, &sent.ledger).await).is_none();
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
        let said = match sent.outcome(&views[&sent.ledger]) {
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
