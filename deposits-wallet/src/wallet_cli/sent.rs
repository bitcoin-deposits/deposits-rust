//! What became of what we signed.
//!
//! A request that goes unanswered is not a payment that failed: the operator may have taken it, or
//! may yet. So the wallet keeps each payment it signs, before it asks, and `sent` reads the
//! ledger's verified chain for it. It ends as one of paid or not paid, at the latest when the
//! operation has expired, and until then the user is told not to send it again.

use super::view::LedgerView;
use deposits_core::messages::LedgerOperation as Op;
use serde::{Deserialize, Serialize};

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
    /// Whether nobody but us knows what completes it, and we have told no one. Such a payment is not
    /// made whatever becomes of its lock.
    pub secret: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Paid,
    /// Not paid, and it cannot be any more.
    NotPaid(String),
    /// Not known yet, or on its way.
    Open(String),
}

fn file() -> Option<std::path::PathBuf> {
    Some(super::DATA_DIR.get()?.join("sent.jsonl"))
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

impl Sent {
    /// Keep `op`, signed for `ledger`. Called before the request leaves.
    pub fn keep(
        ledger: &str,
        op: &Op,
        what: String,
        secret: bool,
    ) -> std::io::Result<Option<Sent>> {
        let Some((deposit, nonce, expiry)) = signed(op) else {
            return Ok(None);
        };
        let sent = Sent {
            ledger: ledger.into(),
            deposit: hex::encode(deposit),
            nonce,
            at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            expiry,
            what,
            secret,
        };
        sent.write()?;
        Ok(Some(sent))
    }

    /// We are about to tell what completes it.
    pub fn told(mut self) -> std::io::Result<()> {
        self.secret = false;
        self.write()
    }

    fn write(&self) -> std::io::Result<()> {
        use std::io::Write;
        let Some(path) = file() else { return Ok(()) };
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        writeln!(f, "{}", serde_json::to_string(self)?)?;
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

    /// What became of it. Where custody alone was read, a payment found there is the quorum's word; one
    /// not found may be missing from the relays, and that it can no longer be taken is said off the
    /// whole chain only.
    pub async fn look(&self, transport: &deposits_nostr::NostrTransport, custody: &LedgerView) -> Outcome {
        let deposit = hex::decode(&self.deposit).ok().and_then(|d| d.try_into().ok());
        let Some(deposit) = deposit else {
            return Outcome::Open("its record is damaged".into());
        };
        if let Some(ops) = custody.payments_of(transport, deposit, self.at).await {
            if self.find(&ops).is_some() || self.secret || custody.height() <= self.expiry.saturating_add(6) {
                return self.outcome_in(&ops, custody.height());
            }
        }
        eprintln!("Reading the whole of ledger {}...", &self.ledger[..16.min(self.ledger.len())]);
        let dir = super::DATA_DIR.get().map(|p| p.as_path());
        self.outcome(&LedgerView::read(transport, &self.ledger, dir).await)
    }

    /// What the ledger's whole chain says of it.
    pub fn outcome(&self, view: &LedgerView) -> Outcome {
        if view.verified().is_none() || view.of_custody() {
            return Outcome::Open("the ledger's chain could not be read; ask again".into());
        }
        let ops: Vec<Op> = view.ops().into_iter().map(|(_, op)| op).collect();
        self.outcome_in(&ops, view.height())
    }

    fn find<'a>(&self, ops: &'a [Op]) -> Option<&'a Op> {
        (ops.iter().flat_map(|op| op.leaves())).find(|op| {
            signed(op).is_some_and(|(d, n, _)| n == self.nonce && hex::encode(d) == self.deposit)
        })
    }

    /// The same of `ops`, read at `height`.
    fn outcome_in(&self, ops: &[Op], height: u32) -> Outcome {
        let no = |s: String| Outcome::NotPaid(s);
        let open = |s: String| Outcome::Open(s);
        let leaves = || ops.iter().flat_map(|op| op.leaves());
        let Some(ours) = self.find(ops) else {
            // A member signs an update up to 6 blocks off its own tip.
            if height > self.expiry.saturating_add(6) {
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
                true => no(format!("{by}; then it is held for a while and returned")),
                false => open(format!("{by}: do not send it again before that")),
            };
        };
        match ours {
            Op::TransferLock {
                transfer_id: id,
                timeout_height,
                ..
            } => {
                for op in leaves() {
                    match op {
                        Op::TransferComplete { transfer_id, .. } if transfer_id == id => {
                            return Outcome::Paid
                        }
                        Op::TransferFail { transfer_id, .. } if transfer_id == id => {
                            return no("returned".into())
                        }
                        _ => {}
                    }
                }
                match self.secret {
                    true => no(format!(
                        "it is held, and returned after block {timeout_height}"
                    )),
                    false => open(format!(
                        "it is held: paid, or returned after block {timeout_height}"
                    )),
                }
            }
            Op::OnchainLock {
                withdrawal_id: id, ..
            } => {
                for op in leaves() {
                    match op {
                        Op::OnchainFulfill { withdrawal_id, .. } if withdrawal_id == id => {
                            return Outcome::Paid
                        }
                        Op::OnchainFail { withdrawal_id, .. } if withdrawal_id == id => {
                            return no("returned".into())
                        }
                        _ => {}
                    }
                }
                open("the ledger took it, and the operator has yet to pay it on chain".into())
            }
            Op::InvoiceLock {
                payment_id: id,
                sequence_number: seq,
                ..
            } => {
                for op in leaves() {
                    match op {
                        Op::InvoiceFulfill {
                            payment_id,
                            sequence_number,
                            ..
                        } if payment_id == id && sequence_number == seq => return Outcome::Paid,
                        Op::InvoiceFail {
                            payment_id,
                            sequence_number,
                            ..
                        } if payment_id == id && sequence_number == seq => {
                            return no("returned".into())
                        }
                        _ => {}
                    }
                }
                open("it is held while the operator pays the invoice".into())
            }
            _ => open("the ledger took it, and pays it with its operator's next rotation".into()),
        }
    }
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
        let said = match sent.look(&transport, &views[&sent.ledger]).await {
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
