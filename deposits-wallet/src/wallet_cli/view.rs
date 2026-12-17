//! What the wallet knows of a ledger, and how it knows it.
//!
//! A relay returns whatever anyone published under a ledger's tag, and a response is matched to
//! its request by an id that is public. So nothing read off a relay is the ledger's until it is on
//! the chain the ledger's id commits to: the `LedgerOpen` that derives the id, then each update
//! authentic, by whoever could write it, cosigned at its tier's threshold, and applying
//! (`deposits_core::chain`, the rules a node rebuilds a replica by). [`LedgerView::read`] builds
//! that chain; an update that is not on it is, to the wallet, absent.
//!
//! After a custody change (a `DisputeAcquire`) whose the ledger is, only the bitcoin chain says: the
//! wallet asks its explorer (`--explorer`), and without one, or while it does not answer, the view
//! is unverified (`deposits_core::chain::custody_checked_ledger`, which says what it is believed on).
//!
//! When the chain cannot be built (the relay does not return the genesis, or returns less than
//! the chain), the view is UNVERIFIED and says why. All that is then proven of an update is that
//! the key it names signed it; whether that key is the ledger's operator is not. The wallet
//! shows nothing from such a view as fact, and releases nothing against it.

use bitcoin::secp256k1::PublicKey;
use deposits_core::ledger::Ledger;
use deposits_core::messages::LedgerOperation;
use deposits_core::tlv::{TlvDecode, TlvEncode};
use deposits_core::SignedLedgerUpdate;
use deposits_nostr::NostrTransport;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// The explorer this wallet asks (`--explorer`, `WALLET_EXPLORER`): an esplora API.
pub static EXPLORER: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// What the explorer at `url` answers. What it said of a transaction in a block is kept while the wallet runs.
fn explorer(url: &str) -> Box<deposits_core::chain::Explorer<'static>> {
    use bitcoin::{Transaction, Txid};
    static KNOWN: std::sync::Mutex<Vec<(String, Txid, Transaction)>> = std::sync::Mutex::new(Vec::new());
    let url = url.trim_end_matches('/').to_string();
    Box::new(move |t: &Txid| {
        let known = |k: &&(String, Txid, Transaction)| k.0 == url && k.1 == *t;
        if let Some((_, _, tx)) = KNOWN.lock().unwrap().iter().find(known) {
            return Ok(Some((tx.clone(), true)));
        }
        let (from, t) = (url.clone(), *t);
        // a thread of its own: the blocking client may not run inside the async runtime
        let got = std::thread::spawn(move || esplora_tx(&from, &t))
            .join()
            .map_err(|_| "the request failed".to_string())??;
        if let Some((tx, true)) = &got {
            KNOWN.lock().unwrap().push((url.clone(), t, tx.clone()));
        }
        Ok(got)
    })
}

/// `t` from the esplora API at `url`, and whether it is in a block; `None` when it has no such one.
fn esplora_tx(url: &str, t: &bitcoin::Txid) -> Result<Option<(bitcoin::Transaction, bool)>, String> {
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;
    let get = |path: &str| -> Result<Option<String>, String> {
        let r = client.get(format!("{url}/tx/{t}/{path}")).send().map_err(|e| e.to_string())?;
        match r.status().as_u16() {
            200 => r.text().map(Some).map_err(|e| e.to_string()),
            404 => Ok(None),
            n => Err(format!("HTTP {n}")),
        }
    };
    let Some(hex) = get("hex")? else {
        return Ok(None);
    };
    let tx = hex::decode(hex.trim())
        .ok()
        .and_then(|b| bitcoin::consensus::deserialize(&b).ok())
        .ok_or("no transaction in its answer")?;
    let status: serde_json::Value = serde_json::from_str(&get("status")?.unwrap_or_default())
        .map_err(|e| format!("no status in its answer: {e}"))?;
    Ok(Some((tx, status["confirmed"] == true)))
}

pub struct LedgerView {
    pub ledger_id: String,
    /// The authentic updates read so far under the ledger's tag: candidates.
    read: Vec<SignedLedgerUpdate>,
    seen: HashSet<[u8; 32]>,
    newest: Option<u64>,
    ledger: Result<Ledger, String>,
    on_chain: HashSet<[u8; 32]>,
    cache: Option<PathBuf>,
    /// The explorer's URL.
    explorer: Option<String>,
}

/// The x-only form nostr signs events with.
pub fn nostr_key(pk: &PublicKey) -> nostr_sdk::PublicKey {
    nostr_sdk::PublicKey::from_slice(&pk.serialize()[1..]).expect("32 bytes")
}

/// What tells one update from every other: the hash of its whole encoding.
fn encoding_id(u: &SignedLedgerUpdate) -> [u8; 32] {
    use bitcoin::hashes::{sha256, Hash};
    sha256::Hash::hash(&u.tlv_encode()).to_byte_array()
}

impl LedgerView {
    /// Read the ledger off the relays and say who may answer for it: from here on `transport`
    /// drops a response about this ledger that its operator (or the delegate the operator's own
    /// advertisement names) did not sign. `data_dir` keeps what was read, so the next read asks
    /// only for what is new.
    pub async fn read(
        transport: &NostrTransport,
        ledger_id: &str,
        data_dir: Option<&Path>,
    ) -> Self {
        Self::read_by(transport, ledger_id, data_dir, EXPLORER.get().cloned()).await
    }

    /// [`Self::read`], asking the explorer at `explorer` about custody changes.
    pub async fn read_by(
        transport: &NostrTransport,
        ledger_id: &str,
        data_dir: Option<&Path>,
        explorer: Option<String>,
    ) -> Self {
        let mut view = LedgerView {
            ledger_id: ledger_id.to_string(),
            read: Vec::new(),
            seen: HashSet::new(),
            newest: None,
            ledger: Err("nothing read".into()),
            on_chain: HashSet::new(),
            cache: data_dir.map(|d| d.join("chains").join(format!("{ledger_id}.log"))),
            explorer,
        };
        view.load();
        view.refresh(transport).await;
        view
    }

    /// A view of `updates` alone (tests, and a chain handed over out of band).
    pub fn of(ledger_id: &str, updates: &[SignedLedgerUpdate]) -> Self {
        let mut view = LedgerView {
            ledger_id: ledger_id.to_string(),
            read: Vec::new(),
            seen: HashSet::new(),
            newest: None,
            ledger: Err("nothing read".into()),
            on_chain: HashSet::new(),
            cache: None,
            explorer: EXPLORER.get().cloned(),
        };
        view.take(
            updates
                .iter()
                .filter(|u| u.verify_authentic().is_ok())
                .cloned(),
        );
        view.judge();
        view
    }

    fn take(
        &mut self,
        updates: impl IntoIterator<Item = SignedLedgerUpdate>,
    ) -> Vec<SignedLedgerUpdate> {
        let mut fresh = Vec::new();
        for u in updates {
            // By the whole encoding, never by a hash: a copy with a key's parity byte flipped has
            // the update's hashes and verifies, and kept under the hash it kept the update out
            // (the wallet stopped short of the tip, or went on naming an ousted operator).
            if self.seen.insert(encoding_id(&u)) {
                fresh.push(u.clone());
                self.read.push(u);
            }
        }
        fresh
    }

    fn judge(&mut self) {
        let explorer = self.explorer.as_deref().map(explorer);
        self.ledger = deposits_core::chain::custody_checked_ledger(&self.read, &self.ledger_id, explorer.as_deref());
        self.on_chain = match &self.ledger {
            Ok(l) => l.history.iter().map(|u| u.chain_hash()).collect(),
            Err(_) => HashSet::new(),
        };
    }

    /// Ask the relays for what is new and judge again.
    pub async fn refresh(&mut self, transport: &NostrTransport) {
        // A minute of overlap: relays index by second and clocks differ.
        let since = self.newest.map(|t| t.saturating_sub(60));
        self.fetch(transport, since).await;
        // Something read lies past the chain's end: either a stranger's, or ours with a hole
        // before it (a kept file cut short, a relay that was behind). Read it all once more.
        let tip = self.verified().map(|l| l.state.sequence);
        if since.is_some()
            && self
                .read
                .iter()
                .any(|u| tip.is_none_or(|t| u.sequence_number > t))
        {
            self.fetch(transport, None).await;
        }
        let keys = match self.operator() {
            Some(operator) => {
                let key = nostr_key(&operator);
                let mut keys = vec![key];
                // The delegate is the operator's to name, in an advertisement it signed itself.
                if let Ok(Some(ad)) = transport
                    .fetch_ledger_advertisement_by(&self.ledger_id, key)
                    .await
                {
                    if let Some(delegate) = ad.expected_responder() {
                        if ad.operator_pubkey == hex::encode(operator.serialize())
                            && !keys.contains(&delegate)
                        {
                            keys.push(delegate);
                        }
                    }
                }
                keys
            }
            // Unverified: all there is to go by is whoever the newest advertisement names, and
            // anyone can publish one. Callers show what such a responder says as unverified.
            None => match transport.fetch_ledger_advertisement(&self.ledger_id).await {
                Ok(Some(ad)) => ad.expected_responder().into_iter().collect(),
                _ => Vec::new(),
            },
        };
        tracing::debug!(
            "ledger {}: {}; {} may answer",
            self.ledger_id,
            self.standing(),
            keys.len()
        );
        transport.expect_responders(&self.ledger_id, keys, self.operator().is_some());
    }

    async fn fetch(&mut self, transport: &NostrTransport, since: Option<u64>) {
        match transport
            .fetch_ledger_updates_since(&self.ledger_id, since)
            .await
        {
            Ok((updates, newest)) => {
                let fresh = self.take(updates);
                self.newest = self.newest.max(newest);
                // Judged again only when there is something new to judge: a bridge asks every few
                // seconds, and the whole chain is replayed each time.
                if !fresh.is_empty() || self.ledger.is_err() {
                    self.judge();
                }
                self.store(&fresh);
            }
            Err(e) => {
                if self.read.is_empty() {
                    self.ledger = Err(format!("the relays did not answer: {e}"));
                }
            }
        }
    }

    /// `<data>/chains/<ledger>.log`: one update a line, appended as read; `.at`: the newest
    /// `created_at` asked for so far.
    fn load(&mut self) {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        let Some(path) = self.cache.clone() else {
            return;
        };
        let at = std::fs::read_to_string(path.with_extension("at")).ok();
        let Ok(text) = std::fs::read_to_string(&path) else {
            return;
        };
        // "2 <created_at>". A file that holds the number alone was kept by a wallet that kept
        // updates by chain hash: an altered copy in it may have kept the update itself out, and
        // asking only for what is new would never bring that back. Its updates are still read,
        // and the whole history is asked for once more.
        let newest = at.and_then(|t| t.trim().strip_prefix("2 ")?.parse::<u64>().ok());
        // Ours, written after each was checked; checked again, since a file is only a file.
        let updates: Vec<_> = text
            .lines()
            .filter_map(|l| BASE64.decode(l).ok())
            .filter_map(|b| SignedLedgerUpdate::decode_authentic(&b).ok())
            .collect();
        self.take(updates);
        self.newest = newest;
    }

    fn store(&self, fresh: &[SignedLedgerUpdate]) {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        use std::io::Write;
        let (Some(path), Some(newest)) = (&self.cache, self.newest) else {
            return;
        };
        let mut text = String::new();
        for u in fresh {
            text.push_str(&BASE64.encode(u.tlv_encode()));
            text.push('\n');
        }
        let written = path
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|_| {
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
            })
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .and_then(|_| std::fs::write(path.with_extension("at"), format!("2 {newest}")));
        if let Err(e) = written {
            tracing::debug!("could not keep {}: {e}", path.display());
        }
    }

    /// The ledger, if its chain was built.
    pub fn verified(&self) -> Option<&Ledger> {
        self.ledger.as_ref().ok()
    }

    /// The ledger, or a refusal to do `what` on an unverified one.
    pub fn require(&self, what: &str) -> Result<&Ledger, Box<dyn std::error::Error>> {
        self.ledger.as_ref().map_err(|why| {
            format!(
                "refusing to {what}: ledger {}... is UNVERIFIED ({why}). Nothing the relays \
                 returned for it is proven to be its chain.",
                &self.ledger_id[..16.min(self.ledger_id.len())]
            )
            .into()
        })
    }

    /// "verified through seq N", or why not.
    pub fn standing(&self) -> String {
        match &self.ledger {
            Ok(l) => format!("verified through seq {}", l.state.sequence),
            Err(why) => format!("UNVERIFIED: {why}"),
        }
    }

    /// Whether `update` is on the ledger's verified chain.
    pub fn holds(&self, update: &SignedLedgerUpdate) -> bool {
        self.on_chain.contains(&update.chain_hash())
    }

    /// The verified chain's operations, oldest first; none when unverified.
    pub fn ops(&self) -> Vec<(&SignedLedgerUpdate, LedgerOperation)> {
        self.verified().map_or(Vec::new(), |l| {
            l.history
                .iter()
                .filter_map(|u| Some((u, LedgerOperation::tlv_decode(&u.message).ok()?)))
                .collect()
        })
    }

    /// A transfer the chain has locked and not yet settled, that `want` accepts: its id. A
    /// `TransferLock` read off a relay is not this. Anyone can sign one, and one that was on the
    /// chain may since have been completed or refunded.
    pub fn pending_lock(
        &self,
        want: impl Fn(&deposits_core::types::PendingTransfer) -> bool,
    ) -> Option<[u8; 32]> {
        let state = &self.verified()?.state;
        state
            .pending_transfers
            .values()
            .find(|t| want(t))
            .map(|t| t.transfer_id)
    }

    /// What the chain's `TransferComplete` of `transfer_id` revealed (its witness's first item).
    pub fn revealed(&self, transfer_id: &[u8; 32]) -> Option<[u8; 32]> {
        self.ops().into_iter().rev().find_map(|(_, op)| match op {
            LedgerOperation::TransferComplete {
                transfer_id: tid,
                script_witness,
                ..
            } if tid == *transfer_id => script_witness.stack.first()?.as_slice().try_into().ok(),
            _ => None,
        })
    }

    /// Who operates the ledger now, as its chain says.
    pub fn operator(&self) -> Option<PublicKey> {
        self.verified().map(|l| l.state.parent_pubkey)
    }

    /// Whether `key` (compared x-only: a cosignature's parity is not its signer's) sits in the
    /// quorum the chain seats now.
    pub fn is_member(&self, key: &PublicKey) -> bool {
        self.verified().is_some_and(|l| {
            l.state
                .quorum_members
                .iter()
                .any(|m| m.pubkey.serialize()[1..] == key.serialize()[1..])
        })
    }
}
