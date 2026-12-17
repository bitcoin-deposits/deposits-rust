//! What the wallet knows of a ledger, and how it knows it.
//!
//! A relay returns whatever anyone published under a ledger's tag, and a response is matched to
//! its request by an id that is public. So nothing read off a relay is the ledger's until it is on
//! the chain the ledger's id commits to: the `LedgerOpen` that derives the id, then each update
//! authentic, by whoever could write it, cosigned at its tier's threshold, and applying
//! (`deposits_core::chain`, the rules a node rebuilds a replica by). [`LedgerView::read`] builds
//! that chain; an update that is not on it is, to the wallet, absent.
//!
//! When the chain cannot be built (the relay does not return the genesis, or returns less than
//! the chain), the view is UNVERIFIED and says why. All that is then proven of an update is that
//! the key it names signed it; whether that key is the ledger's operator is not. The wallet
//! shows nothing from such a view as fact, and releases nothing against it.

use bitcoin::secp256k1::PublicKey;
use deposits_core::chain::Growing;
use deposits_core::ledger::Ledger;
use deposits_core::messages::LedgerOperation;
use deposits_core::tlv::{TlvDecode, TlvEncode};
use deposits_core::SignedLedgerUpdate;
use deposits_nostr::NostrTransport;
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use deposits_core::custody_read::{custody_of, lock_of, CustodyRead, LockRead, Unread};
use deposits_core::custody_read::{CUSTODY_OPS, NEWEST};
use deposits_nostr::{SentUpdate, UpdatesWhere};

pub struct LedgerView {
    pub ledger_id: String,
    /// The authentic updates read so far under the ledger's tag, and the chain they make.
    chain: Growing,
    seen: HashSet<[u8; 32]>,
    newest: Option<u64>,
    cache: Option<PathBuf>,
    kept: Kept,
    /// Why nothing could be read.
    unread: Option<String>,
    /// What a custody reading keeps; `None` when the whole chain is read.
    custody: Option<Custody>,
}

/// What the kept log holds, and how much of it the state kept beside it is of.
#[derive(Default)]
struct Kept {
    log: sha2::Sha256,
    bytes: u64,
    /// The length and hash of the log when the state was kept.
    judged: Option<(u64, [u8; 32])>,
    /// The state kept is not to be added to: a judgement of the whole has replaced it.
    unkept: bool,
}

impl Kept {
    fn note(&mut self, text: &[u8]) {
        use sha2::Digest;
        self.log.update(text);
        self.bytes += text.len() as u64;
    }

    fn digest(&self) -> [u8; 32] {
        use sha2::Digest;
        self.log.clone().finalize().into()
    }
}

#[derive(serde::Deserialize)]
struct KeptState {
    bytes: u64,
    sha256: [u8; 32],
    state: deposits_core::types::LedgerState,
}

fn row(line: &str) -> Option<SignedLedgerUpdate> {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    SignedLedgerUpdate::tlv_decode(&BASE64.decode(line).ok()?).ok()
}

/// A custody reading ([`deposits_core::custody_read`], DEP-04 §"Reading a long ledger"): who operates
/// the ledger and who sits in its quorum, off the updates that decide it, and the transfers asked for.
struct Custody {
    /// The custody updates, newest updates and parents read, by whom sent.
    read: Vec<SentUpdate>,
    asked: BTreeSet<u64>,
    /// When the custody updates were last read.
    at: Option<u64>,
    now: Option<CustodyRead>,
    /// The state it gives, its history the updates it was read off; or why there is none.
    ledger: Result<Ledger, String>,
    watch: Option<Watch>,
    /// The locks and settlements read for `watch`.
    transfers: Vec<SentUpdate>,
    /// Up to when they were read.
    transfers_at: Option<u64>,
}

/// The transfers a custody reading looks for.
#[derive(Clone, Copy)]
pub enum Watch {
    /// Locks to this deposit.
    To([u8; 16]),
    /// What settles this transfer.
    Settling([u8; 32]),
}

/// How far back a lock that may still be pending is looked for.
const LOCKS_FROM: u64 = 2 * 24 * 3600;

/// How much of unknown people's updates is kept in case one of them turns out to be seated.
const ASIDE: usize = 16 << 20;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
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
        let mut view = LedgerView {
            ledger_id: ledger_id.to_string(),
            chain: Growing::new(ledger_id),
            seen: HashSet::new(),
            newest: None,
            kept: Kept::default(),
            unread: None,
            custody: None,
            cache: data_dir.map(|d| d.join("chains").join(format!("{ledger_id}.log"))),
        };
        view.load();
        view.refresh(transport).await;
        view
    }

    /// [`Self::read`], but only the updates that decide whose ledger it is: seconds where the whole
    /// chain takes minutes. [`Self::verified`] then holds no deposit and no balance, and a transfer
    /// is seen only after [`Self::watch`].
    pub async fn read_custody(transport: &NostrTransport, ledger_id: &str) -> Self {
        let mut view = LedgerView {
            ledger_id: ledger_id.to_string(),
            chain: Growing::new(ledger_id),
            seen: HashSet::new(),
            newest: None,
            kept: Kept::default(),
            unread: None,
            custody: Some(Custody {
                read: Vec::new(),
                asked: BTreeSet::new(),
                at: None,
                now: None,
                ledger: Err("nothing read".into()),
                watch: None,
                transfers: Vec::new(),
                transfers_at: None,
            }),
            cache: None,
        };
        view.refresh(transport).await;
        view
    }

    /// Have each reading look for `what` too, and look now. A view of the whole chain has it already.
    pub async fn watch(&mut self, transport: &NostrTransport, what: Watch) {
        if let Some(c) = &mut self.custody {
            c.watch = Some(what);
            c.transfers.clear();
            c.transfers_at = None;
            self.read_transfers(transport).await;
        }
    }

    /// A view of `updates` alone (tests, and a chain handed over out of band).
    pub fn of(ledger_id: &str, updates: &[SignedLedgerUpdate]) -> Self {
        let mut view = LedgerView {
            ledger_id: ledger_id.to_string(),
            chain: Growing::new(ledger_id),
            seen: HashSet::new(),
            newest: None,
            kept: Kept::default(),
            unread: None,
            custody: None,
            cache: None,
        };
        let authentic = updates.iter().filter(|u| u.verify_authentic().is_ok());
        let fresh = view.fresh(authentic.cloned());
        view.chain.add(fresh);
        view
    }

    /// Those of `updates` not read before.
    fn fresh(
        &mut self,
        updates: impl IntoIterator<Item = SignedLedgerUpdate>,
    ) -> Vec<SignedLedgerUpdate> {
        // By the whole encoding, never by a hash: a copy with a key's parity byte flipped has
        // the update's hashes and verifies, and kept under the hash it kept the update out
        // (the wallet stopped short of the tip, or went on naming an ousted operator).
        (updates.into_iter())
            .filter(|u| self.seen.insert(encoding_id(u)))
            .collect()
    }

    /// Ask the relays for what is new and judge again.
    pub async fn refresh(&mut self, transport: &NostrTransport) {
        if self.custody.is_some() {
            if let Err(why) = self.refresh_custody(transport).await {
                self.custody.as_mut().expect("a custody view").ledger = Err(why);
            }
            self.name_responders(transport).await;
            self.read_transfers(transport).await;
            return;
        }
        // A minute of overlap: relays index by second and clocks differ.
        let since = self.newest.map(|t| t.saturating_sub(60));
        let fresh = self.fetch(transport, since).await;
        // Something just read lies past the chain's end: either a stranger's, or ours with a hole
        // before it (a kept file cut short, a relay that was behind). Read it all once more.
        let tip = self.verified().map(|l| l.state.sequence);
        let past = |u: &SignedLedgerUpdate| tip.is_none_or(|t| u.sequence_number > t);
        let newly = |u: &SignedLedgerUpdate| self.kept.judged.is_none() || fresh.contains(&u.chain_hash());
        if since.is_some() && self.chain.others().iter().any(|u| past(u) && newly(u)) {
            self.fetch(transport, None).await;
            self.kept.unkept = true;
        }
        self.store_state();
        self.name_responders(transport).await;
    }

    /// Tell `transport` whose answers about this ledger count.
    async fn name_responders(&self, transport: &NostrTransport) {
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

    /// Read the custody updates, the newest updates of whoever may operate the ledger, and the
    /// updates that changes of custody stand on; and judge.
    async fn refresh_custody(&mut self, transport: &NostrTransport) -> Result<(), String> {
        let id = self.ledger_id.clone();
        let c = self.custody.as_mut().expect("a custody view");
        let started = unix_now();
        // an update sent again keeps its first date: ten minutes of overlap
        let since = c.at.map(|t| t.saturating_sub(600));
        let cut = "the relays hold more of its updates of one second than they hand out".to_string();
        let failed = |e: deposits_nostr::Error| format!("the relays did not answer: {e}");
        // Whoever the ledger ever seated writes its custody updates; whom it seats they say. What
        // anyone else publishes under its tag is not even checked.
        let mut aside: Vec<SentUpdate> = Vec::new();
        let mut flooded = false;
        let mut since = since;
        loop {
            let mut keys = seated_by(&c.read, &id);
            let (mut kept, mut size, mut spilled) = (Vec::new(), 0, false);
            let which = UpdatesWhere {
                ops: &CUSTODY_OPS,
                since,
                ..Default::default()
            };
            let (_, whole) = transport
                .fetch_ledger_updates_where(&id, &which, |s| {
                    let one = s.update.message.len() + 128 * (2 + s.update.cosignatures.len());
                    if keys.contains(&s.update.operator_id) || opens(s, &id) {
                        kept.push(s.clone());
                    } else if size + one <= ASIDE {
                        size += one;
                        aside.push(s.clone());
                    } else {
                        spilled = true;
                    }
                    false
                })
                .await
                .map_err(failed)?;
            flooded |= !whole;
            let before = c.read.len();
            loop {
                for s in kept.drain(..) {
                    if !c.read.iter().any(|r| r.update == s.update && r.sender == s.sender)
                        && s.update.verify_authentic().is_ok()
                    {
                        c.read.push(s);
                    }
                }
                keys = seated_by(&c.read, &id);
                (kept, aside) = aside
                    .into_iter()
                    .partition(|s| keys.contains(&s.update.operator_id));
                if kept.is_empty() {
                    break;
                }
            }
            if !spilled || c.read.len() == before {
                break;
            }
            // more than is kept: read it again, knowing more of the seated
            aside.clear();
            since = None;
        }
        // One second holds more than a relay hands out, which anyone can bring about: what the keys
        // that send this ledger's updates sent is asked for apart.
        while flooded {
            let (before, senders) = (c.read.len(), known_senders(&c.read, &id));
            let which = UpdatesWhere {
                ops: &CUSTODY_OPS,
                senders: &senders,
                ..Default::default()
            };
            let keys = seated_by(&c.read, &id);
            let ours = |s: &SentUpdate| keys.contains(&s.update.operator_id) || opens(s, &id);
            let (got, whole) = transport
                .fetch_ledger_updates_where(&id, &which, ours)
                .await
                .map_err(failed)?;
            if !whole {
                return Err(cut);
            }
            c.keep(got);
            if c.read.len() == before {
                break;
            }
        }
        // each possible custodian's newest, from the keys that send its updates
        let mut authors: Vec<PublicKey> = (c.read.iter())
            .filter(|s| opens(s, &id) || s.update.message.get(2) == Some(&55))
            .map(|s| s.update.operator_id)
            .collect();
        authors.sort();
        authors.dedup();
        for author in authors {
            // Each sender apart: one who sends another's update again cannot crowd out its own
            // later ones with a hundred of something else.
            for sender in senders_of(&c.read, &author) {
                let which = UpdatesWhere {
                    senders: &[sender],
                    newest: Some(NEWEST),
                    ..Default::default()
                };
                let (newest, _) = transport
                    .fetch_ledger_updates_where(&id, &which, |s| s.update.operator_id == author)
                    .await
                    .map_err(failed)?;
                c.keep(newest);
            }
        }
        let read = loop {
            let updates: Vec<SignedLedgerUpdate> =
                c.read.iter().map(|s| s.update.clone()).collect();
            match custody_of(&updates, &id, &c.asked) {
                Ok(read) => break read,
                Err(Unread::Not(why)) => return Err(why),
                Err(Unread::Wants(seqs)) => {
                    let keys = seated_by(&c.read, &id);
                    let which = UpdatesWhere {
                        seqs: &seqs.iter().copied().collect::<Vec<_>>(),
                        ..Default::default()
                    };
                    let (more, _) = transport
                        .fetch_ledger_updates_where(&id, &which, |s| {
                            keys.contains(&s.update.operator_id)
                        })
                        .await
                        .map_err(failed)?;
                    c.keep(more);
                    c.asked.extend(seqs);
                }
            }
        };
        c.at = Some(started);
        // only what is on the chain, and the newest, is worth keeping
        let mut ledger = Ledger::new_as_partner(
            read.state.operator_key,
            read.state.reserves_key.clone(),
            read.state.genesis_block,
        );
        ledger.state = read.state.clone();
        ledger.history = read.rows.iter().chain(&read.newest).cloned().collect();
        c.ledger = Ok(ledger);
        c.now = Some(read);
        Ok(())
    }

    /// Read the locks and settlements watched for.
    async fn read_transfers(&mut self, transport: &NostrTransport) {
        let id = self.ledger_id.clone();
        let Some(c) = self.custody.as_mut() else {
            return;
        };
        let (Some(read), Some(watch)) = (&c.now, c.watch) else {
            return;
        };
        let started = unix_now();
        let mut since = c.transfers_at.unwrap_or(started - LOCKS_FROM);
        let mut got = Vec::new();
        let vouched = |s: &SentUpdate| read.vouched(&s.update).is_ok();
        let senders = known_senders(&c.read, &id);
        if let Watch::To(deposit) = watch {
            let which = UpdatesWhere {
                ops: &[70],
                deposit: Some(deposit),
                since: Some(since.saturating_sub(60)),
                ..Default::default()
            };
            match all_where(transport, &id, which, &senders, vouched).await {
                Some(locks) => got.extend(locks),
                None => return,
            }
            if c.transfers_at.is_none() {
                // what settles a lock comes after it
                since = got.iter().map(|s| s.at).min().unwrap_or(started);
            }
        }
        let which = UpdatesWhere {
            ops: &[71, 72],
            since: Some(since.saturating_sub(60)),
            ..Default::default()
        };
        match all_where(transport, &id, which, &senders, vouched).await {
            Some(settled) => got.extend(settled),
            // a lock whose settlement may be missing is not shown as pending
            None => return,
        }
        c.transfers_at = Some(started);
        for s in got {
            if !c.transfers.iter().any(|r| r.update == s.update) {
                c.transfers.push(s);
            }
        }
    }

    /// Read what was published since `since`, or everything. The hashes of what was new.
    async fn fetch(&mut self, transport: &NostrTransport, since: Option<u64>) -> HashSet<[u8; 32]> {
        match transport
            .fetch_ledger_updates_since(&self.ledger_id, since)
            .await
        {
            Ok((updates, newest)) => {
                let fresh = self.fresh(updates);
                // Anyone can publish under the tag, with any date: past our own clock, what comes
                // after would never be asked for.
                self.newest = self.newest.max(newest.map(|t| t.min(unix_now())));
                self.store(&fresh);
                let (n, new) = (fresh.len(), fresh.iter().map(|u| u.chain_hash()).collect());
                if n > 0 && self.chain.add(fresh) {
                    tracing::debug!("{}: all judged again for {n} more", self.ledger_id);
                    self.kept.unkept = true;
                }
                self.unread = None;
                return new;
            }
            Err(e) => {
                if self.chain.ledger().is_err() && self.chain.others().is_empty() {
                    self.unread = Some(format!("the relays did not answer: {e}"));
                }
            }
        }
        HashSet::new()
    }

    /// `<data>/chains/<ledger>.log`: one update a line, appended as read; `.at`: the newest
    /// `created_at` asked for so far; `.state`: what the first so many bytes of the log came to.
    fn load(&mut self) {
        use std::io::BufRead;
        let Some(path) = self.cache.clone() else {
            return;
        };
        let at = std::fs::read_to_string(path.with_extension("at")).ok();
        let Ok(file) = std::fs::File::open(&path) else {
            return;
        };
        // "2 <created_at>". A file that holds the number alone was kept by a wallet that kept
        // updates by chain hash: an altered copy in it may have kept the update itself out, and
        // asking only for what is new would never bring that back. Its updates are still read,
        // and the whole history is asked for once more.
        let newest = at.and_then(|t| t.trim().strip_prefix("2 ")?.parse::<u64>().ok());
        let state = std::fs::read(path.with_extension("state")).ok();
        let state = state.and_then(|b| serde_json::from_slice::<KeptState>(&b).ok());
        let judged = state.as_ref().map_or(0, |s| s.bytes);
        // What the kept state was judged of was checked when it was read, and the file is as it
        // was then. The rest is checked again, since a file is only a file.
        let (mut known, mut rest) = (Vec::new(), Vec::new());
        let mut lines = std::io::BufReader::new(file);
        let mut line = String::new();
        while lines.read_line(&mut line).is_ok_and(|n| n > 0) {
            self.kept.note(line.as_bytes());
            let into = if self.kept.bytes <= judged { &mut known } else { &mut rest };
            into.extend(row(line.trim_end()));
            if state.as_ref().is_some_and(|s| s.bytes == self.kept.bytes) {
                self.kept.judged = Some((self.kept.bytes, self.kept.digest()));
            }
            line.clear();
        }
        tracing::debug!(
            "{}: {} updates kept judged, {} beside them",
            self.ledger_id,
            known.len(),
            rest.len()
        );
        if let Some(s) = state {
            if self.kept.judged == Some((s.bytes, s.sha256)) {
                let known = self.fresh(std::mem::take(&mut known));
                let tip = s.state.chain_tip_hash;
                match Growing::resume(&self.ledger_id, s.state, &tip, known) {
                    Some(chain) => self.chain = chain,
                    None => return,
                }
            }
        }
        known.append(&mut rest);
        known.retain(|u| u.verify_authentic().is_ok());
        let fresh = self.fresh(known);
        if !fresh.is_empty() {
            self.chain.add(fresh);
            self.kept.unkept = true;
        }
        self.newest = newest;
    }

    fn store(&mut self, fresh: &[SignedLedgerUpdate]) {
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
        self.kept.note(text.as_bytes());
        if let Err(e) = written {
            tracing::debug!("could not keep {}: {e}", path.display());
        }
    }

    /// Keep the state the log came to, so that the next reading only adds to it: after a judgement
    /// of the whole, and when the log has grown by a twentieth.
    fn store_state(&mut self) {
        let (Some(path), Some(ledger)) = (&self.cache, self.chain.ledger().ok()) else {
            return;
        };
        let judged = self.kept.judged.map_or(0, |(bytes, _)| bytes);
        if !self.kept.unkept && self.kept.bytes - judged <= judged / 20 {
            return;
        }
        let sha256 = self.kept.digest();
        let state = serde_json::json!({
            "bytes": self.kept.bytes, "sha256": sha256, "state": ledger.state,
        });
        // a name of its own: two wallets may run at once
        let new = path.with_extension(format!("state-{}", std::process::id()));
        let written = std::fs::write(&new, state.to_string())
            .and_then(|_| std::fs::rename(&new, path.with_extension("state")));
        match written {
            Ok(()) => {
                self.kept.unkept = false;
                self.kept.judged = Some((self.kept.bytes, sha256));
            }
            Err(e) => tracing::debug!("could not keep the state of {}: {e}", self.ledger_id),
        }
    }

    /// The operations on `deposit`'s money since `since` (unix seconds) and what settled them, for a
    /// view of custody alone: signed by the ledger's operator and quorum, but maybe not all of them.
    /// Nothing follows from one that is missing. `None` when the relays do not say.
    pub async fn payments_of(
        &self,
        transport: &NostrTransport,
        deposit: [u8; 16],
        since: u64,
    ) -> Option<Vec<LedgerOperation>> {
        let c = self.custody.as_ref()?;
        let read = c.now.as_ref()?;
        let since = Some(since.saturating_sub(60));
        let vouched = |s: &SentUpdate| read.vouched(&s.update).is_ok();
        let senders = known_senders(&c.read, &self.ledger_id);
        let locks = UpdatesWhere {
            ops: &[31, 36, 70, 90, 100],
            deposit: Some(deposit),
            since,
            ..Default::default()
        };
        let settled = UpdatesWhere {
            ops: &[32, 33, 37, 38, 71, 72, 90],
            since,
            ..Default::default()
        };
        let mut got = all_where(transport, &self.ledger_id, locks, &senders, vouched).await?;
        got.extend(all_where(transport, &self.ledger_id, settled, &senders, vouched).await?);
        let ops = got.iter().filter_map(|s| LedgerOperation::tlv_decode(&s.update.message).ok());
        Some(ops.collect())
    }

    /// The ledger, or why it is not verified.
    fn ledger(&self) -> Result<&Ledger, &String> {
        match (&self.custody, &self.unread) {
            (Some(c), _) => c.ledger.as_ref(),
            (None, Some(why)) => Err(why),
            (None, None) => self.chain.ledger(),
        }
    }

    /// The ledger, if its chain was built.
    pub fn verified(&self) -> Option<&Ledger> {
        self.ledger().ok()
    }

    /// The ledger, or a refusal to do `what` on an unverified one.
    pub fn require(&self, what: &str) -> Result<&Ledger, Box<dyn std::error::Error>> {
        self.ledger().map_err(|why| {
            format!(
                "refusing to {what}: ledger {}... is UNVERIFIED ({why}). Nothing the relays \
                 returned for it is proven to be its chain.",
                &self.ledger_id[..16.min(self.ledger_id.len())]
            )
            .into()
        })
    }

    /// The height of the newest update of its verified chain, 0 when unverified. Its quorum signs none
    /// but near the tip, so the true tip is there or past it.
    pub fn height(&self) -> u32 {
        let Some(tip) = self.verified().and_then(|l| l.history.last()) else {
            return 0;
        };
        // the locks read for a custody reading are its quorum's, and may be newer than the rest
        let locks = self.custody.iter().flat_map(|c| &c.transfers);
        locks.fold(tip.block_height, |h, s| h.max(s.update.block_height))
    }

    /// Whether lock `t`, of this chain, stays open long enough to act on. The chain shows the lock, so
    /// its height is not behind the block the lock was made at: no one's word on the tip is needed.
    pub fn lasts(&self, t: &deposits_core::types::PendingTransfer) -> bool {
        t.timeout_height >= (self.height()).saturating_add(super::locks::LEG2_MIN_BLOCKS_LEFT)
    }

    /// "verified through seq N", or why not.
    pub fn standing(&self) -> String {
        match self.ledger() {
            Ok(l) if self.custody.is_some() => format!(
                "custody verified through seq {}; its payments are as its quorum signed them",
                l.state.sequence
            ),
            Ok(l) => format!("verified through seq {}", l.state.sequence),
            Err(why) => format!("UNVERIFIED: {why}"),
        }
    }

    /// Whether only the updates that decide whose ledger it is were read.
    pub fn of_custody(&self) -> bool {
        self.custody.is_some()
    }

    /// Whether `update` is on the ledger's verified chain.
    pub fn holds(&self, update: &SignedLedgerUpdate) -> bool {
        let hash = update.chain_hash();
        match &self.custody {
            Some(_) => self.verified().is_some_and(|l| l.history.iter().any(|u| u.chain_hash() == hash)),
            None => self.chain.holds(&hash),
        }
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
        if let Some(c) = &self.custody {
            let updates: Vec<_> = c.transfers.iter().map(|s| s.update.clone()).collect();
            return (updates.iter())
                .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
                    Ok(LedgerOperation::TransferLock { transfer_id, .. }) => Some(transfer_id),
                    _ => None,
                })
                .find(|id| {
                    c.now.as_ref().is_some_and(|read| {
                        matches!(lock_of(read, &updates, id), LockRead::Pending(t) if want(&t))
                    })
                });
        }
        state
            .pending_transfers
            .values()
            .find(|t| want(t))
            .map(|t| t.transfer_id)
    }

    /// What the chain's `TransferComplete` of `transfer_id` revealed (its witness's first item).
    pub fn revealed(&self, transfer_id: &[u8; 32]) -> Option<[u8; 32]> {
        if let Some(c) = &self.custody {
            let updates: Vec<_> = c.transfers.iter().map(|s| s.update.clone()).collect();
            return match lock_of(c.now.as_ref()?, &updates, transfer_id) {
                LockRead::Completed(w) => w.stack.first()?.as_slice().try_into().ok(),
                _ => None,
            };
        }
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

impl Custody {
    fn keep(&mut self, sent: Vec<SentUpdate>) {
        for s in sent {
            if !self.read.iter().any(|r| r.update == s.update) {
                self.read.push(s);
            }
        }
    }
}

fn opens(s: &SentUpdate, ledger_id: &str) -> bool {
    deposits_core::custody_read::opens(&s.update, ledger_id)
}

/// All that `which` describes and `want` keeps. Where one second holds more than a relay hands out,
/// which anyone can bring about, all of it that `senders` sent. `None` when the relays do not say.
async fn all_where(
    transport: &NostrTransport,
    ledger_id: &str,
    which: UpdatesWhere<'_>,
    senders: &[nostr_sdk::PublicKey],
    want: impl Fn(&SentUpdate) -> bool,
) -> Option<Vec<SentUpdate>> {
    let all = transport.fetch_ledger_updates_where(ledger_id, &which, &want);
    let (mut got, whole) = all.await.ok()?;
    if !whole {
        let which = UpdatesWhere { senders, ..which };
        let theirs = transport.fetch_ledger_updates_where(ledger_id, &which, &want);
        let (theirs, whole) = theirs.await.ok()?;
        if !whole {
            return None;
        }
        got.extend(theirs);
    }
    Some(got)
}

/// The keys known to send the ledger's updates: those that sent one of `read`, and the own keys of
/// everyone it names.
fn known_senders(read: &[SentUpdate], ledger_id: &str) -> Vec<nostr_sdk::PublicKey> {
    let keys: BTreeSet<_> = (read.iter().map(|s| s.sender))
        .chain(seated_by(read, ledger_id).iter().map(nostr_key))
        .collect();
    keys.into_iter().collect()
}

/// How many of the keys that send an operator's updates are asked for its newest.
const SENDERS: usize = 5;

/// The keys that send `author`'s updates: its own, then those that sent the most of `read`.
fn senders_of(read: &[SentUpdate], author: &PublicKey) -> Vec<nostr_sdk::PublicKey> {
    let mut sent: std::collections::HashMap<nostr_sdk::PublicKey, usize> = Default::default();
    for s in read.iter().filter(|s| s.update.operator_id == *author) {
        *sent.entry(s.sender).or_default() += 1;
    }
    sent.insert(nostr_key(author), usize::MAX);
    let mut senders: Vec<_> = sent.into_iter().collect();
    senders.sort_by_key(|(key, n)| (std::cmp::Reverse(*n), *key));
    senders.into_iter().take(SENDERS).map(|(key, _)| key).collect()
}

/// Who may have written custody updates of the ledger, as `read` names them.
fn seated_by(read: &[SentUpdate], ledger_id: &str) -> HashSet<PublicKey> {
    deposits_core::custody_read::seated_by(read.iter().map(|s| &s.update), ledger_id)
}
