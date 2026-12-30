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
use super::kept::{lock_key, Ended, Facts, Files};
use deposits_core::acceptance::decode_authentic_all;
use deposits_core::chain::Reader;
use deposits_core::ledger::Ledger;
use deposits_core::messages::LedgerOperation;
use deposits_core::tlv::{TlvDecode, TlvEncode};
use deposits_core::SignedLedgerUpdate;
use deposits_nostr::NostrTransport;
use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

use deposits_core::custody_read::{custody_of, lock_of, party, CustodyRead, LockRead, Unread};
use deposits_core::custody_read::{CUSTODY_OPS, NEWEST as CUSTODY_NEWEST};
use deposits_nostr::{SentUpdate, UpdatesWhere};

pub struct LedgerView {
    pub ledger_id: String,
    /// The chain, from the authentic updates read so far under the ledger's tag.
    reader: Reader,
    /// What the updates the reader let go of say. It lets go of none without `files`.
    facts: Facts,
    newest: Option<u64>,
    /// When everything was last asked for again, and how long that holds.
    reread: Option<(Instant, Duration)>,
    files: Option<Files>,
    /// How many of the newest updates stay in memory.
    keep: usize,
    /// How much of the log we know, from its start: nobody else's lines are in it unread.
    log: u64,
    /// The tip that was kept, until a relay is found to have it.
    unconfirmed: Option<(u64, [u8; 32])>,
    /// Why the last read brought nothing, if it did not.
    pub unanswered: Option<String>,
    /// What a custody reading keeps; `None` when the whole chain is read.
    custody: Option<Custody>,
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
    watches: Vec<Watch>,
    /// The locks and settlements read for `watch`.
    transfers: Vec<SentUpdate>,
    /// Up to when they were read.
    transfers_at: Option<u64>,
}

/// The transfers a custody reading looks for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Watch {
    /// Locks to this deposit.
    To([u8; 16]),
    /// What settles this transfer.
    Settling([u8; 32]),
    /// What this deposit locked or spent since this time (unix seconds), and what settled it: what a
    /// payment of ours may already have been.
    From([u8; 16], u64),
}

/// What a ledger's verified chain says of a deposit ([`LedgerView::opened`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The descriptor its `DepositOpen` named, whose hash is its id.
    pub at_open: String,
    /// Its descriptor now, if the reading has the ledger's state: another, where it was rotated.
    pub now: Option<String>,
    /// Its balance and what of it is locked, in msats, if the reading has them.
    pub held: Option<(u64, u64)>,
}

/// How far back a lock that may still be pending is looked for.
const LOCKS_FROM: u64 = 2 * 24 * 3600;

/// How much of unknown people's updates is kept in case one of them turns out to be seated.
const ASIDE: usize = 16 << 20;

/// How far back what a deposit of ours paid is looked for: longer than any lock of ours is held
/// (`--max-lock-blocks`, 288 by default) and any request may be taken (its expiry).
pub const PAID_FROM: u64 = 4 * 24 * 3600;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Between two times everything is asked for again because something seems to be missing; doubled
/// each time, 16-fold at most.
const REREAD_AFTER: Duration = Duration::from_secs(60);

/// How many of a ledger's newest updates are kept in memory, and up to as many more. A start
/// judges them again, and the state below them is written each time that many came.
const NEWEST: usize = 1000;

/// How many missing updates are asked for at once.
const MISSING: usize = 50;

/// The x-only form nostr signs events with.
pub fn nostr_key(pk: &PublicKey) -> nostr_sdk::PublicKey {
    nostr_sdk::PublicKey::from_slice(&pk.serialize()[1..]).expect("32 bytes")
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
        Self::read_keeping(transport, ledger_id, data_dir, NEWEST).await
    }

    /// [`Self::read`], with the `newest` updates kept in memory (tests: a ledger of theirs is short).
    pub async fn read_keeping(
        transport: &NostrTransport,
        ledger_id: &str,
        data_dir: Option<&Path>,
        newest: usize,
    ) -> Self {
        let mut view = Self::empty(ledger_id);
        view.keep = newest;
        view.files = data_dir.map(|d| Files::new(d, ledger_id));
        view.load();
        Box::pin(view.refresh(transport)).await;
        view
    }

    /// A view of `updates` alone (tests, and a chain handed over out of band).
    pub fn of(ledger_id: &str, updates: &[SignedLedgerUpdate]) -> Self {
        let mut view = Self::empty(ledger_id);
        let authentic = updates.iter().filter(|u| u.verify_authentic().is_ok());
        let authentic = view.in_form(authentic.cloned().collect());
        view.reader.take(authentic);
        view
    }

    /// [`Self::read`], but only the updates that decide whose ledger it is: seconds where the whole
    /// chain takes minutes. [`Self::verified`] then holds no deposit and no balance, and a transfer
    /// is seen only after [`Self::watch`].
    pub async fn read_custody(transport: &NostrTransport, ledger_id: &str) -> Self {
        let mut view = Self::empty(ledger_id);
        view.custody = Some(Custody {
            read: Vec::new(),
            asked: BTreeSet::new(),
            at: None,
            now: None,
            ledger: Err("nothing read".into()),
            watches: Vec::new(),
            transfers: Vec::new(),
            transfers_at: None,
        });
        Box::pin(view.refresh(transport)).await;
        view
    }

    /// Have each reading look for `what` too, and look now. A view of the whole chain has it already.
    pub async fn watch(&mut self, transport: &NostrTransport, what: Watch) {
        if let Some(c) = &mut self.custody {
            if !c.watches.contains(&what) {
                c.watches.push(what);
            }
            c.transfers_at = None;
            Box::pin(self.read_transfers(transport)).await;
        }
    }

    fn empty(ledger_id: &str) -> Self {
        LedgerView {
            ledger_id: ledger_id.to_string(),
            reader: Reader::new(ledger_id),
            facts: Facts::default(),
            newest: None,
            reread: None,
            files: None,
            keep: NEWEST,
            log: 0,
            unconfirmed: None,
            unanswered: None,
            custody: None,
        }
    }

    /// What came off the relays with each header key in its party's one form, as a node's relay
    /// read is restored (`acceptance::key_forms_from`, `restored_update`): the keys the ledger read
    /// so far seats are known first, and a key nobody names is even only where the `LedgerOpen`
    /// came too. A parity copy of an update is that update (DEP-02 "Keys are compared by x"), and
    /// anyone can have a relay hold the copy in its place: taken as it came, a wallet whose relays
    /// held the `LedgerOpen` only as its copy said "verified through seq 0" of a ledger that went
    /// on, with no balance on it (wallet_verify_tests, 2026-12-23). At the view's door, not in the
    /// reader, which tells every copy it is handed from another.
    fn in_form(&self, fresh: Vec<SignedLedgerUpdate>) -> Vec<SignedLedgerUpdate> {
        use deposits_core::acceptance::{key_forms_from, opener, restored_update, seated_keys};
        let seed = self.verified().map(|l| seated_keys(&l.state)).unwrap_or_default();
        let forms = key_forms_from(&fresh, &seed);
        let whole = opener(&fresh).is_some();
        fresh.into_iter().map(|u| restored_update(u, &forms, whole)).collect()
    }

    /// Take `fresh`, authentic and in the order to judge them, and keep those worth it. Whether
    /// everything has to be read again ([`deposits_core::chain::Taken::reread`]).
    fn take(&mut self, fresh: Vec<SignedLedgerUpdate>) -> bool {
        let fresh = self.in_form(fresh);
        let (mut reread, mut whole, mut settled) = (false, false, false);
        let mut fresh = fresh.into_iter().peekable();
        loop {
            let some: Vec<_> = fresh.by_ref().take(self.at_once()).collect();
            let more = fresh.peek().is_some();
            if whole {
                // it is judged with all the rest, once the log has it
                self.log_also(&some);
            } else {
                let taken = self.reader.take(some);
                self.log_also(&taken.keep);
                settled |= !taken.settled.is_empty();
                whole = taken.whole;
                self.settle(&taken.settled);
                reread |= taken.reread;
            }
            if !more {
                break;
            }
        }
        if whole {
            self.judge_anew();
        } else {
            self.keep_if(settled);
        }
        reread
    }

    /// How many updates are judged at a time: no more are in memory decoded.
    fn at_once(&self) -> usize {
        4 * self.keep
    }

    /// Append to the log.
    fn log_also(&mut self, updates: &[SignedLedgerUpdate]) {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        use std::io::Write;
        let Some(files) = self.files.as_ref().filter(|_| !updates.is_empty()) else {
            return;
        };
        let mut text = String::new();
        for u in updates {
            text.push_str(&BASE64.encode(u.tlv_encode()));
            text.push('\n');
        }
        let path = files.path("log");
        let dir = path.parent().map_or(Ok(()), std::fs::create_dir_all);
        let mut log = std::fs::OpenOptions::new();
        let written = dir
            .and_then(|_| log.create(true).read(true).append(true).open(&path))
            .and_then(|mut f| {
                use std::os::unix::fs::FileExt;
                let before = f.metadata()?.len();
                // A line a crash cut short would take the next one with it.
                let mut last = [b'\n'];
                if before > 0 {
                    f.read_exact_at(&mut last, before - 1)?;
                }
                if last != [b'\n'] {
                    text.insert(0, '\n');
                }
                f.write_all(text.as_bytes())?;
                Ok((before, f.metadata()?.len()))
            });
        match written {
            // Another program of ours on the same directory (a wallet command beside a swap maker)
            // may have written to it too: what we did not read, the next start is to.
            Ok((before, now)) => {
                if before == self.log && now == before + text.len() as u64 {
                    self.log = now;
                }
            }
            Err(e) => self.keep_nothing(&e.to_string()),
        }
    }

    /// The disk does not take it. What was let go of can be had from it alone, so what is kept is
    /// not added to, and the next start judges again.
    fn keep_nothing(&mut self, why: &str) {
        tracing::warn!("ledger {}: not kept on disk: {why}", self.ledger_id);
        if let Some(files) = &mut self.files {
            let _ = files.unsettle();
        }
    }

    /// The reader let go of `updates`.
    fn settle(&mut self, updates: &[SignedLedgerUpdate]) {
        let Some(files) = self.files.as_mut().filter(|_| !updates.is_empty()) else {
            return;
        };
        if let Err(e) = files.settle(updates, &mut self.facts) {
            self.keep_nothing(&e.to_string());
        }
    }

    /// What tells the log's updates from others.
    fn in_log(&self) -> HashSet<[u8; 32]> {
        let lines = self.files.as_ref().map(|f| Lines::open(&f.path("log"), 0));
        let Some(Ok(mut lines)) = lines else {
            return HashSet::new();
        };
        let mut had = HashSet::new();
        while let Some(line) = lines.next_of(1).pop() {
            had.insert(line_hash(&line));
        }
        had
    }

    /// Keep the state if updates were `settled`; if none were and too many are in memory (they came
    /// all at once: the reader notes a state only between one lot and the next), settle them.
    fn keep_if(&mut self, mut settled: bool) {
        if self.files.is_some() && self.reader.length() > self.reader.settled() + 2 * self.keep {
            let older = self.reader.settle_now();
            settled |= !older.is_empty();
            self.settle(&older);
        }
        if settled {
            self.keep_state();
        }
    }

    /// Keep what the next start goes on from.
    fn keep_state(&mut self) {
        let (Some(files), Some(kept)) = (&self.files, self.reader.kept()) else {
            return;
        };
        if files.rows() != self.reader.settled() {
            return; // not all of it was written
        }
        if let Err(e) = files.keep(kept, self.log, &self.facts) {
            tracing::warn!("ledger {}: its state is not kept: {e}", self.ledger_id);
        }
    }

    /// Judge all of the log anew, as someone who reads it for the first time.
    fn judge_anew(&mut self) {
        tracing::info!("ledger {}: judging all of it again", self.ledger_id);
        self.nothing_kept();
        self.judge_log(0);
    }

    fn nothing_kept(&mut self) {
        if let Some(files) = &mut self.files {
            let _ = files.unsettle();
        }
        self.reader = Reader::new(&self.ledger_id).keep_newest(self.keep);
        self.facts = Facts::default();
    }

    /// Judge the log from byte `from` on, in the order of the sequence numbers and a part at a time.
    fn judge_log(&mut self, from: u64) {
        let Some(files) = &self.files else { return };
        let log = files.path("log");
        let Ok((index, end)) = index_of(&log, from) else {
            return;
        };
        self.log = end;
        let (mut settled, mut whole) = (false, false);
        for part in index.chunks(self.at_once()) {
            // checked again: a file is only a file
            let lines = read_at(&log, part).unwrap_or_default();
            // (the log holds what came as it came: a long first read is spooled before it is judged)
            let part = self.in_form(decode_authentic_all(&lines));
            let taken = self.reader.take(part);
            settled |= !taken.settled.is_empty();
            whole = taken.whole;
            self.settle(&taken.settled);
            if whole {
                break;
            }
        }
        if !whole {
            self.keep_if(settled);
            return;
        }
        // A branch to judge leaves the chain below what is in memory: all of it at once, then.
        self.nothing_kept();
        let (index, end) = index_of(&log, 0).unwrap_or_default();
        self.log = end;
        let lines = read_at(&log, &index).unwrap_or_default();
        // in the ledger's forms, as every part above: read as it came, a log whose updates a relay
        // gave only as parity copies was "verified through seq 0" on this path
        let all = self.in_form(decode_authentic_all(&lines));
        self.reader.take(all);
        drop(lines);
        self.keep_if(false);
    }

    /// Ask the relays for what is new and judge it.
    pub async fn refresh(&mut self, transport: &NostrTransport) {
        if self.custody.is_some() {
            if let Err(why) = Box::pin(self.refresh_custody(transport)).await {
                self.custody.as_mut().expect("a custody view").ledger = Err(why);
            }
            Box::pin(self.name_responders(transport)).await;
            Box::pin(self.read_transfers(transport)).await;
            return;
        }
        // On the heap, each: a wallet's command reads several ledgers below one another, and a thread's
        // stack is 2 MB (the courier test ran out of it, 2026-12-24).
        // A minute of overlap: relays index by second and clocks differ.
        let since = self.newest.map(|t| t.saturating_sub(60));
        let mut reread = Box::pin(self.fetch(transport, since)).await;
        reread |= Box::pin(self.lost_its_tip(transport)).await;
        // Something is missing: asked for again after a while, less and less often.
        let due = self.reread.is_none_or(|(at, hold)| at.elapsed() >= hold);
        let missing = self.reader.missing(MISSING);
        if reread && since.is_some() || due && self.verified().is_none() && since.is_some() {
            Box::pin(self.fetch(transport, None)).await;
        } else if due && !missing.is_empty() {
            // What lies past the chain's end stands on updates the relay did not give (it lost them,
            // or a kept file was cut short). Those alone: the whole of a long ledger took minutes
            // each time, and a relay that lost one (signet's, two of ledger D) has lost it.
            for seq in missing {
                match transport.fetch_ledger_updates_at_seq(&self.ledger_id, seq).await {
                    Ok(found) => drop(self.take(found)),
                    Err(e) => {
                        self.unanswered = Some(e.to_string());
                        break;
                    }
                }
            }
        } else {
            Box::pin(self.name_responders(transport)).await;
            return;
        }
        if self.unanswered.is_none() {
            let longer = |(_, h): (Instant, Duration)| (h * 2).min(REREAD_AFTER * 16);
            self.reread = Some((Instant::now(), self.reread.map_or(REREAD_AFTER, longer)));
        }
        Box::pin(self.name_responders(transport)).await;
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
                    if keys.contains(&party(&s.update.operator_id)) || opens(s, &id) {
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
                    .partition(|s| keys.contains(&party(&s.update.operator_id)));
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
            let ours = |s: &SentUpdate| keys.contains(&party(&s.update.operator_id)) || opens(s, &id);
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
        // the newest of whoever may operate it (its opener, and each author of an OperatorSeat), from
        // the keys that send its updates
        let mut authors: Vec<PublicKey> = (c.read.iter())
            .filter(|s| opens(s, &id) || s.update.message.get(2) == Some(&121))
            .map(|s| party(&s.update.operator_id))
            .collect();
        authors.sort();
        authors.dedup();
        for author in authors {
            // Each sender apart: one who sends another's update again cannot crowd out its own
            // later ones with a hundred of something else.
            for sender in senders_of(&c.read, &author) {
                let which = UpdatesWhere {
                    senders: &[sender],
                    newest: Some(CUSTODY_NEWEST),
                    ..Default::default()
                };
                let (newest, _) = transport
                    .fetch_ledger_updates_where(&id, &which, |s| party(&s.update.operator_id) == author)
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
                            keys.contains(&party(&s.update.operator_id))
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

    /// Read the locks and settlements watched for: two days back the first time, and then what is new.
    async fn read_transfers(&mut self, transport: &NostrTransport) {
        let id = self.ledger_id.clone();
        let Some(c) = self.custody.as_mut() else {
            return;
        };
        let Some(read) = &c.now else {
            return;
        };
        if c.watches.is_empty() {
            return;
        }
        let started = unix_now();
        let first = c.transfers_at.is_none();
        let mut since = c.transfers_at.unwrap_or(started - LOCKS_FROM);
        let mut got = Vec::new();
        let vouched = |s: &SentUpdate| read.vouched(&s.update).is_ok();
        let senders = known_senders(&c.read, &id);
        for watch in c.watches.clone() {
            let (ops, deposit, from): (&[u8], _, _) = match watch {
                Watch::To(deposit) => (&[70], deposit, c.transfers_at.unwrap_or(started - LOCKS_FROM)),
                // its locks, its exits and its on-chain withdrawals, and batches it is in
                Watch::From(deposit, at) => (&[31, 36, 70, 90, 100], deposit, c.transfers_at.unwrap_or(at)),
                Watch::Settling(_) => continue,
            };
            let which = UpdatesWhere {
                ops,
                deposit: Some(deposit),
                since: Some(from.saturating_sub(60)),
                ..Default::default()
            };
            match all_where(transport, &id, which, &senders, vouched).await {
                Some(locks) => got.extend(locks),
                None => return,
            }
            if first {
                // what settles a lock comes after it
                since = since.min(from).min(got.iter().map(|s| s.at).min().unwrap_or(started));
            }
        }
        let which = UpdatesWhere {
            ops: &[32, 33, 37, 38, 71, 72, 90],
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

    /// What a custody reading has of the chain: the updates that decide whose it is, its newest, and
    /// the transfers watched for, each once and in order.
    fn custody_updates(&self) -> Option<Vec<SignedLedgerUpdate>> {
        let c = self.custody.as_ref()?;
        let ledger = c.ledger.as_ref().ok()?;
        let mut seen = HashSet::new();
        let mut all: Vec<SignedLedgerUpdate> = (ledger.history.iter())
            .chain(c.transfers.iter().map(|s| &s.update))
            .filter(|u| seen.insert(u.chain_hash()))
            .cloned()
            .collect();
        all.sort_by_key(|u| u.sequence_number);
        Some(all)
    }

    /// Ask for what is missing at the next [`Self::refresh`], however lately that was done.
    pub fn ask_again_now(&mut self) {
        self.reread = None;
    }

    /// How often the whole, or a branch of it, had to be judged.
    pub fn judged(&self) -> usize {
        self.reader.judged
    }

    /// Say who may answer for the ledger: see [`Self::read`].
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

    /// Whether the tip we went on from at the start is not on the relay's chain: what was kept is
    /// then not to be trusted, and everything is read and judged again. (What is in the log is
    /// signed, whoever has lost it: it is judged with the rest.) Asked until a relay answers.
    async fn lost_its_tip(&mut self, transport: &NostrTransport) -> bool {
        let Some((seq, tip)) = self.unconfirmed else {
            return false;
        };
        if self.unanswered.is_some() {
            return false;
        }
        match transport.fetch_ledger_updates_at_seq(&self.ledger_id, seq).await {
            Ok(there) if there.iter().any(|u| u.chain_hash() == tip) => self.unconfirmed = None,
            // (nothing at all may be a relay that did not answer in time)
            Ok(there) if there.is_empty() => {}
            Ok(_) => {
                tracing::warn!(
                    "ledger {}: the relay has another update at seq {seq} than the one kept",
                    self.ledger_id
                );
                self.unconfirmed = None;
                self.judge_anew();
                return true;
            }
            Err(_) => {}
        }
        false
    }

    /// Whether everything has to be read again ([`deposits_core::chain::Taken::reread`]).
    async fn fetch(&mut self, transport: &NostrTransport, since: Option<u64>) -> bool {
        // What came, until it is too much to hold: then in the log, to be judged from there.
        let (mut came, mut spooled): (Vec<SignedLedgerUpdate>, Option<HashSet<[u8; 32]>>) = (vec![], None);
        let id = self.ledger_id.clone();
        let newest = transport
            .ledger_history_pages(&id, since, |page| {
                let mut page = decode_authentic_all(&page);
                page.retain(|u| u.ledger_id_hex() == id);
                came.extend(page);
                if self.files.is_some() && came.len() > self.at_once() {
                    let had = spooled.get_or_insert_with(|| self.in_log());
                    came.retain(|u| had.insert(line_hash(&u.tlv_encode())));
                    self.log_also(&came);
                    came.clear();
                }
            })
            .await;
        match newest {
            Ok(newest) => {
                self.unanswered = None;
                let reread = if let Some(mut had) = spooled {
                    came.retain(|u| had.insert(line_hash(&u.tlv_encode())));
                    self.log_also(&came);
                    drop((came, had));
                    self.judge_anew();
                    false
                } else {
                    came.sort_by_key(|u| u.sequence_number);
                    self.take(came)
                };
                // No later than now: an event is dated by whoever signs it, and one dated next
                // year would have us ask for nothing that comes before it.
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let asked = self.newest;
                self.newest = self.newest.max(newest).map(|t| t.min(now));
                if let (Some(files), Some(t)) = (&self.files, self.newest.filter(|_| self.newest != asked)) {
                    let _ = std::fs::write(files.path("at"), format!("2 {t}"));
                }
                reread
            }
            Err(e) => {
                self.unanswered = Some(e.to_string());
                if self.reader.judged == 0 && self.reader.settled() == 0 {
                    self.reader
                        .set_unread(format!("the relays did not answer: {e}"));
                }
                false
            }
        }
    }

    /// Go on from what is kept ([`super::kept`]).
    fn load(&mut self) {
        let Some(files) = &mut self.files else {
            return;
        };
        self.reader = Reader::new(&self.ledger_id).keep_newest(self.keep);
        // "2 <created_at>". A file that holds the number alone was kept by a wallet that kept
        // updates by chain hash: an altered copy in it may have kept the update itself out, and
        // asking only for what is new would never bring that back. Its updates are still read,
        // and the whole history is asked for once more.
        let at = std::fs::read_to_string(files.path("at")).ok();
        self.newest = at.and_then(|t| t.trim().strip_prefix("2 ")?.parse::<u64>().ok());
        let log = files.path("log");
        let Ok(length) = std::fs::metadata(&log).map(|m| m.len()) else {
            self.newest = None;
            let _ = files.unsettle();
            return;
        };
        let kept = files.load().and_then(|(kept, hashes, facts, read)| {
            if read > length {
                return Err("the log is shorter than when the state was kept".into());
            }
            let reader = Reader::resume(&self.ledger_id, self.keep, kept, hashes)?;
            Ok((reader, facts, read))
        });
        let from = match kept {
            Ok((reader, facts, read)) => {
                (self.reader, self.facts) = (reader, facts);
                read
            }
            Err(why) => {
                tracing::info!("ledger {}: judging its log: {why}", self.ledger_id);
                let _ = files.unsettle();
                0
            }
        };
        self.judge_log(from);
        self.unconfirmed = self.reader.last().map(|u| (u.sequence_number, u.chain_hash()));
    }

    /// The ledger, or why it is not verified.
    fn ledger(&self) -> Result<&Ledger, &String> {
        match &self.custody {
            Some(c) => c.ledger.as_ref(),
            None => self.reader.ledger().as_ref(),
        }
    }

    /// The ledger, if its chain was built.
    pub fn verified(&self) -> Option<&Ledger> {
        self.ledger().ok()
    }

    /// What the quorums of the verified chain are judged by: the updates in memory, and before them
    /// those let go of that stage or seat a quorum.
    fn seating_chain(&self) -> Option<Vec<deposits_core::SignedLedgerUpdate>> {
        let l = self.verified()?;
        Some(self.facts.seats().iter().chain(&l.history).cloned().collect())
    }

    /// Why nothing is paid into the ledger by `what` when `on` (decisions 1 and 2, the user's; see
    /// [`refuse_flagged_quorum`]): the warnings of the QuorumBegin in force of a seat nobody can show
    /// was agreed to. An exit is never refused.
    pub fn flagged_refusal(&self, what: Paying, on: bool) -> Option<String> {
        use deposits_core::seat_warnings::{seat_warnings, SeatWarningKind as K};
        if !on || what == Paying::Exit {
            return None;
        }
        let chain = self.seating_chain()?;
        let in_force = (chain.iter())
            .filter(|u| deposits_core::vault_spend::op_is(&u.message, 12))
            .map(|u| u.sequence_number)
            .max()?;
        let flagged: Vec<String> = seat_warnings(&chain, &self.ledger_id)
            .into_iter()
            .filter(|w| w.seq == in_force && matches!(w.kind, K::Unconsented))
            .map(|w| w.line())
            .collect();
        (!flagged.is_empty()).then(|| {
            format!(
                "nothing is paid into this ledger ({}): {}; an exit out of it is still signed",
                what.name(),
                flagged.join("; ")
            )
        })
    }

    /// What the quorums the chain it holds seats give cause to think about, as sentences (DEP-04 "What a
    /// wallet warns of in a quorum", [`deposits_core::seat_warnings`]): said, nothing refused.
    pub fn seat_warnings(&self) -> Vec<String> {
        self.seating_chain().map_or_else(Vec::new, |chain| {
            (deposits_core::seat_warnings::seat_warnings(&chain, &self.ledger_id).iter()).map(|w| w.line()).collect()
        })
    }

    /// What the verified chain says of `deposit`: the descriptor its `DepositOpen` named, `None` if the
    /// chain did not open it; off the whole chain, or, for a custody reading, off the `DepositOpen` the
    /// quorum in force vouched for. `Err`: it cannot be told (the chain, or the relays, do not say).
    pub async fn opened(&self, transport: &NostrTransport, deposit: &[u8; 16]) -> Result<Option<Opened>, String> {
        let ledger = self.verified().ok_or("the ledger's chain is not verified")?;
        let open_of = |op: &LedgerOperation| {
            op.leaves().into_iter().find_map(|leaf| match leaf {
                LedgerOperation::DepositOpen { deposit_id, descriptor, .. } if deposit_id == deposit => Some(descriptor.clone()),
                _ => None,
            })
        };
        let Some(c) = self.custody.as_ref() else {
            let opens = self.updates_where(|op| open_of(op).is_some()).map_err(|e| e.to_string())?;
            let Some(at_open) = opens.iter().find_map(|(_, op)| open_of(op)) else { return Ok(None) };
            let now = ledger.state.deposits.get(deposit);
            return Ok(Some(Opened {
                at_open,
                now: now.map(|d| d.descriptor.clone()),
                held: now.map(|d| (d.balance, d.locked_balance)),
            }));
        };
        let read = c.now.as_ref().ok_or("its custody is not read")?;
        let vouched = |s: &SentUpdate| read.vouched(&s.update).is_ok();
        // its opening, and its key rotations, alone or in a batch
        let which = UpdatesWhere { ops: &[20, 23, 90], deposit: Some(*deposit), ..Default::default() };
        let senders = known_senders(&c.read, &self.ledger_id);
        let found = all_where(transport, &self.ledger_id, which, &senders, vouched).await;
        let mut found = found.ok_or("the relays do not say what opened it")?;
        found.sort_by_key(|s| s.update.sequence_number);
        let ops: Vec<LedgerOperation> = found.iter().filter_map(|s| LedgerOperation::tlv_decode(&s.update.message).ok()).collect();
        let Some(at_open) = ops.iter().find_map(open_of) else { return Ok(None) };
        let rotated = ops.iter().flat_map(|op| op.leaves().into_iter().cloned().collect::<Vec<_>>()).filter_map(|leaf| match leaf {
            LedgerOperation::DepositKeyRotate { deposit_id, new_descriptor, .. } if deposit_id == *deposit => Some(new_descriptor),
            _ => None,
        });
        let now = rotated.last().unwrap_or_else(|| at_open.clone());
        // A custody reading has no balances.
        Ok(Some(Opened { at_open, now: Some(now), held: None }))
    }

    /// Whether only the updates that decide whose ledger it is were read.
    pub fn of_custody(&self) -> bool {
        self.custody.is_some()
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
        let tip = self.last().map_or(0, |u| u.block_height);
        // the transfers read for a custody reading are its quorum's, and may be newer than the rest
        let transfers = self.custody.iter().flat_map(|c| &c.transfers);
        transfers.fold(tip, |h, s| h.max(s.update.block_height))
    }

    /// The pending transfer `id`.
    pub fn lock(&self, id: &[u8; 32]) -> Option<deposits_core::types::PendingTransfer> {
        let found = std::cell::RefCell::new(None);
        self.pending_lock(|t| {
            let it = t.transfer_id == *id;
            if it {
                *found.borrow_mut() = Some(t.clone());
            }
            it
        });
        found.into_inner()
    }

    /// The sequence the ledger has reached at least, when updates before it are missing: the chain
    /// as far as it was read is the ledger's, and what became of anything since is not known.
    pub fn goes_on(&self) -> Option<u64> {
        self.custody.is_none().then(|| self.reader.goes_on()).flatten()
    }

    /// "verified through seq N", and whether that is not its end, or why not.
    pub fn standing(&self) -> String {
        if let Some(c) = &self.custody {
            return match &c.ledger {
                Ok(l) => format!(
                    "custody verified through seq {}; its payments are as its quorum signed them",
                    l.state.sequence
                ),
                Err(why) => format!("UNVERIFIED: {why}"),
            };
        }
        match (self.reader.ledger(), self.goes_on()) {
            (Ok(l), Some(to)) => format!(
                "verified through seq {}, but it goes on to {to} at least: the relay lacks seq {}",
                l.state.sequence,
                (self.reader.missing(5).iter().map(u64::to_string).collect::<Vec<_>>()).join(", ")
            ),
            (Ok(l), None) => format!("verified through seq {}", l.state.sequence),
            (Err(why), _) => format!("UNVERIFIED: {why}"),
        }
    }

    /// Whether `update` is on the ledger's verified chain.
    pub fn holds(&self, update: &SignedLedgerUpdate) -> bool {
        self.has(&update.chain_hash())
    }

    fn has(&self, hash: &[u8; 32]) -> bool {
        match &self.custody {
            // its custody updates and newest are on the chain; what else it read is the quorum's word
            Some(_) => self.custody_updates().is_some_and(|all| all.iter().any(|u| u.chain_hash() == *hash)),
            None => self.reader.is_on_chain(hash),
        }
    }

    /// Whether the verified chain has the update whose chain hash is `hash` (hex).
    pub fn reaches(&self, hash: &str) -> bool {
        let hash = hex::decode(hash).ok().and_then(|h| h.try_into().ok());
        self.verified().is_some() && hash.is_some_and(|h| self.has(&h))
    }

    /// The last update of the verified chain.
    pub fn last(&self) -> Option<&SignedLedgerUpdate> {
        match &self.custody {
            Some(c) => c.ledger.as_ref().ok()?.history.last(),
            None => self.reader.last(),
        }
    }

    /// The verified chain's updates that `want` takes, oldest first; none when unverified. It reads
    /// the log again for those that are not in memory: not for what is asked often.
    pub fn updates_where(
        &self,
        want: impl Fn(&LedgerOperation) -> bool,
    ) -> std::io::Result<Vec<(SignedLedgerUpdate, LedgerOperation)>> {
        let Some(ledger) = self.verified() else {
            return Ok(Vec::new());
        };
        let wanted = |u: SignedLedgerUpdate| {
            let op = LedgerOperation::tlv_decode(&u.message).ok()?;
            want(&op).then_some((u, op))
        };
        if let Some(all) = self.custody_updates() {
            return Ok(all.into_iter().filter_map(wanted).collect());
        }
        let mut all = Vec::new();
        if let (Some(files), true) = (&self.files, self.reader.settled() > 0) {
            let mut lines = Lines::open(&files.path("log"), 0)?;
            let mut had = HashSet::new();
            loop {
                let some = lines.next_of(self.at_once());
                if some.is_empty() {
                    break;
                }
                for u in some.iter().filter_map(|l| SignedLedgerUpdate::tlv_decode(l).ok()) {
                    let settled = (u.sequence_number as usize) < self.reader.settled();
                    if settled && self.holds(&u) && had.insert(u.sequence_number) {
                        all.extend(wanted(u));
                    }
                }
            }
            all.sort_by_key(|(u, _)| u.sequence_number);
        }
        all.extend(ledger.history.iter().cloned().filter_map(wanted));
        Ok(all)
    }

    /// What the verified chain says of locks and credits: `of` the updates in memory, newest word
    /// first, else of those that were settled.
    fn fact<T>(&self, of: impl Fn(&Facts) -> Option<T>) -> Option<T> {
        if let Some(all) = self.custody_updates() {
            return of(&Facts::of(&all));
        }
        let ledger = self.verified()?;
        of(&Facts::of(&ledger.history)).or_else(|| of(&self.facts))
    }

    /// Where `transfer_id` ended on the verified chain. `None`: it has not, as far as that goes.
    pub fn ended(&self, transfer_id: &[u8; 32]) -> Option<Ended> {
        self.fact(|f| f.ended(transfer_id))
    }

    /// The newest lock the verified chain ever had of `source`'s behind `script`.
    pub fn lock_behind(&self, source: &[u8; 16], script: &str) -> Option<[u8; 32]> {
        let key = lock_key(source, script);
        self.fact(|f| f.lock(&key))
    }

    /// Whether the verified chain credits the Lightning payment of `payment_hash`.
    pub fn credited(&self, payment_hash: &[u8; 32]) -> bool {
        self.fact(|f| f.credited(payment_hash).then_some(())).is_some()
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
        match self.ended(transfer_id)? {
            Ended::Completed(revealed) => revealed,
            Ended::Failed => None,
        }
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
    for s in read.iter().filter(|s| party(&s.update.operator_id) == *author) {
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

/// The log's lines, decoded from base64, from some byte on.
struct Lines(std::io::Lines<std::io::BufReader<std::fs::File>>);

impl Lines {
    fn open(path: &Path, from: u64) -> std::io::Result<Self> {
        use std::io::{BufRead, Seek};
        let mut f = std::fs::File::open(path)?;
        f.seek(std::io::SeekFrom::Start(from))?;
        Ok(Lines(std::io::BufReader::with_capacity(1 << 20, f).lines()))
    }

    /// The next `n` (fewer only at the end); one that is no base64 is left out.
    fn next_of(&mut self, n: usize) -> Vec<Vec<u8>> {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        let lines = self.0.by_ref().map_while(|l| l.ok());
        lines.filter_map(|l| BASE64.decode(l).ok()).take(n).collect()
    }
}

/// Where a line of the log is: its update's sequence, its first byte, its length.
type Place = (u64, u64, usize);

/// Where the updates in the log from byte `from` on are, by sequence, and where its last line ends.
fn index_of(path: &Path, from: u64) -> std::io::Result<(Vec<Place>, u64)> {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    use std::io::{BufRead, Seek};
    let mut f = std::fs::File::open(path)?;
    f.seek(std::io::SeekFrom::Start(from))?;
    let mut f = std::io::BufReader::with_capacity(1 << 20, f);
    let (mut places, mut at, mut line) = (Vec::new(), from, Vec::new());
    loop {
        line.clear();
        let read = f.read_until(b'\n', &mut line)?;
        if line.last() != Some(&b'\n') {
            break; // the end, or a line still being written
        }
        let update = BASE64.decode(line.trim_ascii()).ok();
        if let Some(u) = update.and_then(|b| SignedLedgerUpdate::tlv_decode(&b).ok()) {
            places.push((u.sequence_number, at, read));
        }
        at += read as u64;
    }
    places.sort_unstable();
    Ok((places, at))
}

/// The updates at `places`, decoded from base64.
fn read_at(path: &Path, places: &[Place]) -> std::io::Result<Vec<Vec<u8>>> {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    use std::os::unix::fs::FileExt;
    let f = std::fs::File::open(path)?;
    let mut lines = Vec::with_capacity(places.len());
    for &(_, at, length) in places {
        let mut line = vec![0; length];
        f.read_exact_at(&mut line, at)?;
        lines.extend(BASE64.decode(line.trim_ascii()).ok());
    }
    Ok(lines)
}

fn line_hash(encoded: &[u8]) -> [u8; 32] {
    use bitcoin::hashes::{sha256, Hash};
    sha256::Hash::hash(encoded).to_byte_array()
}

/// What a request does with the ledger's money, for [`LedgerView::flagged_refusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Paying {
    Deposit,
    Offer,
    Invoice,
    Exit,
}

impl Paying {
    fn name(self) -> &'static str {
        match self {
            Self::Deposit => "deposit",
            Self::Offer => "offer",
            Self::Invoice => "invoice",
            Self::Exit => "exit",
        }
    }
}

/// Whether to refuse paying into a flagged quorum: `DEPOSITS_REFUSE_FLAGGED_QUORUM=1`. Off otherwise: what
/// a wallet accepts as a ledger is a ruling (decisions 1 and 2), not the wallet's.
pub fn refuse_flagged_quorum() -> bool {
    std::env::var("DEPOSITS_REFUSE_FLAGGED_QUORUM").is_ok_and(|v| v == "1")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decisions 1 and 2 (the user's): behind a switch, off until ruled, a view refuses to pay into a
    /// quorum in force that seats a key nobody can show consented; an exit is never refused. (The
    /// vector's ledgers are the two-vault rules': of its warnings that one is read, as under DEP-23.)
    #[test]
    fn a_flagged_quorum_is_refused_to_pay_into_only_with_the_switch() {
        use deposits_core::TlvDecode;
        let path = format!("{}/../deposits-core/tests/vectors/seat_warnings.json", env!("CARGO_MANIFEST_DIR"));
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let view_of = |name: &str| {
            let c = v["cases"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap();
            let us: Vec<SignedLedgerUpdate> = (c["updates"].as_array().unwrap().iter())
                .map(|h| SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap())
                .collect();
            LedgerView::of(c["ledger_id"].as_str().unwrap(), &us)
        };
        assert!(!refuse_flagged_quorum(), "off unless asked");
        let run5 = view_of("a dispute winner seats its own second key and two strangers it holds");
        for what in [Paying::Deposit, Paying::Offer, Paying::Invoice, Paying::Exit] {
            assert_eq!(run5.flagged_refusal(what, false), None, "off: {what:?}");
        }
        for what in [Paying::Deposit, Paying::Offer, Paying::Invoice] {
            let why = run5.flagged_refusal(what, true).expect("on");
            assert!(why.contains("seq 13") && why.contains("nobody can show agreed"), "{why}");
        }
        assert_eq!(run5.flagged_refusal(Paying::Exit, true), None, "an exit is still signed");
        let twin = view_of("one party seated twice, 02x and 03x, the second seat never asked");
        assert!(twin.flagged_refusal(Paying::Deposit, true).is_some());
        let stranger = view_of("a dispute winner seats a stranger its chain staged without consent, beside former members");
        assert!(stranger.flagged_refusal(Paying::Offer, true).is_some());
        let honest = view_of("a dispute winner seats former members and an outsider that consented");
        assert_eq!(honest.flagged_refusal(Paying::Deposit, true), None);
    }

    /// A view of each of seat_warnings.json's chains says the warnings the vector gives, as sentences.
    #[test]
    fn a_view_says_what_the_quorums_it_holds_give_cause_to_think_about() {
        use deposits_core::TlvDecode;
        let path = format!("{}/../deposits-core/tests/vectors/seat_warnings.json", env!("CARGO_MANIFEST_DIR"));
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        for c in v["cases"].as_array().unwrap() {
            let us: Vec<SignedLedgerUpdate> = (c["updates"].as_array().unwrap().iter())
                .map(|h| SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap())
                .collect();
            let view = LedgerView::of(c["ledger_id"].as_str().unwrap(), &us);
            assert!(view.verified().is_some(), "{}", c["name"]);
            let lines = view.seat_warnings();
            let unconsented = |w: &&serde_json::Value| w["kind"] == "unconsented";
            let want = c["warnings"].as_array().unwrap().iter().filter(unconsented).count();
            assert_eq!(lines.len(), want, "{}: {lines:?}", c["name"]);
        }
    }

    /// The same warnings from a wallet that let go of all but the newest updates, and from one that
    /// starts again from what that one kept.
    #[test]
    fn a_kept_chain_gives_the_warnings_the_whole_of_it_does() {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        use deposits_core::TlvDecode;
        let path = format!("{}/../deposits-core/tests/vectors/seat_warnings.json", env!("CARGO_MANIFEST_DIR"));
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let mut let_go = 0;
        for c in v["cases"].as_array().unwrap() {
            let id = c["ledger_id"].as_str().unwrap();
            let bytes = |h: &serde_json::Value| hex::decode(h.as_str().unwrap()).unwrap();
            let us: Vec<Vec<u8>> = c["updates"].as_array().unwrap().iter().map(bytes).collect();
            let decoded: Vec<_> = us.iter().map(|b| SignedLedgerUpdate::tlv_decode(b).unwrap()).collect();
            let whole = LedgerView::of(id, &decoded).seat_warnings();
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir(dir.path().join("chains")).unwrap();
            let log: String = us.iter().map(|b| BASE64.encode(b) + "\n").collect();
            std::fs::write(dir.path().join(format!("chains/{id}.log")), log).unwrap();
            for start in ["judging the log", "started again", "and again"] {
                let mut view = LedgerView::empty(id);
                view.keep = 1;
                view.files = Some(Files::new(dir.path(), id));
                view.load();
                let held = view.verified().expect("verified").history.len();
                let_go += (held < us.len()) as usize;
                assert_eq!(view.seat_warnings(), whole, "{start}, {held} of {}: {}", us.len(), c["name"]);
            }
        }
        assert!(let_go >= 6, "updates were let go of: {let_go}");
    }

    /// What reading a long ledger costs: the first time, when it starts again, for each update more,
    /// and to ask for a lock it never had. Only when asked: `RECORDED=<updates in base64, one a
    /// line> TAKE=40000 KEEP=<a directory> cargo test --release -p deposits-wallet --lib
    /// recorded_ledger_cost -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn recorded_ledger_cost() {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        use std::io::{BufRead, Write};
        let path = std::env::var("RECORDED").unwrap();
        let take: usize = std::env::var("TAKE").unwrap().parse().unwrap();
        let dir = tempfile::tempdir_in(std::env::var("KEEP").unwrap()).unwrap();
        let memory = || {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let of = |k: &str| {
                let line = status.lines().find(|l| l.starts_with(k)).unwrap();
                line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() / 1024
            };
            format!("{} MB, {} at most", of("VmRSS"), of("VmHWM"))
        };
        // as the log of an older version: no state beside it
        std::fs::create_dir(dir.path().join("chains")).unwrap();
        let lines = std::io::BufReader::new(std::fs::File::open(path).unwrap()).lines();
        let clean = |l: String| l.trim_matches(['[', ']', ',', '"', ' ']).to_string();
        let mut lines = lines.map(|l| clean(l.unwrap())).filter(|l| !l.is_empty()).peekable();
        let first = BASE64.decode(lines.peek().unwrap()).unwrap();
        let id = SignedLedgerUpdate::tlv_decode(&first).unwrap().ledger_id_hex();
        let log = std::fs::File::create(dir.path().join(format!("chains/{id}.log"))).unwrap();
        let mut log = std::io::BufWriter::new(log);
        lines.by_ref().take(take).for_each(|l| writeln!(log, "{l}").unwrap());
        log.into_inner().unwrap();
        println!("before: {}", memory());
        for start in ["judging the log", "started again", "and again"] {
            let t = Instant::now();
            let mut view = LedgerView::empty(&id);
            view.files = Some(Files::new(dir.path(), &id));
            view.load();
            println!("{start}: {:?}; {}; {}", t.elapsed(), view.standing(), memory());
            let t = Instant::now();
            let found = view.lock_behind(&[7; 16], "sha256(no such)");
            println!("  a lock never made: {found:?} in {:?}", t.elapsed());
            let next = lines.by_ref().take(100).map(|l| BASE64.decode(l).unwrap()).collect::<Vec<_>>();
            let next = decode_authentic_all(&next);
            let (n, t) = (next.len(), Instant::now());
            next.into_iter().for_each(|u| drop(view.take(vec![u])));
            println!("  {n} more, one by one: {:?}; {}", t.elapsed(), view.standing());
        }
        for f in std::fs::read_dir(dir.path().join("chains")).unwrap() {
            let f = f.unwrap();
            println!("{:?}: {} KB", f.path().extension(), f.metadata().unwrap().len() / 1024);
        }
    }
}
