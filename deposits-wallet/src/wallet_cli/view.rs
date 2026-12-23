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
use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, Instant};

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
        view.refresh(transport).await;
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
        if let Err(e) = files.keep(kept, self.log) {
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
        // A minute of overlap: relays index by second and clocks differ.
        let since = self.newest.map(|t| t.saturating_sub(60));
        let mut reread = self.fetch(transport, since).await;
        reread |= self.lost_its_tip(transport).await;
        // Something is missing: asked for again after a while, less and less often.
        let due = self.reread.is_none_or(|(at, hold)| at.elapsed() >= hold);
        let missing = self.reader.missing(MISSING);
        if reread && since.is_some() || due && self.verified().is_none() && since.is_some() {
            self.fetch(transport, None).await;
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
            self.name_responders(transport).await;
            return;
        }
        if self.unanswered.is_none() {
            let longer = |(_, h): (Instant, Duration)| (h * 2).min(REREAD_AFTER * 16);
            self.reread = Some((Instant::now(), self.reread.map_or(REREAD_AFTER, longer)));
        }
        self.name_responders(transport).await;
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

    /// The ledger, if its chain was built.
    pub fn verified(&self) -> Option<&Ledger> {
        self.reader.ledger().as_ref().ok()
    }

    /// The ledger, or a refusal to do `what` on an unverified one.
    pub fn require(&self, what: &str) -> Result<&Ledger, Box<dyn std::error::Error>> {
        self.reader.ledger().as_ref().map_err(|why| {
            format!(
                "refusing to {what}: ledger {}... is UNVERIFIED ({why}). Nothing the relays \
                 returned for it is proven to be its chain.",
                &self.ledger_id[..16.min(self.ledger_id.len())]
            )
            .into()
        })
    }

    /// The sequence the ledger has reached at least, when updates before it are missing: the chain
    /// as far as it was read is the ledger's, and what became of anything since is not known.
    pub fn goes_on(&self) -> Option<u64> {
        self.reader.goes_on()
    }

    /// "verified through seq N", and whether that is not its end, or why not.
    pub fn standing(&self) -> String {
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
        self.reader.is_on_chain(&update.chain_hash())
    }

    /// The last update of the verified chain.
    pub fn last(&self) -> Option<&SignedLedgerUpdate> {
        self.reader.last()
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
        state
            .pending_transfers
            .values()
            .find(|t| want(t))
            .map(|t| t.transfer_id)
    }

    /// What the chain's `TransferComplete` of `transfer_id` revealed (its witness's first item).
    pub fn revealed(&self, transfer_id: &[u8; 32]) -> Option<[u8; 32]> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
