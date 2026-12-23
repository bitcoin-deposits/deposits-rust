//! What was published while we were not listening, and reads that say whether they finished.
//!
//! The pool's `fetch_events` answers `Ok` with whatever had come when its time ran out, when a
//! relay dropped, and, with nothing, when none was connected: a builder or a voter then took half a
//! dispute for the whole. Each relay is asked here by itself, which does say; and walked by itself,
//! since the oldest event of one relay's page says nothing of how far another's reached.

use super::*;
use deposits_core::messages::LedgerOperation;
use deposits_core::{SignedLedgerUpdate, TlvDecode};
use nostr_sdk::{Event, Filter, Kind, Timestamp};
use std::collections::{HashMap, HashSet};

/// How a walk through the stored events ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Walk {
    /// Every relay finished: there is no more.
    Done,
    /// As `Done`, but one second held more events than the relay gives at once: anyone can date as many
    /// as it likes beside another's, and what is hidden there was not seen.
    Crowded,
    /// The pages allowed were not enough.
    More,
    /// A relay did not finish a page, or none is connected.
    Cut,
}

/// Where a walk stops, of one relay.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pages: u32,
    events: usize,
    bytes: usize,
    /// How many are asked for first.
    first: usize,
}

impl Limits {
    /// The same, beginning with a whole page: for who has just had one of that relay quickly.
    pub(super) fn at_once(self) -> Self {
        Self {
            first: PAGE,
            ..self
        }
    }
}

impl From<u32> for Limits {
    fn from(pages: u32) -> Self {
        Self {
            pages,
            events: usize::MAX,
            bytes: usize::MAX,
            first: FIRST_PAGE,
        }
    }
}

/// LedgerOpen, QuorumBegin, DisputeEnter, DisputeAcquire, DisputeYield, DisputeArmed, ObligationRecord:
/// what a dispute is read from.
const DISPUTE_OPS: [u8; 7] = [1, 12, 54, 55, 56, 57, 106];
/// Read of one party to a dispute at most: events, and bytes of them. One that publishes more arms for
/// nothing there, and holds nobody up: the largest on record is 1,130 events, 1.1 MB, of one key on one
/// ledger (regtest, every copy counted).
pub(super) const MOST_OF_ONE: Limits = Limits {
    pages: 400,
    events: if cfg!(test) { 2_000 } else { 10_000 },
    bytes: 32_000_000,
    first: FIRST_PAGE,
};
/// Members asked by name whom only a QuorumBegin read in a flood seats. Any member can sign one that
/// names as many as it likes; those our replica knows are asked first.
pub(super) const MOST_LEARNED: usize = 64;
/// Read again from this long before the last finished read: clocks differ.
const OVERLAP_SECS: u64 = 600;
const PAGE: usize = 500;
/// Asked for first, four times as many each time one comes quickly, a quarter, and no more than that
/// again, after one that did not finish: a page of 500 events of a megabyte each never does, and whoever published them kept a quorum
/// from confiscating. Small first, since a relay goes on sending a page we gave up on.
const FIRST_PAGE: usize = 8;
/// No relay gives fewer than this of what it has.
const LEAST_CAP: usize = 100;
/// Pages a walk reads in a reading that has had its time all the same, so that each gets further.
const LEAST_PAGES: u32 = 4;

/// Walk the stored events matching `base` back from the newest, on every connected relay, handing
/// each page's new ones to `take` as it arrives.
pub(crate) async fn walk_events(
    client: &nostr_sdk::Client,
    base: &Filter,
    limits: impl Into<Limits>,
    page_timeout: std::time::Duration,
    mut take: impl FnMut(Event),
) -> Walk {
    let limits = limits.into();
    let mut seen: HashSet<nostr_sdk::EventId> = HashSet::new();
    let mut end = None;
    for relay in client.relays().await.into_values() {
        if !relay.is_connected() {
            continue;
        }
        let here = walk_relay(&relay, base, limits, page_timeout, |e| {
            if seen.insert(e.id) {
                take(e);
            }
        })
        .await;
        end = end.max(Some(here));
    }
    end.unwrap_or(Walk::Cut)
}

/// Relays (by url) seen to give fewer than [`LEAST_CAP`] events a page when asked for more, and
/// more after: the most they gave. Past a stranger's copies such a relay is not read whole in time,
/// and a judge says so.
pub(crate) fn small_pages() -> &'static std::sync::Mutex<HashMap<String, usize>> {
    static M: std::sync::OnceLock<std::sync::Mutex<HashMap<String, usize>>> = std::sync::OnceLock::new();
    M.get_or_init(Default::default)
}

/// Where the walks of one reading got to, by relay and filter, and until when it reads: kept with
/// what the reading read ([`Node::relay_for_judge`] keeps both, and drops both together), so the
/// next goes on from there. A stranger's copies in front of what is read are so paged through once,
/// not on every reading (regtest 1445c7f2's vector behind 100,000 copies, 2026-12-23).
#[derive(Clone, Debug, Default)]
pub(crate) struct Places {
    pub at: HashMap<String, Place>,
    pub until: Option<std::time::Instant>,
    /// Walks begun from a kept place in this reading, by key.
    pub resumed: HashSet<String>,
}

/// Where one walk got to: read to the end down to there from `since` on (none: from the start of
/// the relay's store), and the newest it has seen. A walk that went to the end reads from its newest
/// second on the next time; no more than that (an overlap of some minutes would be paged again on
/// every reading, and a stranger dates copies inside it as easily).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Place {
    pub since: Option<u64>,
    pub until: Option<u64>,
    pub newest: u64,
    /// The page size it ended with: the next starts there.
    pub page: usize,
}

tokio::task_local! {
    pub(crate) static PLACES: std::cell::RefCell<Places>;
}

/// The key a walk's place is kept by.
pub(crate) fn place_key(relay: &str, base: &Filter) -> String {
    format!("{relay} {}", nostr_sdk::JsonUtil::as_json(base))
}

/// [`walk_events`] on one relay: within a reading ([`PLACES`]), from where its last walk of `base`
/// there got to, and only while the reading has time; its place kept for the next.
pub(crate) async fn walk_relay(
    relay: &nostr_sdk::Relay,
    base: &Filter,
    limits: impl Into<Limits>,
    page_timeout: std::time::Duration,
    mut take: impl FnMut(Event),
) -> Walk {
    let key = place_key(relay.url().as_str(), base);
    let kept = PLACES.try_with(|p| {
        let p = p.borrow();
        (p.at.get(&key).copied(), p.until)
    });
    let Ok((place, until)) = kept else {
        return walk_relay_from(relay, base, limits, page_timeout, None, &|| false, take).await.0;
    };
    let late = move || until.is_some_and(|t| std::time::Instant::now() >= t);
    let place = place.unwrap_or_default();
    let resumed = place != Place::default();
    let mut newest = place.newest;
    let narrowed = match place.since {
        Some(t) => base.clone().since(Timestamp::from(t)),
        None => base.clone(),
    };
    let first = (place.page > 0).then_some(place.page);
    let ((end, at), page) = walk_relay_paged(relay, &narrowed, limits, page_timeout, place.until, first, &late, |e: Event| {
        newest = newest.max(e.created_at.as_u64());
        take(e)
    })
    .await;
    let _ = PLACES.try_with(|p| {
        let mut p = p.borrow_mut();
        if resumed {
            p.resumed.insert(key.clone());
        }
        let next = match (end, at) {
            // cut: as it was
            (Walk::Cut, _) => return,
            // part of the way: on from there, the next time
            (_, Some(t)) => Place { since: place.since, until: Some(t), newest, page },
            // to the end: what is newer, the next time
            (_, None) => Place { since: Some(newest), until: None, newest, page: 0 },
        };
        p.at.insert(key, next);
    });
    end
}

/// [`walk_relay`] from `start` down (a `created_at`, inclusive) rather than from the newest, until
/// `late` says so between pages; and where it got to: `None` when it went to the end (or was cut),
/// else the second the next walk goes on from.
pub(crate) async fn walk_relay_from(
    relay: &nostr_sdk::Relay,
    base: &Filter,
    limits: impl Into<Limits>,
    page_timeout: std::time::Duration,
    start: Option<u64>,
    late: &(dyn Fn() -> bool + Sync),
    mut take: impl FnMut(Event),
) -> (Walk, Option<u64>) {
    walk_relay_paged(relay, base, limits, page_timeout, start, None, late, &mut take).await.0
}

/// [`walk_relay_from`], asking for `first` events first (an earlier walk's last page size: one that
/// goes on from a kept place need not start small again); and the page size it ended with.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn walk_relay_paged(
    relay: &nostr_sdk::Relay,
    base: &Filter,
    limits: impl Into<Limits>,
    page_timeout: std::time::Duration,
    start: Option<u64>,
    first: Option<usize>,
    late: &(dyn Fn() -> bool + Sync),
    mut take: impl FnMut(Event),
) -> ((Walk, Option<u64>), usize) {
    let mut here: HashSet<nostr_sdk::EventId> = HashSet::new();
    let mut until: Option<u64> = start;
    let mut short: Option<usize> = None;
    let mut end = Walk::Done;
    let mut growing = false;
    let mut bytes = 0;
    let limits = limits.into();
    let (mut page, mut ceiling) = (first.unwrap_or(limits.first).max(1), PAGE);
    for n in 0..limits.pages {
        // a few pages at the least, however late: each reading gets further
        if n >= LEAST_PAGES && late() {
            return ((Walk::More, until), page);
        }
        let asked = page;
        let mut f = base.clone().limit(asked);
        if let Some(t) = until {
            f = f.until(Timestamp::from(t));
        }
        // One event comes soon or not at all: a relay that gives nothing is not waited for twice.
        let time = if asked == 1 {
            page_timeout / 3
        } else {
            page_timeout
        };
        let started = std::time::Instant::now();
        let got = relay
            .fetch_events(vec![f], time, nostr_sdk::FilterOptions::ExitOnEOSE)
            .await;
        let Ok(events) = got else {
            match until {
                // more of that second than fits in the time
                Some(t) if growing && t > 0 => {
                    (end, until, growing) = (Walk::Crowded, Some(t - 1), false);
                }
                _ if asked == 1 => return ((Walk::Cut, None), page),
                _ => {}
            }
            page = if asked <= FIRST_PAGE { 1 } else { asked / 4 };
            ceiling = page;
            continue;
        };
        growing = false;
        if started.elapsed() < page_timeout / 8 {
            page = (asked * 4).min(ceiling);
        }
        let Some(oldest) = events.iter().map(|e| e.created_at.as_u64()).min() else {
            return ((end, None), page);
        };
        let n = events.len();
        let one_second = events.iter().all(|e| e.created_at.as_u64() == oldest);
        let mut fresh = false;
        for e in events {
            if here.insert(e.id) {
                fresh = true;
                bytes += e.content.len();
                take(e);
            }
        }
        if let Some(most) = short.take().filter(|_| fresh) {
            let mut small = small_pages().lock().unwrap();
            let had = small.entry(relay.url().to_string()).or_insert(0);
            *had = (*had).max(most);
        }
        if asked >= LEAST_CAP && n < LEAST_CAP && n > 1 {
            short = Some(n);
        }
        if here.len() > limits.events || bytes > limits.bytes {
            return ((Walk::More, until.map(|t| t.min(oldest)).or(Some(oldest))), page);
        }
        until = match (fresh, until) {
            (true, _) => Some(oldest),
            // that second fills the page: ask for more of it, and go on below it when the relay gives no more
            (false, Some(t)) if one_second && n >= asked && asked < PAGE => {
                (page, growing) = ((asked * 4).min(PAGE), true);
                Some(t)
            }
            (false, Some(t)) if one_second && n > 1 && t > 0 => {
                if n >= LEAST_CAP {
                    end = Walk::Crowded;
                }
                Some(t - 1)
            }
            _ => return ((end, None), page),
        };
    }
    ((Walk::More, until), page)
}

pub(super) fn nostr_key(k: &bitcoin::secp256k1::PublicKey) -> Option<nostr_sdk::PublicKey> {
    nostr_sdk::PublicKey::from_slice(&k.x_only_public_key().0.serialize()).ok()
}

/// The quorum a `QuorumBegin` seats.
fn seated_by(u: &SignedLedgerUpdate) -> Vec<nostr_sdk::PublicKey> {
    match LedgerOperation::tlv_decode(&u.message) {
        Ok(LedgerOperation::QuorumBegin { quorum_members, .. }) => quorum_members
            .iter()
            .filter_map(|m| nostr_key(&m.pubkey))
            .collect(),
        _ => vec![],
    }
}

/// What [`Node::read_updates`] read.
pub(crate) struct Read {
    pub updates: Vec<SignedLedgerUpdate>,
    /// The newest `created_at` of an event that held one.
    pub newest: Option<u64>,
    pub end: Walk,
    /// Members that published more than we read of one.
    flooders: HashSet<nostr_sdk::PublicKey>,
    /// By whole encoding: a parity copy is kept until [`Node::read_updates`] keeps one of each.
    seen: HashSet<Vec<u8>>,
}

impl Default for Read {
    fn default() -> Self {
        Self {
            updates: Vec::new(),
            newest: None,
            end: Walk::Done,
            flooders: HashSet::new(),
            seen: HashSet::new(),
        }
    }
}

impl Node {
    pub(crate) const WHOLE_PAGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

    pub(super) async fn walk_updates(
        &self,
        ledger_id: &str,
        narrow: impl Fn(Filter) -> Filter,
        limits: impl Into<Limits>,
        into: &mut Read,
    ) -> Walk {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        let base = narrow(
            Filter::new()
                .kind(Kind::Custom(crate::nostr::KIND_LEDGER_UPDATE))
                .custom_tag(
                    crate::nostr::TAG_LEDGER_ID,
                    [crate::nostr::ledger_tag(ledger_id)],
                ),
        );
        walk_events(
            self.nostr.fetch_client(),
            &base,
            limits,
            Self::WHOLE_PAGE_TIMEOUT,
            |e| {
                let Ok(tlv) = BASE64.decode(&e.content) else {
                    return;
                };
                let Ok(u) = SignedLedgerUpdate::decode_authentic(&tlv) else {
                    return;
                };
                if !crate::nostr::update_is_of(&u, ledger_id) {
                    return;
                }
                into.newest = into.newest.max(Some(e.created_at.as_u64()));
                // By signer as well: disputants' entries at one sequence, from one fork point, carry
                // the same content (DEP-06 authorised confiscation, CI 2026-10-14).
                // By whole encoding: by (operator, content hash) a newer copy with a cosigner key's
                // parity byte flipped dropped the update itself (review 2026-12-22); copies are kept
                // once after ([`Self::read_updates`]).
                if into.seen.insert(deposits_core::TlvEncode::tlv_encode(&u))
                {
                    into.updates.push(u);
                }
            },
        )
        .await
    }

    /// Who sat on `ledger_id` or operated it, by its chain as our replica or `read` has it.
    fn seated_ever(
        &self,
        ledger_id: &str,
        read: &[SignedLedgerUpdate],
    ) -> HashSet<nostr_sdk::PublicKey> {
        self.parties_known(ledger_id, read)
            .iter()
            .filter_map(|k| nostr_sdk::PublicKey::from_slice(k).ok())
            .collect()
    }

    /// Every update of `ledger_id` a dispute is read from, custody settled, as
    /// [`Self::fetch_settled_updates`]; `Err` when the relays did not finish giving them, saying
    /// since when we wait. Whoever proposes or signs a spend that rests on who entered and armed
    /// reads it by this: built from part of a dispute, an honest confiscation leaves armers out,
    /// and its builder is accused (regtest 466c0c31, deec8c47).
    pub(crate) async fn fetch_dispute_whole(
        &self,
        ledger_id: &str,
    ) -> Result<Vec<SignedLedgerUpdate>, String> {
        let all = self.walk_dispute(ledger_id).await.map_err(|e| e.1)?;
        Ok(self.settled_updates(ledger_id, all).await)
    }

    /// [`Self::read_updates_as_given`], a parity copy kept as the update it copies: no reader picks
    /// the copy (DEP-02 "Keys are compared by x"). What the replica seats names the forms, as a
    /// whole read's LedgerOpen would: a window need not hold it.
    pub(crate) async fn read_updates(
        &self,
        ledger_id: &str,
        types: &[u8],
        since: Option<u64>,
    ) -> Read {
        let mut read = self.read_updates_as_given(ledger_id, types, since).await;
        let seats = self.held_seats(ledger_id);
        read.updates = deposits_core::acceptance::one_per_update_from(std::mem::take(&mut read.updates), &seats);
        read
    }

    /// The updates the relays hold of `ledger_id`, those of the operations `types` alone if any are
    /// given, from `since` on. Where there are more than the pages allowed, or one second holds more
    /// than a page, then those of a dispute or a rotation (or of `types`), and at last what each party
    /// to the ledger published, by its name: nobody's flood hides another's. How it ended is of the
    /// last of these. `Cut` still gives what came.
    async fn read_updates_as_given(
        &self,
        ledger_id: &str,
        types: &[u8],
        since: Option<u64>,
    ) -> Read {
        let mut read = Read::default();
        let from = |f: Filter| match since {
            Some(t) => f.since(Timestamp::from(t)),
            None => f,
        };
        let named: Vec<String> = match types {
            [] => DISPUTE_OPS.map(|t| t.to_string()).to_vec(),
            t => t.iter().map(|t| t.to_string()).collect(),
        };
        let typed = |f: Filter| from(f).custom_tag(crate::nostr::TAG_OP_TYPE, named.clone());
        let pages = Self::RELAY_FETCH_MAX_PAGES;
        let unseen = |end| matches!(end, Walk::More | Walk::Crowded);
        read.end = if types.is_empty() {
            self.walk_updates(ledger_id, from, pages, &mut read).await
        } else {
            Walk::More
        };
        // A deep ledger is longer than the pages allowed: the dispute's own updates must be whole.
        if unseen(read.end) {
            read.end = self.walk_updates(ledger_id, typed, pages, &mut read).await;
        }
        if !unseen(read.end) {
            return read;
        }
        // Anyone may publish as many of those as it likes: then its members' by name. Whom the ledger's
        // chain seats, as our replica or what came here has it, or a QuorumBegin of one of those. None
        // known, nothing was read.
        let mut asked = HashSet::new();
        let mut ask: std::collections::VecDeque<_> =
            self.seated_ever(ledger_id, &read.updates).into_iter().collect();
        let most = ask.len() + MOST_LEARNED;
        read.end = if ask.is_empty() {
            Walk::Cut
        } else {
            Walk::Done
        };
        while let Some(k) = ask.pop_front() {
            if asked.len() >= most || !asked.insert(k) {
                continue;
            }
            let by_k = |f: Filter| typed(f).author(k);
            let one = self
                .walk_updates(ledger_id, by_k, MOST_OF_ONE, &mut read)
                .await;
            if one == Walk::More {
                read.flooders.insert(k);
            } else {
                read.end = read.end.max(one);
            }
            // what it signed may have come before, from everyone's
            let of_k = |u: &&SignedLedgerUpdate| nostr_key(&u.operator_id) == Some(k);
            ask.extend(read.updates.iter().filter(of_k).flat_map(seated_by));
        }
        read
    }

    /// [`Self::fetch_dispute_whole`], custody not yet settled; `Err` with what came.
    pub(crate) async fn walk_dispute(
        &self,
        ledger_id: &str,
    ) -> Result<Vec<SignedLedgerUpdate>, (Vec<SignedLedgerUpdate>, String)> {
        self.walk_dispute_of(ledger_id, &[]).await
    }

    /// [`Self::walk_dispute`], of the dispute's own updates alone.
    pub(crate) async fn walk_dispute_ops(
        &self,
        ledger_id: &str,
    ) -> Result<Vec<SignedLedgerUpdate>, (Vec<SignedLedgerUpdate>, String)> {
        self.walk_dispute_of(ledger_id, &DISPUTE_OPS).await
    }

    async fn walk_dispute_of(
        &self,
        ledger_id: &str,
        types: &[u8],
    ) -> Result<Vec<SignedLedgerUpdate>, (Vec<SignedLedgerUpdate>, String)> {
        let Read {
            updates: mut all,
            end,
            flooders,
            ..
        } = self.read_updates(ledger_id, types, None).await;
        // Builder and voters stop at different points of a flood: neither counts its arm. Its entry
        // still gives the dispute its shape.
        if !flooders.is_empty() {
            tracing::warn!(
                "dispute {}: more than we read published by {:?}, whose arms count for nothing",
                ledger_tag_of(ledger_id),
                flooders
            );
            let flooded = |u: &SignedLedgerUpdate| {
                let k = u.operator_id.x_only_public_key().0.serialize();
                flooders.iter().any(|f| f.to_bytes() == k)
            };
            all.retain(|u| !(deposits_core::vault_spend::op_is(&u.message, 57) && flooded(u)));
        }
        // a member's own crowd hides only its own
        if end <= Walk::Crowded {
            let waited = self.dispute_waits.lock().unwrap().remove(ledger_id);
            if let Some(since) = waited {
                tracing::info!(
                    "dispute {}: read whole from the relays, waited since {}",
                    ledger_tag_of(ledger_id),
                    Timestamp::from(since).to_human_datetime()
                );
            }
            return Ok(all);
        }
        let since = *self
            .dispute_waits
            .lock()
            .unwrap()
            .entry(ledger_id.to_string())
            .or_insert_with(|| Timestamp::now().as_u64());
        let why = format!(
            "the relays have not finished giving us the dispute (waiting since {})",
            Timestamp::from(since).to_human_datetime()
        );
        tracing::warn!(
            "dispute {}: {}; proposing and signing nothing",
            ledger_tag_of(ledger_id),
            why
        );
        Err((all, why))
    }

    /// The fraud proofs published about the ledgers we hold since the last such read that finished,
    /// handled as if they had just arrived. The live subscription starts seconds before it is made,
    /// so one sent while we were down or cut off was never seen. The mark moves only when every read
    /// finished, and is on disk. Updates are fetched where a dispute is read, and challenges by
    /// [`Self::answer_spend_challenges`].
    pub(crate) async fn read_missed_proofs(&self) -> bool {
        let file = self.data_dir.join("read_through");
        let mark: Option<u64> = std::fs::read_to_string(&file)
            .ok()
            .and_then(|s| s.trim().parse().ok());
        let now = Timestamp::now().as_u64();
        let ids: Vec<String> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers.keys().filter(|k| k.len() == 64).cloned().collect()
        };
        let mut whole = true;
        for batch in ids.chunks(40) {
            let mut f = Filter::new()
                .kind(Kind::Custom(deposits_nostr::KIND_FRAUD_PROOF))
                .custom_tag(
                    crate::nostr::TAG_LEDGER_ID,
                    batch.iter().map(|id| crate::nostr::ledger_tag(id)),
                );
            if let Some(m) = mark {
                f = f.since(Timestamp::from(m.saturating_sub(OVERLAP_SECS)));
            }
            let mut proofs = Vec::new();
            let end = walk_events(
                self.nostr.fetch_client(),
                &f,
                Self::RELAY_FETCH_MAX_PAGES,
                Self::WHOLE_PAGE_TIMEOUT,
                |e| {
                    if let Ok(p) = self.nostr.process_fraud_proof(&e) {
                        proofs.push(p);
                    }
                },
            )
            .await;
            whole &= end == Walk::Done;
            for p in proofs {
                // it would only be dropped, and counted as handled before we were seated
                if !self.is_quorum_member_of_ledger(&p.broadcast.proof.ledger_id) {
                    continue;
                }
                // by all it says: the proof's hash leaves the signatures out, and a spoiled copy of it,
                // published first, must not stand for the good one
                let key = {
                    use bitcoin::hashes::{sha256, Hash};
                    let json =
                        serde_json::to_vec(&p.broadcast).expect("a broadcast has a JSON form");
                    sha256::Hash::hash(&json).to_string()
                };
                let new = self.missed_proofs_handled.lock().unwrap().insert(key);
                if new {
                    Box::pin(self.judge_in_time(p.clone())).await;
                }
                // one that takes long is judged beside the loop: until then a restart reads it again
                whole &= !self.awaits_judgement(&p.broadcast);
            }
        }
        if whole && self.parked_fraud_proofs.lock().unwrap().len() > 0 {
            // They wait in memory for a verdict. Down before there is one, we read them again.
            tracing::debug!(
                "fraud proofs wait for a verdict: what is read through stays at {mark:?}"
            );
        } else if whole {
            let _ = std::fs::write(&file, now.to_string());
        } else {
            tracing::warn!("the fraud proofs published since {mark:?} are not all read and judged yet; asking again");
        }
        whole
    }
}

fn ledger_tag_of(id: &str) -> &str {
    &id[..8.min(id.len())]
}
