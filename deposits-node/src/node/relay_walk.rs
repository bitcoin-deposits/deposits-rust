//! A walk back through what the relay holds of one ledger (`Node::reimport_joined_ledger`), kept
//! when it is cut short.
//!
//! A deep ledger is hundreds of thousands of updates, each fetched and its signatures checked. The
//! walk runs under its caller's time limit, and one that ran out of time lost every page and began
//! again, so a ledger too deep for the limit was never read at all.
//!
//! Kept pages are part of a fetch and go nowhere but into the next walk of the same ledger, which
//! still reads on to where one in a single run ends. [`Walk::finish`] alone hands updates over, and
//! a walk that was cut short never gets to it.

use deposits_core::SignedLedgerUpdate;
use nostr_sdk::EventId;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long an unfinished walk's pages are kept.
const KEPT_FOR: Duration = Duration::from_secs(600);
/// How many updates unfinished walks keep between them: about one of the deepest ledgers.
const KEPT_UPDATES: usize = 300_000;
/// A message longer than this is a large one. The longest of 9.3 million on record is 12,944 bytes.
const LARGE: usize = 16 << 10;
/// How many bytes of large updates one walk holds, and unfinished walks between them.
const LARGE_BYTES: usize = 256 << 20;
/// Pages a walk reads before it counts as deep.
const SHALLOW_PAGES: u32 = 3;
/// Deep walks at once, in the node.
const DEEP_WALKS: usize = 3;
/// Ledgers of those who ask for our consent, read at once.
const ASKERS: usize = 8;
/// How long one of them keeps its place before it goes to the back of the queue.
pub(crate) const ASKER_TURN: Duration = Duration::from_secs(6);
/// Threads one page's signatures are checked on.
const VERIFY_THREADS: usize = 8;

/// What a walk has read. Keyed on event ids: an update's hashes do not cover its cosignatures, so
/// two different events can share them.
#[derive(Default)]
struct Read {
    seen: HashSet<EventId>,
    updates: Vec<SignedLedgerUpdate>,
    /// What the large ones among them take ([`large`]).
    large: usize,
    dropped: usize,
    pages: u32,
    /// The `until` the next page is asked with.
    next: Option<u64>,
}

/// The bytes of `u` that count against [`LARGE_BYTES`]: its message's, if it is a large one.
fn large(u: &SignedLedgerUpdate) -> usize {
    Some(u.message.len()).filter(|n| *n > LARGE).unwrap_or(0)
}

/// Leave out of `updates` the largest, until the large ones take `most` bytes or less; and what
/// they take then.
///
/// Anyone can publish under a ledger's tag updates they sign themselves, each up to what a relay
/// accepts (4 MB), and a walk holds all it reads: the node's memory was theirs to fill. There is no
/// rule on how large an update may be, so each is read, and only what is held of them is bounded.
/// The small ones are not: the heaviest ledger on record takes 1.8 GiB of them.
fn hold_at_most(updates: &mut Vec<SignedLedgerUpdate>, most: usize) -> usize {
    let mut held: usize = updates.iter().map(large).sum();
    if held <= most {
        return held;
    }
    let mut by_size: Vec<usize> = (0..updates.len()).collect();
    by_size.sort_by_key(|i| std::cmp::Reverse(large(&updates[*i])));
    let mut out = std::collections::HashSet::new();
    for i in by_size {
        if held <= most {
            break;
        }
        held -= large(&updates[i]);
        out.insert(i);
    }
    tracing::warn!(
        "a ledger's large updates on the relay are more than we hold: {} left out",
        out.len()
    );
    let mut at = 0;
    updates.retain(|_| {
        at += 1;
        !out.contains(&(at - 1))
    });
    held
}

pub(crate) struct Walks {
    kept: Mutex<HashMap<String, (Instant, Read)>>,
    deep: tokio::sync::Semaphore,
    /// The walks of those who ask for our consent ([`crate::Node::follow_asker`]).
    pub(crate) askers: tokio::sync::Semaphore,
    /// The ledgers being followed for them: one walk each.
    followed: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    #[cfg(test)]
    pub(crate) pages_read: std::sync::atomic::AtomicU32,
}

impl Default for Walks {
    fn default() -> Self {
        Walks {
            kept: Default::default(),
            deep: tokio::sync::Semaphore::new(DEEP_WALKS),
            askers: tokio::sync::Semaphore::new(ASKERS),
            followed: Default::default(),
            #[cfg(test)]
            pages_read: Default::default(),
        }
    }
}

pub(crate) struct Walk<'a> {
    walks: &'a Walks,
    ledger_id: String,
    read: Read,
    /// An earlier walk's pages, until this one, from the top, has come down to them: what was
    /// published since lies above them.
    below: Option<Read>,
    deep: Option<tokio::sync::SemaphorePermit<'a>>,
    finished: bool,
}

impl Walks {
    pub(crate) fn begin(&self, ledger_id: &str) -> Walk<'_> {
        Walk {
            walks: self,
            ledger_id: ledger_id.to_string(),
            read: Read::default(),
            below: self.take(ledger_id),
            deep: None,
            finished: false,
        }
    }

    fn take(&self, ledger_id: &str) -> Option<Read> {
        let mut kept = self.kept.lock().unwrap();
        kept.retain(|_, (at, _)| at.elapsed() < KEPT_FOR);
        kept.remove(ledger_id).map(|(_, r)| r)
    }

    fn keep(&self, ledger_id: &str, read: Read) {
        let mut kept = self.kept.lock().unwrap();
        kept.insert(ledger_id.to_string(), (Instant::now(), read));
        kept.retain(|_, (at, _)| at.elapsed() < KEPT_FOR);
        while kept.len() > 1
            && (kept.values().map(|(_, r)| r.updates.len()).sum::<usize>() > KEPT_UPDATES
                || kept.values().map(|(_, r)| r.large).sum::<usize>() > LARGE_BYTES)
        {
            let oldest = kept.iter().min_by_key(|(_, (at, _))| *at);
            let Some(oldest) = oldest.map(|(id, _)| id.clone()) else {
                break;
            };
            kept.remove(&oldest);
        }
    }

    /// Wait until nobody else follows `ledger_id` for an asker.
    pub(crate) async fn follow(&self, ledger_id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let turn = {
            let mut followed = self.followed.lock().unwrap();
            followed.retain(|_, t| Arc::strong_count(t) > 1);
            followed.entry(ledger_id.to_string()).or_default().clone()
        };
        turn.lock_owned().await
    }

    /// Whether a walk of `ledger_id` was cut short with pages to go on from.
    pub(crate) fn unfinished(&self, ledger_id: &str) -> bool {
        self.kept.lock().unwrap().contains_key(ledger_id)
    }

    /// Forget what has expired (called now and then: no walk may come to do it).
    pub(crate) fn expire(&self) {
        self.kept
            .lock()
            .unwrap()
            .retain(|_, (at, _)| at.elapsed() < KEPT_FOR);
    }
}

impl Walk<'_> {
    /// Wait for a place among the deep walks, once this has read more than a shallow one does.
    pub(crate) async fn pace(&mut self) {
        if self.deep.is_none() && self.read.pages >= SHALLOW_PAGES {
            self.deep = self.walks.deep.acquire().await.ok();
        }
    }

    pub(crate) fn is_new(&self, id: &EventId) -> bool {
        !self.read.seen.contains(id) && !self.below.as_ref().is_some_and(|b| b.seen.contains(id))
    }

    /// Check a page's new updates and add them. `ids`: every event of the page. Nothing of a page
    /// counts as read until its updates are checked and here: the caller may be dropped at the
    /// await. `Some(until)`: the page reached an earlier walk's, and that is where it stopped.
    pub(crate) async fn add(
        &mut self,
        ids: Vec<EventId>,
        updates: Vec<SignedLedgerUpdate>,
    ) -> Option<u64> {
        let (verified, dropped) = drop_unverified_off(updates).await;
        let met = (self.below.as_ref()).is_some_and(|b| ids.iter().any(|id| b.seen.contains(id)));
        self.read.seen.extend(ids);
        self.read.large += verified.iter().map(large).sum::<usize>();
        self.read.updates.extend(verified);
        self.read.dropped += dropped;
        self.hold_at_most(LARGE_BYTES);
        self.read.pages += 1;
        #[cfg(test)]
        (self.walks.pages_read).fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if !met {
            return None;
        }
        let below = self.below.take()?;
        self.read.seen.extend(below.seen);
        self.read.updates.extend(below.updates);
        self.read.large += below.large;
        self.hold_at_most(LARGE_BYTES);
        self.read.dropped += below.dropped;
        self.read.pages += below.pages;
        self.read.next = below.next;
        self.read.next
    }

    fn hold_at_most(&mut self, most: usize) {
        if self.read.large > most {
            let before = self.read.updates.len();
            self.read.large = hold_at_most(&mut self.read.updates, most);
            self.read.dropped += before - self.read.updates.len();
        }
    }

    /// The next page is asked with `until`.
    pub(crate) fn next(&mut self, until: u64) {
        self.read.next = Some(until);
    }

    pub(crate) fn updates(&self) -> &[SignedLedgerUpdate] {
        &self.read.updates
    }

    pub(crate) fn pages(&self) -> u32 {
        self.read.pages
    }

    /// The walk is over: its updates, and how many more did not verify.
    pub(crate) fn finish(mut self) -> (Vec<SignedLedgerUpdate>, usize) {
        self.finished = true;
        let read = std::mem::take(&mut self.read);
        (read.updates, read.dropped)
    }
}

impl Drop for Walk<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        // Short of the earlier walk's pages, ours would leave a gap above them.
        let read = match self.below.take() {
            Some(below) => below,
            None => std::mem::take(&mut self.read),
        };
        if read.next.is_some() && !read.updates.is_empty() {
            self.walks.keep(&self.ledger_id, read);
        }
    }
}

/// [`drop_unverified`], off the async workers.
pub(crate) async fn drop_unverified_off(
    updates: Vec<SignedLedgerUpdate>,
) -> (Vec<SignedLedgerUpdate>, usize) {
    match tokio::task::spawn_blocking(move || drop_unverified(updates)).await {
        Ok(r) => r,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

/// `updates`, in their order, less every one that is not authentic
/// (`SignedLedgerUpdate::verify_authentic`), and how many that dropped. A reimport takes updates from
/// the relay, where anyone can publish under a ledger's tag, and `best_chain_from_genesis` links on
/// `previous_hash` and prefers the deeper branch. Fork updates signed by a disputant verify against
/// the disputant's key, so they pass.
///
/// A branch validly self-signed by a stranger key (`operator_id` = the stranger) passes here too.
/// Who may write the ledger and how many must cosign depend on its state: the walk's candidate is
/// judged by `LedgerConformanceValidator` (`deposits_core::acceptance`), and an update it refuses
/// is excluded and the walk re-run.
pub(crate) fn drop_unverified(
    updates: Vec<SignedLedgerUpdate>,
) -> (Vec<SignedLedgerUpdate>, usize) {
    let authentic = |us: &[SignedLedgerUpdate]| -> Vec<bool> {
        us.iter().map(|u| u.verify_authentic().is_ok()).collect()
    };
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let threads = (updates.len() / 32).clamp(1, VERIFY_THREADS.min(cores));
    let ok: Vec<bool> = if threads == 1 {
        authentic(&updates)
    } else {
        std::thread::scope(|s| {
            let parts: Vec<_> = updates
                .chunks(updates.len().div_ceil(threads))
                .map(|c| s.spawn(move || authentic(c)))
                .collect();
            (parts.into_iter())
                .flat_map(|p| p.join().expect("verify_authentic does not panic"))
                .collect()
        })
    };
    let before = updates.len();
    let kept: Vec<_> = (updates.into_iter().zip(ok))
        .filter_map(|(u, ok)| ok.then_some(u))
        .collect();
    let dropped = before - kept.len();
    (kept, dropped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};

    fn updates(n: u64) -> Vec<SignedLedgerUpdate> {
        let secp = Secp256k1::new();
        let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[7; 32]).unwrap());
        let mut prev = [0; 32];
        let mut all = Vec::new();
        for seq in 0..n {
            let mut u = SignedLedgerUpdate {
                message: vec![seq as u8; 3],
                message_type: 0x8001,
                operator_id: kp.public_key(),
                ledger_id: [9; 32],
                sequence_number: seq,
                previous_hash: prev,
                content_hash: [0; 32],
                block_height: 100,
                block_hash: [0; 32],
                operator_signature: [0; 64],
                cosignatures: Vec::new(),
            };
            u.content_hash = u.compute_hash();
            let digest = Message::from_digest(u.operator_digest());
            u.operator_signature = secp.sign_schnorr_no_aux_rand(&digest, &kp).serialize();
            prev = u.chain_hash();
            all.push(u);
        }
        all
    }

    fn event_id(seq: u64) -> EventId {
        let mut b = [0; 32];
        b[..8].copy_from_slice(&seq.to_be_bytes());
        EventId::from_byte_array(b)
    }

    fn seqs(us: &[SignedLedgerUpdate]) -> Vec<u64> {
        us.iter().map(|u| u.sequence_number).collect()
    }

    /// The relay's page of `us` from sequence `top` down to `low`, as the walk reads it: an update is
    /// published at second `seq`.
    async fn page(w: &mut Walk<'_>, us: &[SignedLedgerUpdate], top: u64, low: u64) -> Option<u64> {
        w.pace().await;
        let ids: Vec<_> = (low..=top).rev().map(event_id).collect();
        let new = (low..=top)
            .rev()
            .filter(|s| w.is_new(&event_id(*s)))
            .map(|s| us[s as usize].clone())
            .collect();
        let resumed = w.add(ids, new).await;
        if resumed.is_none() {
            w.next(low);
        }
        resumed
    }

    /// On several threads as on one: the order of the relay's page, less what does not verify.
    #[test]
    fn a_page_checked_in_parts_keeps_its_order_and_loses_the_forged() {
        let mut us = updates(1000);
        let forged = [0, 31, 32, 499, 500, 998, 999];
        for i in forged {
            us[i].operator_signature[5] ^= 1;
        }
        for n in [0, 1, 31, 33, 65, 1000] {
            let (kept, dropped) = drop_unverified(us[..n].to_vec());
            let want: Vec<u64> = (0..n as u64)
                .filter(|s| !forged.contains(&(*s as usize)))
                .collect();
            assert_eq!((seqs(&kept), dropped), (want.clone(), n - want.len()));
        }
    }

    /// Cut short, a walk leaves what it read; the next comes down from the top to it and goes on
    /// below, with each update once. One cut before it got there leaves the older pages alone, not
    /// a gap above them.
    #[tokio::test]
    async fn a_walk_cut_short_is_gone_on_with() {
        let us = updates(120);
        let walks = Walks::default();
        {
            let mut w = walks.begin("a");
            assert_eq!(page(&mut w, &us, 89, 80).await, None);
            assert_eq!(page(&mut w, &us, 80, 60).await, None);
        }
        {
            // thirty more since: cut again with ten of them read
            let mut w = walks.begin("a");
            assert_eq!(page(&mut w, &us, 119, 110).await, None);
        }
        assert!(walks.begin("b").below.is_none());
        let mut w = walks.begin("a");
        assert_eq!(page(&mut w, &us, 119, 100).await, None);
        assert_eq!(
            page(&mut w, &us, 100, 85).await,
            Some(60),
            "met the first walk's"
        );
        assert_eq!(page(&mut w, &us, 60, 0).await, None);
        let (all, dropped) = w.finish();
        let mut got = seqs(&all);
        got.sort();
        assert_eq!((got, dropped), ((0..120).collect(), 0));
        assert!(
            walks.begin("a").below.is_none(),
            "a finished walk leaves nothing"
        );
    }

    /// Dropped while its page's signatures are being checked, a walk has not read that page.
    #[tokio::test]
    async fn a_page_not_yet_checked_is_read_again() {
        let us = updates(400);
        let walks = Walks::default();
        {
            let mut w = walks.begin("a");
            page(&mut w, &us, 399, 390).await;
            let cut = page(&mut w, &us, 390, 10);
            assert!(tokio::time::timeout(Duration::ZERO, cut).await.is_err());
        }
        let mut w = walks.begin("a");
        assert_eq!(page(&mut w, &us, 399, 395).await, Some(390));
        assert!(w.is_new(&event_id(389)));
        assert_eq!(seqs(w.updates()).len(), 10);
    }

    /// Three walks at once may be deep; another waits for one of them, and a short one never waits.
    #[tokio::test]
    async fn deep_walks_take_turns_and_short_ones_do_not_wait() {
        let walks = Walks::default();
        let mut deep: Vec<_> = (0..=DEEP_WALKS)
            .map(|i| walks.begin(&i.to_string()))
            .collect();
        for w in &mut deep {
            w.read.pages = SHALLOW_PAGES;
        }
        let mut last = deep.pop().unwrap();
        for w in &mut deep {
            w.pace().await;
        }
        let soon = Duration::from_millis(50);
        assert!(tokio::time::timeout(soon, last.pace()).await.is_err());
        walks.begin("short").pace().await;
        deep.pop();
        last.pace().await;
        assert!(last.deep.is_some());
    }

    /// What unfinished walks keep is bounded in size.
    /// Large updates, a stranger's, leave a walk before any other; the ledger's own stay.
    #[tokio::test]
    async fn large_updates_are_held_to_a_bound() {
        let chain = updates(50);
        let mut all = chain.clone();
        for (i, n) in [60_000, 90_000, 70_000, 90_000].into_iter().enumerate() {
            let mut u = chain[i].clone();
            u.message = vec![7; n];
            all.insert(i * 10, u);
        }
        let mut held = all.clone();
        assert_eq!(hold_at_most(&mut held, 310_000), 310_000, "all of them fit");
        assert_eq!(held, all);
        assert_eq!(hold_at_most(&mut held, 130_000), 130_000);
        assert_eq!(held.len(), 52, "the two largest are left out, though equal");
        assert_eq!(hold_at_most(&mut held, 10), 0);
        assert_eq!(held, chain, "nothing else is, whatever it takes, and the order stays");
    }

    #[test]
    fn unfinished_walks_keep_a_bounded_number_of_updates() {
        let walks = Walks::default();
        let u = updates(1).remove(0);
        for id in ["a", "b"] {
            let updates = vec![u.clone(); KEPT_UPDATES / 2 + 1];
            let next = Some(1);
            walks.keep(
                id,
                Read {
                    updates,
                    next,
                    ..Default::default()
                },
            );
        }
        assert!(walks.take("a").is_none() && walks.take("b").is_some());
    }
}
