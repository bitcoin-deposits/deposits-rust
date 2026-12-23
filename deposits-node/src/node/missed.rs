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
use std::collections::HashSet;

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
}

impl From<u32> for Limits {
    fn from(pages: u32) -> Self {
        Self {
            pages,
            events: usize::MAX,
            bytes: usize::MAX,
        }
    }
}

/// QuorumBegin, DisputeEnter, DisputeAcquire, DisputeYield, DisputeArmed: what a dispute is read from.
const DISPUTE_OPS: [u8; 5] = [12, 54, 55, 56, 57];
/// Read of one party to a dispute at most: events, and bytes of them. One that publishes more arms for
/// nothing there, and holds nobody up: the largest on record is 1,130 events, 1.1 MB, of one key on one
/// ledger (regtest, every copy counted).
const MOST_OF_ONE: Limits = Limits {
    pages: 400,
    events: if cfg!(test) { 2_000 } else { 10_000 },
    bytes: 32_000_000,
};
/// Read again from this long before the last finished read: clocks differ.
const OVERLAP_SECS: u64 = 600;
const PAGE: usize = 500;
/// Asked for first, four times as many each time one comes quickly, a quarter, and no more than that
/// again, after one that did not finish: a page of 500 events of a megabyte each never does, and whoever published them kept a quorum
/// from confiscating. Small first, since a relay goes on sending a page we gave up on.
const FIRST_PAGE: usize = 8;
/// No relay gives fewer than this of what it has.
const LEAST_CAP: usize = 100;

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
        if here == Walk::Cut {
            return Walk::Cut;
        }
        end = end.max(Some(here));
    }
    end.unwrap_or(Walk::Cut)
}

/// [`walk_events`] on one relay.
pub(crate) async fn walk_relay(
    relay: &nostr_sdk::Relay,
    base: &Filter,
    limits: impl Into<Limits>,
    page_timeout: std::time::Duration,
    mut take: impl FnMut(Event),
) -> Walk {
    let mut here: HashSet<nostr_sdk::EventId> = HashSet::new();
    let mut until: Option<u64> = None;
    let mut end = Walk::Done;
    let (mut page, mut ceiling) = (FIRST_PAGE, PAGE);
    let mut growing = false;
    let mut bytes = 0;
    let limits = limits.into();
    for _ in 0..limits.pages {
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
                _ if asked == 1 => return Walk::Cut,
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
            return end;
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
        if here.len() > limits.events || bytes > limits.bytes {
            return Walk::More;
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
            _ => return end,
        };
    }
    Walk::More
}

impl Node {
    pub(crate) const WHOLE_PAGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

    async fn walk_updates(
        &self,
        ledger_id: &str,
        narrow: impl Fn(Filter) -> Filter,
        limits: impl Into<Limits>,
        into: &mut Vec<SignedLedgerUpdate>,
        seen: &mut HashSet<([u8; 33], [u8; 32])>,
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
                if crate::nostr::update_is_of(&u, ledger_id)
                    && seen.insert((u.operator_id.serialize(), u.content_hash))
                {
                    into.push(u);
                }
            },
        )
        .await
    }

    /// Who our replica says `ledger_id` has seated or been operated by.
    fn seated_ever(&self, ledger_id: &str) -> HashSet<nostr_sdk::PublicKey> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        let Some(l) = ledgers.get(ledger_id) else {
            return HashSet::new();
        };
        let l = l.read().unwrap();
        let mut keys: HashSet<bitcoin::secp256k1::PublicKey> = HashSet::new();
        for u in &l.history {
            keys.insert(u.operator_id);
            if let Ok(LedgerOperation::QuorumBegin { quorum_members, .. }) =
                LedgerOperation::tlv_decode(&u.message)
            {
                keys.extend(quorum_members.iter().map(|m| m.pubkey));
            }
        }
        keys.into_iter()
            .filter_map(|k| {
                nostr_sdk::PublicKey::from_slice(&k.x_only_public_key().0.serialize()).ok()
            })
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
        let (mut all, mut seen) = (Vec::new(), HashSet::new());
        let mut flooders: HashSet<nostr_sdk::PublicKey> = HashSet::new();
        let mut end = self
            .walk_updates(
                ledger_id,
                |f| f,
                Self::RELAY_FETCH_MAX_PAGES,
                &mut all,
                &mut seen,
            )
            .await;
        let unseen = |end| matches!(end, Walk::More | Walk::Crowded);
        // A deep ledger is longer than the pages allowed: the dispute's own updates must be whole.
        if unseen(end) {
            // what each signed and what was re-sent of others' (DEP-03 §"When builder and voter hold
            // different arms"): of one key, its own acts by themselves, and what it re-sent apart
            let own = DISPUTE_OPS.map(|o| o.to_string());
            let resent = DISPUTE_OPS.map(crate::nostr::resent_label);
            let typed = |f: Filter| f.custom_tag(crate::nostr::TAG_OP_TYPE, crate::nostr::labels_with_resent(&DISPUTE_OPS));
            end = self
                .walk_updates(
                    ledger_id,
                    typed,
                    Self::RELAY_FETCH_MAX_PAGES,
                    &mut all,
                    &mut seen,
                )
                .await;
            // Anyone may publish as many of those as it likes: then its members' by name.
            if unseen(end) {
                end = Walk::Done;
                for k in self.seated_ever(ledger_id) {
                    let one = self
                        .walk_updates(
                            ledger_id,
                            |f| f.custom_tag(crate::nostr::TAG_OP_TYPE, own.clone()).author(k),
                            MOST_OF_ONE,
                            &mut all,
                            &mut seen,
                        )
                        .await;
                    if one == Walk::More {
                        flooders.insert(k);
                    } else {
                        end = end.max(one);
                    }
                    // What it re-sent, as far as the same limit: past it the reading ends and takes no
                    // arm away, and an arm counts only with its whole chain, under any key.
                    let again = self
                        .walk_updates(
                            ledger_id,
                            |f| f.custom_tag(crate::nostr::TAG_OP_TYPE, resent.clone()).author(k),
                            MOST_OF_ONE,
                            &mut all,
                            &mut seen,
                        )
                        .await;
                    if again == Walk::More {
                        tracing::warn!("dispute {}: more re-sent by {k} than we read", ledger_tag_of(ledger_id));
                    } else {
                        end = end.max(again);
                    }
                }
            }
        }
        // Builder and voters stop at different points of a flood. What we did read counts, an arm
        // only with its whole chain, and what the others lack of it is sent to them (`arms_exchange`).
        if !flooders.is_empty() {
            tracing::warn!(
                "dispute {}: more than we read published by {:?}",
                ledger_tag_of(ledger_id),
                flooders
            );
        }
        let flooders: HashSet<[u8; 32]> = flooders.iter().map(|f| f.to_bytes()).collect();
        all = super::arms_exchange::without_loose_arms(
            self.with_attached(ledger_id, all),
            &flooders,
        );
        {
            let mut ex = self.arms_exchange.lock().unwrap();
            ex.flooders.insert(ledger_id.to_string(), flooders);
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
            return Ok(self.settled_updates(ledger_id, all).await);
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
        Err(why)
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
                let key = hex::encode(p.broadcast.proof.proof_hash());
                if !self.missed_proofs_handled.lock().unwrap().insert(key) {
                    continue;
                }
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    Box::pin(self.handle_fraud_proof(p)),
                )
                .await;
            }
        }
        if whole {
            let _ = std::fs::write(&file, now.to_string());
        } else {
            tracing::warn!("the relays have not finished giving us the fraud proofs published since {:?}; asking again", mark);
        }
        whole
    }
}

fn ledger_tag_of(id: &str) -> &str {
    &id[..8.min(id.len())]
}
