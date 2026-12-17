//! Ledger updates a relay has not confirmed.
//!
//! What goes out is only put on a connection's queue. A relay may refuse it (a rule, a limit), or
//! the connection may go before it is through, and nobody was told: the update was counted as
//! published and never sent again, and a reader of that ledger stopped before it for good. So each
//! update is kept until each relay has said it took it, and sent again after growing waits: the
//! same event, which a relay that had it after all has once.
//!
//! What is kept is bounded, and in memory. What falls out, or was waiting when the node stopped,
//! the node finds by asking the relay what it holds (`deposits-node`, `heal.rs`).

use nostr_sdk::{Client, ClientMessage, Event, EventId, RelayMessage, RelayPoolNotification};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The most that waits for one relay.
const MOST: usize = 2000;
const MOST_BYTES: usize = 16 << 20;
/// How long a relay has to confirm, and how long before the first time it is sent again. It
/// doubles, up to the second.
const WAITS: (Duration, Duration) = (Duration::from_secs(5), Duration::from_secs(3600));
/// The most sent again at once.
const AT_ONCE: usize = 50;

struct Waiting {
    event: Event,
    /// The update: its ledger and sequence.
    of: (String, u64),
    /// How often it was sent.
    times: u32,
    due: Instant,
}

#[derive(Default)]
struct Queue {
    /// In the order they were sent: a later update of a ledger stands on the earlier.
    waiting: BTreeMap<u64, Waiting>,
    places: HashMap<EventId, u64>,
    bytes: usize,
    next: u64,
    /// When it was last said that the relay did not take something; none once it has everything.
    said: Option<Instant>,
}

impl Queue {
    fn remove(&mut self, id: &EventId) -> Option<Waiting> {
        let gone = self.waiting.remove(&self.places.remove(id)?)?;
        self.bytes -= gone.event.content.len();
        Some(gone)
    }

    /// At most once a minute for a relay.
    fn complain(&mut self, relay: &str, of: &(String, u64), why: &str, now: Instant) {
        if self.said.is_none_or(|at| now >= at + Duration::from_secs(60)) {
            self.said = Some(now);
            tracing::warn!(
                "{relay} {why}: seq {} of ledger {}; {} update(s) wait for it",
                of.1,
                &of.0[..16.min(of.0.len())],
                self.waiting.len()
            );
        }
    }
}

#[derive(Default)]
struct Queues(HashMap<String, Queue>);

impl Queues {
    /// `event` goes to `relay` now.
    fn sent(&mut self, relay: &str, event: &Event, of: (String, u64), now: Instant) {
        let q = self.0.entry(relay.into()).or_default();
        if q.places.contains_key(&event.id) {
            return;
        }
        q.places.insert(event.id, q.next);
        q.bytes += event.content.len();
        let waiting = Waiting { event: event.clone(), of, times: 1, due: now + WAITS.0 };
        q.waiting.insert(q.next, waiting);
        q.next += 1;
        while q.waiting.len() > MOST || q.bytes > MOST_BYTES {
            let Some((_, first)) = q.waiting.first_key_value() else { break };
            let (id, of) = (first.event.id, first.of.clone());
            q.complain(relay, &of, "confirms too little, and is no longer sent some", now);
            q.remove(&id);
        }
    }

    /// `relay` took the event, or did not and said why.
    fn answered(&mut self, relay: &str, id: &EventId, took: bool, why: &str, now: Instant) {
        let Some(q) = self.0.get_mut(relay) else { return };
        if took {
            q.remove(id);
            if q.waiting.is_empty() && q.said.take().is_some() {
                tracing::info!("{relay} has taken every update now");
            }
        } else if let Some(w) = q.places.get(id).and_then(|at| q.waiting.get(at)) {
            let of = w.of.clone();
            q.complain(relay, &of, &format!("refused ({why}), it is sent again later"), now);
        }
    }

    /// What to send again now, and where.
    fn due(&mut self, now: Instant) -> Vec<(String, Event)> {
        let mut again = Vec::new();
        for (relay, q) in &mut self.0 {
            let mut late = None;
            let due = q.waiting.values_mut().filter(|w| w.due <= now);
            for w in due.take(AT_ONCE) {
                late.get_or_insert_with(|| w.of.clone());
                w.due = now + (WAITS.0 * (1 << w.times.min(12))).min(WAITS.1);
                w.times += 1;
                again.push((relay.clone(), w.event.clone()));
            }
            if let Some(of) = late {
                q.complain(relay, &of, "has not confirmed, it is sent again", now);
            }
        }
        again
    }

    fn forget(&mut self, relay: &str, matches: impl Fn(&Waiting) -> bool) {
        let Some(q) = self.0.get_mut(relay) else { return };
        let gone = q.waiting.values().filter(|w| matches(w)).map(|w| w.event.id);
        for id in gone.collect::<Vec<_>>() {
            q.remove(&id);
        }
    }
}

/// The updates one client sent that are not confirmed yet.
#[derive(Default)]
pub(crate) struct Outbox {
    queues: Arc<Mutex<Queues>>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Outbox {
    /// `event`, the update `of`, is about to go to `relays` by `client`.
    pub(crate) fn sent(&self, client: &Client, relays: &[String], event: &Event, of: (String, u64)) {
        let mut task = self.task.lock().unwrap();
        if task.as_ref().is_none_or(|t| t.is_finished()) {
            *task = Some(tokio::spawn(confirm(client.clone(), self.queues.clone())));
        }
        drop(task);
        let mut queues = self.queues.lock().unwrap();
        for relay in relays {
            queues.sent(relay, event, of.clone(), Instant::now());
        }
    }

    /// It did not go out at all, and whoever sent it knows.
    pub(crate) fn not_sent(&self, relays: &[String], id: &EventId) {
        let mut queues = self.queues.lock().unwrap();
        relays.iter().for_each(|r| queues.forget(r, |w| w.event.id == *id));
    }

    /// The update is sent to `relay` in another event.
    pub(crate) fn replaced(&self, relay: &str, ledger_id: &str, seq: u64) {
        let of = |w: &Waiting| w.of.1 == seq && w.of.0 == ledger_id;
        self.queues.lock().unwrap().forget(relay, of);
    }

    /// How many wait for `relay`.
    pub(crate) fn waiting(&self, relay: &str) -> usize {
        self.queues.lock().unwrap().0.get(relay).map_or(0, |q| q.waiting.len())
    }
}

impl Drop for Outbox {
    fn drop(&mut self) {
        if let Some(t) = self.task.lock().unwrap().take() {
            t.abort();
        }
    }
}

async fn confirm(client: Client, queues: Arc<Mutex<Queues>>) {
    use tokio::sync::broadcast::error::RecvError;
    let mut heard = client.notifications();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            m = heard.recv() => match m {
                Ok(RelayPoolNotification::Message {
                    relay_url,
                    message: RelayMessage::Ok { event_id, status, message },
                }) => queues.lock().unwrap().answered(relay_url.as_str(), &event_id, status, &message, Instant::now()),
                // (a confirmation missed has the event sent once more, and confirmed again)
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return,
            },
            _ = tick.tick() => {
                let due = queues.lock().unwrap().due(Instant::now());
                for (relay, event) in due {
                    // not connected: it stays due later
                    let _ = client.send_msg_to([relay.as_str()], ClientMessage::event(event)).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr_sdk::{EventBuilder, Keys, Kind};

    fn event(content: &str) -> Event {
        let b = EventBuilder::new(Kind::Custom(9100), content);
        b.sign_with_keys(&Keys::generate()).unwrap()
    }

    #[test]
    fn what_is_not_confirmed_is_sent_again_after_growing_waits() {
        let (mut q, now) = (Queues::default(), Instant::now());
        let (a, b, c) = (event("a"), event("b"), event("c"));
        for (seq, e) in [&a, &b, &c].into_iter().enumerate() {
            q.sent("r", e, ("l".into(), seq as u64), now);
        }
        q.answered("r", &a.id, true, "", now);
        q.answered("r", &b.id, false, "blocked: for now", now);
        q.answered("another", &c.id, true, "", now);
        assert!(q.due(now).is_empty());
        let mut times = vec![];
        for s in 0..4000 {
            let due = q.due(now + Duration::from_secs(s));
            if !due.is_empty() {
                let ids: Vec<_> = due.iter().map(|(_, e)| e.id).collect();
                assert_eq!(ids, [b.id, c.id], "the same events, in order");
                times.push(s);
            }
        }
        assert_eq!(times, [5, 15, 35, 75, 155, 315, 635, 1275, 2555]);
        q.answered("r", &c.id, true, "duplicate: have it", now);
        q.forget("r", |w| w.of == ("l".into(), 1));
        assert!(q.due(now + WAITS.1 * 3).is_empty());
        assert_eq!(q.0["r"].bytes, 0);
    }

    #[test]
    fn what_waits_is_bounded() {
        let (mut q, now) = (Queues::default(), Instant::now());
        let keys = Keys::generate();
        let big = "x".repeat(1 << 20);
        for seq in 0..40 {
            let e = EventBuilder::new(Kind::Custom(9100), format!("{seq}{big}"));
            q.sent("r", &e.sign_with_keys(&keys).unwrap(), ("l".into(), seq), now);
        }
        assert!(q.0["r"].bytes <= MOST_BYTES);
        let seqs: Vec<u64> = q.0["r"].waiting.values().map(|w| w.of.1).collect();
        assert_eq!(seqs, (25..40).collect::<Vec<_>>(), "the oldest fall out");
        for seq in 0..MOST as u64 + 9 {
            let e = EventBuilder::new(Kind::Custom(9100), format!("{seq}"));
            q.sent("s", &e.sign_with_keys(&keys).unwrap(), ("l".into(), seq), now);
        }
        assert_eq!(q.0["s"].waiting.len(), MOST);
        assert_eq!(q.0["s"].places.len(), MOST);
    }
}
