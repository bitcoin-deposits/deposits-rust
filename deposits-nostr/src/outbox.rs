//! Events a relay has not confirmed.
//!
//! What goes out is only put on a connection's queue. A relay may refuse it (a rule, a limit), or
//! the connection may go before it is through, and nobody was told: it was counted as published and
//! never sent again. A reader of that ledger stopped before a lost update for good, and a member
//! whose `DisputeEnter` was lost was proven to have sat the dispute out. So each event is kept until
//! each relay has said it took it, and sent again after growing waits: the same event, which a relay
//! that had it after all has once.
//!
//! What is kept is bounded. Ordinary updates are kept in memory: what falls out, or was waiting when
//! the node stopped, the node finds by asking the relay what it holds (`deposits-node`, `heal.rs`).
//! What no one would find again ([`urgency`]) is on disk before it is first sent.

use nostr_sdk::{Client, ClientMessage, Event, EventId, JsonUtil, Kind, RelayMessage, RelayPoolNotification};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The most that waits for one relay.
const MOST: usize = 2000;
const MOST_BYTES: usize = 16 << 20;
/// How long a relay has to confirm, and how long before the first time it is sent again. It
/// doubles, up to the second; for what somebody waits for with a deadline, up to [`URGENT_WAIT`].
const WAITS: (Duration, Duration) = (Duration::from_secs(5), Duration::from_secs(3600));
const URGENT_WAIT: Duration = Duration::from_secs(300);
/// The most sent again at once.
const AT_ONCE: usize = 50;
/// Readers ask for what came since they last read, and ten minutes before: what is sent again
/// later than this is dated anew, or nobody would find it.
const DATED_ANEW: u64 = 300;

/// What goes first when much waits. 0: somebody is convicted, or loses its place, unless it comes in
/// time. 1: other events sent once. 2: an update of a ledger, which may be one of thousands.
pub(crate) fn urgency(event: &Event) -> u8 {
    match event.kind.as_u16() {
        crate::KIND_SPEND_CHALLENGE | crate::KIND_CHALLENGE_ANSWER | crate::KIND_CUSTODY_LOTTERY_REVEAL => 0,
        crate::KIND_LEDGER_UPDATE => {
            let is_act = |t: &nostr_sdk::Tag| {
                let t = t.as_slice();
                t.len() > 1 && t[0] == "t" && crate::labels_with_resent(&crate::DISPUTE_ACTS).iter().any(|a| t[1] == *a)
            };
            if event.tags.iter().any(is_act) { 0 } else { 2 }
        }
        _ => 1,
    }
}

pub(crate) type Redate = Arc<dyn Fn(&Event) -> Option<Event> + Send + Sync>;

struct Waiting {
    event: Event,
    /// Whose it is: a ledger and, of an update, its sequence.
    of: (String, u64),
    /// How often it was sent.
    times: u32,
    due: Instant,
}

impl Waiting {
    fn name(&self) -> String {
        let ledger = &self.of.0[..16.min(self.of.0.len())];
        match self.event.kind {
            Kind::Custom(crate::KIND_LEDGER_UPDATE) => format!("seq {} of ledger {ledger}", self.of.1),
            k => format!("a kind {} event of ledger {ledger}", k.as_u16()),
        }
    }
}

#[derive(Default)]
struct Queue {
    /// The urgent first, and then in the order they were sent: a later update of a ledger stands on
    /// the earlier.
    waiting: BTreeMap<(u8, u64), Waiting>,
    places: HashMap<EventId, (u8, u64)>,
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
    fn complain(&mut self, relay: &str, what: &str, why: &str, now: Instant) {
        if self.said.is_none_or(|at| now >= at + Duration::from_secs(60)) {
            self.said = Some(now);
            tracing::warn!("{relay} {why}: {what}; {} event(s) wait for it", self.waiting.len());
        }
    }

    /// Whether `event`, or one that says the same, waits already.
    fn has(&self, event: &Event) -> bool {
        self.places.contains_key(&event.id)
            || urgency(event) < 2
                && (self.waiting.range(..(2, 0)))
                    .any(|(_, w)| w.event.kind == event.kind && w.event.content == event.content)
    }
}

#[derive(Default)]
struct Queues {
    of: HashMap<String, Queue>,
    /// Where what must outlast a restart is written down, if anywhere.
    dir: Option<PathBuf>,
    redate: Option<Redate>,
}

impl Queues {
    /// Write down for which relays `event` waits, or remove it once it waits for none.
    fn keep(&self, event: &Event) {
        let Some(dir) = self.dir.as_ref().filter(|_| urgency(event) < 2) else { return };
        let relays: BTreeSet<&String> =
            self.of.iter().filter(|(_, q)| q.places.contains_key(&event.id)).map(|(r, _)| r).collect();
        let path = dir.join(format!("{}.json", event.id.to_hex()));
        let done = if relays.is_empty() {
            std::fs::remove_file(&path).or_else(|e| match e.kind() {
                std::io::ErrorKind::NotFound => Ok(()),
                _ => Err(e),
            })
        } else {
            let of = self.of.values().find_map(|q| Some(&q.waiting.get(q.places.get(&event.id)?)?.of));
            let text = serde_json::json!({ "relays": relays, "of": of, "event": event.as_json() }).to_string();
            let tmp = path.with_extension("tmp");
            std::fs::File::create(&tmp)
                .and_then(|mut f| std::io::Write::write_all(&mut f, text.as_bytes()).and_then(|()| f.sync_data()))
                .and_then(|()| std::fs::rename(&tmp, &path))
        };
        if let Err(e) = done {
            tracing::error!("{}: what relays have not confirmed is not on disk: {e}", path.display());
        }
    }

    /// `event` goes to `relay` now. False when it, or one that says the same, waits there already.
    fn sent(&mut self, relay: &str, event: &Event, of: (String, u64), now: Instant) -> bool {
        let q = self.of.entry(relay.into()).or_default();
        if q.has(event) {
            return false;
        }
        let place = (urgency(event), q.next);
        q.places.insert(event.id, place);
        q.bytes += event.content.len();
        let waiting = Waiting { event: event.clone(), of, times: 1, due: now + WAITS.0 };
        q.waiting.insert(place, waiting);
        q.next += 1;
        let mut out = Vec::new();
        while q.waiting.len() > MOST || q.bytes > MOST_BYTES {
            // the oldest of what matters least
            let Some(&(least, _)) = q.waiting.keys().next_back() else { break };
            let Some((_, first)) = q.waiting.range((least, 0)..).next() else { break };
            let (id, what) = (first.event.id, first.name());
            q.complain(relay, &what, "confirms too little, and is no longer sent some", now);
            out.extend(q.remove(&id));
        }
        out.iter().for_each(|w| self.keep(&w.event));
        true
    }

    /// `relay` took the event, or did not and said why.
    fn answered(&mut self, relay: &str, id: &EventId, took: bool, why: &str, now: Instant) {
        let Some(q) = self.of.get_mut(relay) else { return };
        if took {
            let gone = q.remove(id);
            if q.waiting.is_empty() && q.said.take().is_some() {
                tracing::info!("{relay} has taken everything now");
            }
            if let Some(w) = gone {
                self.keep(&w.event);
            }
        } else if let Some(w) = q.places.get(id).and_then(|at| q.waiting.get(at)) {
            let what = w.name();
            q.complain(relay, &what, &format!("refused ({why}), it is sent again later"), now);
        }
    }

    /// What to send again now, and where, of the relays that are `up`: the others have it due when
    /// they are back.
    fn due(&mut self, up: &HashSet<String>, now: Instant) -> Vec<(String, Event)> {
        let mut again = Vec::new();
        for (relay, q) in self.of.iter_mut().filter(|(r, _)| up.contains(*r)) {
            let mut late = None;
            let due = q.waiting.iter_mut().filter(|(_, w)| w.due <= now);
            for ((urgency, _), w) in due.take(AT_ONCE) {
                late.get_or_insert_with(|| w.name());
                let most = if *urgency == 0 { URGENT_WAIT } else { WAITS.1 };
                w.due = now + (WAITS.0 * (1 << w.times.min(12))).min(most);
                w.times += 1;
                again.push((relay.clone(), w.event.clone()));
            }
            if let Some(what) = late {
                q.complain(relay, &what, "has not confirmed, it is sent again", now);
            }
        }
        again
    }

    /// `event`, and one like it dated now if it is old ([`DATED_ANEW`]). An answer keeps its date: it
    /// is asked for by whose it is.
    fn dated(&mut self, event: Event, now: u64) -> Event {
        if urgency(&event) == 2
            || event.kind == Kind::Custom(crate::KIND_CHALLENGE_ANSWER)
            || now < event.created_at.as_u64() + DATED_ANEW
        {
            return event;
        }
        let Some(new) = self.redate.as_ref().and_then(|f| f(&event)) else { return event };
        for q in self.of.values_mut() {
            let Some(place) = q.places.remove(&event.id) else { continue };
            q.places.insert(new.id, place);
            if let Some(w) = q.waiting.get_mut(&place) {
                w.event = new.clone();
            }
        }
        self.keep(&new); // before the old one goes
        self.keep(&event);
        new
    }

    fn forget(&mut self, relay: &str, matches: impl Fn(&Waiting) -> bool) {
        let Some(q) = self.of.get_mut(relay) else { return };
        let gone: Vec<_> = q.waiting.values().filter(|w| matches(w)).map(|w| w.event.id).collect();
        let gone: Vec<_> = gone.iter().filter_map(|id| q.remove(id)).collect();
        gone.iter().for_each(|w| self.keep(&w.event));
    }

    /// What an earlier run had waiting for `relays`. A file that cannot be read costs only itself.
    fn load(&mut self, dir: PathBuf, relays: &[String], now: Instant) -> usize {
        let files = std::fs::read_dir(&dir).into_iter().flatten().flatten().map(|f| f.path());
        let mut kept: Vec<(Event, (String, u64), Vec<String>)> = files
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .filter_map(|p| {
                let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).ok()?).ok()?;
                let event = Event::from_json(v["event"].as_str()?).ok()?;
                let of = serde_json::from_value(v["of"].clone()).ok()?;
                Some((event, of, serde_json::from_value(v["relays"].clone()).ok()?))
            })
            .collect();
        kept.sort_by_key(|(e, of, _)| (e.created_at, of.1));
        self.dir = std::fs::create_dir_all(&dir).map(|()| dir).map_err(|e| {
            tracing::error!("what relays have not confirmed cannot be kept: {e}");
        }).ok();
        for (event, of, at) in &kept {
            for r in at.iter().filter(|r| relays.contains(r)) {
                self.sent(r, event, of.clone(), now);
            }
            self.keep(event); // a relay no longer ours waits for nothing
        }
        kept.len()
    }
}

/// The events one client sent that are not confirmed yet.
#[derive(Default)]
pub(crate) struct Outbox {
    queues: Arc<Mutex<Queues>>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Outbox {
    fn watch(&self, client: &Client) {
        let mut task = self.task.lock().unwrap();
        if task.as_ref().is_none_or(|t| t.is_finished()) {
            *task = Some(tokio::spawn(confirm(client.clone(), self.queues.clone())));
        }
    }

    /// `event`, of the ledger and sequence `of`, is about to go to `relays` by `client`. Returns
    /// those it, or one that says the same, does not wait for already.
    pub(crate) fn sent(&self, client: &Client, relays: &[String], event: &Event, of: (String, u64)) -> Vec<String> {
        self.watch(client);
        let mut queues = self.queues.lock().unwrap();
        let now = Instant::now();
        let new: Vec<String> =
            relays.iter().filter(|r| queues.sent(r, event, of.clone(), now)).cloned().collect();
        if !new.is_empty() {
            queues.keep(event);
        }
        new
    }

    /// Keep in `dir` what must outlast a restart, and send what an earlier run had waiting there.
    pub(crate) fn keep_in(&self, dir: PathBuf, client: &Client, relays: &[String]) {
        let n = self.queues.lock().unwrap().load(dir, relays, Instant::now());
        if n > 0 {
            tracing::info!("{n} event(s) of an earlier run are not confirmed by every relay yet");
            self.watch(client);
        }
    }

    pub(crate) fn kept(&self) -> bool {
        self.queues.lock().unwrap().dir.is_some()
    }

    pub(crate) fn redate_with(&self, f: Redate) {
        self.queues.lock().unwrap().redate = Some(f);
    }

    /// It did not go out at all, and whoever sent it knows.
    pub(crate) fn not_sent(&self, relays: &[String], id: &EventId) {
        let mut queues = self.queues.lock().unwrap();
        relays.iter().for_each(|r| queues.forget(r, |w| w.event.id == *id));
    }

    /// The update is sent to `relay` in another event.
    pub(crate) fn replaced(&self, relay: &str, ledger_id: &str, seq: u64) {
        let of = |w: &Waiting| {
            w.event.kind == Kind::Custom(crate::KIND_LEDGER_UPDATE) && w.of.1 == seq && w.of.0 == ledger_id
        };
        self.queues.lock().unwrap().forget(relay, of);
    }

    /// How many wait for `relay`.
    pub(crate) fn waiting(&self, relay: &str) -> usize {
        self.queues.lock().unwrap().of.get(relay).map_or(0, |q| q.waiting.len())
    }

    /// The events other than ordinary updates that some relay has not confirmed, and for how many
    /// relays each waits.
    pub(crate) fn lasting(&self) -> Vec<(Event, usize)> {
        let queues = self.queues.lock().unwrap();
        let mut all: HashMap<EventId, (Event, usize)> = HashMap::new();
        for w in queues.of.values().flat_map(|q| q.waiting.range(..(2, 0)).map(|(_, w)| w)) {
            all.entry(w.event.id).or_insert_with(|| (w.event.clone(), 0)).1 += 1;
        }
        all.into_values().collect()
    }

    /// Nobody needs it any more.
    pub(crate) fn give_up(&self, id: &EventId) {
        let mut queues = self.queues.lock().unwrap();
        let relays: Vec<String> = queues.of.keys().cloned().collect();
        relays.iter().for_each(|r| queues.forget(r, |w| w.event.id == *id));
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
                let relays = client.relays().await;
                let up = relays.iter().filter(|(_, r)| r.is_connected()).map(|(u, _)| u.to_string()).collect();
                let due = queues.lock().unwrap().due(&up, Instant::now());
                for (relay, event) in due {
                    let event = queues.lock().unwrap().dated(event, nostr_sdk::Timestamp::now().as_u64());
                    let _ = client.send_msg_to([relay.as_str()], ClientMessage::event(event)).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr_sdk::{EventBuilder, Keys, Tag, Timestamp};

    fn event(content: &str) -> Event {
        let b = EventBuilder::new(Kind::Custom(9100), content);
        b.sign_with_keys(&Keys::generate()).unwrap()
    }

    /// A re-sent entry or arm goes first, as its signer's own does: `urgency` in the shared vector
    /// resent_update_tags.json (cl-deposits' outbox reads the same).
    #[test]
    fn a_re_sent_act_goes_first_as_its_signers_own() {
        use deposits_protocol::tlv::TlvDecode;
        let text = include_str!("../../deposits-node/tests/vectors/resent_update_tags.json");
        let v: serde_json::Value = serde_json::from_str(text).unwrap();
        for c in v["cases"].as_array().unwrap() {
            let hex = c["update"].as_str().unwrap();
            let u = deposits_protocol::types::SignedLedgerUpdate::tlv_decode(&hex::decode(hex).unwrap()).unwrap();
            for (k, resent) in [("own", false), ("resent", true)] {
                let e = EventBuilder::new(Kind::Custom(9100), "")
                    .tags(crate::update_event_tags(&u, resent))
                    .sign_with_keys(&Keys::generate())
                    .unwrap();
                assert_eq!(urgency(&e) as u64, c["urgency"][k].as_u64().unwrap(), "{k}");
            }
        }
    }

    #[test]
    fn what_is_not_confirmed_is_sent_again_after_growing_waits() {
        let (mut q, now) = (Queues::default(), Instant::now());
        let up = HashSet::from(["r".to_string()]);
        let (a, b, c) = (event("a"), event("b"), event("c"));
        for (seq, e) in [&a, &b, &c].into_iter().enumerate() {
            q.sent("r", e, ("l".into(), seq as u64), now);
        }
        q.answered("r", &a.id, true, "", now);
        q.answered("r", &b.id, false, "blocked: for now", now);
        q.answered("another", &c.id, true, "", now);
        assert!(q.due(&up, now).is_empty());
        let mut times = vec![];
        for s in 0..4000 {
            let due = q.due(&up, now + Duration::from_secs(s));
            if !due.is_empty() {
                let ids: Vec<_> = due.iter().map(|(_, e)| e.id).collect();
                assert_eq!(ids, [b.id, c.id], "the same events, in order");
                times.push(s);
            }
        }
        assert_eq!(times, [5, 15, 35, 75, 155, 315, 635, 1275, 2555]);
        q.answered("r", &c.id, true, "duplicate: have it", now);
        q.forget("r", |w| w.of == ("l".into(), 1));
        assert!(q.due(&up, now + WAITS.1 * 3).is_empty());
        assert_eq!(q.of["r"].bytes, 0);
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
        assert!(q.of["r"].bytes <= MOST_BYTES);
        let seqs: Vec<u64> = q.of["r"].waiting.values().map(|w| w.of.1).collect();
        assert_eq!(seqs, (25..40).collect::<Vec<_>>(), "the oldest fall out");
        for seq in 0..MOST as u64 + 9 {
            let e = EventBuilder::new(Kind::Custom(9100), format!("{seq}"));
            q.sent("s", &e.sign_with_keys(&keys).unwrap(), ("l".into(), seq), now);
        }
        assert_eq!(q.of["s"].waiting.len(), MOST);
        assert_eq!(q.of["s"].places.len(), MOST);
    }

    fn of_kind(kind: u16, n: usize) -> Event {
        let b = EventBuilder::new(Kind::Custom(kind), format!("{kind} {n}"));
        b.sign_with_keys(&Keys::generate()).unwrap()
    }

    /// 2000 updates wait for a relay that takes 50 at a time: what has a deadline goes before them,
    /// other events sent once next, and neither is what falls out.
    #[test]
    fn an_answer_goes_before_a_backlog_of_updates() {
        let (mut q, now) = (Queues::default(), Instant::now());
        let up = HashSet::from(["r".to_string()]);
        for seq in 0..MOST {
            q.sent("r", &of_kind(9100, seq), ("l".into(), seq as u64), now);
        }
        let proof = of_kind(9101, 0);
        let answer = of_kind(9112, 0);
        let entry = EventBuilder::new(Kind::Custom(9100), "entry").tag(Tag::parse(["t", "54"]).unwrap());
        let entry = entry.sign_with_keys(&Keys::generate()).unwrap();
        for e in [&proof, &answer, &entry] {
            assert!(q.sent("r", e, ("l".into(), 0), now));
            assert!(!q.sent("r", e, ("l".into(), 0), now), "once");
        }
        assert_eq!(q.of["r"].waiting.len(), MOST);
        assert!(q.due(&HashSet::new(), now + WAITS.0).is_empty(), "not to one that is gone");
        let due: Vec<_> = q.due(&up, now + WAITS.0).into_iter().map(|(_, e)| e.id).collect();
        assert_eq!(due.len(), AT_ONCE);
        assert_eq!(due[..3], [answer.id, entry.id, proof.id]);
        // and an answer is never put off for longer than URGENT_WAIT
        let mut last = now;
        for s in 5..20_000 {
            let at = now + Duration::from_secs(s);
            if q.due(&up, at).iter().any(|(_, e)| e.id == answer.id) {
                assert!(at - last <= URGENT_WAIT, "{:?}", at - last);
                last = at;
            }
        }
    }

    #[test]
    fn what_is_sent_once_outlasts_a_restart() {
        let dir = std::env::temp_dir().join(format!("outbox-{}-{}", std::process::id(), Keys::generate().public_key()));
        let (now, both) = (Instant::now(), ["r".to_string(), "s".to_string()]);
        let open = || {
            let mut q = Queues::default();
            q.load(dir.clone(), &both, now);
            q
        };
        let send = |q: &mut Queues, e: &Event| {
            both.iter().for_each(|r| assert!(q.sent(r, e, ("l".into(), 7), now)));
            q.keep(e);
        };
        let waits = |q: &Queues, r: &str| {
            let mut w: Vec<_> = q.of.get(r).map_or(vec![], |q| q.places.keys().copied().collect());
            w.sort();
            w
        };
        let (update, answer, proof) = (of_kind(9100, 0), of_kind(9112, 0), of_kind(9101, 0));
        let mut q = open();
        [&update, &answer, &proof].into_iter().for_each(|e| send(&mut q, e));
        q.answered("r", &answer.id, true, "", now);
        let mut q = open();
        assert_eq!(waits(&q, "r"), [proof.id], "not what it confirmed, nor what is found otherwise");
        let mut two = vec![answer.id, proof.id];
        two.sort();
        assert_eq!(waits(&q, "s"), two);
        q.answered("s", &answer.id, true, "", now);
        q.forget("r", |w| w.event.id == proof.id);
        q.forget("s", |w| w.event.id == proof.id);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::remove_dir(&dir).unwrap();
    }

    /// Who reads what came since it last read would not find an old date; an answer keeps its own.
    #[test]
    fn what_comes_late_is_dated_anew() {
        let mut q = Queues::default();
        let keys = Keys::generate();
        let of_kind = |k| EventBuilder::new(Kind::Custom(k), "x").custom_created_at(Timestamp::from(1000));
        let k = keys.clone();
        q.redate = Some(Arc::new(move |e: &Event| {
            EventBuilder::new(e.kind, &e.content).tags(e.tags.clone().to_vec()).sign_with_keys(&k).ok()
        }));
        let now = Instant::now();
        for (kind, changes) in [(9111, true), (9112, false)] {
            let e = of_kind(kind).sign_with_keys(&keys).unwrap();
            q.sent("r", &e, ("l".into(), 0), now);
            assert_eq!(q.dated(e.clone(), 1000 + DATED_ANEW - 1).id, e.id);
            let new = q.dated(e.clone(), 1000 + DATED_ANEW);
            assert_eq!(new.id != e.id, changes);
            q.answered("r", &new.id, true, "", now);
            assert!(q.of["r"].waiting.is_empty());
        }
    }
}
