//! The answers to the requests a transport sent, by request id, until whoever asked takes them.
//!
//! Filed as the events they are and judged when they are taken (`process_ledger_response`: who may
//! answer is known then). Only a request of ours has a place here, so nobody else's answers, of which
//! a relay carries any number, can push one out.

use nostr_sdk::Event;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Requests kept at once, beside those being waited for: the oldest goes first.
const REQUESTS: usize = 256;
/// Answers kept for one request. Its id is public, so anyone can send any number.
const PER_REQUEST: usize = 32;
/// How long a request nobody waits for is kept.
const KEPT: Duration = Duration::from_secs(600);

struct Asked {
    at: Instant,
    waiting: usize,
    /// Every event filed, taken or not: the loop and the reader can both see one.
    seen: Vec<nostr_sdk::EventId>,
    answers: VecDeque<Event>,
}

#[derive(Default)]
pub(crate) struct Answers {
    asked: Mutex<HashMap<String, Asked>>,
    /// Told of every answer filed.
    pub(crate) filed: tokio::sync::Notify,
}

/// A wait under way: its request is kept however old, until this is dropped.
pub(crate) struct Waiting<'a>(&'a Answers, String);

impl Answers {
    /// Make a place for the answers to `request_id`.
    pub(crate) fn expect(&self, request_id: &str) {
        self.place(request_id, |_| ());
    }

    pub(crate) fn waiting(&self, request_id: &str) -> Waiting<'_> {
        self.place(request_id, |a| a.waiting += 1);
        Waiting(self, request_id.to_string())
    }

    fn place(&self, request_id: &str, f: impl FnOnce(&mut Asked)) {
        let mut asked = self.asked.lock().unwrap();
        if !asked.contains_key(request_id) {
            let idle = |a: &Asked| a.waiting == 0;
            asked.retain(|_, a| !idle(a) || a.at.elapsed() < KEPT);
            while asked.values().filter(|a| idle(a)).count() >= REQUESTS {
                let oldest = asked
                    .iter()
                    .filter(|(_, a)| idle(a))
                    .min_by_key(|(_, a)| a.at);
                let Some(oldest) = oldest.map(|(id, _)| id.clone()) else {
                    break;
                };
                asked.remove(&oldest);
            }
        }
        f(asked
            .entry(request_id.to_string())
            .or_insert_with(|| Asked {
                at: Instant::now(),
                waiting: 0,
                seen: Vec::new(),
                answers: VecDeque::new(),
            }));
    }

    /// File `event` if it answers a request of ours.
    pub(crate) fn file(&self, event: &Event) {
        if event.kind.as_u16() != crate::KIND_LEDGER_RESPONSE {
            return;
        }
        let Some(request_id) = event.tags.iter().find_map(|t| {
            (t.kind() == nostr_sdk::TagKind::SingleLetter(crate::TAG_EVENT_REF))
                .then(|| t.content())
                .flatten()
        }) else {
            return;
        };
        let mut asked = self.asked.lock().unwrap();
        let Some(a) = asked.get_mut(request_id) else {
            return;
        };
        if a.seen.contains(&event.id) || a.answers.len() >= PER_REQUEST {
            return;
        }
        if a.seen.len() >= 4 * PER_REQUEST {
            a.seen.remove(0);
        }
        a.seen.push(event.id);
        a.answers.push_back(event.clone());
        drop(asked);
        self.filed.notify_waiters();
    }

    pub(crate) fn take(&self, request_id: &str) -> Option<Event> {
        let mut asked = self.asked.lock().unwrap();
        asked.get_mut(request_id)?.answers.pop_front()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if let Some(a) = self.0.asked.lock().unwrap().get_mut(&self.1) {
            a.waiting -= 1;
            a.at = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr_sdk::{EventBuilder, Keys, Kind, Tag, TagKind};

    fn answer(request_id: &str, text: &str) -> Event {
        EventBuilder::new(Kind::Custom(crate::KIND_LEDGER_RESPONSE), text)
            .tag(Tag::custom(
                TagKind::SingleLetter(crate::TAG_EVENT_REF),
                [request_id],
            ))
            .sign_with_keys(&Keys::generate())
            .unwrap()
    }

    /// Only a request of ours has a place, once for each answer, and the places are bounded; one
    /// being waited for keeps its own however many requests follow.
    #[test]
    fn answers_are_kept_for_our_requests_alone_and_the_requests_are_bounded() {
        let a = Answers::default();
        a.file(&answer("a stranger's", "x"));
        assert_eq!(a.len(), 0);
        let waiting = a.waiting("waited");
        a.expect("early");
        let e = answer("early", "1");
        a.file(&e);
        a.file(&e);
        assert_eq!(a.take("early").map(|e| e.id), Some(e.id));
        a.file(&e);
        assert!(a.take("early").is_none(), "one event is one answer");
        for n in 0..PER_REQUEST + 5 {
            a.file(&answer("early", &n.to_string()));
        }
        assert_eq!(std::iter::from_fn(|| a.take("early")).count(), PER_REQUEST);
        for n in 0..2 * REQUESTS {
            a.expect(&n.to_string());
        }
        assert_eq!(a.len(), REQUESTS + 1);
        a.file(&answer("waited", "2"));
        assert!(a.take("waited").is_some());
        drop(waiting);
        a.asked.lock().unwrap().values_mut().for_each(|x| {
            x.at = Instant::now()
                .checked_sub(KEPT)
                .expect("uptime over ten minutes");
        });
        a.expect("new");
        assert_eq!(a.len(), 1, "the old ones expired");
    }
}
