//! What a relay lacks of the ledgers we operate is published to it again.
//!
//! A publish is fire-and-forget: a relay that refuses an update, or a connection that goes before
//! it is through, says nothing to anyone, and nothing sends that update again. (Signet, 2026-12-12:
//! its relay dropped 17% of ref3's events for 13 minutes, two updates of ledger D among them, and
//! whoever read D from then on stopped at the first.) A relay may also let go of what is old. So
//! at the start, and then every few minutes, the operator asks each relay for what it holds.
//!
//! - **By sequence, a window at a time, and once.** Up to where a relay was found to have everything
//!   is remembered on disk, and the next pass goes on from there. (What was here before read the
//!   whole ledger back each hour, as far as 500 pages go. Of D that is the newest 249,000 updates;
//!   it took the 545,000 before them for missing, and sent the oldest 500 of those every hour.)
//!   The first window is asked for again every hour: what a relay lets go of, or a relay that was
//!   wiped, shows there, and then all of it is checked.
//! - **A read that was cut short is no answer.** Only an update missing from two finished reads is
//!   sent, and what could not be read is asked for next time.
//! - **Each relay by itself,** and the relay's word that it took the update is waited for. Few go out
//!   in a pass, and one that does not stay is sent again less and less often.
//! - **The operator first,** for all of the ledger's chain: also what came before it took the ledger
//!   over. **Then the members, one at a time.** An operator that is gone, or that leaves a hole on
//!   purpose, or a relay that lets an update go after its word that it took it, would leave the
//!   ledger with a hole for ever, and every judge with no replica of it with no verdict (DEP-06).
//!   So a seated member also asks, and sends what is missing only once it has been missing for
//!   [`MEMBER_WAIT`] and [`MEMBER_STEP`] for each member seated before it (by key, lowest first):
//!   the operator, and those before it, have had their turn, and what one sent is there when the
//!   next looks again, so n members add one copy, not n. What a member sends of others' updates is
//!   labelled re-sent (DEP-03): it is never taken for its own act.
//!
//! cl-deposits: `relay-gaps.lisp`, the same rules and numbers.

use super::*;
use deposits_core::types::SignedLedgerUpdate;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

/// Sequences asked for at once.
const WINDOW: u64 = 100;
/// And when some seem missing.
const CLOSER: usize = 20;
/// No relay gives fewer events than this of what it has (DEP-04's readers count on it too): an
/// answer of as many may not be all.
const RELAY_CAP: usize = 100;
/// How long a pass goes on reading from one relay about one ledger.
const READS_FOR: Duration = Duration::from_secs(60);
/// The most sent to one relay for one ledger in a pass.
const SEND_MOST: usize = 100;
/// With this many known missing and not yet there, no more are looked for.
const OWED_MOST: usize = 500;
/// Before an update is sent a second time, in seconds; it doubles, up to the second.
pub(crate) const AGAIN: (u64, u64) = (600, 6 * 3600);
/// How often the first window is asked for again.
const FIRST_AGAIN: u64 = 3600;
/// How often a member asks again whether a judge reads the ledger's dispute acts by name. A copy
/// heaped over after every filler had found it there was looked at by nobody again: its verdict
/// waited for good. With this, one is found unread at most `ACTS_AGAIN` and a pass (300 s) after the
/// heap, and the first honest member sends its own [`MEMBER_WAIT`] + [`MEMBER_STEP`] x its rank
/// and a pass later: 6,000 s + 600 s x rank in all. Of the chain's newest [`ACTS_MOST`] acts.
pub(crate) const ACTS_AGAIN: u64 = 3600;
/// The dispute acts of a chain asked for again: its newest so many.
pub(crate) const ACTS_MOST: usize = 64;
/// How long a member leaves what a relay lacks to the operator: two of its passes and its first
/// sending again ([`AGAIN`]), with time to spare.
pub(crate) const MEMBER_WAIT: u64 = 1800;
/// And to each member seated before it: more than a pass apart, so the one before has looked.
pub(crate) const MEMBER_STEP: u64 = 600;

type Hash = [u8; 32];

/// What we know of one relay and one ledger.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Checked {
    /// The relay has every update below this one, but for those `owed`.
    next: u64,
    /// The chain hash of the update before `next`: of another chain nothing was checked.
    last: String,
    /// Missing, or sent and not seen there since: how often sent, and when to look again.
    owed: BTreeMap<u64, (u32, u64)>,
    /// When the first window was last asked for.
    first: u64,
    /// When the chain's dispute acts were last asked for by name (a member's pass).
    #[serde(default)]
    acts: u64,
}

/// What a relay said it holds at some sequences.
pub(crate) struct Held {
    /// Of each update there, its whole encoding's hash: a copy someone altered is not the update.
    pub encodings: HashSet<Hash>,
    /// Events in the answer.
    pub events: usize,
}

/// One relay, as a pass uses it.
pub(crate) trait Relay {
    /// What it holds at `seqs`; `ours`: only what we published. `None`: it did not finish.
    async fn held(&self, ledger_id: &str, seqs: &[u64], ours: bool) -> Option<Held>;
    /// Publish `update` there. `Err`: it was refused, or not confirmed.
    async fn publish(&self, update: &SignedLedgerUpdate) -> Result<(), String>;
    /// Whether a judge's read by name finds `update` there (a member's pass: a copy under a key
    /// heaped with junk is read by nobody). `None`: it did not finish. The operator's pass: yes.
    async fn read_by_name(&self, _update: &SignedLedgerUpdate) -> Option<bool> {
        Some(true)
    }
    /// The dispute acts of the ledger's chain, its newest [`ACTS_MOST`] (a member's pass; the
    /// operator's: none). `None`: not to be had now.
    fn acts(&self) -> Option<Vec<SignedLedgerUpdate>> {
        Some(Vec::new())
    }
}

/// What a pass did.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Pass {
    pub sent: Vec<u64>,
    /// Not taken, with the relay's reason for the last.
    pub refused: Option<(usize, String)>,
    /// A read was not finished.
    pub cut: bool,
}

pub(crate) fn encoding(u: &SignedLedgerUpdate) -> Hash {
    use bitcoin::hashes::{sha256, Hash as _};
    use deposits_core::tlv::TlvEncode;
    sha256::Hash::hash(&u.tlv_encode()).to_byte_array()
}

/// Those of `ours` the relay lacks. `None`: it did not finish an answer.
async fn missing<R: Relay>(
    relay: &R,
    id: &str,
    ours: &[SignedLedgerUpdate],
) -> Option<Vec<SignedLedgerUpdate>> {
    let seqs = |us: &[SignedLedgerUpdate]| us.iter().map(|u| u.sequence_number).collect::<Vec<_>>();
    let not_in = |us: &[SignedLedgerUpdate], held: &Held| -> Vec<SignedLedgerUpdate> {
        let lacks = us.iter().filter(|u| !held.encodings.contains(&encoding(u)));
        lacks.cloned().collect()
    };
    let seem = not_in(ours, &relay.held(id, &seqs(ours), false).await?);
    // Asked a second time, for fewer: the first answer may have been full, or cut short unnoticed.
    let mut lacks = Vec::new();
    for some in seem.chunks(CLOSER) {
        let held = relay.held(id, &seqs(some), false).await?;
        let still = not_in(some, &held);
        if held.events < RELAY_CAP {
            lacks.extend(still);
            continue;
        }
        // Anyone can publish any number of events at a sequence.
        for u in still {
            let held = relay.held(id, &[u.sequence_number], false).await?;
            if held.encodings.contains(&encoding(&u)) {
                continue;
            }
            let hidden = held.events >= RELAY_CAP;
            if hidden && not_in(&[u.clone()], &relay.held(id, &[u.sequence_number], true).await?).is_empty() {
                continue;
            }
            lacks.push(u);
        }
    }
    // Held, but only as a copy no judge reads: missing still (review 2026-12-23).
    let held: Vec<SignedLedgerUpdate> =
        ours.iter().filter(|u| !lacks.iter().any(|l| l.sequence_number == u.sequence_number)).cloned().collect();
    for u in held {
        if !relay.read_by_name(&u).await? {
            lacks.push(u);
        }
    }
    lacks.sort_by_key(|u| u.sequence_number);
    Some(lacks)
}

/// Check one relay for one ledger of ours, whose updates `from..=to` are `chain(from, to)` (`None`:
/// not to be had now), through `tip`; and send it what it lacks. `now` in unix seconds. What is
/// first found missing is sent `wait` seconds later, if it is missing still (0: the operator's, now).
pub(crate) async fn check<R: Relay>(
    relay: &R,
    id: &str,
    chain: &mut impl FnMut(u64, u64) -> Option<Vec<SignedLedgerUpdate>>,
    tip: u64,
    now: u64,
    wait: u64,
    known: &mut Checked,
) -> Pass {
    let (mut pass, began) = (Pass::default(), Instant::now());
    let at = |u: &SignedLedgerUpdate| hex::encode(u.chain_hash());
    if known.next > 0 {
        match chain(known.next - 1, known.next - 1).as_deref() {
            Some([u]) if at(u) == known.last => {}
            Some(_) => *known = Checked::default(),
            None => return pass,
        }
    }
    if known.next > WINDOW && now >= known.first + FIRST_AGAIN {
        let Some(ours) = chain(0, WINDOW - 1) else { return pass };
        match missing(relay, id, &ours).await {
            None => pass.cut = true,
            Some(lacks) => {
                known.first = now;
                if lacks.iter().any(|u| !known.owed.contains_key(&u.sequence_number)) {
                    (known.next, known.last) = (0, String::new());
                }
            }
        }
    }
    // A member: the dispute acts found there before, still read by name? ([`ACTS_AGAIN`])
    if wait > 0 && !pass.cut && known.next > 0 && now >= known.acts + ACTS_AGAIN {
        let Some(mut acts) = relay.acts() else { return pass };
        acts.retain(|u| u.sequence_number < known.next && !known.owed.contains_key(&u.sequence_number));
        match missing(relay, id, &acts).await {
            None => pass.cut = true,
            Some(lacks) => {
                known.acts = now;
                for u in lacks {
                    known.owed.insert(u.sequence_number, (0, now + wait));
                }
            }
        }
    }
    // Those sent before: there by now?
    let mut to_send = Vec::new();
    let due = known.owed.iter().filter(|(_, (_, when))| now >= *when);
    let due: Vec<u64> = due.map(|(seq, _)| *seq).take(SEND_MOST).collect();
    if !due.is_empty() && !pass.cut {
        let ours: Option<Vec<_>> = due.iter().map(|s| chain(*s, *s)?.pop()).collect();
        let Some(ours) = ours else { return pass };
        match missing(relay, id, &ours).await {
            None => pass.cut = true,
            Some(lacks) => {
                let lack: HashSet<u64> = lacks.iter().map(|u| u.sequence_number).collect();
                known.owed.retain(|seq, _| !due.contains(seq) || lack.contains(seq));
                to_send = lacks;
            }
        }
    }
    while !pass.cut && known.next <= tip && known.owed.len() < OWED_MOST && began.elapsed() < READS_FOR {
        let to = tip.min(known.next + WINDOW - 1);
        let Some(ours) = chain(known.next, to).filter(|c| !c.is_empty()) else { break };
        let Some(lacks) = missing(relay, id, &ours).await else {
            pass.cut = true;
            break;
        };
        if known.next == 0 {
            known.first = now;
        }
        for u in lacks {
            // (one owed already has its time)
            if let std::collections::btree_map::Entry::Vacant(e) = known.owed.entry(u.sequence_number) {
                e.insert((0, now + wait));
                if wait == 0 {
                    to_send.push(u);
                }
            }
        }
        (known.next, known.last) = (to + 1, at(ours.last().expect("not empty")));
    }
    // What is left over is due at the next pass.
    for u in to_send.iter().take(SEND_MOST) {
        let sent = relay.publish(u).await;
        let (times, when) = known.owed.entry(u.sequence_number).or_default();
        *when = now + (AGAIN.0 << (*times).min(16)).min(AGAIN.1);
        *times += 1;
        match sent {
            Ok(()) => pass.sent.push(u.sequence_number),
            Err(why) => {
                let refused = pass.refused.map_or(0, |(n, _)| n) + 1;
                pass.refused = Some((refused, why));
                if refused >= 3 && pass.sent.is_empty() {
                    break; // it takes nothing now
                }
            }
        }
    }
    pass
}

/// Our place among the members `state` seats, lowest key first; `None`: we are not one of them.
/// A dispute fork's acts (its `DisputeEnter`, its `DisputeArmed`s), asked for by name as a judge of
/// who acted asks, and sent where that read does not give them.
///
/// A fork is no chain a relay can be walked along, and [`check`] never looked at one: a relay that
/// lost a member's `DisputeEnter` after confirming it had it from nobody again, not from its signer
/// (whose outbox was done) nor from the members that held the fork, and the member was reported and
/// convicted for sitting the dispute out (cl-deposits kept/watch/live-fork-fill.lisp, 2026-12-23: 84
/// passes by four nodes, nothing sent, "convicted"). Every [`ACTS_AGAIN`] each act is asked for;
/// one not given is owed, sent after `wait` (none for the fork's own signer, a member's turn for
/// the others, whose copy goes labelled re-sent), and asked for again, less and less often, until a
/// read gives it. `known` is this fork's and this relay's: `owed` and `acts`.
pub(crate) async fn check_acts<R: Relay>(
    relay: &R,
    acts: &[SignedLedgerUpdate],
    now: u64,
    wait: u64,
    known: &mut Checked,
) -> Pass {
    let mut pass = Pass::default();
    known.owed.retain(|seq, _| acts.iter().any(|u| u.sequence_number == *seq));
    // (owed by sequence; acts that share one, on two forks of their signer, are asked for and sent each)
    if now >= known.acts + ACTS_AGAIN {
        for u in acts {
            if known.owed.contains_key(&u.sequence_number) {
                continue;
            }
            match relay.read_by_name(u).await {
                None => {
                    pass.cut = true;
                    return pass;
                }
                Some(true) => {}
                Some(false) => {
                    known.owed.insert(u.sequence_number, (0, now + wait));
                }
            }
        }
        known.acts = now;
    }
    let due: Vec<u64> = (known.owed.iter()).filter(|(_, (_, at))| *at <= now).map(|(s, _)| *s).collect();
    for seq in due {
        let mut lacking = false;
        for u in acts.iter().filter(|u| u.sequence_number == seq) {
            match relay.read_by_name(u).await {
                None => {
                    pass.cut = true;
                    return pass;
                }
                Some(true) => {}
                Some(false) => {
                    lacking = true;
                    match relay.publish(u).await {
                        Ok(()) => pass.sent.push(seq),
                        Err(why) => pass.refused = Some((pass.refused.map_or(0, |r| r.0) + 1, why)),
                    }
                }
            }
        }
        if lacking {
            let times = known.owed.get(&seq).map_or(0, |e| e.0);
            let again = (AGAIN.0 << times.min(16)).min(AGAIN.1);
            known.owed.insert(seq, (times + 1, now + again));
        } else {
            known.owed.remove(&seq);
        }
    }
    pass
}

/// Off in a test: no other party's kept act is sent, as until 2026-12-23 (to compare).
pub(crate) static FILL_OTHERS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

pub(crate) fn member_rank(state: &deposits_core::types::LedgerState, us: &bitcoin::secp256k1::PublicKey) -> Option<usize> {
    let key = |k: &bitcoin::secp256k1::PublicKey| k.x_only_public_key().0.serialize();
    let seated = state.quorum_members.iter().chain(&state.next_quorum_members);
    let mut keys: Vec<[u8; 32]> = seated.map(|m| key(&m.pubkey)).collect();
    keys.retain(|k| *k != key(&state.operator_key));
    keys.sort_unstable();
    keys.dedup();
    keys.iter().position(|k| *k == key(us))
}

/// The ledger's seated keys (now and next) and its operator, x-only: whose copies a judge reads by name.
pub(crate) fn seated_parties(state: &deposits_core::types::LedgerState) -> Vec<[u8; 32]> {
    let key = |k: &bitcoin::secp256k1::PublicKey| k.x_only_public_key().0.serialize();
    let seated = state.quorum_members.iter().chain(&state.next_quorum_members);
    let mut keys: Vec<[u8; 32]> = seated.map(|m| key(&m.pubkey)).chain([key(&state.operator_key)]).collect();
    keys.sort_unstable();
    keys.dedup();
    keys
}

/// Where the updates of a ledger's log are: for those that are no longer in memory.
#[derive(Default)]
struct LogIndex(Vec<(u64, u64)>);

impl LogIndex {
    fn of(path: &std::path::Path) -> std::io::Result<Self> {
        use std::io::BufRead;
        let mut f = std::io::BufReader::with_capacity(1 << 20, std::fs::File::open(path)?);
        let (mut rows, mut at, mut line) = (Vec::new(), 0, Vec::new());
        loop {
            line.clear();
            let n = f.read_until(b'\n', &mut line)?;
            if n == 0 {
                break;
            }
            if line.starts_with(b"{\"type\":\"Update\"") {
                rows.extend(sequence_in(&line).map(|seq| (seq, at)));
            }
            at += n as u64;
        }
        rows.sort_unstable();
        Ok(LogIndex(rows))
    }

    /// The updates at `seq`, each once. `None`: the log is not the one that was indexed.
    fn at(&self, f: &std::fs::File, seq: u64) -> Option<Vec<SignedLedgerUpdate>> {
        use std::io::{BufRead, Seek};
        let first = self.0.partition_point(|(s, _)| *s < seq);
        let mut here: Vec<SignedLedgerUpdate> = Vec::new();
        for (_, at) in self.0[first..].iter().take_while(|(s, _)| *s == seq) {
            let mut f = std::io::BufReader::new(f);
            f.seek(std::io::SeekFrom::Start(*at)).ok()?;
            let mut line = String::new();
            f.read_line(&mut line).ok()?;
            let u = crate::handler::update_row(&line).filter(|u| u.sequence_number == seq)?;
            if !here.iter().any(|h| h.chain_hash() == u.chain_hash()) {
                here.push(u);
            }
        }
        Some(here)
    }

    /// The chain's updates `from..=to`, below the update whose previous hash is `below`, at `first`.
    /// A log written across a custody change has the deposed operator's updates beside the
    /// winner's: which is the chain's, the links say, down from above.
    fn chain(
        &self,
        path: &std::path::Path,
        (from, to): (u64, u64),
        (first, below): (u64, Hash),
    ) -> Option<Vec<SignedLedgerUpdate>> {
        let f = std::fs::File::open(path).ok()?;
        // Up to where there is but one.
        let mut top = to;
        let mut want = loop {
            if top + 1 >= first {
                break Some(below).filter(|_| top + 1 == first);
            }
            if self.at(&f, top)?.len() < 2 {
                break None;
            }
            top += 1;
        };
        let mut chain = Vec::new();
        for seq in (from..=top).rev() {
            let mut here = self.at(&f, seq)?;
            if let Some(hash) = want {
                here.retain(|u| u.chain_hash() == hash);
            }
            let u = here.pop().filter(|_| here.is_empty())?;
            want = Some(u.previous_hash);
            if seq <= to {
                chain.push(u);
            }
        }
        chain.reverse();
        Some(chain)
    }
}

/// The sequence number a log's row names.
fn sequence_in(line: &[u8]) -> Option<u64> {
    const NAME: &[u8] = b"\"sequence_number\":";
    let at = line.windows(NAME.len()).position(|w| w == NAME)? + NAME.len();
    let digits = line[at..].iter().take_while(|b| b.is_ascii_digit());
    digits.map(|b| u64::from(b - b'0')).reduce(|n, d| n * 10 + d)
}

/// What is kept between passes: by ledger and relay on disk, the rest from the start on.
#[derive(Default)]
pub struct RelayChecks {
    known: Option<BTreeMap<String, BTreeMap<String, Checked>>>,
    /// Each ledger's tip at the last pass: what came since may still be on its way.
    tips: HashMap<String, u64>,
    logs: HashMap<String, LogIndex>,
    /// ([`MEMBER_WAIT`], [`MEMBER_STEP`]), or shorter in a test.
    pub(crate) member_wait: Option<(u64, u64)>,
}

/// A relay of ours.
struct OfOurs<'a> {
    nostr: &'a crate::nostr::NostrTransport,
    url: String,
    /// We are a member filling in, not the ledger's operator.
    member: bool,
    /// Ask by name even where we are the signer (a fork of our own: [`check_acts`]).
    asks: bool,
    /// The ledger's seated keys and operator (x-only): whose copies a judge reads by name.
    parties: Vec<[u8; 32]>,
    /// The chain's newest dispute acts (a member's pass).
    acts: Vec<SignedLedgerUpdate>,
}

impl Relay for OfOurs<'_> {
    async fn held(&self, ledger_id: &str, seqs: &[u64], ours: bool) -> Option<Held> {
        let held = self.nostr.updates_held_by(&self.url, ledger_id, seqs, ours).await;
        match held {
            Ok(contents) => {
                use bitcoin::hashes::{sha256, Hash as _};
                let events = contents.len();
                let hash = |c: Vec<u8>| sha256::Hash::hash(&c).to_byte_array();
                Some(Held { encodings: contents.into_iter().map(hash).collect(), events })
            }
            Err(e) => {
                tracing::debug!("{} did not say what it holds: {e}", self.url);
                None
            }
        }
    }

    async fn publish(&self, update: &SignedLedgerUpdate) -> Result<(), String> {
        let sent = self.nostr.publish_update_as(&self.url, update, self.member).await;
        sent.map_err(|e| e.to_string())
    }

    async fn read_by_name(&self, update: &SignedLedgerUpdate) -> Option<bool> {
        if !self.member && !self.asks {
            return Some(true);
        }
        self.nostr.update_read_by_name(&self.url, update, &self.parties).await.ok()
    }

    fn acts(&self) -> Option<Vec<SignedLedgerUpdate>> {
        Some(self.acts.clone())
    }
}

/// The most `DisputeArmed`s kept of one signer on one ledger: one for each re-arm round of the
/// dispute under way, its newest by sequence. An arm never displaces an entry.
pub const ARMS_PER_SIGNER: usize = 16;
/// The most `DisputeEnter`s kept of one signer on one ledger, its newest by sequence. A signer
/// lawfully has one on a proof for all the faults under one `QuorumBegin`, and one for an expiry
/// (DEP-06); four leaves room for a second proof. They are what a judge of dereliction needs, and no
/// number of arms, its own or copies of them, pushes one out (review 2026-12-23).
pub const ENTRIES_PER_SIGNER: usize = 4;

/// Other parties' dispute acts we have read, of ledgers we are seated in or operate: by ledger id,
/// then by signer (x-only, hex), each update's encoding in hex. A deposits-rust node holds no
/// replica of another member's fork, so without these it had nothing to send when a relay lost a
/// member's entry and that member was gone (run 2026-12-23: "with its signer gone nobody has it to
/// send", while a cl-deposits member, which holds the fork, sent its copy). Only what authenticates,
/// is of the ledger and is signed by a party of it gets in ([`Node::keep_acts`]), in the form the
/// ledger seats its signer in, one of each (sequence, chain hash): at most [`ENTRIES_PER_SIGNER`]
/// entries and [`ARMS_PER_SIGNER`] arms for each party, so neither a stranger nor a member can grow it.
pub type ActsHeld = BTreeMap<String, BTreeMap<String, Vec<String>>>;

/// `u` as the ledger seats its signer: with the key in `forms` that has its signer's x-coordinate,
/// if it then authenticates. A copy of an act under the other parity byte is another encoding with
/// the same sequence and chain hash, and authenticates too: kept beside the act it pushed the
/// signer's entry out, and sent in its place it is an act no judge that compares 33 bytes counts
/// (review 2026-12-23). Empty: no party's, or not authentic in its seated form.
/// To be reconciled with `acceptance::same_party` / `restored_at_the_door` (branch judge-undecodable)
/// when the lines meet.
///
/// A ledger may seat one party under both parity bytes (one in a quorum, the other as operator or
/// in the next): then the act is kept and sent in each, since a judge counts it in the form the
/// quorum it judges by seats the accused in, and which that is cannot be told here. So whichever
/// the judge expects is there, and the fill and the judge cannot disagree.
pub(crate) fn in_seated_form(u: &SignedLedgerUpdate, forms: &[bitcoin::secp256k1::PublicKey]) -> Vec<SignedLedgerUpdate> {
    let x = u.operator_id.x_only_public_key().0;
    let mut of_it: Vec<bitcoin::secp256k1::PublicKey> = forms.iter().filter(|k| k.x_only_public_key().0 == x).copied().collect();
    of_it.sort_by_key(|k| k.serialize());
    of_it.dedup();
    let seated = of_it.into_iter().map(|form| {
        let mut seated = u.clone();
        seated.operator_id = form;
        seated
    });
    seated.filter(|s| s.chain_hash() == u.chain_hash() && s.verify_authentic().is_ok()).collect()
}

/// `held` with `u` (authentic, in a seated form) added: one of each (form, sequence, chain hash);
/// of each form the newest [`ENTRIES_PER_SIGNER`] entries by sequence and the newest
/// [`ARMS_PER_SIGNER`] other acts, the lower chain hash first among equals. `false`: nothing changed.
pub(crate) fn act_kept(held: &mut Vec<String>, u: &SignedLedgerUpdate) -> bool {
    use deposits_core::tlv::TlvEncode;
    // (what is held was authentic when it was taken; what is sent is checked again: `acts_kept`)
    let decode = |e: &String| <SignedLedgerUpdate as deposits_core::tlv::TlvDecode>::tlv_decode(&hex::decode(e).ok()?).ok();
    let mut all: Vec<SignedLedgerUpdate> = held.iter().filter_map(decode).collect();
    let same = |h: &SignedLedgerUpdate| {
        h.operator_id == u.operator_id && h.sequence_number == u.sequence_number && h.chain_hash() == u.chain_hash()
    };
    if all.iter().any(same) {
        return false;
    }
    all.push(u.clone());
    all.sort_by(|a, b| (b.sequence_number, a.chain_hash()).cmp(&(a.sequence_number, b.chain_hash())));
    let entry = |u: &SignedLedgerUpdate| u.message.get(2) == Some(&54);
    let mut counts: HashMap<(bitcoin::secp256k1::PublicKey, bool), usize> = HashMap::new();
    all.retain(|h| {
        let n = counts.entry((h.operator_id, entry(h))).or_default();
        *n += 1;
        *n <= if entry(h) { ENTRIES_PER_SIGNER } else { ARMS_PER_SIGNER }
    });
    let kept = all.iter().any(same);
    *held = all.iter().map(|h| hex::encode(h.tlv_encode())).collect();
    kept
}

impl Node {
    /// Keep the dispute acts among `read` (updates read of `ledger_id`, off a relay or as they came)
    /// that other parties of the ledger signed: [`ActsHeld`]. Nothing of a ledger we are neither
    /// seated in nor operate, nothing that does not authenticate or is another ledger's, nothing
    /// signed by a key the ledger has not seated or been operated by, nothing of a dispute the
    /// ledger has left behind.
    pub(crate) fn keep_acts(&self, ledger_id: &str, read: &[SignedLedgerUpdate]) {
        let Some(base) = ledger_id.get(..64) else { return };
        let acts = |u: &&SignedLedgerUpdate| {
            u.operator_id != self.node_id && u.message.get(2).is_some_and(|op| crate::nostr::DISPUTE_ACTS.contains(op))
        };
        if !read.iter().any(|u| acts(&u)) {
            return;
        }
        // The parties' keys as the ledger seats them: now, next, its operator; then as its
        // QuorumBegins name them.
        let (mut forms, custody_start) = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let Some(l) = ledgers.get(base) else { return };
            let l = l.read().unwrap();
            if l.operator_key() != self.node_id && member_rank(&l.state, &self.node_id).is_none() {
                return;
            }
            let seated = l.state.quorum_members.iter().chain(&l.state.next_quorum_members);
            let forms: Vec<PublicKey> = seated.map(|m| m.pubkey).chain([l.state.operator_key]).collect();
            (forms, l.state.custody_start())
        };
        for qb in self.handler.quorum_begins_held(base) {
            use deposits_core::TlvDecode;
            forms.push(qb.operator_id);
            if let Ok(LedgerOperation::QuorumBegin { quorum_members, .. }) = LedgerOperation::tlv_decode(&qb.message) {
                forms.extend(quorum_members.iter().map(|m| m.pubkey));
            }
        }
        let file = self.handler.data_dir.join("dispute_acts.json");
        let mut held = self.handler.acts_held.lock().unwrap();
        let held = held.get_or_insert_with(|| (std::fs::read(&file).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default());
        let mut changed = false;
        for u in read.iter().filter(acts) {
            if !crate::nostr::update_is_of(u, base) || (custody_start != 0 && u.sequence_number <= custody_start) {
                continue;
            }
            for u in in_seated_form(u, &forms) {
                let signer = u.operator_id.x_only_public_key().0.serialize();
                let of_signer = held.entry(base.to_string()).or_default().entry(hex::encode(signer)).or_default();
                changed |= act_kept(of_signer, &u);
            }
        }
        if changed {
            let kept = serde_json::to_vec(&*held).map_err(std::io::Error::from);
            let part = file.with_extension("json.part");
            let kept = kept.and_then(|k| std::fs::write(&part, k));
            if let Err(e) = kept.and_then(|_| std::fs::rename(&part, &file)) {
                tracing::warn!("the dispute acts read of others were not noted down: {e}");
            }
        }
    }

    /// What [`Self::keep_acts`] kept of ledgers we are still seated in or operate, of the dispute
    /// under way: (state key, our turn's wait, the parties a judge reads, the acts of one signer).
    fn acts_kept(&self, wait: u64, step: u64) -> Vec<(String, u64, Vec<[u8; 32]>, Vec<SignedLedgerUpdate>)> {
        if !FILL_OTHERS.load(std::sync::atomic::Ordering::Relaxed) {
            return Vec::new();
        }
        let file = self.handler.data_dir.join("dispute_acts.json");
        let mut held = self.handler.acts_held.lock().unwrap();
        let held = held.get_or_insert_with(|| (std::fs::read(&file).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default());
        let ledgers = self.handler.ledgers.lock().unwrap();
        let mut out = Vec::new();
        for (id, signers) in held.iter() {
            let Some(l) = ledgers.get(id) else { continue };
            let l = l.read().unwrap();
            let seated = seated_parties(&l.state);
            let wait = if l.operator_key() == self.node_id {
                wait + step * seated.len().saturating_sub(1) as u64 // after every member
            } else if let Some(rank) = member_rank(&l.state, &self.node_id) {
                wait + step * rank as u64
            } else {
                continue;
            };
            let start = l.state.custody_start();
            for (signer, encs) in signers {
                let decode = |e: &String| SignedLedgerUpdate::decode_authentic(&hex::decode(e).ok()?).ok();
                let mut acts: Vec<SignedLedgerUpdate> = encs.iter().filter_map(decode).collect();
                acts.retain(|u| start == 0 || u.sequence_number > start);
                // (two acts of one signer at one sequence, on two forks, are both its signatures: both go)
                acts.sort_by_key(|u| (u.sequence_number, u.chain_hash()));
                if !acts.is_empty() {
                    out.push((format!("{id}:acts:{}", &signer[..16.min(signer.len())]), wait, seated.clone(), acts));
                }
            }
        }
        out
    }

    /// Check every relay for every ledger we operate or are seated in (the module comment). One pass
    /// at a time.
    pub(crate) async fn fill_relay_gaps(self: &Arc<Self>) {
        let Ok(mut checks) = self.handler.relay_checks.try_lock() else {
            return;
        };
        let file = self.handler.data_dir.join("relay_checks.json");
        let read = || serde_json::from_slice(&std::fs::read(&file).ok()?).ok();
        let mut known = checks.known.take().or_else(read).unwrap_or_default();
        let (wait, step) = checks.member_wait.unwrap_or((MEMBER_WAIT, MEMBER_STEP));
        // Each ledger, and how long we leave what is missing to others first.
        let owned: Vec<(String, u64)> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let ours = ledgers.iter().filter(|(id, _)| id.len() == 64).filter_map(|(id, l)| {
                let l = l.read().unwrap();
                if l.operator_key() == self.node_id {
                    return Some((id.clone(), 0));
                }
                let rank = member_rank(&l.state, &self.node_id)?;
                Some((id.clone(), wait + step * rank as u64))
            });
            ours.collect()
        };
        tracing::debug!("what the relays lack: asking about {} ledger(s)", owned.len());
        for (id, wait) in owned {
            let Some(ledger) = self.handler.ledgers.lock().unwrap().get(&id).cloned() else {
                continue;
            };
            let Some(tip) = ledger.read().unwrap().history.last().map(|u| u.sequence_number) else {
                continue;
            };
            let through = checks.tips.insert(id.clone(), tip).unwrap_or(tip).min(tip);
            for url in self.nostr.update_relays().await {
                let now = deposits_core::time_utils::now_unix_timestamp();
                let of_ledger = known.entry(id.clone()).or_default();
                let mut state = of_ledger.get(&url).cloned().unwrap_or_default();
                let before = state.clone();
                let parties = if wait > 0 { seated_parties(&ledger.read().unwrap().state) } else { Vec::new() };
                let acts = if wait > 0 && now >= state.acts + ACTS_AGAIN {
                    let (handler, id) = (Arc::clone(&self.handler), id.clone());
                    tokio::task::spawn_blocking(move || handler.dispute_acts_held(&id, ACTS_MOST)).await.unwrap_or_default()
                } else {
                    Vec::new()
                };
                let relay = OfOurs { nostr: &self.nostr, url: url.clone(), member: wait > 0, asks: false, parties, acts };
                let mut chain = |from, to| self.chain_range(&mut checks.logs, &id, from, to);
                let pass = check(&relay, &id, &mut chain, through, now, wait, &mut state).await;
                let short = &id[..16];
                if !pass.sent.is_empty() {
                    let (first, n) = (pass.sent[0], pass.sent.len());
                    let who = if wait == 0 { "" } else { " (as a member: nobody else did)" };
                    tracing::warn!("{url} lacked updates of ledger {short}...: sent {n} again, from seq {first}{who}");
                }
                if let Some((n, why)) = &pass.refused {
                    tracing::warn!("{url} lacks updates of ledger {short}..., and did not take {n}: {why}");
                }
                if pass.cut {
                    tracing::debug!("{url} did not finish saying what it has of ledger {short}...");
                }
                if state == before {
                    continue;
                }
                let of_ledger = known.entry(id.clone()).or_default();
                of_ledger.insert(url, state);
                // (a file that is lost costs reading it all again)
                let kept = serde_json::to_vec(&known).map_err(std::io::Error::from);
                let part = file.with_extension("json.part");
                let kept = kept.and_then(|k| std::fs::write(&part, k));
                if let Err(e) = kept.and_then(|_| std::fs::rename(&part, &file)) {
                    tracing::warn!("what the relays hold was not noted down: {e}");
                }
            }
            checks.logs.remove(&id);
        }
        // The dispute forks we hold: our own, and those of ledgers we are seated in or operate.
        let mut forks: Vec<(String, u64, Vec<[u8; 32]>, Vec<SignedLedgerUpdate>)> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let forks = ledgers.iter().filter_map(|(key, fork)| {
                let last_valid = crate::node::fork_publish::fork_key_last_valid_seq(key)?;
                let base = ledgers.get(key.get(..64)?)?.read().unwrap();
                let tail = crate::node::fork_publish::fork_tail(&fork.read().unwrap().history, last_valid);
                let by = tail.first()?.operator_id;
                let acts: Vec<SignedLedgerUpdate> = (tail.into_iter())
                    .filter(|u| u.operator_id == by && u.message.get(2).is_some_and(|op| crate::nostr::DISPUTE_ACTS.contains(op)))
                    .filter(|u| u.verify_authentic().is_ok())
                    .collect();
                let seated = seated_parties(&base.state);
                let wait = if by == self.node_id {
                    0
                } else if base.operator_key() == self.node_id {
                    wait + step * seated.len().saturating_sub(1) as u64 // after every member
                } else {
                    wait + step * member_rank(&base.state, &self.node_id)? as u64
                };
                (!acts.is_empty()).then(|| (key.clone(), wait, seated, acts))
            });
            forks.collect()
        };
        // and what we have read of the other parties' forks, which we hold no replica of
        forks.extend(self.acts_kept(wait, step));
        for (key, wait, parties, acts) in forks {
            for url in self.nostr.update_relays().await {
                let now = deposits_core::time_utils::now_unix_timestamp();
                let mut state = known.entry(key.clone()).or_default().get(&url).cloned().unwrap_or_default();
                let before = state.clone();
                let relay = OfOurs { nostr: &self.nostr, url: url.clone(), member: wait > 0, asks: true, parties: parties.clone(), acts: Vec::new() };
                let pass = check_acts(&relay, &acts, now, wait, &mut state).await;
                let short = &key[..16];
                if !pass.sent.is_empty() {
                    let who = if wait == 0 { "our own" } else { "as a member: its signer did not" };
                    tracing::warn!("{url} gave no read by name the dispute acts {:?} of a fork of {short}...: sent again ({who})", pass.sent);
                }
                if let Some((n, why)) = &pass.refused {
                    tracing::warn!("{url} lacks dispute acts of a fork of {short}..., and did not take {n}: {why}");
                }
                if state != before {
                    known.entry(key.clone()).or_default().insert(url, state);
                    let kept = serde_json::to_vec(&known).map_err(std::io::Error::from);
                    let part = file.with_extension("json.part");
                    let kept = kept.and_then(|k| std::fs::write(&part, k));
                    if let Err(e) = kept.and_then(|_| std::fs::rename(&part, &file)) {
                        tracing::warn!("what the relays hold was not noted down: {e}");
                    }
                }
            }
        }
        checks.known = Some(known);
        // and the reveals we hold of lotteries: fork fill's sibling (lottery_recovery.rs)
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        self.fill_reveals(now, wait, step).await;
    }

    /// The chain of our ledger `id`, updates `from..=to`: from memory, else from its log.
    fn chain_range(
        &self,
        logs: &mut HashMap<String, LogIndex>,
        id: &str,
        from: u64,
        to: u64,
    ) -> Option<Vec<SignedLedgerUpdate>> {
        let ledger = self.handler.ledgers.lock().unwrap().get(id).cloned()?;
        let (mut upper, first) = {
            let l = ledger.read().unwrap();
            let first = l.history.first().map(|u| (u.sequence_number, u.previous_hash))?;
            let start = l.history.partition_point(|u| u.sequence_number < from);
            let end = l.history.partition_point(|u| u.sequence_number <= to);
            (l.history[start..end].to_vec(), first)
        };
        if from < first.0 {
            let log = self.handler.data_dir.join("ledgers").join(format!("{id}.jsonl"));
            let read = |logs: &mut HashMap<String, LogIndex>| {
                if !logs.contains_key(id) {
                    logs.insert(id.to_string(), LogIndex::of(&log).ok()?);
                }
                logs[id].chain(&log, (from, to.min(first.0 - 1)), first)
            };
            let lower = tokio::task::block_in_place(|| read(logs));
            if lower.is_none() {
                logs.remove(id);
                tracing::debug!("ledger {}...: seq {from}..{to} is not whole in its log", &id[..16]);
            }
            let mut all = lower?;
            all.append(&mut upper);
            upper = all;
        }
        // A dispute we won stands on the deposed operator's chain, whose last update an earlier
        // binary of ours signed again with our key: never publish that one.
        upper.retain(|u| u.verify_authentic().is_ok());
        Some(upper)
    }
}

/// Pure diff: given the `content_hash`es the relay currently holds and the
/// daemon's local history (in sequence order), return references to the local
/// updates that are NOT on the relay, oldest-first, capped at `batch_limit`.
///
/// (For `archive`'s backfill, which has read the whole of both.) Safety invariant: the
/// result is always a subset of `local_history`, so a caller that only ever
/// feeds validated, locally-persisted updates can never publish anything it
/// doesn't already hold.
pub(crate) fn missing_updates<'a>(
    relay_present: &std::collections::HashSet<[u8; 32]>,
    local_history: &'a [deposits_core::types::SignedLedgerUpdate],
    batch_limit: usize,
) -> Vec<&'a deposits_core::types::SignedLedgerUpdate> {
    local_history
        .iter()
        .filter(|u| !relay_present.contains(&u.content_hash))
        .take(batch_limit)
        .collect()
}

#[cfg(test)]
mod gap_tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    const DAY: u64 = 86_400;

    fn chain(n: u64, tag: u8) -> Vec<SignedLedgerUpdate> {
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        let key = SecretKey::from_slice(&[1; 32]).unwrap();
        let operator_id = PublicKey::from_secret_key(&Secp256k1::new(), &key);
        let mut all: Vec<SignedLedgerUpdate> = Vec::new();
        for seq in 0..n {
            let mut u = SignedLedgerUpdate {
                message: vec![tag, seq as u8, (seq >> 8) as u8],
                message_type: 1,
                operator_id,
                ledger_id: [0; 32],
                sequence_number: seq,
                previous_hash: all.last().map_or([0; 32], |p| p.chain_hash()),
                content_hash: [0; 32],
                block_height: 100,
                block_hash: [1; 32],
                operator_signature: [seq as u8; 64],
                cosignatures: vec![],
            };
            u.content_hash = u.compute_hash();
            all.push(u);
        }
        all
    }

    /// A relay in memory. It gives at most 500 events an answer, the newest first.
    #[derive(Default)]
    struct Fake {
        events: RefCell<Vec<(u64, Hash, bool)>>,
        reads: Cell<usize>,
        /// Of its reads, those after this many are cut short.
        cut_after: Cell<Option<usize>>,
        refuses: Cell<bool>,
        /// Says it took an update, and did not keep it.
        loses: Cell<bool>,
        /// The chain's dispute acts, as a member's pass has them.
        acts: RefCell<Vec<SignedLedgerUpdate>>,
        /// Sequences whose copies there no judge's read by name gives, unless we sent ours.
        heaped: RefCell<HashSet<u64>>,
        /// Its reads by name do not finish.
        by_name_cut: Cell<bool>,
        /// A read by name gives only what was published to it since, by chain hash.
        lost_by_name: Cell<bool>,
        published: RefCell<Vec<[u8; 32]>>,
    }

    impl Fake {
        fn with(us: &[SignedLedgerUpdate]) -> Self {
            let f = Fake::default();
            let events = us.iter().map(|u| (u.sequence_number, encoding(u), false));
            f.events.borrow_mut().extend(events);
            f
        }
        fn without(us: &[SignedLedgerUpdate], gone: &[u64]) -> Self {
            let rest = us.iter().filter(|u| !gone.contains(&u.sequence_number));
            Fake::with(&rest.cloned().collect::<Vec<_>>())
        }
        /// Copies of the updates there: events more than updates.
        fn copies(&self) -> usize {
            let events = self.events.borrow();
            events.len() - events.iter().map(|e| e.1).collect::<HashSet<_>>().len()
        }
    }

    impl Relay for Fake {
        async fn held(&self, _: &str, seqs: &[u64], ours: bool) -> Option<Held> {
            assert!(seqs.len() <= WINDOW as usize);
            self.reads.set(self.reads.get() + 1);
            if self.cut_after.get().is_some_and(|n| self.reads.get() > n) {
                return None;
            }
            let events = self.events.borrow();
            let here = events.iter().rev();
            let here = here.filter(|(seq, _, by_us)| seqs.contains(seq) && (*by_us || !ours));
            let here: Vec<Hash> = here.take(500).map(|e| e.1).collect();
            Some(Held { events: here.len(), encodings: here.into_iter().collect() })
        }
        async fn publish(&self, u: &SignedLedgerUpdate) -> Result<(), String> {
            if self.refuses.get() {
                return Err("blocked".into());
            }
            if !self.loses.get() {
                self.events.borrow_mut().push((u.sequence_number, encoding(u), true));
                self.published.borrow_mut().push(u.chain_hash());
            }
            Ok(())
        }
        async fn read_by_name(&self, u: &SignedLedgerUpdate) -> Option<bool> {
            if self.by_name_cut.get() {
                return None;
            }
            if self.lost_by_name.get() {
                return Some(self.published.borrow().contains(&u.chain_hash()));
            }
            let ours = self.events.borrow().iter().any(|e| e.0 == u.sequence_number && e.2);
            Some(ours || !self.heaped.borrow().contains(&u.sequence_number))
        }
        fn acts(&self) -> Option<Vec<SignedLedgerUpdate>> {
            Some(self.acts.borrow().clone())
        }
    }

    /// A heap made over a dispute act's copy after every filler found it there: a member asks for
    /// the chain's acts by name again every [`ACTS_AGAIN`], and sends its own after its wait. (They
    /// were asked for once, with their window, and a later heap left the act unread for good.)
    #[tokio::test]
    async fn a_heap_made_after_every_filler_has_settled_is_noticed() {
        const WAIT: u64 = MEMBER_WAIT + 2 * MEMBER_STEP;
        let us = chain(700, 0);
        let (f, mut known) = (Fake::with(&us), Checked::default());
        *f.acts.borrow_mut() = vec![us[650].clone()];
        assert_eq!(member_pass(&f, &us, DAY, WAIT, &mut known).await, Pass::default());
        assert_eq!((known.next, known.owed.len()), (700, 0), "settled: all of it is there, and read");
        assert_eq!(member_pass(&f, &us, DAY + 300, WAIT, &mut known).await, Pass::default());
        // the heap, just after the acts were asked for again
        f.heaped.borrow_mut().insert(650);
        let mut sent_at = None;
        for now in (DAY + 600..DAY + 4 * 3600).step_by(300) {
            if member_pass(&f, &us, now, WAIT, &mut known).await.sent == [650] {
                sent_at = Some(now - DAY - 300);
                break;
            }
        }
        let sent_at = sent_at.expect("the act heaped over is never sent again");
        assert!(sent_at <= ACTS_AGAIN + 300 + WAIT + 300, "{sent_at}");
        assert!(sent_at >= ACTS_AGAIN + WAIT, "not before the member's turn: {sent_at}");
        assert_eq!(f.copies(), 1, "one copy");
        // read again, it is owed no longer, and nothing more goes out
        for now in (DAY + 4 * 3600..DAY + 12 * 3600).step_by(300) {
            assert_eq!(member_pass(&f, &us, now, WAIT, &mut known).await.sent, [] as [u64; 0]);
        }
        assert!(known.owed.is_empty());
        // the operator's pass asks for none of this
        let (f, mut known) = (Fake::with(&us), Checked::default());
        *f.acts.borrow_mut() = vec![us[650].clone()];
        pass(&f, &us, DAY, &mut known).await;
        f.heaped.borrow_mut().insert(650);
        assert_eq!(pass(&f, &us, DAY + 2 * ACTS_AGAIN, &mut known).await, Pass::default());
    }

    /// A relay loses a member's `DisputeEnter` of a dispute under way after confirming it. The entry
    /// is on its signer's fork, which no pass looked at: nobody sent it again, and the member was
    /// convicted of sitting the dispute out (cl-deposits, run 2026-12-23). Its signer asks for it
    /// by name every [`ACTS_AGAIN`] and sends it at once; a member that holds the fork sends its
    /// copy after its turn; a relay that does not keep it is asked less and less often.
    #[tokio::test]
    async fn a_forks_dispute_act_a_relay_lost_is_sent_again() {
        let us = chain(9, 0);
        let acts = vec![us[7].clone(), us[8].clone()];
        // its signer: found there, nothing goes out
        let (f, mut known) = (Fake::with(&us), Checked::default());
        assert_eq!(check_acts(&f, &acts, DAY, 0, &mut known).await, Pass::default());
        assert!(known.owed.is_empty());
        // the relay loses the entry (a read by name no longer gives it)
        f.heaped.borrow_mut().insert(7);
        let mut sent_at = None;
        for now in (DAY + 300..DAY + 3 * 3600).step_by(300) {
            if check_acts(&f, &acts, now, 0, &mut known).await.sent == [7] {
                sent_at = Some(now - DAY);
                break;
            }
        }
        let sent_at = sent_at.expect("the entry the relay lost is never sent again");
        assert!(sent_at <= ACTS_AGAIN + 300, "{sent_at}");
        for now in (DAY + 3 * 3600..DAY + 9 * 3600).step_by(300) {
            assert_eq!(check_acts(&f, &acts, now, 0, &mut known).await.sent, [] as [u64; 0]);
        }
        assert!(known.owed.is_empty(), "read again, it is owed no longer");
        // a member that holds the fork: after its turn, not before
        const WAIT: u64 = MEMBER_WAIT + MEMBER_STEP;
        let (f, mut known) = (Fake::with(&us), Checked::default());
        f.heaped.borrow_mut().insert(7);
        let mut sent_at = None;
        for now in (DAY..DAY + 3 * 3600).step_by(300) {
            if check_acts(&f, &acts, now, WAIT, &mut known).await.sent == [7] {
                sent_at = Some(now - DAY);
                break;
            }
        }
        let sent_at = sent_at.expect("no member sends the entry");
        assert!((WAIT..=WAIT + 300).contains(&sent_at), "{sent_at}");
        // its signer sent it meanwhile: the member sends nothing
        let (f, mut known) = (Fake::with(&us), Checked::default());
        f.heaped.borrow_mut().insert(7);
        assert_eq!(check_acts(&f, &acts, DAY, WAIT, &mut known).await, Pass::default());
        f.heaped.borrow_mut().clear();
        for now in (DAY + 300..DAY + 3 * 3600).step_by(300) {
            assert_eq!(check_acts(&f, &acts, now, WAIT, &mut known).await, Pass::default());
        }
        // a relay that says it took it and did not: asked less and less often, never given up
        let (f, mut known) = (Fake::with(&us), Checked::default());
        f.heaped.borrow_mut().insert(7);
        f.loses.set(true);
        let mut sends = Vec::new();
        for now in (DAY..DAY + 24 * 3600).step_by(300) {
            if !check_acts(&f, &acts, now, 0, &mut known).await.sent.is_empty() {
                sends.push(now - DAY);
            }
        }
        assert!(sends.len() >= 5 && sends.len() <= 12, "{sends:?}");
        assert_eq!(&sends[..3], &[0, 600, 1800], "{sends:?}");
        // a cut read is no answer: nothing is owed, nothing sent
        let (f, mut known) = (Fake::with(&us), Checked::default());
        f.by_name_cut.set(true);
        let pass = check_acts(&f, &acts, DAY, 0, &mut known).await;
        assert!(pass.cut && pass.sent.is_empty() && known.owed.is_empty() && known.acts == 0);
    }

    fn dec(e: &String) -> SignedLedgerUpdate {
        <SignedLedgerUpdate as deposits_core::tlv::TlvDecode>::tlv_decode(&hex::decode(e).unwrap()).unwrap()
    }
    fn flip(u: &SignedLedgerUpdate) -> SignedLedgerUpdate {
        let mut f = u.clone();
        let mut b = f.operator_id.serialize();
        b[0] ^= 1;
        f.operator_id = bitcoin::secp256k1::PublicKey::from_slice(&b).unwrap();
        f
    }
    /// A chain of the fake signer's whose first update is an entry (54) and the rest arms (57).
    fn dispute(n: u64) -> Vec<SignedLedgerUpdate> {
        let mut us = chain(n, 0);
        for (i, u) in us.iter_mut().enumerate() {
            u.message[2] = if i == 0 { 54 } else { 57 };
            u.content_hash = u.compute_hash();
        }
        us
    }

    /// The entry is kept whatever comes after it: forty arm rounds, and copies of them.
    #[test]
    fn no_number_of_arms_pushes_an_entry_out() {
        let us = dispute(41);
        let mut held = Vec::new();
        for u in &us {
            assert!(act_kept(&mut held, u));
        }
        let kept: Vec<SignedLedgerUpdate> = held.iter().map(dec).collect();
        assert!(kept.iter().any(|u| u.sequence_number == 0), "the entry went out after {} arms", us.len() - 1);
        assert_eq!(kept.len(), 1 + ARMS_PER_SIGNER);
        assert_eq!(kept.iter().filter(|u| u.sequence_number > 0).map(|u| u.sequence_number).min(), Some(25), "the newest arms");
        assert!(!act_kept(&mut held, &us[3]), "an arm older than those kept: not taken");
        assert!(!act_kept(&mut held, &us[40]), "one already kept");
    }

    /// The reviewer's break (2026-12-23): a copy of an act under the other parity byte is another
    /// encoding with the same sequence and chain hash. Keyed by encoding, eight such copies of a
    /// signer's arms pushed its entry out, and read first they were what was sent. An act is kept in
    /// the form the ledger seats its signer in, once.
    #[test]
    fn a_copy_under_the_other_parity_byte_is_the_act_it_copies() {
        let us = dispute(9);
        let forms = [us[0].operator_id];
        let seated = |u: &SignedLedgerUpdate| {
            // (the fake chain is not signed: the form is restored as `in_seated_form` restores it)
            let mut s = u.clone();
            s.operator_id = forms[0];
            assert_eq!(s.chain_hash(), u.chain_hash(), "the parity byte is not under the chain hash");
            s
        };
        let mut held = Vec::new();
        for u in &us {
            assert!(act_kept(&mut held, &seated(u)));
        }
        let took = us[1..].iter().filter(|u| act_kept(&mut held, &seated(&flip(u)))).count();
        assert_eq!((took, held.len()), (0, 9), "flipped copies of the arms were kept as acts of their own");
        assert!(held.iter().any(|e| dec(e).sequence_number == 0), "the entry went out");
        // the flipped copies read first: what is kept, and so sent, is the seated form
        let mut held = Vec::new();
        for u in &us {
            assert!(act_kept(&mut held, &seated(&flip(u))));
        }
        for u in &us {
            assert!(!act_kept(&mut held, &seated(u)));
        }
        assert!(held.iter().all(|e| dec(e).operator_id == forms[0]), "a flipped copy is kept, and would be sent");
        // a key that is no party's has no seated form
        let stranger = bitcoin::secp256k1::SecretKey::from_slice(&[9; 32]).unwrap().public_key(&bitcoin::secp256k1::Secp256k1::new());
        assert!(in_seated_form(&us[0], &[stranger]).is_empty());
    }

    /// Two acts of one signer at one sequence (two forks) are both its signatures: both are kept,
    /// both asked for, and both sent when the relay lost them.
    #[tokio::test]
    async fn two_acts_at_one_sequence_are_both_kept_and_sent() {
        let (a, b) = (dispute(3), {
            let mut b = chain(3, 9);
            b.iter_mut().for_each(|u| {
                u.message[2] = 57;
                u.content_hash = u.compute_hash();
            });
            b
        });
        assert_ne!(a[2].chain_hash(), b[2].chain_hash());
        let mut held = Vec::new();
        assert!(act_kept(&mut held, &a[2]) && act_kept(&mut held, &b[2]));
        assert_eq!(held.len(), 2);
        let acts = vec![a[2].clone(), b[2].clone()];
        let f = Fake::with(&[]);
        f.lost_by_name.set(true);
        let mut known = Checked::default();
        let mut sent = 0;
        for now in (DAY..DAY + 2 * 3600).step_by(300) {
            sent += check_acts(&f, &acts, now, 0, &mut known).await.sent.len();
        }
        assert_eq!(f.published.borrow().len(), 2, "both acts at sequence 2 go out: {sent} sent");
        assert!(f.published.borrow().contains(&a[2].chain_hash()) && f.published.borrow().contains(&b[2].chain_hash()));
        assert!(known.owed.is_empty(), "and both are read again");
    }

    async fn pass(f: &Fake, us: &[SignedLedgerUpdate], now: u64, known: &mut Checked) -> Pass {
        let mut of = |from: u64, to: u64| us.get(from as usize..=to as usize).map(<[_]>::to_vec);
        check(f, "l", &mut of, us.len() as u64 - 1, now, 0, known).await
    }

    async fn member_pass(f: &Fake, us: &[SignedLedgerUpdate], now: u64, wait: u64, known: &mut Checked) -> Pass {
        let mut of = |from: u64, to: u64| us.get(from as usize..=to as usize).map(<[_]>::to_vec);
        check(f, "l", &mut of, us.len() as u64 - 1, now, wait, known).await
    }

    /// The two lost updates of ledger D: they go out once, nothing else does, and what was found
    /// whole is not read again.
    #[tokio::test]
    async fn only_what_is_missing_goes_out_and_once() {
        let us = chain(1234, 0);
        let (f, mut known) = (Fake::without(&us, &[553, 558]), Checked::default());
        let did = pass(&f, &us, DAY, &mut known).await;
        assert_eq!(did.sent, [553, 558]);
        assert_eq!((known.next, known.owed.len()), (1234, 2));
        let reads = f.reads.get();
        assert_eq!(pass(&f, &us, DAY + 300, &mut known).await, Pass::default());
        assert_eq!(f.reads.get(), reads, "nothing new, nothing due: nothing is read");
        // seen there: no longer owed
        assert_eq!(pass(&f, &us, DAY + 600, &mut known).await, Pass::default());
        assert!(known.owed.is_empty());
        assert_eq!((f.reads.get(), f.copies()), (reads + 1, 0));
        // only the new ones are asked for
        let longer = chain(1240, 0);
        f.events.borrow_mut().extend(longer[1235..].iter().map(|u| (u.sequence_number, encoding(u), true)));
        assert_eq!(pass(&f, &longer, DAY + 900, &mut known).await.sent, [1234]);
        assert_eq!((f.reads.get(), f.copies()), (reads + 3, 0));
    }

    /// A read that was cut short says nothing: not that the updates are missing, and not that the
    /// relay has them. The second read of what seems missing too.
    #[tokio::test]
    async fn a_cut_read_is_no_answer() {
        let us = chain(1000, 0);
        for cut in 0..12 {
            let (f, mut known) = (Fake::without(&us, &[250, 999]), Checked::default());
            f.cut_after.set(Some(cut));
            let did = pass(&f, &us, DAY, &mut known).await;
            assert!(did.cut, "{cut}");
            let found = if cut >= 4 { vec![250] } else { vec![] };
            assert_eq!(did.sent, found, "{cut}");
            f.cut_after.set(None);
            let did = pass(&f, &us, DAY + 1, &mut known).await;
            assert_eq!((did.cut, f.copies()), (false, 0), "{cut}");
            assert!(did.sent.contains(&999));
            assert_eq!(f.events.borrow().len(), 1000);
        }
    }

    /// Other people's events, and copies of our own, fill an answer: what is not in it may be there.
    #[tokio::test]
    async fn a_full_answer_is_not_the_whole() {
        let us = chain(300, 0);
        let f = Fake::without(&us, &[7, 120]);
        // what signet's relay holds of ledger D: the oldest updates hundreds of times
        for _ in 0..30 {
            for u in us[..100].iter().filter(|u| u.sequence_number != 7) {
                f.events.borrow_mut().push((u.sequence_number, encoding(u), true));
            }
        }
        // and a stranger heaps up its own at 120 and 130
        for n in 0..5000u32 {
            let mut junk = [9; 32];
            junk[..4].copy_from_slice(&n.to_be_bytes());
            f.events.borrow_mut().push((120 + 10 * u64::from(n % 2), junk, false));
        }
        let copies = f.copies();
        let mut known = Checked::default();
        let did = pass(&f, &us, DAY, &mut known).await;
        // 130 is there, under the heap: who published it is not us, so one copy goes out
        assert_eq!(did.sent, [7, 120, 130]);
        assert_eq!(f.copies(), copies + 1);
        for n in 1..50 {
            assert_eq!(pass(&f, &us, DAY + n * DAY, &mut known).await.sent, [0; 0]);
        }
        assert!(known.owed.is_empty());
    }

    /// A relay that takes nothing, or does not keep what it takes, is not sent it again and again.
    #[tokio::test]
    async fn a_relay_that_does_not_take_it_is_asked_less_and_less_often() {
        let us = chain(3000, 0);
        let (f, mut known) = (Fake::default(), Checked::default());
        f.refuses.set(true);
        let did = pass(&f, &us, DAY, &mut known).await;
        assert_eq!((did.sent.len(), did.refused), (0, Some((3, "blocked".into()))));
        assert!(known.owed.len() >= OWED_MOST && known.owed.len() < OWED_MOST + WINDOW as usize);
        f.refuses.set(false);
        f.loses.set(true);
        let (mut sent, mut known) = (0, Checked::default());
        for minute in (0..3 * 1440).step_by(5) {
            let did = pass(&f, &us, DAY + minute * 60, &mut known).await;
            assert!(did.sent.len() <= SEND_MOST);
            sent += did.sent.len();
        }
        // each of them: 0, 10 m, 20, 40 ... 6 h
        assert!(sent <= 17 * (OWED_MOST + WINDOW as usize), "{sent}");
        // and once it keeps them, it is whole, with no copy
        f.loses.set(false);
        let mut at = 5 * DAY;
        while f.events.borrow().len() < us.len() {
            pass(&f, &us, at, &mut known).await;
            at += 300;
            assert!(at < 12 * DAY, "{}", f.events.borrow().len());
        }
        assert_eq!(f.copies(), 0);
    }

    /// A relay that was wiped, or lets go of the oldest, gets them back.
    #[tokio::test]
    async fn a_relay_that_lets_go_of_the_oldest_gets_them_back() {
        let us = chain(700, 0);
        let (f, mut known) = (Fake::with(&us), Checked::default());
        assert_eq!(pass(&f, &us, DAY, &mut known).await, Pass::default());
        f.events.borrow_mut().retain(|e| e.0 >= 150);
        let mut sent = vec![];
        for n in 1..20 {
            sent.extend(pass(&f, &us, DAY + n * 600, &mut known).await.sent);
        }
        assert_eq!(sent, (0..150).collect::<Vec<_>>());
        assert_eq!(f.copies(), 0);
    }

    /// What was found whole was another chain's (a dispute gave us the ledger): all is checked.
    #[tokio::test]
    async fn another_chain_is_checked_from_the_start() {
        let (theirs, ours) = (chain(400, 0), {
            let mut c = chain(390, 0);
            for seq in 390..500u64 {
                let mut u = chain(1, 1).pop().unwrap();
                (u.sequence_number, u.previous_hash) = (seq, c[seq as usize - 1].chain_hash());
                u.content_hash = u.compute_hash();
                c.push(u);
            }
            c
        });
        let (f, mut known) = (Fake::with(&theirs), Checked::default());
        pass(&f, &theirs, DAY, &mut known).await;
        let mut sent = pass(&f, &ours, DAY + 300, &mut known).await.sent;
        sent.extend(pass(&f, &ours, DAY + 600, &mut known).await.sent);
        assert_eq!(sent, (390..500).collect::<Vec<_>>());
    }

    /// The operator is gone, and the relay let one update of its ledger go after its word that it took
    /// it: a judge with no replica reads up to the hole, and no further, for ever (DEP-06: no verdict).
    /// The members fill it, one of them, once the operator has had its time, labelled re-sent; the
    /// judge then reads the ledger whole.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_members_fill_what_a_relay_lost_of_a_ledger_whose_operator_is_gone() {
        use crate::node::acquisition_tests::{kp, with_vault};
        use crate::node::test_net::{spawn_relay_ruled, Rule, TestNet};
        use nostr_sdk::Event;
        use std::sync::atomic::{AtomicBool, Ordering};
        const HOLE: u64 = 2;
        let stored: Arc<Mutex<Vec<Event>>> = Arc::default();
        let at = |e: &Event, n: u64| {
            e.kind.as_u16() == crate::nostr::KIND_LEDGER_UPDATE
                && e.tags.iter().any(|t| t.as_slice().len() > 1 && t.as_slice()[0] == "n" && t.as_slice()[1] == n.to_string())
        };
        let lost = Arc::new(AtomicBool::new(false));
        let lose = lost.clone();
        let relay = spawn_relay_ruled(stored.clone(), move |e| {
            if at(e, HOLE) && !lose.swap(true, Ordering::Relaxed) { Rule::Lose } else { Rule::Take }
        });
        let net = TestNet::new(100).await.on(relay.await);
        let (op, m1, m2, judge) = (net.node(1).await, net.node(2).await, net.node(3).await, net.node(4).await);
        let members = [(m1.kp, hex::encode([7u8; 32])), (m2.kp, hex::encode([8u8; 32]))];
        let c = with_vault(&net, &op.kp, "bcrt1qfill", &members, 10_000, 1_000_000, 100_000);
        let id = hex::encode(c.id);
        for u in &c.updates {
            op.node.nostr.broadcast_ledger_update(u).await.unwrap();
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(lost.load(Ordering::Relaxed));
        drop(op); // gone
        // (the QuorumBegin, whose vault no block confirms here, is not the chain's: the read ends below it)
        let whole = |chain: &[SignedLedgerUpdate]| chain.len() == c.updates.len() - 1;
        let read = judge.node.relay_chain(&id).await;
        assert_eq!(read.len() as u64, HOLE, "the read stops at the hole");
        for m in [&m1, &m2] {
            m.hold(&c);
            m.node.handler.relay_checks.lock().await.member_wait = Some((2, 4));
        }
        let copies = || stored.lock().unwrap().iter().filter(|e| at(e, HOLE)).cloned().collect::<Vec<_>>();
        let began = Instant::now();
        let mut passes = 0;
        loop {
            let read = judge.node.relay_chain(&id).await;
            if whole(&read) {
                break;
            }
            let fetched = judge.node.fetch_ledger_updates_paginated_filtered(&id, &[]).await;
            let seqs: Vec<u64> = fetched.iter().map(|u| u.sequence_number).collect();
            assert!(began.elapsed() < Duration::from_secs(30), "not filled: read {} of {}, fetched {seqs:?}; {} copies",
                read.len(), c.updates.len(), copies().len());
            m1.node.fill_relay_gaps().await;
            m2.node.fill_relay_gaps().await;
            passes += 1;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let filled = began.elapsed();
        assert!(passes > 1, "a member waits before it sends");
        // Long enough for the second member to have looked again.
        tokio::time::sleep(Duration::from_secs(6)).await;
        m1.node.fill_relay_gaps().await;
        m2.node.fill_relay_gaps().await;
        let copies = copies();
        assert_eq!(copies.len(), 1, "one copy, by the first member: {copies:?}");
        let first = [m1.kp.public_key(), m2.kp.public_key()].into_iter()
            .min_by_key(|k| k.x_only_public_key().0.serialize()).unwrap();
        let label = copies[0].tags.iter().find(|t| t.as_slice()[0] == "t").unwrap().as_slice()[1].clone();
        assert!(label.starts_with(crate::nostr::RESENT), "labelled re-sent: {label}");
        let by = |m: &crate::node::test_net::TestNode| {
            [m.node.nostr.keys().public_key(), nostr_sdk::PublicKey::from_slice(&m.kp.x_only_public_key().0.serialize()).unwrap()]
        };
        let sender = if first == m1.kp.public_key() { by(&m1) } else { by(&m2) };
        assert!(sender.contains(&copies[0].pubkey), "sent by the member seated first");
        println!("filled after {filled:?} ({passes} passes, a member's wait 2 s)");

        let _ = kp;
    }

    /// As above, but the member seated first is hostile: it fills the hole, then at once heaps junk
    /// under its key, labelled as its copy is, over the copy. The relay holds the copy and no judge
    /// reads it by name: the next seated sends its own at its turn, and a judge reads that by its
    /// name (review 2026-12-23). One copy more, and no more after it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn behind_a_hostile_first_fillers_heap_the_next_seated_fills() {
        use crate::node::acquisition_tests::with_vault;
        use crate::node::test_net::{spawn_relay_ruled, Rule, TestNet};
        use nostr_sdk::Event;
        use std::sync::atomic::{AtomicBool, Ordering};
        const HOLE: u64 = 2;
        let stored: Arc<Mutex<Vec<Event>>> = Arc::default();
        let lost = Arc::new(AtomicBool::new(false));
        let lose = lost.clone();
        let at = |e: &Event, n: u64| {
            e.kind.as_u16() == crate::nostr::KIND_LEDGER_UPDATE
                && e.tags.iter().any(|t| t.as_slice().len() > 1 && t.as_slice()[0] == "n" && t.as_slice()[1] == n.to_string())
        };
        let relay = spawn_relay_ruled(stored.clone(), move |e| {
            if at(e, HOLE) && !lose.swap(true, Ordering::Relaxed) { Rule::Lose } else { Rule::Take }
        });
        let net = TestNet::new(100).await.on(relay.await);
        let (op, m1, m2, judge) = (net.node(21).await, net.node(22).await, net.node(23).await, net.node(24).await);
        let members = [(m1.kp, hex::encode([7u8; 32])), (m2.kp, hex::encode([8u8; 32]))];
        let c = with_vault(&net, &op.kp, "bcrt1qfillhostile", &members, 10_000, 1_000_000, 100_000);
        for u in &c.updates {
            op.node.nostr.broadcast_ledger_update(u).await.unwrap();
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(lost.load(Ordering::Relaxed));
        drop(op);
        for m in [&m1, &m2] {
            m.hold(&c);
            m.node.handler.relay_checks.lock().await.member_wait = Some((2, 4));
        }
        let first = [m1.kp.public_key(), m2.kp.public_key()].into_iter().min_by_key(|k| k.x_only_public_key().0.serialize()).unwrap();
        let (hostile, honest) = if first == m1.kp.public_key() { (&m1, &m2) } else { (&m2, &m1) };
        let key = |m: &crate::node::test_net::TestNode| nostr_sdk::Keys::new(m.kp.secret_key().into());
        let real = |s: &Arc<Mutex<Vec<Event>>>| copies_of(s, HOLE).into_iter().filter(|e| !e.content.starts_with("heap")).collect::<Vec<_>>();
        let began = Instant::now();
        let mut heaped = false;
        loop {
            if !heaped {
                hostile.node.fill_relay_gaps().await;
                if let Some(copy) = real(&stored).first().cloned() {
                    assert_eq!(copy.pubkey, key(hostile).public_key(), "the first copy is the first seated's");
                    let label = copy.tags.iter().find(|t| t.as_slice()[0] == "t").unwrap().as_slice()[1].clone();
                    let d = copy.tags.iter().find(|t| t.as_slice()[0] == "d").unwrap().as_slice()[1].clone();
                    for i in 0..600u64 {
                        let junk = nostr_sdk::EventBuilder::new(nostr_sdk::Kind::Custom(crate::nostr::KIND_LEDGER_UPDATE), format!("heap {i}"))
                            .tag(nostr_sdk::Tag::parse(["d", &d]).unwrap())
                            .tag(nostr_sdk::Tag::parse(["n", &HOLE.to_string()]).unwrap())
                            .tag(nostr_sdk::Tag::parse(["t", &label]).unwrap())
                            .custom_created_at((copy.created_at.as_u64() + 1 + i).into())
                            .sign_with_keys(&key(hostile))
                            .unwrap();
                        stored.lock().unwrap().push(junk);
                    }
                    heaped = true;
                }
            }
            honest.node.fill_relay_gaps().await;
            if real(&stored).iter().any(|e| e.pubkey == key(honest).public_key()) {
                break;
            }
            assert!(began.elapsed() < Duration::from_secs(40), "the next seated did not send its own ({} copies)", real(&stored).len());
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        tokio::time::sleep(Duration::from_secs(6)).await;
        honest.node.fill_relay_gaps().await;
        assert_eq!(real(&stored).len(), 2, "one copy more, by the next seated, and no more");
        let hole = c.updates.iter().find(|u| u.sequence_number == HOLE).unwrap().clone();
        let url = honest.node.nostr.update_relays().await.into_iter().next().unwrap();
        let x = |m: &crate::node::test_net::TestNode| m.kp.x_only_public_key().0.serialize();
        assert!(!judge.node.nostr.update_read_by_name(&url, &hole, &[x(hostile)]).await.unwrap(), "behind the heap no judge reads the first copy");
        assert!(judge.node.nostr.update_read_by_name(&url, &hole, &[x(honest)]).await.unwrap(), "a judge reads it by the next seated's name");
    }

    /// A relay holds a ledger whole, 70 deposits opened among its updates: its members send nothing.
    /// (A member took an update for missing unless a judge's read by name gave it, a read of 64 by
    /// its signer and label: of the 65th update of one kind on, every one was "missing", and each
    /// member in turn sent the ledger again, run 2026-12-23.) A judge reads only dispute acts by
    /// name, so only those are asked for that way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_members_send_nothing_of_a_ledger_the_relay_holds_whole() {
        use crate::node::acquisition_tests::with_vault;
        use crate::node::test_net::{spawn_relay_ruled, Rule, TestNet};
        use deposits_core::messages::LedgerOperation;
        use nostr_sdk::Event;
        let stored: Arc<Mutex<Vec<Event>>> = Arc::default();
        let relay = spawn_relay_ruled(stored.clone(), |_| Rule::Take);
        let net = TestNet::new(100).await.on(relay.await);
        let (op, m1, m2) = (net.node(41).await, net.node(42).await, net.node(43).await);
        let members = [(m1.kp, hex::encode([7u8; 32])), (m2.kp, hex::encode([8u8; 32]))];
        let mut c = with_vault(&net, &op.kp, "bcrt1qfillwhole", &members, 10_000, 1_000_000, 100_000);
        for seed in 0..70u8 {
            let descriptor = format!("pk({})", hex::encode(crate::node::acquisition_tests::kp(100 + seed).public_key().serialize()));
            let open = LedgerOperation::DepositOpen {
                deposit_id: deposits_core::compute_deposit_id(&descriptor),
                descriptor,
                fees: Some(Default::default()),
                transfer_fees: Some(deposits_core::types::TransferFeeSchedule { fixed_msats: 0, rate_bps: 0 }),
                payment_hash: None,
                invoice: None,
                cosigner_guarantee_signature: None,
                receive_requires_sig: false,
                fee_change_after_blocks: None,
                fee_change_notice_blocks: None,
                fee_change_limit_bps: None,
                commitment: Some(deposits_core::messages::BalanceCommitment { balance_after: 0, locked_after: 0 }),
            };
            c.push(&op.kp, open, 100, &[&m1.kp, &m2.kp]);
        }
        for u in &c.updates {
            op.node.nostr.broadcast_ledger_update(u).await.unwrap();
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        let held = stored.lock().unwrap().len();
        assert_eq!(held, c.updates.len(), "the relay holds it whole");
        drop(op);
        for m in [&m1, &m2] {
            m.hold(&c);
            m.node.handler.relay_checks.lock().await.member_wait = Some((1, 1));
        }
        for _ in 0..4 {
            m1.node.fill_relay_gaps().await;
            m2.node.fill_relay_gaps().await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let sent = stored.lock().unwrap().len() - held;
        assert_eq!(sent, 0, "members sent {sent} copies of updates the relay held");
    }

    fn copies_of(stored: &Arc<Mutex<Vec<nostr_sdk::Event>>>, n: u64) -> Vec<nostr_sdk::Event> {
        stored.lock().unwrap().iter().filter(|e| {
            e.kind.as_u16() == crate::nostr::KIND_LEDGER_UPDATE
                && e.tags.iter().any(|t| t.as_slice().len() > 1 && t.as_slice()[0] == "n" && t.as_slice()[1] == n.to_string())
        }).cloned().collect()
    }

    /// Signet, 2026-12-12: for a while the relay lost every sixth event and refused some. A ledger's
    /// operator goes on publishing, and the relay ends up with all of it, each update once: by the
    /// confirmations alone while the node runs, and by what the relay says it holds when it does not.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_relay_that_loses_events_for_a_while_ends_up_whole() {
        use crate::node::acquisition_tests::{add, kp};
        use crate::node::test_net::{spawn_relay_ruled, Chain, Rule, TestNet};
        use nostr_sdk::Event;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let stored: Arc<Mutex<Vec<Event>>> = Arc::default();
        let (lossy, sent) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicUsize::new(0)));
        let (is_lossy, count) = (lossy.clone(), sent.clone());
        let relay = spawn_relay_ruled(stored.clone(), move |e| {
            if e.kind.as_u16() != crate::nostr::KIND_LEDGER_UPDATE {
                return Rule::Take;
            }
            count.fetch_add(1, Ordering::Relaxed);
            match e.id.as_bytes()[0] % 6 {
                0 if is_lossy.load(Ordering::Relaxed) => Rule::Lose,
                1 if is_lossy.load(Ordering::Relaxed) => Rule::Refuse,
                _ => Rule::Take,
            }
        });
        let net = TestNet::new(100).await.on(relay.await);
        let op = net.node(1).await;
        let key = op.kp;
        let mut c = Chain::open(&key, "bcrt1qgaps", 0, 0);
        for n in 1..240u32 {
            let seat = add(&c, &key, &kp((n % 200) as u8 + 2), &hex::encode([n as u8; 32]), None);
            c.push(&key, seat, 100, &[]);
        }
        op.hold(&c);
        let there = || {
            let events = stored.lock().unwrap();
            let of = |e: &&Event| e.kind.as_u16() == crate::nostr::KIND_LEDGER_UPDATE;
            let of: Vec<_> = events.iter().filter(of).map(|e| e.content.clone()).collect();
            (of.len(), of.into_iter().collect::<HashSet<_>>().len())
        };
        // While it runs: 120 updates through the fault.
        let nostr = &op.node.nostr;
        for u in &c.updates[..120] {
            nostr.broadcast_ledger_update(u).await.unwrap();
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let (events, updates) = there();
        assert!(updates < 100, "{updates}: the fault does nothing");
        assert_eq!(events, updates);
        assert_eq!(nostr.unconfirmed(&nostr.update_relays().await[0]), 120 - updates);
        lossy.store(false, Ordering::Relaxed);
        let began = Instant::now();
        while there().1 < 120 {
            assert!(began.elapsed().as_secs() < 60, "{:?}", there());
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(there(), (120, 120), "each once");
        let url = nostr.update_relays().await.remove(0);
        assert_eq!(nostr.unconfirmed(&url), 0);
        println!("confirmations: {} lost or refused, whole after {:?}; {} sends for 120 updates",
            120 - updates, began.elapsed(), sent.load(Ordering::Relaxed));

        // And the rest sent by a node that stopped before anything was confirmed.
        lossy.store(true, Ordering::Relaxed);
        sent.store(0, Ordering::Relaxed);
        let before = crate::nostr::NostrTransport::new(key.secret_key(), vec![net.relay.clone()]);
        let before = before.await.unwrap();
        for u in &c.updates[120..] {
            before.broadcast_ledger_update(u).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(1500)).await;
        drop(before);
        lossy.store(false, Ordering::Relaxed);
        let lost = 240 - there().1;
        assert!(lost > 20, "{lost}");
        op.node.fill_relay_gaps().await;
        assert_eq!(there(), (240, 240), "each once");
        assert_eq!(sent.load(Ordering::Relaxed), 120 + lost);
        op.node.fill_relay_gaps().await;
        assert_eq!(there(), (240, 240));
        println!("asking: {lost} lost, all there after one pass, no copy");
        // what was found whole is noted on disk
        let file = op.node.handler.data_dir.join("relay_checks.json");
        assert!(std::fs::read_to_string(file).unwrap().contains("\"next\":240"));
    }

    /// The log of a ledger we won, older than what is in memory: the deposed operator's updates stand
    /// in it beside the chain's.
    #[test]
    fn the_chain_is_read_from_a_log_that_has_two() {
        let mut ours = chain(40, 0);
        for seq in 20..40u64 {
            let previous = ours[seq as usize - 1].chain_hash();
            let u = &mut ours[seq as usize];
            (u.previous_hash, u.message) = (previous, vec![5, seq as u8]);
            u.content_hash = u.compute_hash();
        }
        let theirs = chain(25, 0);
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("l.jsonl");
        let row = |u: &SignedLedgerUpdate| {
            format!("{{\"type\":\"Update\",{}\n", &serde_json::to_string(u).unwrap()[1..])
        };
        let rows: String = theirs.iter().chain(&ours[20..]).map(row).collect();
        std::fs::write(&log, rows).unwrap();
        let index = LogIndex::of(&log).unwrap();
        assert_eq!(index.0.len(), 45);
        let memory = (30, ours[30].previous_hash);
        let hashes = |us: &[SignedLedgerUpdate]| us.iter().map(|u| u.chain_hash()).collect::<Vec<_>>();
        for (from, to) in [(0, 29), (5, 10), (18, 22), (20, 20), (24, 29), (29, 29)] {
            let got = index.chain(&log, (from, to), memory).unwrap();
            assert_eq!(hashes(&got), hashes(&ours[from as usize..=to as usize]), "{from}..{to}");
        }
        // another file in its place, or one that lacks an update
        std::fs::write(&log, theirs.iter().map(row).collect::<String>()).unwrap();
        assert!(index.chain(&log, (24, 29), memory).is_none());
        assert!(LogIndex::of(&log).unwrap().chain(&log, (24, 29), memory).is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::missing_updates;
    use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
    use deposits_core::types::SignedLedgerUpdate;
    use std::collections::HashSet;

    fn test_pubkey() -> PublicKey {
        let secp = Secp256k1::new();
        PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[1u8; 32]).unwrap())
    }

    // Build a placeholder update carrying a distinct content_hash + seq.
    // seq and content_hash are set independently so tests can exercise
    // fork siblings (same seq, different content_hash).
    fn upd(seq: u64, hash_byte: u8) -> SignedLedgerUpdate {
        SignedLedgerUpdate {
            message: vec![hash_byte],
            message_type: 0x0001,
            operator_id: test_pubkey(),
            ledger_id: [0u8; 32],
            sequence_number: seq,
            previous_hash: [0u8; 32],
            content_hash: [hash_byte; 32],
            block_height: 100 + seq as u32,
            block_hash: [0u8; 32],
            operator_signature: [0u8; 64],
            cosignatures: Vec::new(),
        }
    }

    fn present(bytes: &[u8]) -> HashSet<[u8; 32]> {
        bytes.iter().map(|b| [*b; 32]).collect()
    }

    #[test]
    fn empty_relay_yields_full_history_up_to_batch_limit() {
        // Post-wipe: relay holds nothing, so every local update is missing.
        let history: Vec<_> = (0..5).map(|i| upd(i, i as u8)).collect();
        let relay = present(&[]);
        let missing = missing_updates(&relay, &history, 500);
        assert_eq!(missing.len(), 5);
        // Oldest-first ordering preserved (chain re-lands root → tip).
        let seqs: Vec<u64> = missing.iter().map(|u| u.sequence_number).collect();
        assert_eq!(seqs, vec![0, 1, 2, 3, 4]);
    }

    #[test]
    fn healthy_ledger_diffs_to_empty() {
        // Steady state: relay already holds the whole chain → nothing to heal.
        let history: Vec<_> = (0..4).map(|i| upd(i, i as u8)).collect();
        let relay = present(&[0, 1, 2, 3]);
        assert!(missing_updates(&relay, &history, 500).is_empty());
    }

    #[test]
    fn partial_relay_yields_only_the_gap() {
        // Relay has the head + tail but dropped a middle span; heal fills the gap.
        let history: Vec<_> = (0..6).map(|i| upd(i, i as u8)).collect();
        let relay = present(&[0, 1, 4, 5]); // missing content_hash 2 and 3
        let missing = missing_updates(&relay, &history, 500);
        let hashes: Vec<u8> = missing.iter().map(|u| u.content_hash[0]).collect();
        assert_eq!(hashes, vec![2, 3]);
    }

    #[test]
    fn diff_is_by_content_hash_not_sequence_number() {
        // Fork updates share a sequence_number; the diff must key on
        // content_hash so a fork sibling the relay lacks still gets healed.
        let a = upd(3, 0xAA); // seq 3, hash AA — present on relay
        let b = upd(3, 0xBB); // seq 3, hash BB — fork sibling, NOT on relay
        let history = vec![a, b];
        let relay = present(&[0xAA]);
        let missing = missing_updates(&relay, &history, 500);
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].content_hash[0], 0xBB);
    }

    #[test]
    fn batch_limit_caps_and_preserves_oldest_first() {
        // A deep wiped ledger heals in bounded passes; this pass takes the
        // oldest `limit` updates, leaving the rest for the next interval.
        let history: Vec<_> = (0..10).map(|i| upd(i, i as u8)).collect();
        let relay = present(&[]);
        let missing = missing_updates(&relay, &history, 3);
        let seqs: Vec<u64> = missing.iter().map(|u| u.sequence_number).collect();
        assert_eq!(
            seqs,
            vec![0, 1, 2],
            "batch takes the oldest `limit`, oldest-first"
        );
    }
}
