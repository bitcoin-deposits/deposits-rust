//! Fraud proofs a member cannot judge YET, parked until its replica catches up.
//!
//! Regtest run 1120-075609 (2026-11-20T08:02:51Z, scenario rearm-rust): ref7
//! was about 3 s behind ledger 7341c3d1, holding seq 0-4, when four members'
//! NonConformingUpdate proofs arrived whose fault update is at seq 9. Each was
//! refused for good: "fault update at seq 9 follows an update that is not in
//! this ledger's history". Milliseconds later ref7 caught up ("gap: local=8,
//! incoming seq=9"), but nothing judged the proofs again, so ref7 never forked,
//! armed or proposed, and the scenario failed. A member that is briefly behind
//! lost its dispute standing for good: a liveness hole, and an attack (deliver
//! the proof to a member before the updates it rests on).
//!
//! So a verdict that fails while our replica of a ledger the evidence rests on
//! is BEHIND the sequence the evidence needs is "cannot judge yet", not
//! "invalid": the proof is parked here, keyed by the accused ledger, with the
//! `(ledger, sequence)` pairs it needs (`FraudBroadcast::history_needs`). The node queues those
//! ledgers for catch-up and re-judges a parked proof once every need is met.
//! A proof that fails with every need met is invalid, as before.
//! The needs are an upper bound (a fault that skips, signed at T+2 onto T,
//! needs T), so a parked proof is also judged again when our replica merely
//! ADVANCES, at most every [`PROGRESS_REJUDGE`], staying parked meanwhile.
//!
//! A proof may also wait for the CHAIN: a payment it names that our bitcoin
//! backend could not read, or a block past our tip (DEP-06 §The payment). Its
//! needs are met, so nothing here tells when to ask again: it stays parked and
//! is judged every [`PROGRESS_REJUDGE`] until a verdict ([`ParkedProofs::settle`])
//! or its expiry.
//!
//! Bounded: at most [`PARK_CAP_PER_LEDGER`] proofs and [`PARK_BYTES_PER_LEDGER`] per accused
//! ledger (one per distinct proof, every term counted), each for at most [`PARK_TTL`], and of
//! ledgers we cosign only: anybody can name any number of others. When we come to cosign one,
//! what the relays have about it is read ([`ParkedProofs::note_members`]). When a ledger's set is full a new
//! proof displaces the parked one whose needs reach furthest past our replica
//! (the least likely to become judgeable), or is dropped if it reaches further
//! itself. Anyone can fill a set with false proofs that cannot be judged yet
//! either, so the relays keep what it does not: after a set was full, the
//! ledger's fraud proofs are read again ([`ParkedProofs::take_crowded`]), every
//! [`PROGRESS_REJUDGE`] until they can be judged and none is parked.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// How long a proof stays parked before it is dropped unjudged. An hour was too short for a ledger we
/// do not hold: 300,000 updates take some 40 minutes to read, a pass at a time.
pub(crate) const PARK_TTL: Duration = Duration::from_secs(2 * 60 * 60);
/// Parked proofs per accused ledger.
pub(crate) const PARK_CAP_PER_LEDGER: usize = 32;
/// The same, in bytes of their broadcasts.
pub(crate) const PARK_BYTES_PER_LEDGER: usize = 256 * 1024;

pub(crate) use deposits_core::fraud::unmet_history_needs as unmet_needs;

/// How far a proof's needs reach past our replicas (0 once all are met).
fn shortfall(needs: &[(String, u64)], tip_of: &impl Fn(&str) -> Option<u64>) -> u64 {
    needs
        .iter()
        .map(|(l, s)| s.saturating_sub(tip_of(l).map_or(0, |t| t)))
        .max()
        .unwrap_or(0)
}

/// At most this many copies of one proof, equal in what its hash covers, wait at a time.
pub(crate) const PARK_VARIANTS: usize = 4;

/// Which proof: its hash, and `whole`, the digest of every field of it. The hash leaves out
/// things a proof is judged by (signatures, the proof's sequence, the chain it carries), so anyone
/// can make a copy that is refused and has the hash of one that waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProofId {
    pub hash: [u8; 32],
    whole: [u8; 32],
}

impl ProofId {
    pub(crate) fn of(b: &deposits_core::fraud::FraudBroadcast) -> Self {
        use bitcoin::hashes::{sha256, Hash};
        let json = serde_json::to_vec(&b.proof).expect("a proof has a JSON form");
        Self {
            hash: b.proof.proof_hash(),
            whole: sha256::Hash::hash(&json).to_byte_array(),
        }
    }
}

#[cfg(test)]
impl From<[u8; 32]> for ProofId {
    fn from(hash: [u8; 32]) -> Self {
        Self { hash, whole: hash }
    }
}

/// What `park` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParkOutcome {
    Parked,
    /// The same proof, term for term, is already parked.
    AlreadyParked,
    /// The ledger's set was full: this one displaced a further-reaching proof.
    ParkedDisplacing,
    /// The ledger's set was full and this proof reaches furthest: not parked.
    Full,
}

pub(crate) struct Parked<E> {
    pub event: E,
    pub id: ProofId,
    pub needs: Vec<(String, u64)>,
    pub parked_at: Instant,
    /// Waits for our chain, not for an update.
    waits_on_chain: bool,
    /// Our replica tips of the needed ledgers when last judged.
    tips: Vec<Option<u64>>,
    judged_at: Instant,
    size: usize,
}

/// A parked proof is judged again on PROGRESS too, not only once its needs are
/// met, at most this often. The needs are an upper bound: a fault that SKIPS
/// (signed at seq T+2 onto the update at T) needs T, not T+1, so a member that
/// was behind and has reached T can judge it although T+1 may never exist.
pub(crate) const PROGRESS_REJUDGE: Duration = Duration::from_secs(60);

/// Proofs are judged again for so long at a time; the rest, in turn.
const REJUDGE_FOR: Duration = Duration::from_secs(2);

/// The parked set. Generic over the event so tests need no relay types.
pub(crate) struct ParkedProofs<E> {
    by_ledger: HashMap<String, Vec<Parked<E>>>,
    /// When a ledger's set first had no room for a proof since they were last read: or whoever sends
    /// another every minute puts the reading off for good. `None` for a ledger whose proofs on the
    /// relays were never read.
    crowded: HashMap<String, Option<Instant>>,
    /// What found no room or lost its place, until [`super::Node::note_displaced_proofs`].
    displaced: Vec<(String, [u8; 32])>,
    /// The ledgers we cosign, when last looked.
    members: HashSet<String>,
    looked_at: Option<Instant>,
    /// What an event counts against [`PARK_BYTES_PER_LEDGER`].
    pub(crate) size_of: fn(&E) -> usize,
    pub(crate) cap: usize,
    pub(crate) cap_bytes: usize,
    pub(crate) ttl: Duration,
    pub(crate) progress_rejudge: Duration,
}

impl<E> Default for ParkedProofs<E> {
    fn default() -> Self {
        Self {
            by_ledger: HashMap::new(),
            crowded: HashMap::new(),
            displaced: Vec::new(),
            members: HashSet::new(),
            looked_at: None,
            size_of: |_| 0,
            cap: PARK_CAP_PER_LEDGER,
            cap_bytes: PARK_BYTES_PER_LEDGER,
            ttl: PARK_TTL,
            progress_rejudge: PROGRESS_REJUDGE,
        }
    }
}

fn tips_of(needs: &[(String, u64)], tip_of: &impl Fn(&str) -> Option<u64>) -> Vec<Option<u64>> {
    needs.iter().map(|(l, _)| tip_of(l)).collect()
}

impl<E: Clone> ParkedProofs<E> {
    pub(crate) fn sized(size_of: fn(&E) -> usize) -> Self {
        Self {
            size_of,
            ..Default::default()
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.by_ledger.values().map(Vec::len).sum()
    }

    /// Park `event` (`id`, accused ledger `ledger`) until every one of `needs` is met. Proofs of
    /// one hash take one place together, [`PARK_VARIANTS`] at most, and leave it together: anybody
    /// can make any number of copies of a proof, so a copy puts nothing out, its own kind or
    /// another.
    pub(crate) fn park(
        &mut self,
        ledger: &str,
        id: impl Into<ProofId>,
        needs: Vec<(String, u64)>,
        event: E,
        now: Instant,
        tip_of: &impl Fn(&str) -> Option<u64>,
    ) -> ParkOutcome {
        self.hold(ledger, id.into(), needs, false, event, now, tip_of)
    }

    /// Park `event` until our chain can judge it.
    pub(crate) fn park_for_chain(
        &mut self,
        ledger: &str,
        id: impl Into<ProofId>,
        event: E,
        now: Instant,
    ) -> ParkOutcome {
        self.hold(ledger, id.into(), Vec::new(), true, event, now, &|_: &str| {
            None
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn hold(
        &mut self,
        ledger: &str,
        id: ProofId,
        needs: Vec<(String, u64)>,
        waits_on_chain: bool,
        event: E,
        now: Instant,
        tip_of: &impl Fn(&str) -> Option<u64>,
    ) -> ParkOutcome {
        let (cap, cap_bytes) = (self.cap, self.cap_bytes);
        // expired ones too: `take_ready` drops them, says so, and waits out a chain fault
        let set = self.by_ledger.entry(ledger.to_string()).or_default();
        if set.iter().any(|p| p.id == id) {
            return ParkOutcome::AlreadyParked;
        }
        let size = (self.size_of)(&event);
        let bytes = |set: &[Parked<E>]| set.iter().map(|p| p.size).sum::<usize>();
        let copies = set.iter().filter(|p| p.id.hash == id.hash).count();
        if copies >= PARK_VARIANTS || copies > 0 && bytes(set) + size > cap_bytes {
            self.crowded.entry(ledger.to_string()).or_insert(Some(now));
            return ParkOutcome::Full;
        }
        set.push(Parked {
            size,
            event,
            id,
            tips: tips_of(&needs, tip_of),
            needs,
            parked_at: now,
            waits_on_chain,
            judged_at: now,
        });
        let mut outcome = ParkOutcome::Parked;
        loop {
            // Each kind where its oldest is, and as far as the copy reaches that reaches least far:
            // or a copy that reaches further would put the kind out.
            let mut kinds: Vec<([u8; 32], u64)> = Vec::new();
            for p in set.iter() {
                let reach = shortfall(&p.needs, tip_of);
                match kinds.iter_mut().find(|k| k.0 == p.id.hash) {
                    Some(kind) => kind.1 = kind.1.min(reach),
                    None => kinds.push((p.id.hash, reach)),
                }
            }
            if copies > 0 || kinds.len() <= cap && bytes(set) <= cap_bytes {
                return outcome;
            }
            self.crowded.entry(ledger.to_string()).or_insert(Some(now));
            // the furthest-reaching goes; of equals the newest
            let worst = kinds.iter().max_by_key(|k| k.1).expect("a full set is not empty").0;
            set.retain(|p| p.id.hash != worst);
            self.displaced.push((ledger.to_string(), worst));
            if worst == id.hash {
                outcome = ParkOutcome::Full;
            } else if outcome == ParkOutcome::Parked {
                outcome = ParkOutcome::ParkedDisplacing;
            }
        }
    }

    /// The ledgers we cosign and hold are `now_ours`: those that are new have their proofs read
    /// from the relays, for none was kept before ([`Self::take_crowded`]). `at` is `None` at the
    /// start: what we load is not new.
    pub(crate) fn note_members(&mut self, now_ours: HashSet<String>, at: Option<Instant>) {
        if at.is_some() {
            for new in now_ours.difference(&self.members) {
                self.crowded.insert(new.clone(), None);
            }
        }
        self.members = now_ours;
        self.looked_at = at;
    }

    /// Whether it is time to look at which ledgers we cosign ([`Self::note_members`]).
    fn look_due(&self, now: Instant) -> bool {
        let every = self.progress_rejudge;
        self.looked_at.is_none_or(|at| now.duration_since(at) >= every)
    }

    /// Whether a proof held here rests on `ledger`.
    pub(crate) fn needs(&self, ledger: &str) -> bool {
        let mut held = self.by_ledger.values().flatten();
        held.any(|p| p.needs.iter().any(|(l, _)| l == ledger))
    }

    pub(crate) fn read_later(&mut self, ledger: String, now: Instant) {
        self.crowded.entry(ledger).or_insert(Some(now));
    }

    /// The ledgers whose proofs on the relays are to be read: their set was full, or they are new.
    pub(crate) fn take_crowded(&mut self, now: Instant) -> Vec<String> {
        let wait = self.progress_rejudge;
        let due = |at: &Option<Instant>| at.is_none_or(|at| now.duration_since(at) >= wait);
        let ledgers = self.crowded.iter().filter(|(_, at)| due(at));
        let ledgers: Vec<String> = ledgers.map(|(l, _)| l.clone()).collect();
        self.crowded.retain(|_, at| !due(at));
        ledgers
    }

    /// The proof reached a verdict: it waits for nothing. Whether a copy with its hash still does.
    pub(crate) fn settle(&mut self, ledger: &str, id: impl Into<ProofId>) -> bool {
        let id = id.into();
        let Some(set) = self.by_ledger.get_mut(ledger) else {
            return false;
        };
        set.retain(|p| p.id != id);
        set.iter().any(|p| p.id.hash == id.hash)
    }

    /// Drop expired proofs; return every parked proof to judge again, with
    /// the expired ones' ledgers and hashes. A proof whose needs are all met leaves the set; one
    /// whose replicas merely ADVANCED since it was last judged is returned
    /// (at most every `progress_rejudge`) and stays parked, so a failed
    /// re-judge finds it already parked and its expiry is not reset.
    pub(crate) fn take_ready(
        &mut self,
        now: Instant,
        tip_of: &impl Fn(&str) -> Option<u64>,
        chain_fault: bool,
    ) -> (Vec<E>, Vec<(String, [u8; 32])>) {
        let ttl = self.ttl;
        let every = self.progress_rejudge;
        let mut ready = Vec::new();
        let mut expired = Vec::new();
        for (ledger, set) in &mut self.by_ledger {
            let mut keep = Vec::with_capacity(set.len());
            for mut p in set.drain(..) {
                // while our chain cannot say, it is not the proof that is late
                if now.duration_since(p.parked_at) >= ttl && !(p.waits_on_chain && chain_fault) {
                    expired.push((ledger.clone(), p.id.hash));
                } else if p.waits_on_chain {
                    if now.duration_since(p.judged_at) >= every {
                        ready.push(p.event.clone());
                        p.judged_at = now;
                    }
                    keep.push(p);
                } else if unmet_needs(&p.needs, tip_of).is_empty() {
                    ready.push(p.event);
                } else {
                    let tips = tips_of(&p.needs, tip_of);
                    let advanced = tips.iter().zip(&p.tips).any(|(now_t, then)| now_t > then);
                    // of a ledger we hold nothing of, no tip of ours advances: the judge reads the
                    // relays, and what they give may have changed
                    let read = tips.iter().any(Option::is_none);
                    if (advanced || read) && now.duration_since(p.judged_at) >= every {
                        ready.push(p.event.clone());
                        p.tips = tips;
                        p.judged_at = now;
                    }
                    keep.push(p);
                }
            }
            *set = keep;
        }
        self.by_ledger.retain(|_, s| !s.is_empty());
        (ready, expired)
    }
}

/// What a parked proof is called among what awaits a verdict.
pub(crate) fn parked_name(ledger_id: &str, hash: &[u8; 32]) -> String {
    let ledger = &ledger_id[..8.min(ledger_id.len())];
    format!("fraud proof {} against {ledger}", hex::encode(&hash[..8]))
}

impl super::Node {
    /// Our replica's highest sequence of `ledger_id`, `None` if we hold none.
    pub(crate) fn replica_tip(&self, ledger_id: &str) -> Option<u64> {
        let arc = self
            .handler
            .ledgers
            .lock()
            .unwrap()
            .get(ledger_id)
            .cloned()?;
        let l = arc.read().unwrap();
        l.history.last().map(|u| u.sequence_number)
    }

    /// A proof that is not parked any more is not said to await a verdict: the relays keep it, and
    /// a stranger can send any number.
    pub(crate) fn note_displaced_proofs(&self) {
        let displaced = std::mem::take(&mut self.parked_fraud_proofs.lock().unwrap().displaced);
        for (ledger, hash) in displaced {
            self.verdict_reached(&parked_name(&ledger, &hash));
        }
    }

    pub(crate) fn settle_parked_proof(&self, broadcast: &deposits_core::fraud::FraudBroadcast) {
        let (ledger, id) = (&broadcast.proof.ledger_id, ProofId::of(broadcast));
        let copy_waits = self.parked_fraud_proofs.lock().unwrap().settle(ledger, id);
        if !copy_waits {
            self.verdict_reached(&parked_name(ledger, &id.hash));
        }
    }

    /// The ledgers we are to act on proofs about: those we joined and hold.
    pub(crate) fn cosigned_replicas(&self) -> HashSet<String> {
        let joined = self.get_joined_ledger_ids().into_iter();
        joined.filter(|l| self.replica_tip(l).is_some()).collect()
    }

    /// Judge again every parked fraud proof whose needs our replicas now meet;
    /// drop the expired ones. Called from the run loop after each batch of
    /// ledger updates, so a proof is judged within one pass of the update it
    /// was waiting for.
    pub(crate) async fn rejudge_parked_fraud_proofs(&self) {
        let now = Instant::now();
        if self.parked_fraud_proofs.lock().unwrap().look_due(now) {
            let ours = self.cosigned_replicas();
            self.parked_fraud_proofs.lock().unwrap().note_members(ours, Some(now));
        }
        let fault = self.chain_fault().is_some() || self.awaits_a_relay();
        let (ready, expired, crowded) = {
            let mut parked = self.parked_fraud_proofs.lock().unwrap();
            let crowded = parked.take_crowded(Instant::now());
            if parked.len() == 0 && crowded.is_empty() {
                return;
            }
            let (ready, expired) =
                parked.take_ready(Instant::now(), &|l: &str| self.replica_tip(l), fault);
            (ready, expired, crowded)
        };
        for l in crowded {
            if self.replica_tip(&l).is_some() {
                tracing::info!(
                    "Reading the fraud proofs of {}... on the relays",
                    &l[..16.min(l.len())]
                );
                if !self.nostr.receive_fraud_proofs_again(&l) {
                    self.parked_fraud_proofs.lock().unwrap().read_later(l, now);
                }
            }
        }
        for (ledger, hash) in expired {
            let name = parked_name(&ledger, &hash);
            self.verdict_reached(&name);
            tracing::warn!(
                "Dropped the parked {name} unjudged: what it waits for did not come within {PARK_TTL:?}"
            );
        }
        let began = Instant::now();
        let mut ready = ready.into_iter();
        while let Some(fp) = ready.next() {
            tracing::info!(
                "Re-judging parked fraud proof {}... on {}...",
                &hex::encode(fp.broadcast.proof.proof_hash())[..16],
                &fp.broadcast.proof.ledger_id[..16.min(fp.broadcast.proof.ledger_id.len())]
            );
            self.judge_in_time(fp).await;
            if began.elapsed() > REJUDGE_FOR {
                // they may have left the set
                self.judge_next(ready.by_ref());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: &str = "7341c3d17651952c3d6ba043578afabec9145784da1ab3805c5b46d00a34d059";

    fn h(b: u8) -> [u8; 32] {
        [b; 32]
    }

    #[test]
    fn a_parked_proof_is_released_once_the_replica_reaches_its_need() {
        let mut parked = ParkedProofs::<&str>::default();
        let now = Instant::now();
        let behind = |l: &str| (l == L).then_some(4);
        let needs = vec![(L.to_string(), 8)];
        assert_eq!(
            parked.park(L, h(1), needs.clone(), "proof", now, &behind),
            ParkOutcome::Parked
        );
        // Four members publish the same proof: it is parked once.
        assert_eq!(
            parked.park(L, h(1), needs, "proof", now, &behind),
            ParkOutcome::AlreadyParked
        );
        let (ready, expired) = parked.take_ready(now, &behind, false);
        assert!(ready.is_empty());
        assert_eq!(expired.len(), 0);
        assert_eq!(parked.len(), 1);
        let caught_up = |l: &str| (l == L).then_some(8);
        let (ready, _) = parked.take_ready(now, &caught_up, false);
        assert_eq!(ready, vec!["proof"]);
        assert_eq!(parked.len(), 0);
    }

    /// A judge that holds nothing of the ledger a proof needs reads it on the relays: nothing of ours
    /// advances, and it is judged again every PROGRESS_REJUDGE. It was never judged again, and a
    /// member that could not read while a relay refused stayed out once it came back.
    #[test]
    fn a_proof_on_a_ledger_we_hold_nothing_of_is_judged_again() {
        let mut parked = ParkedProofs::<&str>::default();
        let t0 = Instant::now();
        let none = |_: &str| None;
        parked.park(L, h(1), vec![(L.to_string(), 8)], "p", t0, &none);
        let (ready, _) = parked.take_ready(t0, &none, false);
        assert!(ready.is_empty(), "not again at once");
        let (ready, _) = parked.take_ready(t0 + PROGRESS_REJUDGE, &none, false);
        assert_eq!(ready, vec!["p"]);
        assert_eq!(parked.len(), 1, "and it stays parked until a verdict");
    }

    #[test]
    fn a_parked_proof_expires() {
        let mut parked = ParkedProofs::<&str>::default();
        let t0 = Instant::now();
        let behind = |_: &str| Some(0);
        parked.park(L, h(1), vec![(L.to_string(), 8)], "p", t0, &behind);
        let (ready, expired) = parked.take_ready(t0 + PARK_TTL, &behind, false);
        assert!(ready.is_empty());
        assert_eq!(expired.len(), 1);
        assert_eq!(parked.len(), 0);
    }

    /// A flood of proofs that reach far ahead cannot push out one the replica
    /// is about to be able to judge.
    #[test]
    fn a_full_set_keeps_the_proofs_nearest_to_judgeable() {
        let mut parked = ParkedProofs::<u8> {
            cap: 3,
            ..Default::default()
        };
        let now = Instant::now();
        let tip = |_: &str| Some(4);
        for i in 0..3 {
            assert_eq!(
                parked.park(
                    L,
                    h(i),
                    vec![(L.to_string(), 1_000 + i as u64)],
                    i,
                    now,
                    &tip
                ),
                ParkOutcome::Parked
            );
        }
        // The real proof needs seq 8: it displaces the furthest-reaching junk.
        assert_eq!(
            parked.park(L, h(9), vec![(L.to_string(), 8)], 9, now, &tip),
            ParkOutcome::ParkedDisplacing
        );
        // More junk, reaching further than everything held: dropped.
        assert_eq!(
            parked.park(L, h(10), vec![(L.to_string(), 5_000)], 10, now, &tip),
            ParkOutcome::Full
        );
        assert_eq!(parked.len(), 3);
        let (ready, _) = parked.take_ready(now, &|_: &str| Some(8), false);
        assert_eq!(ready, vec![9]);
        // The cap is per accused ledger.
        let other = "ab".repeat(32);
        assert_eq!(
            parked.park(&other, h(1), vec![(other.clone(), 3)], 1, now, &tip),
            ParkOutcome::Parked
        );
    }

    /// Bytes count as well as number.
    #[test]
    fn a_few_large_proofs_fill_a_set() {
        let mut parked = ParkedProofs::<usize>::sized(|e| *e);
        let now = Instant::now();
        let tip = |_: &str| Some(4);
        let mut park = |i: u8, size| {
            parked.park(L, h(i), vec![(L.to_string(), 9)], size, now, &tip)
        };
        assert_eq!(park(1, PARK_BYTES_PER_LEDGER / 2), ParkOutcome::Parked);
        assert_eq!(park(2, PARK_BYTES_PER_LEDGER / 2), ParkOutcome::Parked);
        assert_eq!(park(3, 1), ParkOutcome::Full);
        assert_eq!(parked.len(), 2);
        let later = now + PROGRESS_REJUDGE;
        assert_eq!(parked.take_crowded(later), vec![L.to_string()]);
    }

    /// Copies of a proof have one place together, and put nothing out.
    #[test]
    fn copies_of_a_proof_put_nothing_out() {
        let mut parked = ParkedProofs::<u8> {
            cap: 2,
            ..Default::default()
        };
        let (now, tip) = (Instant::now(), |_: &str| Some(4));
        let mut park = |hash: u8, copy: u8, seq| {
            let id = ProofId {
                hash: h(hash),
                whole: h(copy),
            };
            parked.park(L, id, vec![(L.to_string(), seq)], copy, now, &tip)
        };
        assert_eq!(park(1, 1, 50), ParkOutcome::Parked);
        assert_eq!(park(2, 10, 40), ParkOutcome::Parked);
        for copy in 11..14 {
            assert_eq!(park(2, copy, 1000), ParkOutcome::Parked);
        }
        assert_eq!(park(2, 14, 5), ParkOutcome::Full, "nearer, and a copy all the same");
        // the first reaches furthest: the copies that reach further do not count against theirs
        assert_eq!(park(3, 20, 45), ParkOutcome::ParkedDisplacing);
        let mut waits: Vec<u8> = parked.by_ledger[L].iter().map(|p| p.event).collect();
        waits.sort();
        assert_eq!(waits, vec![10, 11, 12, 13, 20]);
    }

    /// A proof that waits for our chain is not late while the chain cannot say.
    #[test]
    fn a_proof_waits_out_a_chain_fault() {
        let mut parked = ParkedProofs::<u32>::default();
        let t0 = Instant::now();
        let tip = |_: &str| Some(7);
        parked.park_for_chain(L, h(1), 1, t0);
        let (ready, expired) = parked.take_ready(t0 + PARK_TTL, &tip, true);
        assert_eq!((ready, expired.len()), (vec![1], 0));
        // nor does another that comes put it out
        parked.park_for_chain(L, h(2), 2, t0 + PARK_TTL);
        assert_eq!(parked.len(), 2);
        let (ready, expired) = parked.take_ready(t0 + PARK_TTL, &tip, false);
        assert_eq!((ready, expired), (vec![], vec![(L.to_string(), h(1))]));
    }

    /// A skip (fault at T+2 onto T) needs only T; the needs say T+1. A member
    /// that was behind is given the proof again once its replica advances,
    /// rate-limited, and the proof stays parked meanwhile.
    #[test]
    fn progress_rejudges_without_releasing_the_slot() {
        let mut parked = ParkedProofs::<&str>::default();
        let t0 = Instant::now();
        parked.park(L, h(1), vec![(L.to_string(), 8)], "skip", t0, &|_: &str| {
            Some(2)
        });
        // No progress: nothing.
        assert!(parked
            .take_ready(t0 + PROGRESS_REJUDGE, &|_: &str| Some(2), false)
            .0
            .is_empty());
        // Progress, too soon: nothing.
        assert!(parked
            .take_ready(t0 + Duration::from_secs(1), &|_: &str| Some(7), false)
            .0
            .is_empty());
        // Progress, after the interval: judged again, still parked.
        let (ready, _) = parked.take_ready(t0 + PROGRESS_REJUDGE, &|_: &str| Some(7), false);
        assert_eq!(ready, vec!["skip"]);
        assert_eq!(parked.len(), 1);
        // Same tip again: not re-judged.
        assert!(parked
            .take_ready(t0 + PROGRESS_REJUDGE * 3, &|_: &str| Some(7), false)
            .0
            .is_empty());
        // Still expires from when it was FIRST parked.
        let (_, expired) = parked.take_ready(t0 + PARK_TTL, &|_: &str| Some(7), false);
        assert_eq!(expired.len(), 1);
    }
}
