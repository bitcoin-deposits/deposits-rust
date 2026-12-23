//! A ledger as a reader has it, kept up as updates arrive ([`crate::chain::Reader`]).

use crate::chain::{
    encoding_id, ledger_of_authentic_but, ledger_open_of, may_be_next, take_step, valid_steps,
    Examined,
};
use crate::ledger::Ledger;
use crate::messages::LedgerOperation;
use crate::types::LedgerState;
use crate::{SignedLedgerUpdate, TlvDecode};
use bitcoin::secp256k1::PublicKey;
use std::collections::{HashMap, HashSet};

type Hash = [u8; 32];

/// [`crate::chain::ledger_of_authentic`] of the updates it was given, in the order they came, after
/// each of them: but what follows the tip is appended, and the whole is walked again only for a
/// branch that might change which is the ledger, if something on it was never judged.
///
/// That is enough because the walk judges each update on the state below it alone. One that stands
/// goes on standing whatever else arrives, so the branches it has only grow, and all that is left
/// to decide is which of them is the ledger: at each fork the one with an acquire, then the
/// longest, then the one that came first.
///
/// A ledger can be hundreds of thousands of updates long. A reader made to [`Reader::keep_newest`]
/// lets go of the older ones of its chain once they are judged: it has the state below those it
/// keeps, and the chain hashes of the rest. Should a branch that leaves the chain down there be one
/// to judge, it says [`Taken::whole`] and has to be given everything anew.
pub struct Reader {
    ledger_id: String,
    ledger: Result<Ledger, String>,
    /// Where each update of the ledger's chain is in it.
    on_chain: HashMap<Hash, usize>,
    /// How many of them the history no longer has, the last of those, and the state after it.
    settled: usize,
    below: Option<(SignedLedgerUpdate, LedgerState)>,
    /// How many of the newest it keeps at least (`None`: all), and the state at a place among them,
    /// to let go what is below it later.
    keep: Option<usize>,
    mark: Option<(usize, LedgerState)>,
    gone: Vec<SignedLedgerUpdate>,
    /// For each update of the history, its turn among all that came.
    turns: Vec<usize>,
    /// Those that are a `DisputeAcquire`, by place.
    acquires: Vec<usize>,
    /// Given, and not on the chain.
    beside: Vec<Beside>,
    examined: Examined,
    /// The x-only keys that may have written some of the ledger, on any branch: whom it has ever
    /// seated, and whom an update by one of those would.
    writers: HashSet<Hash>,
    came: usize,
    /// Strangers' updates were let go ([`MAX_STRANGERS`]).
    let_go: bool,
    /// How often the whole was walked.
    pub judged: usize,
}

struct Beside {
    u: SignedLedgerUpdate,
    hash: Hash,
    encoding: Hash,
    turn: usize,
}

/// Updates kept that no key the ledger has seated wrote. One may yet matter, if the ledger seats
/// its author in an update still to come.
pub const MAX_STRANGERS: usize = 1000;

/// What became of updates given to a [`Reader`].
#[derive(Debug, Default, PartialEq)]
pub struct Taken {
    /// Those worth keeping on disk: all but the strangers' it let go.
    pub keep: Vec<SignedLedgerUpdate>,
    /// A key was seated after strangers' updates were let go, and some may have been its own:
    /// everything has to be read again.
    pub reread: bool,
    /// The updates of the chain it let go of, in order ([`Reader::keep_newest`]).
    pub settled: Vec<SignedLedgerUpdate>,
    /// It cannot say what the ledger is from what it keeps: make a new one and give it everything.
    /// Until then it goes on saying what it said.
    pub whole: bool,
}

/// What a [`Reader`] that keeps the newest updates goes on from ([`Reader::kept`],
/// [`Reader::resume`]), beside the chain hashes of what it let go of.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct KeptReader {
    /// The last update let go of, encoded, and the state after it.
    below: Vec<u8>,
    state: LedgerState,
    /// The updates after it and those beside the chain, encoded, in the order they came.
    after: Vec<Vec<u8>>,
    /// Those of them that leave the chain below and were judged.
    stands: Vec<Hash>,
    refused: Vec<Hash>,
    writers: Vec<Hash>,
    acquires: Vec<usize>,
    let_go: bool,
}

fn x_only(key: &PublicKey) -> Hash {
    key.x_only_public_key().0.serialize()
}

/// Whom `u` would seat, or give the ledger to.
fn names(u: &SignedLedgerUpdate) -> Option<PublicKey> {
    match LedgerOperation::tlv_decode(&u.message) {
        Ok(LedgerOperation::QuorumAddMember { quorum_member, .. }) => Some(quorum_member),
        Ok(LedgerOperation::DisputeAcquire { new_custodian, .. }) => Some(new_custodian),
        _ => None,
    }
}

fn acquires(u: &SignedLedgerUpdate) -> bool {
    let op = LedgerOperation::tlv_decode(&u.message);
    matches!(op, Ok(LedgerOperation::DisputeAcquire { .. }))
}

impl Reader {
    pub fn new(ledger_id: &str) -> Self {
        Reader {
            ledger_id: ledger_id.into(),
            ledger: Err("nothing read".into()),
            on_chain: HashMap::new(),
            settled: 0,
            below: None,
            keep: None,
            mark: None,
            gone: Vec::new(),
            turns: Vec::new(),
            acquires: Vec::new(),
            beside: Vec::new(),
            examined: Examined::default(),
            writers: HashSet::new(),
            came: 0,
            let_go: false,
            judged: 0,
        }
    }

    /// Keep only the `newest` updates of the chain, and up to as many more.
    pub fn keep_newest(mut self, newest: usize) -> Self {
        self.keep = Some(newest.max(1));
        self
    }

    /// Go on from what another reader [`kept`](Self::kept), `hashes` being the chain hashes of all
    /// it let go of, in order. Nothing of that is judged again: whoever calls this kept both where
    /// no one else writes. What comes after is, signatures and all.
    pub fn resume(
        ledger_id: &str,
        newest: usize,
        kept: KeptReader,
        hashes: Vec<Hash>,
    ) -> Result<Self, String> {
        let below = SignedLedgerUpdate::decode_authentic(&kept.below)?;
        let fits = hashes.last() == Some(&below.chain_hash())
            && below.sequence_number + 1 == hashes.len() as u64
            && kept.state.chain_tip_hash == below.chain_hash()
            && kept.state.sequence == below.sequence_number
            && hex::encode(below.ledger_id) == ledger_id;
        if !fits {
            return Err("what was kept is not of one piece".into());
        }
        let mut new = Reader::new(ledger_id).keep_newest(newest);
        new.settled = hashes.len();
        new.on_chain = hashes.into_iter().enumerate().map(|(i, h)| (h, i)).collect();
        let mut ledger = crate::chain::genesis_of(
            kept.state.operator_key,
            &kept.state.reserves_key,
            kept.state.genesis_block,
        );
        ledger.state = kept.state.clone();
        new.ledger = Ok(*ledger);
        new.below = Some((below, kept.state));
        new.writers = kept.writers.into_iter().collect();
        new.acquires = kept.acquires;
        new.let_go = kept.let_go;
        new.examined.stands = kept.stands.into_iter().collect();
        new.examined.refused = kept.refused.into_iter().collect();
        let after = crate::acceptance::decode_authentic_all(&kept.after);
        // given already: those judged where they leave the chain below are not given again
        for u in &after {
            let hash = u.chain_hash();
            if new.examined.stands.contains(&hash) {
                new.beside.push(Beside {
                    encoding: encoding_id(u),
                    hash,
                    turn: new.came,
                    u: u.clone(),
                });
                new.came += 1;
            }
        }
        if new.take(after).whole {
            return Err("a branch to judge leaves the chain below what was kept".into());
        }
        Ok(new)
    }

    /// What to [`resume`](Self::resume) from. `None` until it let go of something.
    pub fn kept(&self) -> Option<KeptReader> {
        use crate::TlvEncode;
        let (below, state) = self.below.as_ref()?;
        let ledger = self.ledger.as_ref().ok()?;
        let mut after: Vec<(usize, Vec<u8>)> = (ledger.history.iter())
            .zip(&self.turns)
            .map(|(u, turn)| (*turn, u.tlv_encode()))
            .chain(self.beside.iter().map(|b| (b.turn, b.u.tlv_encode())))
            .collect();
        after.sort_by_key(|(turn, _)| *turn);
        let deep = self.left_below();
        Some(KeptReader {
            below: below.tlv_encode(),
            state: state.clone(),
            after: after.into_iter().map(|(_, u)| u).collect(),
            stands: deep.intersection(&self.examined.stands).copied().collect(),
            refused: self.examined.refused.iter().copied().collect(),
            writers: self.writers.iter().copied().collect(),
            acquires: self.acquires.iter().copied().filter(|a| *a < self.settled).collect(),
            let_go: self.let_go,
        })
    }

    /// The updates on branches that leave the chain at or below the last one let go of: no walk
    /// from there reaches them.
    fn left_below(&self) -> HashSet<Hash> {
        let mut upward: Vec<&Beside> = self.beside.iter().collect();
        upward.sort_by_key(|b| b.u.sequence_number);
        let mut below = HashSet::new();
        for b in upward {
            let of_below = match self.on_chain.get(&b.u.previous_hash) {
                Some(at) => *at + 1 < self.settled,
                None => b.u.previous_hash == [0; 32] || below.contains(&b.u.previous_hash),
            };
            if of_below {
                below.insert(b.hash);
            }
        }
        below
    }

    /// Let go of all but the newest, after a walk of everything: the updates it let go of.
    pub fn settle_now(&mut self) -> Vec<SignedLedgerUpdate> {
        let (Some(keep), Ok(ledger)) = (self.keep, &self.ledger) else {
            return Vec::new();
        };
        let Some(n) = ledger.history.len().checked_sub(keep).filter(|n| *n > 0) else {
            return Vec::new();
        };
        let start = match &self.below {
            Some((_, state)) => state,
            None => &crate::chain::genesis_of(
                ledger.history[0].operator_id,
                &ledger.state.reserves_key,
                ledger.state.genesis_block,
            )
            .state,
        };
        let mut then = ledger.clone();
        then.history = Vec::new();
        then.state = start.clone();
        for u in &ledger.history[..n] {
            if take_step(&mut then, u, true).is_err() {
                return Vec::new();
            }
        }
        self.mark = Some((self.settled + n, then.state));
        self.settle();
        std::mem::take(&mut self.gone)
    }

    /// How many updates the chain has.
    pub fn length(&self) -> usize {
        self.settled + self.ledger.as_ref().map_or(0, |l| l.history.len())
    }

    /// How many of them it let go of.
    pub fn settled(&self) -> usize {
        self.settled
    }

    /// The last update of the chain.
    pub fn last(&self) -> Option<&SignedLedgerUpdate> {
        let history = &self.ledger.as_ref().ok()?.history;
        history.last().or(self.below.as_ref().map(|(u, _)| u))
    }

    pub fn ledger(&self) -> &Result<Ledger, String> {
        &self.ledger
    }

    pub fn set_unread(&mut self, why: String) {
        if self.ledger.is_err() {
            self.ledger = Err(why);
        }
    }

    pub fn is_on_chain(&self, chain_hash: &Hash) -> bool {
        self.on_chain.contains_key(chain_hash)
    }

    /// The highest sequence of an update past the chain's end that stands on one we do not have: the
    /// ledger goes on, and what it says now is not known. Its operator wrote it, or a majority of its
    /// quorum cosigned it: one member alone, who can sign anything at any sequence, would have every
    /// reader believe that for ever.
    pub fn goes_on(&self) -> Option<u64> {
        let l = self.ledger.as_ref().ok()?;
        let writer = x_only(&l.state.parent_pubkey);
        let quorum: HashSet<_> = l.state.quorum_members.iter().map(|m| x_only(&m.pubkey)).collect();
        let vouched = |u: &SignedLedgerUpdate| {
            let by: HashSet<_> = u.cosignatures.iter().map(|c| x_only(&c.cosigner_pubkey)).collect();
            x_only(&u.operator_id) == writer
                || !quorum.is_empty() && by.intersection(&quorum).count() * 2 > quorum.len()
        };
        let loose = self.loose().filter(|b| vouched(&b.u));
        loose.map(|b| b.u.sequence_number).max()
    }

    /// The lowest sequences missing between the chain's end and the updates past it that stand on one we
    /// do not have, whoever of the ledger's writers they are by; at most `most`.
    pub fn missing(&self, most: usize) -> Vec<u64> {
        let had: HashSet<u64> = self.loose().map(|b| b.u.sequence_number).collect();
        let (Some(to), Ok(l)) = (had.iter().max(), &self.ledger) else {
            return Vec::new();
        };
        let lacks = (l.state.sequence + 1..*to).filter(|seq| !had.contains(seq));
        lacks.take(most).collect()
    }

    fn loose(&self) -> impl Iterator<Item = &Beside> {
        let mut keys = HashSet::new();
        let mut end = u64::MAX;
        if let Ok(l) = &self.ledger {
            end = l.state.sequence;
            let quorum = l.state.quorum_members.iter().chain(&l.state.next_quorum_members);
            keys.extend(quorum.map(|m| x_only(&m.pubkey)));
            keys.insert(x_only(&l.state.parent_pubkey));
            keys.extend(self.last().map(|u| x_only(&u.operator_id)));
        }
        // one on a branch that leaves the chain was judged, or will not be
        let mut known: HashSet<Hash> = HashSet::new();
        let mut upward: Vec<&Beside> = self.beside.iter().collect();
        upward.sort_by_key(|b| b.u.sequence_number);
        for b in &upward {
            let below = &b.u.previous_hash;
            if self.on_chain.contains_key(below) || known.contains(below) || self.was_judged(b) {
                known.insert(b.hash);
            }
        }
        upward.into_iter().filter(move |b| {
            b.u.sequence_number > end
                && keys.contains(&x_only(&b.u.operator_id))
                && !known.contains(&b.hash)
        })
    }

    fn was_judged(&self, b: &Beside) -> bool {
        self.examined.stands.contains(&b.hash) || self.examined.refused.contains(&b.encoding)
    }

    /// Take `fresh`, each authentic ([`SignedLedgerUpdate::verify_authentic`]).
    pub fn take(&mut self, fresh: Vec<SignedLedgerUpdate>) -> Taken {
        // each in its parties' one form first, as every relay read and judge's set is
        // (`acceptance::one_per_update_from`; the keys our ledger seats known first, since a later
        // read need not hold the LedgerOpen): a parity copy is the update it copies. Taken as it
        // came, a wallet given the LedgerOpen only as its copy read no further than it
        // (wallet_verify_tests, 2026-12-23).
        let seed = (self.ledger.as_ref())
            .map(|l| crate::acceptance::seated_keys(&l.state))
            .unwrap_or_default();
        let fresh = crate::acceptance::one_per_update_from(fresh, &seed);
        let (mut keep, mut any) = (Vec::new(), false);
        // one given twice came when it came first
        let mut had: HashSet<Hash> = self.beside.iter().map(|b| b.encoding).collect();
        for u in fresh {
            // of an update that stands, a later copy is nothing: the one that was taken is it
            let hash = u.chain_hash();
            if hex::encode(u.ledger_id) != self.ledger_id
                || self.on_chain.contains_key(&hash)
                || self.examined.stands.contains(&hash)
            {
                continue;
            }
            let b = Beside {
                encoding: encoding_id(&u),
                hash,
                turn: self.came,
                u,
            };
            if self.examined.refused.contains(&b.encoding) || !had.insert(b.encoding) {
                continue;
            }
            self.came += 1;
            keep.push((b.u.clone(), b.encoding));
            self.beside.push(b);
            any = true;
        }
        if !any && (self.judged > 0 || self.settled > 0) {
            return Taken::default();
        }
        let writers = self.writers.len();
        self.learn_writers();
        let mut whole = false;
        if self.ledger.is_err() || !self.follow_tip() {
            self.walk();
        }
        match self.may_change() {
            Some(place) if place < self.settled => whole = true,
            Some(_) => self.walk(),
            None => {}
        }
        self.learn_writers();
        let reread = self.let_go && self.writers.len() > writers;
        let gone = self.let_strangers_go();
        keep.retain(|(_, encoding)| !gone.contains(encoding));
        Taken {
            keep: keep.into_iter().map(|(u, _)| u).collect(),
            reread,
            settled: std::mem::take(&mut self.gone),
            whole,
        }
    }

    /// Let go of what is older than the newest `keep`, if a state was noted there.
    fn settle(&mut self) {
        let (Some(keep), Ok(ledger)) = (self.keep, &mut self.ledger) else {
            return;
        };
        let length = self.settled + ledger.history.len();
        match self.mark.take() {
            // (every `keep` updates: the state is cloned for it)
            Some((place, state)) if place + keep <= length => {
                if place > self.settled {
                    let n = place - self.settled;
                    for u in &ledger.history[..n] {
                        self.examined.stands.remove(&u.chain_hash());
                    }
                    self.below = Some((ledger.history[n - 1].clone(), state));
                    self.gone.extend(ledger.history.drain(..n));
                    self.turns.drain(..n);
                    self.settled = place;
                }
                self.mark = Some((length, ledger.state.clone()));
            }
            None => self.mark = Some((length, ledger.state.clone())),
            mark => self.mark = mark,
        }
    }

    /// Every key an update by a writer names is one.
    fn learn_writers(&mut self) {
        loop {
            let before = self.writers.len();
            for b in &self.beside {
                if self.writers.contains(&x_only(&b.u.operator_id)) {
                    self.writers.extend(names(&b.u).map(|k| x_only(&k)));
                }
            }
            if self.writers.len() == before {
                return;
            }
        }
    }

    /// Append what follows the tip, as the walk would. False if two updates could: which is the
    /// ledger is then for the walk to say.
    fn follow_tip(&mut self) -> bool {
        if self.ledger.is_err() {
            return false;
        }
        let mut after: HashMap<Hash, Vec<usize>> = HashMap::new();
        for (i, b) in self.beside.iter().enumerate() {
            after.entry(b.u.previous_hash).or_default().push(i);
        }
        let (mut placed, mut one) = (false, true);
        loop {
            self.settle();
            let Ok(ledger) = &mut self.ledger else { break };
            let Some(next) = after.get(&ledger.state.chain_tip_hash) else {
                break;
            };
            let mut first: Option<&Beside> = None;
            for b in next.iter().map(|i| &self.beside[*i]) {
                if first.is_some_and(|f| f.hash == b.hash)
                    || self.examined.refused.contains(&b.encoding)
                {
                    continue;
                }
                let last = ledger.history.last();
                let last = last.or(self.below.as_ref().map(|(u, _)| u));
                if !may_be_next(ledger, last, &b.u, &self.ledger_id) {
                    self.examined.refused.insert(b.encoding);
                } else if first.is_some() {
                    one = false;
                    break;
                } else {
                    first = Some(b);
                }
            }
            let Some(b) = first.filter(|_| one) else {
                break;
            };
            // (An update refused by the rules leaves the state as it was.)
            if take_step(ledger, &b.u, true).is_err() {
                self.examined.refused.insert(b.encoding);
                continue;
            }
            placed = true;
            let place = self.settled + ledger.history.len();
            self.on_chain.insert(b.hash, place);
            self.examined.stands.insert(b.hash);
            self.turns.push(b.turn);
            if acquires(&b.u) {
                self.acquires.push(place);
            }
            // (its author too: the genesis itself comes this way when only an altered copy of it was
            // there at first)
            self.writers.insert(x_only(&b.u.operator_id));
            self.writers.extend(names(&b.u).map(|k| x_only(&k)));
            ledger.history.push(b.u.clone());
        }
        if placed {
            let on_chain = &self.on_chain;
            self.beside.retain(|b| !on_chain.contains_key(&b.hash));
        }
        one
    }

    /// Whether a branch beside the chain, with something on it that was never judged, would be the
    /// ledger instead if all of it stood, or brings an acquire: how many branches carry one is the
    /// walk's to see, whichever wins. The lowest place at which one leaves the chain.
    fn may_change(&self) -> Option<usize> {
        if self.ledger.is_err() {
            return None;
        }
        let ends = self.length();
        let mut after: HashMap<Hash, Vec<&Beside>> = HashMap::new();
        for b in &self.beside {
            if !self.examined.refused.contains(&b.encoding) {
                after.entry(b.u.previous_hash).or_default().push(b);
            }
        }
        let writes = |b: &Beside| self.writers.contains(&x_only(&b.u.operator_id));
        let one = |start: &Beside| {
            // where it leaves the chain: the place of what the chain has there instead
            let root = start.u.previous_hash == [0; 32];
            let place = match self.on_chain.get(&start.u.previous_hash) {
                // (an update's place on the chain is its sequence)
                Some(at) if *at as u64 + 1 == start.u.sequence_number => at + 1,
                None if root
                    && ledger_open_of(std::slice::from_ref(&start.u), &self.ledger_id)
                        .is_some() =>
                {
                    0
                }
                _ => return None,
            };
            if self.examined.refused.contains(&start.encoding) || !writes(start) {
                return None;
            }
            // Every way on from there: how far, with an acquire or not, and all judged or not.
            let (mut length, mut acquired) = (0, false);
            let (mut unjudged, mut new_acquire) = (false, false);
            let mut seen = HashSet::from([start.hash]);
            let mut open = vec![(start, 1)];
            while let Some((b, n)) = open.pop() {
                length = length.max(n);
                let (takes, judged) = (acquires(&b.u), self.was_judged(b));
                acquired |= takes;
                unjudged |= !judged;
                new_acquire |= takes && !judged;
                for next in after.get(&b.hash).into_iter().flatten() {
                    if next.u.sequence_number == b.u.sequence_number + 1
                        && writes(next)
                        && seen.insert(next.hash)
                    {
                        open.push((next, n + 1));
                    }
                }
            }
            let ours = (
                self.acquires.last().is_some_and(|a| *a >= place),
                ends - place,
            );
            // (of one that leaves it below what is kept, nobody remembers)
            let first = place < self.settled
                || (self.turns.get(place - self.settled)).is_none_or(|turn| start.turn < *turn);
            let theirs = (acquired, length);
            (new_acquire || unjudged && (theirs > ours || theirs == ours && first)).then_some(place)
        };
        self.beside.iter().filter_map(one).min()
    }

    /// Walk everything it has, from the last update it let go of.
    fn walk(&mut self) {
        self.judged += 1;
        let history = match std::mem::replace(&mut self.ledger, Err(String::new())) {
            Ok(l) => l.history,
            Err(_) => Vec::new(),
        };
        let mut all: Vec<Beside> = history
            .into_iter()
            .zip(&self.turns)
            .map(|(u, turn)| Beside {
                hash: u.chain_hash(),
                encoding: encoding_id(&u),
                turn: *turn,
                u,
            })
            .collect();
        all.append(&mut self.beside);
        // in the order they came: of two branches alike the first is the ledger
        all.sort_by_key(|b| b.turn);
        let given: Vec<SignedLedgerUpdate> = all.iter().map(|b| b.u.clone()).collect();
        let settled = self.settled;
        self.ledger = match &self.below {
            None => ledger_of_authentic_but(&given, &self.ledger_id, &mut self.examined),
            Some((last, state)) => {
                let mut base = crate::chain::genesis_of(
                    state.operator_key,
                    &state.reserves_key,
                    state.genesis_block,
                );
                base.state = state.clone();
                let (none, known) = (HashSet::new(), Some(&mut self.examined));
                let (chain, end) = valid_steps(&given, &none, base, Some(last), known);
                // (a reader's walk has the state at its end: what it refuses leaves it as it was)
                end.map(|mut ledger| {
                    ledger.history = chain;
                    *ledger
                })
                .ok_or_else(|| "no state at the chain's end".to_string())
            }
        };
        self.mark = None;
        self.on_chain.retain(|_, at| *at < settled);
        self.turns.clear();
        self.acquires.retain(|at| *at < settled);
        if let Ok(l) = &self.ledger {
            for (i, u) in l.history.iter().enumerate() {
                self.on_chain.insert(u.chain_hash(), settled + i);
                if acquires(u) {
                    self.acquires.push(settled + i);
                }
                self.writers.insert(x_only(&u.operator_id));
                self.writers.extend(names(u).map(|k| x_only(&k)));
            }
            self.turns = vec![0; l.history.len()];
            for b in &all {
                let at = self.on_chain.get(&b.hash).and_then(|i| i.checked_sub(settled));
                if let Some(i) = at.filter(|i| l.history[*i] == b.u) {
                    self.turns[i] = b.turn;
                }
            }
        }
        let on_chain = &self.on_chain;
        all.retain(|b| !on_chain.contains_key(&b.hash));
        self.beside = all;
    }

    /// Forget the strangers' updates past [`MAX_STRANGERS`], newest first; their encodings.
    fn let_strangers_go(&mut self) -> HashSet<Hash> {
        let mut gone = HashSet::new();
        if self.ledger.is_ok() {
            let (writers, mut kept) = (&self.writers, 0);
            self.beside.retain(|b| {
                let stranger = !writers.contains(&x_only(&b.u.operator_id));
                kept += stranger as usize;
                let stays = !stranger || kept <= MAX_STRANGERS;
                if !stays {
                    gone.insert(b.encoding);
                }
                stays
            });
            self.let_go |= !gone.is_empty() || kept >= MAX_STRANGERS;
        }
        gone
    }
}
