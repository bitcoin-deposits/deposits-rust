//! A ledger as a reader has it, kept up as updates arrive ([`crate::chain::Reader`]).

use crate::chain::{
    encoding_id, ledger_of_authentic_but, ledger_open_of, may_be_next, take_step, Examined,
};
use crate::ledger::Ledger;
use crate::messages::LedgerOperation;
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
pub struct Reader {
    ledger_id: String,
    ledger: Result<Ledger, String>,
    /// Where each update of the ledger's chain is in it.
    on_chain: HashMap<Hash, usize>,
    /// For each of them, its turn among all that came.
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

    /// Whether something one of the ledger's writers wrote lies past the chain's end, never
    /// judged: there may be a hole before it. Without a chain, whether anything was read at all.
    pub fn has_loose_ends(&self) -> bool {
        match &self.ledger {
            Ok(l) => self.beside.iter().any(|b| {
                b.u.sequence_number > l.state.sequence
                    && self.writers.contains(&x_only(&b.u.operator_id))
                    && !self.was_judged(b)
            }),
            Err(_) => !self.beside.is_empty(),
        }
    }

    fn was_judged(&self, b: &Beside) -> bool {
        self.examined.stands.contains(&b.hash) || self.examined.refused.contains(&b.encoding)
    }

    /// Take `fresh`, each authentic ([`SignedLedgerUpdate::verify_authentic`]).
    pub fn take(&mut self, fresh: Vec<SignedLedgerUpdate>) -> Taken {
        let (mut keep, mut any) = (Vec::new(), false);
        for u in fresh {
            // of an update that stands, a later copy is nothing: the one that was taken is it
            let hash = u.chain_hash();
            if hex::encode(u.ledger_id) != self.ledger_id || self.examined.stands.contains(&hash) {
                continue;
            }
            let b = Beside {
                encoding: encoding_id(&u),
                hash,
                turn: self.came,
                u,
            };
            self.came += 1;
            if self.examined.refused.contains(&b.encoding) {
                continue;
            }
            keep.push((b.u.clone(), b.encoding));
            self.beside.push(b);
            any = true;
        }
        if !any && self.judged > 0 {
            return Taken::default();
        }
        let writers = self.writers.len();
        self.learn_writers();
        if self.ledger.is_err() || !self.follow_tip() || self.may_change() {
            self.walk();
        }
        self.learn_writers();
        let reread = self.let_go && self.writers.len() > writers;
        let gone = self.let_strangers_go();
        keep.retain(|(_, encoding)| !gone.contains(encoding));
        Taken {
            keep: keep.into_iter().map(|(u, _)| u).collect(),
            reread,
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
        let Ok(ledger) = &mut self.ledger else {
            return false;
        };
        let mut after: HashMap<Hash, Vec<usize>> = HashMap::new();
        for (i, b) in self.beside.iter().enumerate() {
            after.entry(b.u.previous_hash).or_default().push(i);
        }
        let (mut placed, mut one) = (false, true);
        while let Some(next) = after.get(&ledger.state.chain_tip_hash) {
            let mut first: Option<&Beside> = None;
            for b in next.iter().map(|i| &self.beside[*i]) {
                if first.is_some_and(|f| f.hash == b.hash)
                    || self.examined.refused.contains(&b.encoding)
                {
                    continue;
                }
                if !may_be_next(ledger, ledger.history.last(), &b.u, &self.ledger_id) {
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
            self.on_chain.insert(b.hash, ledger.history.len());
            self.examined.stands.insert(b.hash);
            self.turns.push(b.turn);
            if acquires(&b.u) {
                self.acquires.push(ledger.history.len());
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
    /// walk's to see, whichever wins.
    fn may_change(&self) -> bool {
        let Ok(ledger) = &self.ledger else {
            return true;
        };
        let mut after: HashMap<Hash, Vec<&Beside>> = HashMap::new();
        for b in &self.beside {
            if !self.examined.refused.contains(&b.encoding) {
                after.entry(b.u.previous_hash).or_default().push(b);
            }
        }
        let writes = |b: &Beside| self.writers.contains(&x_only(&b.u.operator_id));
        self.beside.iter().any(|start| {
            // where it leaves the chain: the place of what the chain has there instead
            let root = start.u.previous_hash == [0; 32];
            let place = match self.on_chain.get(&start.u.previous_hash) {
                Some(at) if ledger.history[*at].sequence_number + 1 == start.u.sequence_number => {
                    at + 1
                }
                None if root
                    && ledger_open_of(std::slice::from_ref(&start.u), &self.ledger_id)
                        .is_some() =>
                {
                    0
                }
                _ => return false,
            };
            if self.examined.refused.contains(&start.encoding) || !writes(start) {
                return false;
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
                ledger.history.len() - place,
            );
            let first = self.turns.get(place).is_none_or(|turn| start.turn < *turn);
            let theirs = (acquired, length);
            new_acquire || unjudged && (theirs > ours || theirs == ours && first)
        })
    }

    /// Walk everything.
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
        self.ledger = ledger_of_authentic_but(&given, &self.ledger_id, &mut self.examined);
        self.on_chain.clear();
        self.turns.clear();
        self.acquires.clear();
        if let Ok(l) = &self.ledger {
            for (i, u) in l.history.iter().enumerate() {
                self.on_chain.insert(u.chain_hash(), i);
                if acquires(u) {
                    self.acquires.push(i);
                }
                self.writers.insert(x_only(&u.operator_id));
                self.writers.extend(names(u).map(|k| x_only(&k)));
            }
            self.turns = vec![0; l.history.len()];
            for b in &all {
                if let Some(i) = self.on_chain.get(&b.hash).filter(|i| l.history[**i] == b.u) {
                    self.turns[*i] = b.turn;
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
