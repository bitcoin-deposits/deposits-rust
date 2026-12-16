//! DEP-03 §"Siblings on a fork" and "Conflicting arms" (`confirmed-vault-v10`): two updates signed
//! on one parent of a member's fork. Which armers two conflicting arms exclude, which updates
//! count, and the pair that proves the author's `Equivocation`.
//!
//! Everything here is a function of the SET of updates: no order of arrival, no clock, no node. A
//! builder or voter leaves the excluded armers out of its cut; a judge of a spend that exists
//! never asks this, it reads the spend's manifest. Mirrors cl-deposits' `src/siblings.lisp`; vector
//! `tests/vectors/fork_siblings.json`.

use std::collections::{HashMap, HashSet};

use bitcoin::secp256k1::PublicKey;
use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::tlv::TlvDecode;
use deposits_protocol::types::SignedLedgerUpdate;

use crate::vault_spend::{op_is, DISPUTE_ACQUIRE, DISPUTE_ARMED, DISPUTE_ENTER};

/// An update with the two hashes every question here asks.
///
/// `digest` (the operator digest) is what the author signed: two updates with one digest are one
/// statement. Never the content or chain hash, which cover each cosignature's
/// `member_ledger_hash`: the author does not sign it, so anyone can alter it in a copy.
struct Signed<'a> {
    update: &'a SignedLedgerUpdate,
    chain: [u8; 32],
    digest: [u8; 32],
}

impl Signed<'_> {
    /// Sequence, then digest: an order nobody but the author can influence. The chain hash only
    /// orders copies of one statement.
    fn order(&self) -> (u64, [u8; 32], [u8; 32]) {
        (self.update.sequence_number, self.digest, self.chain)
    }

    fn is(&self, discriminant: u8) -> bool {
        op_is(&self.update.message, discriminant)
    }
}

fn enter_lvs(u: &SignedLedgerUpdate) -> Option<u64> {
    if !op_is(&u.message, DISPUTE_ENTER) {
        return None;
    }
    match LedgerOperation::tlv_decode(&u.message) {
        Ok(LedgerOperation::DisputeEnter {
            last_valid_sequence,
            ..
        }) => Some(last_valid_sequence),
        _ => None,
    }
}

/// Two of `updates` carry one `previous_hash`, as two statements or two copies of one. Without it
/// there is nothing to decide, and nothing is hashed.
pub fn shares_parent<'a>(updates: impl IntoIterator<Item = &'a SignedLedgerUpdate>) -> bool {
    let mut seen = HashSet::new();
    updates.into_iter().any(|u| !seen.insert(u.previous_hash))
}

/// One author's fork: `nodes[0]` the `DisputeEnter` that forked from the ledger, then everything
/// the author chained from it, in [`Signed::order`].
struct Tree<'a> {
    nodes: Vec<Signed<'a>>,
    at: HashMap<[u8; 32], usize>,
}

impl<'a> Tree<'a> {
    /// The forks among `updates`, one author's, the updates nobody signed left out.
    fn all(updates: &[&'a SignedLedgerUpdate]) -> Vec<Tree<'a>> {
        Self::rooted(updates, false)
    }

    /// With `parts`, also what hangs from an update that is not among `updates`: a tree whose first
    /// node stands for the missing parent. (`dispute_scope` drops a fork's earlier entries and keeps
    /// what follows them.)
    fn rooted(updates: &[&'a SignedLedgerUpdate], parts: bool) -> Vec<Tree<'a>> {
        let mut signed: Vec<Signed<'a>> = updates
            .iter()
            .filter(|u| u.verify_operator_signature().is_ok())
            .map(|u| Signed {
                update: u,
                chain: u.chain_hash(),
                digest: u.operator_digest(),
            })
            .collect();
        signed.sort_by_key(Signed::order);
        signed.dedup_by_key(|s| s.chain);
        let hashes: HashSet<[u8; 32]> = signed.iter().map(|s| s.chain).collect();
        let (roots, rest): (Vec<_>, Vec<_>) = signed
            .into_iter()
            .partition(|s| s.is(DISPUTE_ENTER) && !hashes.contains(&s.update.previous_hash));
        let mut trees: Vec<Tree> = roots
            .into_iter()
            .map(|r| Tree {
                at: HashMap::from([(r.chain, 0)]),
                nodes: vec![r],
            })
            .collect();
        for s in rest {
            if let Some(t) = trees
                .iter_mut()
                .find(|t| t.at.contains_key(&s.update.previous_hash))
            {
                t.at.insert(s.chain, t.nodes.len());
                t.nodes.push(s);
            } else if parts && !hashes.contains(&s.update.previous_hash) {
                let missing = Signed {
                    update: s.update,
                    chain: s.update.previous_hash,
                    digest: [0; 32],
                };
                trees.push(Tree {
                    at: HashMap::from([(missing.chain, 0), (s.chain, 1)]),
                    nodes: vec![missing, s],
                });
            }
        }
        trees
    }

    fn parent(&self, i: usize) -> Option<usize> {
        if i == 0 {
            return None;
        }
        self.at.get(&self.nodes[i].update.previous_hash).copied()
    }

    /// From the root through `i`.
    fn path(&self, i: usize) -> Vec<usize> {
        let mut out = vec![i];
        while let Some(p) = self.parent(out[out.len() - 1]) {
            out.push(p);
        }
        out.reverse();
        out
    }

    fn one_statement(&self, a: usize, b: usize) -> bool {
        self.nodes[a].digest == self.nodes[b].digest
    }

    /// Two arms, neither on the other's chain. The arms lie on one chain exactly when each, in
    /// order, is on the next one's, so the first pair that fails is the answer.
    fn conflict(&self) -> Option<(usize, usize)> {
        let mut arms: Vec<usize> = Vec::new();
        for i in (0..self.nodes.len()).filter(|&i| self.nodes[i].is(DISPUTE_ARMED)) {
            if !arms.iter().any(|&a| self.one_statement(a, i)) {
                arms.push(i);
            }
        }
        arms.windows(2).find_map(|w| {
            let (a, b) = (w[0], w[1]);
            let path = self.path(b);
            let on = path[..path.len() - 1]
                .iter()
                .any(|&u| self.one_statement(u, a));
            (!on).then_some((a, b))
        })
    }

    /// Where the chains of `a` and `b` part: the updates from the root through the last they
    /// share, then the first that differ, the lower digest first. `None` when one is on the other's
    /// chain, or they part at two copies of one statement.
    fn parting(&self, a: usize, b: usize) -> Option<(Vec<usize>, usize, usize)> {
        let (pa, pb) = (self.path(a), self.path(b));
        let n = pa.iter().zip(&pb).take_while(|(x, y)| x == y).count();
        let (x, y) = (*pa.get(n)?, *pb.get(n)?);
        if n == 0 || self.one_statement(x, y) {
            return None;
        }
        let (lo, hi) = if self.nodes[x].digest < self.nodes[y].digest {
            (x, y)
        } else {
            (y, x)
        };
        Some((pa[..n].to_vec(), lo, hi))
    }

    /// The first two siblings of any kind.
    fn siblings(&self) -> Option<(Vec<usize>, usize, usize)> {
        let mut by: HashMap<usize, Vec<usize>> = HashMap::new();
        for i in 1..self.nodes.len() {
            let c = by.entry(self.parent(i)?).or_default();
            if !c.iter().any(|&x| self.one_statement(x, i)) {
                c.push(i);
            }
        }
        let first = (0..self.nodes.len()).find(|i| by.get(i).is_some_and(|c| c.len() > 1))?;
        self.parting(by[&first][0], by[&first][1])
    }

    /// The nodes that count from the root: at each parent the sibling with the lowest digest, among
    /// those whose chain carries the author's `DisputeAcquire` if any does. Copies of one statement
    /// are one sibling, what follows any of them follows it, and the copy returned is the one the
    /// next update follows.
    fn counted(&self) -> Vec<usize> {
        let n = self.nodes.len();
        let mut acquired = vec![false; n];
        for i in (0..n).rev() {
            if self.nodes[i].is(DISPUTE_ACQUIRE) {
                for p in self.path(i) {
                    acquired[p] = true;
                }
            }
        }
        let mut steps: Vec<Vec<usize>> = vec![vec![0]];
        loop {
            let last = &steps[steps.len() - 1];
            // in `order`, so the first is the lowest
            let next: Vec<usize> = (1..n)
                .filter(|&i| self.parent(i).is_some_and(|p| last.contains(&p)))
                .collect();
            let Some(&one) = next.iter().find(|&&i| acquired[i]).or_else(|| next.first()) else {
                break;
            };
            steps.push(
                next.into_iter()
                    .filter(|&i| self.one_statement(i, one))
                    .collect(),
            );
        }
        let mut out: Vec<usize> = Vec::new();
        for copies in steps.iter().rev() {
            let follows = out.last().and_then(|&next| self.parent(next));
            out.push(
                copies
                    .iter()
                    .copied()
                    .find(|&c| Some(c) == follows)
                    .unwrap_or(copies[0]),
            );
        }
        out.reverse();
        out
    }

    fn updates(&self, at: impl IntoIterator<Item = usize>) -> Vec<SignedLedgerUpdate> {
        at.into_iter()
            .map(|i| self.nodes[i].update.clone())
            .collect()
    }
}

/// What a member's updates prove of it on one fork of a ledger.
#[derive(Clone, Debug)]
pub struct ForkSiblings {
    pub author: PublicKey,
    /// The fork point its `DisputeEnter` names.
    pub last_valid_sequence: u64,
    /// The evidence of its `Equivocation`: the updates from the `DisputeEnter` through the siblings'
    /// parent, and the siblings, the lower operator digest first. `None` when its arms part at two
    /// copies of one statement.
    pub proof: Option<(
        Vec<SignedLedgerUpdate>,
        SignedLedgerUpdate,
        SignedLedgerUpdate,
    )>,
    /// Two conflicting arms, each with the updates from the `DisputeEnter` behind it: they exclude
    /// the author from the dispute's lottery. Empty when its arms lie on one chain.
    pub arms: Vec<Vec<SignedLedgerUpdate>>,
}

impl ForkSiblings {
    pub fn excludes(&self) -> bool {
        !self.arms.is_empty()
    }

    /// Every update that shows it to another member, each once.
    pub fn evidence(&self) -> Vec<SignedLedgerUpdate> {
        let mut seen = HashSet::new();
        let proof = self
            .proof
            .iter()
            .flat_map(|(chain, lo, hi)| chain.iter().chain([lo, hi]));
        proof
            .chain(self.arms.iter().flatten())
            .filter(|u| seen.insert(u.chain_hash()))
            .cloned()
            .collect()
    }
}

/// The siblings `updates`, one author's of one ledger, prove on its forks entered at or above
/// `min_lvs`. Signatures are verified here.
pub fn author_siblings(updates: &[&SignedLedgerUpdate], min_lvs: u64) -> Vec<ForkSiblings> {
    if !shares_parent(updates.iter().copied()) {
        return Vec::new();
    }
    Tree::all(updates)
        .iter()
        .filter_map(|t| {
            let root = t.nodes[0].update;
            let lvs = enter_lvs(root).filter(|l| *l >= min_lvs)?;
            let conflict = t.conflict();
            let parted = match conflict {
                Some((a, b)) => t.parting(a, b),
                None => t.siblings(),
            };
            if conflict.is_none() && parted.is_none() {
                return None;
            }
            Some(ForkSiblings {
                author: root.operator_id,
                last_valid_sequence: lvs,
                proof: parted.map(|(chain, lo, hi)| {
                    (
                        t.updates(chain),
                        t.nodes[lo].update.clone(),
                        t.nodes[hi].update.clone(),
                    )
                }),
                arms: conflict
                    .map(|(a, b)| vec![t.updates(t.path(a)), t.updates(t.path(b))])
                    .unwrap_or_default(),
            })
        })
        .collect()
}

/// [`author_siblings`] of every author among `updates` (a ledger's, every signer's). The ledger's own
/// operators sign no fork of it, so their updates carry no `DisputeEnter` root and say nothing.
pub fn ledger_siblings(updates: &[SignedLedgerUpdate], min_lvs: u64) -> Vec<ForkSiblings> {
    let entered: HashSet<PublicKey> = updates
        .iter()
        .filter(|u| op_is(&u.message, DISPUTE_ENTER))
        .map(|u| u.operator_id)
        .collect();
    let mut by: HashMap<PublicKey, Vec<&SignedLedgerUpdate>> = HashMap::new();
    for u in updates.iter().filter(|u| entered.contains(&u.operator_id)) {
        by.entry(u.operator_id).or_default().push(u);
    }
    let mut out: Vec<ForkSiblings> = by
        .into_values()
        .flat_map(|v| author_siblings(&v, min_lvs))
        .collect();
    out.sort_by_key(|s| (s.author.serialize(), s.last_valid_sequence));
    out
}

/// The chain hashes of `updates` (one author's) that count on the fork `enter` is on, from that fork's
/// first `DisputeEnter`.
pub fn counted_chain(updates: &[&SignedLedgerUpdate], enter: &SignedLedgerUpdate) -> Vec<[u8; 32]> {
    let enter = enter.chain_hash();
    Tree::all(updates)
        .iter()
        .find(|t| t.at.contains_key(&enter))
        .map(|t| t.counted().into_iter().map(|i| t.nodes[i].chain).collect())
        .unwrap_or_default()
}

/// `updates` (a dispute reduced by `dispute_scope`) without the disputants' updates past a sibling that
/// does not count: what a builder or a voter reads. A judge keeps them all.
pub fn counted_updates(updates: &[SignedLedgerUpdate]) -> Vec<SignedLedgerUpdate> {
    let mut by: HashMap<PublicKey, Vec<&SignedLedgerUpdate>> = HashMap::new();
    for u in updates {
        by.entry(u.operator_id).or_default().push(u);
    }
    let mut drop: HashSet<[u8; 32]> = HashSet::new();
    for mine in by.values().filter(|v| shares_parent(v.iter().copied())) {
        for t in Tree::rooted(mine, true) {
            let counted: HashSet<usize> = t.counted().into_iter().collect();
            drop.extend(
                (0..t.nodes.len())
                    .filter(|i| !counted.contains(i))
                    .map(|i| t.nodes[i].chain),
            );
        }
    }
    if drop.is_empty() {
        return updates.to_vec();
    }
    updates
        .iter()
        .filter(|u| !drop.contains(&u.chain_hash()))
        .cloned()
        .collect()
}

/// The own chain, among `updates` (its author's), of the arm whose operator digest is `digest`: the
/// chain hashes from where `updates` hold it through the arm, and how many arms they are (the
/// four-arm bound of a named arm).
pub fn arm_chain(updates: &[&SignedLedgerUpdate], digest: &[u8; 32]) -> Option<ArmChain> {
    let trees = Tree::rooted(updates, true);
    let (t, i) = trees.iter().find_map(|t| {
        Some((
            t,
            (1..t.nodes.len()).find(|&i| t.nodes[i].digest == *digest)?,
        ))
    })?;
    let path = t.path(i);
    Some(ArmChain {
        position: path
            .iter()
            .filter(|&&i| i > 0 && t.nodes[i].is(DISPUTE_ARMED))
            .count(),
        updates: path.into_iter().map(|i| t.nodes[i].chain).collect(),
    })
}

pub struct ArmChain {
    pub position: usize,
    pub updates: HashSet<[u8; 32]>,
}
