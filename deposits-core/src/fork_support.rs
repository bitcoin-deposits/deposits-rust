//! DEP-03 §"Where a dispute starts" (2026-12-16): the fork point is the highest sequence a counted
//! `DisputeEnter` names on a chain that its quorum stands behind: every update on it since its
//! governing `QuorumBegin` conforms and carries its cosignatures. The lowest one named decided
//! before, so one member naming an old sequence, or an operator signing an uncosigned sibling of
//! an old update, took every deposit cosigned since out of the ledger.
//!
//! Mirrors cl-deposits' `dispute-readings`; vector `fork_support.json`.

use std::collections::{HashMap, HashSet};

use bitcoin::secp256k1::PublicKey;

use crate::custody::{cosigned, cosigned_on, Custody};
use crate::dep16::Dep16Authorizer;
use crate::manifest_scope::{manifest_scope, NamedArm};
use crate::messages::LedgerOperation;
use crate::rotation_order::{dispute_scope_governed, without_enters_above};
use crate::types::SignedLedgerUpdate;
use crate::TlvDecode;

/// One reading of a dispute: what a confiscation is built or judged from.
#[derive(Clone, Debug)]
pub struct Reading {
    /// The ledger's chain up to the fork point, where it ends ([`Custody::fork_point`] reads it
    /// there), and the forks of every disputant that may win under this reading.
    pub updates: Vec<SignedLedgerUpdate>,
    /// `updates` with the chain uncut: what the grounds of its entries are judged on, since before
    /// the rule one may name a sequence past the fork point.
    pub entered: Vec<SignedLedgerUpdate>,
    /// The dispute as every entry gives it: what the shape and the accused are read from.
    pub counted: Vec<SignedLedgerUpdate>,
    /// The fork point, and the chain hash of the update there.
    pub fork: (u64, [u8; 32]),
    /// Whether the fork point's chain is one its quorum stands behind; `false` for the reading
    /// before this rule, the lowest sequence named, which only excuses (DEP-18).
    pub supported: bool,
    /// The chain hash of the `QuorumBegin` that governs a supported one.
    pub governing: Option<[u8; 32]>,
}

/// Whether `op` moves nobody's money: it only seats, unseats or begins a quorum (DEP-05).
pub fn establishment(op: &LedgerOperation) -> bool {
    matches!(
        op,
        LedgerOperation::QuorumAddMember { .. }
            | LedgerOperation::QuorumRemoveMember { .. }
            | LedgerOperation::QuorumBegin { .. }
    )
}

fn op_of(u: &SignedLedgerUpdate) -> Option<LedgerOperation> {
    LedgerOperation::tlv_decode(&u.message).ok()
}

fn enter_lvs(u: &SignedLedgerUpdate) -> Option<u64> {
    match op_of(u) {
        Some(LedgerOperation::DisputeEnter {
            last_valid_sequence,
            ..
        }) => Some(last_valid_sequence),
        _ => None,
    }
}

/// A branch of the ledger's chain, from its `LedgerOpen`, with its governing `QuorumBegin` and how
/// far its quorum stands behind it.
struct Branch {
    chain: Vec<SignedLedgerUpdate>,
    /// The last sequence up to which every update since the `QuorumBegin` conforms and is cosigned.
    good: u64,
    governing: u64,
}

impl Branch {
    /// The branch ending at the update `hash` names at `seq`, among `custody`'s `updates`.
    fn to(
        custody: &Custody,
        by_hash: &HashMap<[u8; 32], &SignedLedgerUpdate>,
        seq: u64,
        hash: [u8; 32],
        tip: Option<u32>,
    ) -> Option<Branch> {
        let mut chain = vec![(*by_hash.get(&hash)?).clone()];
        if chain[0].sequence_number != seq {
            return None;
        }
        while chain.last()?.sequence_number > 0 {
            let last = chain.last()?;
            let prev = by_hash.get(&last.previous_hash)?;
            if prev.sequence_number + 1 != last.sequence_number {
                return None;
            }
            chain.push((*prev).clone());
        }
        chain.reverse();
        let governing = custody.quorum_begin_at(&chain, seq)?.sequence_number;
        let good = stands_through(&chain, hash, governing, tip);
        Some(Branch {
            chain,
            good,
            governing,
        })
    }

    fn holds(&self, seq: u64, hash: &[u8; 32]) -> bool {
        self.chain
            .get(seq as usize)
            .is_some_and(|u| u.chain_hash() == *hash)
    }
}

/// How far `chain`, whose last update hashes to `hash`, stands from its `QuorumBegin` at `governing`:
/// every update conforms and is cosigned ([`cosigned_on`], as of the block `tip`). A chain hash
/// covers the cosignatures and everything before it, so only an update dated past `tip` can change
/// the answer: kept, since a soaked ledger's chain is long and every pass asks.
fn stands_through(
    chain: &[SignedLedgerUpdate],
    hash: [u8; 32],
    governing: u64,
    tip: Option<u32>,
) -> u64 {
    type Kept = std::sync::Mutex<HashMap<([u8; 32], u64, Option<u32>), u64>>;
    static KEPT: std::sync::OnceLock<Kept> = std::sync::OnceLock::new();
    let kept = KEPT.get_or_init(Default::default);
    let early = tip.filter(|t| {
        chain[governing as usize..]
            .iter()
            .any(|u| u.block_height > *t)
    });
    let key = (hash, governing, early);
    if let Some(good) = kept.lock().unwrap().get(&key) {
        return *good;
    }
    // a new custodian's first QuorumBegin follows none
    let before = chain[..governing as usize].iter().rposition(|u| {
        matches!(
            op_of(u),
            Some(LedgerOperation::QuorumBegin { .. } | LedgerOperation::DisputeAcquire { .. })
        )
    });
    let quorum = std::cell::Cell::new(before.filter(|i| {
        matches!(
            op_of(&chain[*i]),
            Some(LedgerOperation::QuorumBegin { .. })
        )
    }));
    let good = crate::fraud::conforming_through(
        chain,
        governing,
        &Dep16Authorizer::new(),
        |_, op, u| {
            if !cosigned_on(u, quorum.get().map(|i| &chain[i]), tip) {
                return Err(format!("seq {}: not cosigned", u.sequence_number));
            }
            if matches!(op, LedgerOperation::QuorumBegin { .. }) {
                quorum.set(Some(u.sequence_number as usize));
            }
            Ok(())
        },
    );
    let mut kept = kept.lock().unwrap();
    if kept.len() >= 256 {
        kept.clear();
    }
    kept.insert(key, good);
    good
}

/// The readings of the dispute `updates` (a ledger's, every signer's) hold, as of the block
/// `closes` its confiscation confirmed in: the rule's first, then, where entries chain to more than
/// one branch their quorums stand behind, each other branch's. With `manifest`, the dispute its arms
/// name ([`manifest_scope`]). Last, unsupported, the reading before the rule: the lowest sequence a
/// counted entry names. A builder and a voter take the first; a judge excuses by any. No update is
/// taken to be signed later than `closes`, or `tip` while there is no spend.
pub fn dispute_readings(
    updates: &[SignedLedgerUpdate],
    manifest: Option<&[NamedArm]>,
    closes: Option<u32>,
    tip: Option<u32>,
) -> Result<Vec<Reading>, String> {
    let tip = closes.or(tip);
    let updates = &*cosigned(updates, tip); // with it, a QuorumBegin its quorum passed by
    let custody = Custody::of(updates).ok_or("no LedgerOpen for this ledger")?;
    let timely = without_enters_above(updates, closes);
    let (named, counted) = match manifest {
        Some(m) => {
            let s = manifest_scope(updates, m, closes)?;
            (s.named, s.counted)
        }
        None => {
            let s = crate::rotation_order::dispute_scope(&timely);
            (s.clone(), s)
        }
    };
    let mut out = Vec::new();
    // Every entry that may count, not only the old scope's: an entry naming a later sequence
    // nobody stands behind must not move the dispute to another QuorumBegin.
    let entered = if manifest.is_some() { &named } else { &timely };
    for b in supported_forks(&custody, updates, entered, tip) {
        let (chain, fork) = b;
        let governing = fork.governing;
        // The chain ends at the fork point; what the operator signed beside or past it is gone.
        let on_branch = |from: &[SignedLedgerUpdate]| -> Vec<SignedLedgerUpdate> {
            chain
                .iter()
                .cloned()
                .chain(from.iter().filter(|u| !custody.on_chain(u)).cloned())
                .collect()
        };
        let all = dispute_scope_governed(&on_branch(&timely), governing);
        let mine = match manifest {
            Some(_) => on_branch(&named),
            None => all.clone(),
        };
        let hashes: HashSet<[u8; 32]> = chain.iter().map(|u| u.chain_hash()).collect();
        let moved = |above: u64| {
            chain
                .iter()
                .filter(|u| u.sequence_number > above)
                .any(|u| op_of(u).is_none_or(|op| !establishment(&op)))
        };
        // An entry wins only where its author's fork owes what the ledger owes at the fork point.
        let root = roots(&custody, updates);
        let mut may_win: HashSet<[u8; 32]> = HashSet::new();
        let mut counts = false;
        for u in &mine {
            let Some(lvs) = enter_lvs(u).filter(|_| custody.disputant(u)) else {
                continue;
            };
            let Some((from, _)) = root(u).filter(|(_, h)| hashes.contains(h)) else {
                continue;
            };
            counts |= lvs == fork.seq;
            if lvs <= fork.seq && !moved(from) {
                may_win.insert(u.chain_hash());
            }
        }
        if !counts {
            continue; // the entry that named it has been superseded
        }
        let through = entries_of(&mine);
        let updates: Vec<SignedLedgerUpdate> = mine
            .iter()
            .filter(|u| {
                hashes.contains(&u.chain_hash())
                    || through
                        .get(&u.chain_hash())
                        .is_some_and(|e| may_win.contains(e))
            })
            .cloned()
            .collect();
        out.push(Reading {
            entered: updates.clone(),
            updates,
            counted: all,
            fork: (fork.seq, fork.hash),
            supported: true,
            governing: Some(chain[governing as usize].chain_hash()),
        });
    }
    if let Some(r) = lowest_reading(&custody, named, counted) {
        out.push(r);
    }
    Ok(out)
}

/// The `DisputeEnter` each disputant's update was made under: the one its hash links lead back to.
/// Where a link is missing, its author's one entry; with two, none, for it could be the superseded
/// one's.
fn entries_of(updates: &[SignedLedgerUpdate]) -> HashMap<[u8; 32], [u8; 32]> {
    let by_hash: HashMap<[u8; 32], &SignedLedgerUpdate> =
        updates.iter().map(|u| (u.chain_hash(), u)).collect();
    let mut entered: HashMap<PublicKey, Vec<[u8; 32]>> = HashMap::new();
    for (h, u) in &by_hash {
        if enter_lvs(u).is_some() {
            entered.entry(u.operator_id).or_default().push(*h);
        }
    }
    // Each update once: a walk of its own for every update took hours on a long ledger.
    let mut known: HashMap<[u8; 32], Option<[u8; 32]>> = HashMap::new();
    for h in by_hash.keys() {
        let (mut at, mut walked) = (*h, Vec::new());
        let entry = loop {
            if let Some(entry) = known.get(&at) {
                break *entry;
            }
            walked.push(at);
            let u = by_hash[&at];
            if enter_lvs(u).is_some() {
                break Some(at);
            }
            match by_hash.get(&u.previous_hash) {
                Some(p) if p.operator_id == u.operator_id => at = u.previous_hash,
                _ => {
                    break match entered.get(&u.operator_id).map(Vec::as_slice) {
                        Some([one]) => Some(*one),
                        _ => None,
                    }
                }
            }
        };
        known.extend(walked.into_iter().map(|h| (h, entry)));
    }
    known
        .into_iter()
        .filter_map(|(h, entry)| Some((h, entry?)))
        .collect()
}

/// The operator's update a disputant's fork starts from, by hash links back through the disputant's
/// own updates: what its ledger owes is what was owed there. For an entry that opens its fork that
/// is the update it names; one appended to the fork (as both implementations did until 2026-12-16)
/// may name a later sequence.
fn roots<'a>(
    custody: &'a Custody,
    updates: &'a [SignedLedgerUpdate],
) -> impl Fn(&SignedLedgerUpdate) -> Option<(u64, [u8; 32])> + 'a {
    let by_hash: HashMap<[u8; 32], &SignedLedgerUpdate> =
        updates.iter().map(|u| (u.chain_hash(), u)).collect();
    move |u| {
        let mut at = *by_hash.get(&u.previous_hash)?;
        while !custody.on_chain(at) {
            if at.operator_id != u.operator_id {
                return None;
            }
            at = by_hash.get(&at.previous_hash)?;
        }
        Some((at.sequence_number, at.chain_hash()))
    }
}

struct Fork {
    seq: u64,
    hash: [u8; 32],
    governing: u64,
}

/// The highest sequence an entry of `entered` names on each branch its quorum stands behind, the
/// highest first (then by chain hash), with that branch's chain up to it. Seated members' entries
/// name it, others' only when no member has entered.
fn supported_forks(
    custody: &Custody,
    updates: &[SignedLedgerUpdate],
    entered: &[SignedLedgerUpdate],
    tip: Option<u32>,
) -> Vec<(Vec<SignedLedgerUpdate>, Fork)> {
    let by_hash: HashMap<[u8; 32], &SignedLedgerUpdate> = updates
        .iter()
        .filter(|u| custody.on_chain(u))
        .map(|u| (u.chain_hash(), u))
        .collect();
    let root = roots(custody, updates);
    let mut entries: Vec<(u64, [u8; 32], PublicKey, (u64, [u8; 32]))> = Vec::new();
    for u in entered.iter().filter(|u| custody.disputant(u)) {
        let (Some(lvs), Some(root)) = (enter_lvs(u), root(u)) else {
            continue;
        };
        if lvs < custody.start() || root.0 > lvs {
            continue;
        }
        // An appended entry gives the sequence and not which update: any there, past its root.
        let at = by_hash.values().filter(|c| c.sequence_number == lvs);
        for hash in at.map(|c| c.chain_hash()) {
            if root.0 < lvs || root.1 == hash {
                entries.push((lvs, hash, u.operator_id, root));
            }
        }
    }
    entries.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut branches: Vec<Branch> = Vec::new();
    let mut forks: Vec<(bool, usize, u64, [u8; 32])> = Vec::new();
    for (lvs, hash, who, root) in entries {
        let i = match branches.iter().position(|b| b.holds(lvs, &hash)) {
            Some(i) => i,
            None => match Branch::to(custody, &by_hash, lvs, hash, tip) {
                Some(b) => {
                    branches.push(b);
                    branches.len() - 1
                }
                None => continue,
            },
        };
        let b = &branches[i];
        // Below the branch's governing QuorumBegin the entry is an older quorum's.
        if lvs > b.good || lvs < b.governing || !b.holds(root.0, &root.1) {
            continue;
        }
        let seated = b.chain[b.governing as usize..]
            .first()
            .and_then(op_of)
            .is_some_and(|op| match op {
                LedgerOperation::QuorumBegin { quorum_members, .. } => {
                    quorum_members.iter().any(|m| m.pubkey == who)
                }
                _ => false,
            });
        forks.push((seated, i, lvs, hash));
    }
    let seated = forks.iter().any(|f| f.0);
    let mut taken: HashSet<usize> = HashSet::new();
    forks.retain(|(s, i, ..)| *s == seated && taken.insert(*i));
    forks
        .into_iter()
        .map(|(_, i, seq, hash)| {
            (
                branches[i].chain[..=seq as usize].to_vec(),
                Fork {
                    seq,
                    hash,
                    governing: branches[i].governing,
                },
            )
        })
        .collect()
}

/// The reading before the rule: the chain ends at the lowest sequence a seated counted entry names.
fn lowest_reading(
    custody: &Custody,
    named: Vec<SignedLedgerUpdate>,
    counted: Vec<SignedLedgerUpdate>,
) -> Option<Reading> {
    let seq = custody.lowest_named(&named)?;
    let hash = named
        .iter()
        .find(|u| custody.on_chain(u) && u.sequence_number == seq)?
        .chain_hash();
    Some(Reading {
        entered: named.clone(),
        updates: named
            .into_iter()
            .filter(|u| !custody.on_chain(u) || u.sequence_number <= seq)
            .collect(),
        counted,
        fork: (seq, hash),
        supported: false,
        governing: None,
    })
}

/// The dispute in force as a builder, a voter or an armer reads it: the first of
/// [`dispute_readings`], else (no entry) `updates` as [`dispute_scope_final`] gives them.
///
/// [`dispute_scope_final`]: crate::rotation_order::dispute_scope_final
pub fn dispute_in_force(
    updates: &[SignedLedgerUpdate],
    closes: Option<u32>,
    tip: Option<u32>,
) -> Vec<SignedLedgerUpdate> {
    dispute_readings(updates, None, closes, tip)
        .ok()
        .and_then(|r| r.into_iter().next())
        .map(|r| r.updates)
        .unwrap_or_else(|| crate::rotation_order::dispute_scope_final(updates, closes))
}

/// Every entry ever made, with the chain ended at the lowest sequence one names: the reading from
/// before DEP-03 §"The dispute", which a judge still excuses by.
pub fn lowest_of_every_entry(updates: &[SignedLedgerUpdate]) -> Option<Vec<SignedLedgerUpdate>> {
    let custody = Custody::of(updates)?;
    let all = updates.to_vec();
    lowest_reading(&custody, all.clone(), all).map(|r| r.updates)
}

/// The highest supported entry of `updates`: the fork point a voter holds a proposal to (seq, chain
/// hash), `None` where the rule finds none.
pub fn supported_fork(
    updates: &[SignedLedgerUpdate],
    tip: Option<u32>,
) -> Option<(u64, [u8; 32])> {
    dispute_readings(updates, None, None, tip)
        .ok()?
        .into_iter()
        .find(|r| r.supported)
        .map(|r| r.fork)
}

/// Why nobody may build from `fork`: an update past it on its own chain that moves value, that the
/// quorum stands behind, and that one of those who named this fork point cosigned itself. It
/// promised that deposit and may not enter below it.
pub fn named_below_own_promise(
    updates: &[SignedLedgerUpdate],
    reading: &Reading,
    tip: Option<u32>,
) -> Option<String> {
    let custody = Custody::of(updates)?;
    let by_hash: HashMap<[u8; 32], &SignedLedgerUpdate> = updates
        .iter()
        .filter(|u| custody.on_chain(u))
        .map(|u| (u.chain_hash(), u))
        .collect();
    let who: HashSet<PublicKey> = reading
        .updates
        .iter()
        .filter(|u| custody.disputant(u) && enter_lvs(u) == Some(reading.fork.0))
        .map(|u| u.operator_id)
        .collect();
    let mut past: Vec<&&SignedLedgerUpdate> = by_hash
        .values()
        .filter(|u| {
            u.sequence_number > reading.fork.0
                && u.cosignatures
                    .iter()
                    .any(|c| who.contains(&c.cosigner_pubkey))
                && op_of(u).is_some_and(|op| !establishment(&op))
        })
        .collect();
    past.sort_by_key(|u| u.sequence_number);
    past.into_iter().find_map(|u| {
        let b = Branch::to(&custody, &by_hash, u.sequence_number, u.chain_hash(), tip)?;
        (b.good >= u.sequence_number && b.holds(reading.fork.0, &reading.fork.1)).then(|| {
            format!(
                "who entered at {} cosigned the update at {}, which its quorum stands behind",
                reading.fork.0, u.sequence_number
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A custodian's first `QuorumBegin` is cosigned by those it seats, not by the quorum of the
    /// operator it won the ledger from (second_dispute.json, its second dispute's chain).
    #[test]
    fn a_custodians_first_quorum_is_judged_by_its_own_members() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/second_dispute.json")).unwrap();
        let updates: Vec<SignedLedgerUpdate> = v["updates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| {
                SignedLedgerUpdate::tlv_decode(&hex::decode(u.as_str().unwrap()).unwrap()).unwrap()
            })
            .collect();
        let by_hash: HashMap<_, _> = updates.iter().map(|u| (u.chain_hash(), u)).collect();
        let entry = updates.iter().find(|u| enter_lvs(u) == Some(17)).unwrap();
        let mut chain = vec![(*by_hash[&entry.previous_hash]).clone()];
        while chain.last().unwrap().sequence_number > 0 {
            chain.push((*by_hash[&chain.last().unwrap().previous_hash]).clone());
        }
        chain.reverse();
        let begins: Vec<u64> = chain
            .iter()
            .filter(|u| matches!(op_of(u), Some(LedgerOperation::QuorumBegin { .. })))
            .map(|u| u.sequence_number)
            .collect();
        assert_eq!(begins, [4, 13, 17]);
        for from in [13, 17] {
            assert_eq!(stands_through(&chain, entry.previous_hash, from, None), 17, "{from}");
        }
    }

    /// A dispute on a long ledger is read in a time that grows with its length, not with its square:
    /// 5,000 updates took 20 seconds, so 300,000 would have taken a day.
    #[test]
    fn a_long_ledger_s_dispute_is_read_in_time() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/second_dispute.json")).unwrap();
        let first = hex::decode(v["updates"][0].as_str().unwrap()).unwrap();
        let mut u = SignedLedgerUpdate::tlv_decode(&first).unwrap();
        let mut updates = vec![u.clone()];
        for seq in 1..100_000 {
            u.previous_hash = u.chain_hash();
            u.sequence_number = seq;
            u.content_hash = u.compute_hash();
            updates.push(u.clone());
        }
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(entries_of(&updates).len()));
        let read = wait.recv_timeout(std::time::Duration::from_secs(60));
        assert_eq!(read, Ok(0), "nobody entered, and it says so in a minute");
    }
}
