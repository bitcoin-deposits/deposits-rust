//! Unauthorised vault spend watch (DEP-06, `UnauthorizedVaultSpend`).
//!
//! One node-wide pass over the blocks that are `VAULT_SPEND_GRACE_BLOCKS` deep:
//! any spend of the vault outpoint of a ledger we replicate that its history
//! does not account for (a recorded rotation, or a confiscation we know) and
//! whose tier witness verifies is a theft. Every verified signer is accused on
//! every ledger it operates. Mirrors cl-deposits' `drive-vault-watch` and
//! `report-vault-spend`.

use super::*;

use crate::chain_backend::ScannedSpend;
use bitcoin::hashes::Hash;
use bitcoin::OutPoint;
use deposits_core::messages::LedgerOperation;
use deposits_core::vault_spend::{
    authorised_spend_txids, op_is, vault_spend_signers, QUORUM_BEGIN,
};
use deposits_core::{SignedLedgerUpdate, TlvDecode};
use std::collections::{HashMap, HashSet};

/// A rotation's `QuorumBegin` can reach us a block or two after the spend
/// confirms, so a spend is judged only once it is this deep.
pub(crate) const VAULT_SPEND_GRACE_BLOCKS: u32 = 3;
/// Blocks before our first scan to look back over.
const VAULT_SCAN_DEPTH: u32 = 30;
/// Blocks one read covers; a long gap is read a chunk at a time.
const VAULT_SCAN_CHUNK: u32 = 50;
/// How long one pass goes on reading chunks. One chunk a pass caught up 720 blocks in 850 s, on
/// regtest, while a theft in them waited (2026-12-22).
pub(crate) const VAULT_SCAN_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

/// The vault outpoint of the newest `QuorumBegin` in `history`, with its
/// sequence.
pub(crate) fn current_vault(history: &[SignedLedgerUpdate]) -> Option<(OutPoint, u64)> {
    // Of the ledger's own chain only (every custodian's part of it): callers hand this relay
    // sets too, where anyone's QuorumBegin at a high sequence named "the vault", and a re-arm
    // round waited for ever on an outpoint that was never the ledger's.
    let custody = deposits_core::custody::Custody::of(history);
    history
        .iter()
        .filter(|u| op_is(&u.message, QUORUM_BEGIN))
        .filter(|u| custody.as_ref().is_none_or(|c| c.on_chain(u)))
        .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::QuorumBegin {
                new_outpoint_txid,
                new_outpoint_vout,
                ..
            }) => Some((
                OutPoint::new(
                    bitcoin::Txid::from_byte_array(new_outpoint_txid),
                    new_outpoint_vout,
                ),
                u.sequence_number,
            )),
            _ => None,
        })
        .max_by_key(|(_, seq)| *seq)
}

/// The vaults of every `QuorumBegin` in `history`, newest first. A QuorumBegin is recorded before
/// its rotation confirms (DEP-03), and a vault the later ones pass over still holds its money until
/// it is spent: watching only the newest two let the old quorum take it unseen (review 2026-12-22).
pub(crate) fn recent_vaults(history: &[SignedLedgerUpdate]) -> Vec<(OutPoint, u64)> {
    let mut qbs: Vec<(u64, Vec<OutPoint>)> = history
        .iter()
        // discriminant 12 before a full decode: every ledger's whole history, once per block
        .filter(|u| op_is(&u.message, QUORUM_BEGIN))
        .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(
                op @ LedgerOperation::QuorumBegin {
                    new_outpoint_vout, ..
                },
            ) => Some((
                u.sequence_number,
                // DEP-03 §Fee ladder: output 0 of every rung (only one can confirm)
                deposits_core::vault_spend::quorum_begin_rungs(&op)
                    .into_iter()
                    .map(|t| OutPoint::new(bitcoin::Txid::from_byte_array(t), new_outpoint_vout))
                    .collect(),
            )),
            _ => None,
        })
        .collect();
    qbs.sort_by_key(|(seq, _)| std::cmp::Reverse(*seq));
    qbs.into_iter()
        .flat_map(|(seq, outs)| outs.into_iter().map(move |o| (o, seq)))
        .collect()
}

/// The vaults the watch scans for: each replica's [`recent_vaults`], `begins` its every
/// `QuorumBegin`.
pub(crate) fn watched_vaults(
    begins: &HashMap<String, Vec<SignedLedgerUpdate>>,
) -> HashSet<OutPoint> {
    begins
        .values()
        .flat_map(|b| recent_vaults(b).into_iter().map(|(o, _)| o))
        .collect()
}

/// The ledgers whose replicas the judging of `spends` reads: those one of whose [`recent_vaults`]
/// a spend spends. Every other replica adds nothing to the known confiscations or to
/// [`find_vault_thefts`] (each only looks at a spend of the replica's own recent vaults), and
/// neither does a fork-branch replica (both skip them), so judging these gives what judging every
/// history gave.
pub(crate) fn spent_ledgers(
    begins: &HashMap<String, Vec<SignedLedgerUpdate>>,
    spends: &[ScannedSpend],
) -> Vec<String> {
    let spent: HashSet<OutPoint> = spends.iter().map(|s| s.outpoint).collect();
    begins
        .iter()
        .filter(|(id, _)| crate::node::fork_publish::fork_key_last_valid_seq(id).is_none())
        .filter(|(_, b)| recent_vaults(b).iter().any(|(o, _)| spent.contains(o)))
        .map(|(id, _)| id.clone())
        .collect()
}

/// How far back the vault watch waits for a block its chain does not give: what a pruned node keeps.
const VAULT_UNREAD_BLOCKS: u32 = 288;

/// What a scan of some blocks for spends found, and what it did not read.
#[derive(Default)]
pub(crate) struct BlockScan {
    pub spends: Vec<ScannedSpend>,
    /// The lowest block not read that the chain should still give: the scan waits there.
    pub hold: Option<(u32, String)>,
    /// The highest block not read that a pruned chain no longer gives: a theft in it goes unseen.
    pub blind: Option<(u32, String)>,
}

/// The spends of `watched` in blocks `from..=to` of a chain at `tip`. One block not read stopped the
/// watch for good, and every theft after it went unseen. A chain that does not give its tip's block
/// either answers nothing: all of them wait.
pub(crate) fn spends_in_blocks(
    chain: &dyn crate::chain_backend::ChainBackend,
    (from, to, tip): (u32, u32, u32),
    watched: &HashSet<OutPoint>,
) -> BlockScan {
    let mut scan = BlockScan::default();
    let scan_of = |from, to| chain.scan_outpoint_spends(from, to, watched);
    match scan_of(from, to) {
        Ok(spends) => scan.spends = spends,
        Err(_) => {
            if let Err(e) = scan_of(tip, tip) {
                scan.hold = Some((from, e.to_string()));
                return scan;
            }
            for h in from..=to {
                match scan_of(h, h) {
                    Ok(s) => scan.spends.extend(s),
                    Err(e) if h > tip.saturating_sub(VAULT_UNREAD_BLOCKS) => {
                        scan.hold.get_or_insert((h, e.to_string()));
                    }
                    Err(e) => scan.blind = Some((h, e.to_string())),
                }
            }
        }
    }
    scan
}

/// Where the watch stands on the chain, beside its height: the hash of the block it scanned last,
/// and each watched vault whose spend it has read (`txid:vout` to the spend's height and block).
#[derive(Debug, Default, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct ScanMarks {
    #[serde(default)]
    pub at: Option<(u32, String)>,
    #[serde(default)]
    pub settled: std::collections::BTreeMap<String, (u32, String)>,
    /// Each settled spend's txid: a rotation's is a rung of the next vault.
    #[serde(default)]
    pub spent_by: std::collections::BTreeMap<String, String>,
    /// Each vault the chain gave us unspent: the tip we saw it at, and the block it confirmed in.
    #[serde(default)]
    pub seen: std::collections::BTreeMap<String, Seen>,
    /// The vaults whose blocks were read from their QuorumBegin's: learned of, not newly made.
    #[serde(default)]
    pub known: std::collections::BTreeSet<String>,
    /// The blocks still to read for vaults first learned of, beside the live watch: the next, and the
    /// last (where the live watch stood when they were learned). An upgrade or a new member reads back
    /// to its oldest QuorumBegin this way, and a theft at the tip is judged meanwhile (review 2026-12-22).
    #[serde(default)]
    pub readback: Option<(u32, u32)>,
}

/// Where a vault was last seen unspent ([`ScanMarks::seen`]).
#[derive(Debug, Default, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Seen {
    pub at: (u32, String),
    #[serde(default)]
    pub confirmed: Option<(u32, String)>,
}

/// DEP-02: how far below the chain's tip an update's signed height may lie.
const HEADER_SLACK: u32 = 6;

/// What [`outpoint_check`] found: the lowest block to read again from, and why; the lowest block a
/// vault learned of this pass is read from (beside the live watch: [`ScanMarks::readback`]); the
/// vaults seen unspent now; the vaults learned of this pass.
pub(crate) type Checked = (
    Option<(u32, String)>,
    Option<(u32, String)>,
    std::collections::BTreeMap<String, Seen>,
    Vec<String>,
    Vec<(String, String)>,
);

/// The watch's truth is the outpoint, not the scan (review 2026-12-22): a reorganisation deeper than
/// the scan goes back, a chain shorter than the scan height, a backend that once answered an empty
/// block, and a QuorumBegin that reached us after its vault's block was read all end the same way:
/// the output is spent, and we hold no spend of it.
///
/// A vault first learned of has its blocks read from its QuorumBegin's height (less DEP-02's slack):
/// a new member, or one the QuorumBegin reached late, never saw it unspent. Then per ledger, newest
/// QuorumBegin first: a rung the chain gives is seen, at our tip and at its confirmation; one whose
/// spend we read is settled, and the next QuorumBegin's vault existed from that spend's block if the
/// spend is one of its rungs; a vault we saw that the chain no longer gives is spent unread. The walk
/// stops below a QuorumBegin only where its vault is the read spend of the one before (the rotation,
/// authorised): a vault funded otherwise leaves the one before it still to be asked about.
///
/// The last of what is given back is the unheard (2026-12-23): each vault the backend gave no answer
/// on, and each that is spent with no spend of it read, with why. A backend that answers its blocks
/// (empty) and is silent on outpoints left a theft unreported behind a line in the log; the caller
/// holds these as verdicts not reached, which the node's status shows. And a vault that is known,
/// was never seen unspent, and whose first read-back is over (it read blocks such a backend gave
/// empty) is asked for by its transaction: confirmed, spent and unread, its blocks are read again
/// from its confirmation.
pub(crate) fn outpoint_check(
    chain: &dyn crate::chain_backend::ChainBackend,
    begins: &HashMap<String, Vec<SignedLedgerUpdate>>,
    marks: &ScanMarks,
    tip: u32,
) -> Result<Checked, Error> {
    let mut back: Option<(u32, String)> = None;
    let mut first: Option<(u32, String)> = None;
    let mut seen = marks.seen.clone();
    let mut learned = Vec::new();
    let unheard = std::cell::RefCell::new(Vec::<(String, String)>::new());
    let hash = |h: u32| block_at(chain, h).ok();
    let mut tip_hash: Option<String> = None;
    let mut from = |h: u32, why: String| {
        if back.as_ref().is_none_or(|(b, _)| h < *b) {
            back = Some((h, why));
        }
    };
    let spender = |rungs: &[OutPoint]| {
        rungs.iter().find_map(|o| {
            let k = outpoint_key(o);
            Some((marks.spent_by.get(&k)?.clone(), marks.settled.get(&k)?.0, k))
        })
    };
    for (id, history) in begins {
        let vaults = recent_vaults(history);
        for (o, seq) in &vaults {
            let k = outpoint_key(o);
            if !marks.known.contains(&k) && !learned.contains(&k) {
                let at = history
                    .iter()
                    .find(|u| u.sequence_number == *seq)
                    .map_or(0, |u| u.block_height);
                let h = at.saturating_sub(HEADER_SLACK);
                if first.as_ref().is_none_or(|(b, _)| h < *b) {
                    first = Some((h, format!("{k} is a vault we had not watched")));
                }
                learned.push(k);
            }
        }
        let mut seqs: Vec<u64> = vaults.iter().map(|(_, q)| *q).collect();
        seqs.dedup();
        // one ledger's unanswered question costs that ledger's look this pass, never another's, and is
        // never taken for "unspent"
        let unspent = |o: &OutPoint| match chain.is_output_unspent(&o.txid, o.vout) {
            Ok(a) => Some(a == Some(true)),
            Err(e) => {
                tracing::warn!("VAULT WATCH: {}'s vault {} was not read ({e}); asked again next pass", &id[..8.min(id.len())], outpoint_key(o));
                unheard.borrow_mut().push((outpoint_key(o), format!("the chain backend gave no answer on it ({e})")));
                None
            }
        };
        let rungs_of = |seq: u64| -> Vec<OutPoint> {
            vaults.iter().filter(|(_, q)| *q == seq).map(|(o, _)| *o).collect()
        };
        'walk: for (i, seq) in seqs.iter().enumerate() {
            let rungs = rungs_of(*seq);
            // the read spend of the vault before, where it is one of this vault's rungs: its rotation
            let made = seqs
                .get(i + 1)
                .and_then(|older| spender(&rungs_of(*older)))
                .filter(|(by, _, _)| rungs.iter().any(|r| r.txid.to_string() == *by));
            let mut alive = None;
            for o in &rungs {
                match unspent(o) {
                    Some(true) => {
                        alive = Some(*o);
                        break;
                    }
                    Some(false) => {}
                    None => break 'walk,
                }
            }
            if let Some(o) = alive {
                // its confirmation once, while it stands; the tip's hash once a pass
                // (whether that block still stands is asked only when the vault is gone)
                let confirmed = match marks.seen.get(&outpoint_key(&o)).and_then(|e| e.confirmed.clone()) {
                    Some(c) => Some(c),
                    None => chain.get_tx_block_height(&o.txid).ok().flatten().and_then(|h| Some((h, hash(h)?))),
                };
                if tip_hash.is_none() {
                    tip_hash = hash(tip);
                }
                if let Some(at) = tip_hash.clone() {
                    seen.insert(outpoint_key(&o), Seen { at: (tip, at), confirmed });
                }
            } else if spender(&rungs).is_some() {
                // its spend was read and judged
            } else if let Some((by, h, k)) = &made {
                let why = format!("{by}'s vault was made by the spend of {k}, and is spent, and no spend of it was read");
                unheard.borrow_mut().push((outpoint_key(&rungs[0]), why.clone()));
                from(*h, why);
            } else if let Some((k, e)) = rungs.iter().map(outpoint_key).find_map(|k| marks.seen.get(&k).map(|e| (k, e))) {
                // just above the tip we saw it unspent at, if that block is still the chain's; else from
                // its confirmation, if that one is; else further back than any reorganisation we wait for
                let h = if hash(e.at.0).as_ref() == Some(&e.at.1) {
                    e.at.0 + 1
                } else if let Some((c, _)) = e.confirmed.as_ref().filter(|(c, ch)| hash(*c).as_ref() == Some(ch)) {
                    *c
                } else {
                    e.confirmed.as_ref().map_or(e.at.0, |(c, _)| *c).saturating_sub(VAULT_UNREAD_BLOCKS)
                };
                unheard.borrow_mut().push((k.clone(), "it is spent, and no spend of it was read".into()));
                from(h, format!("{k} is spent, and no spend of it was read"));
            } else if marks.readback.is_none() && !rungs.iter().any(|o| learned.contains(&outpoint_key(o))) {
                // known, never seen unspent, no spend read, the read-back of its first look over
                let confirmed = |o: &OutPoint| Some((*o, chain.get_tx_block_height(&o.txid).ok().flatten()?));
                if let Some((o, h)) = rungs.iter().find_map(confirmed) {
                    let k = outpoint_key(&o);
                    let why = format!("{k} confirmed in block {h} and is spent, and no spend of it was read");
                    unheard.borrow_mut().push((k, "it is spent, and no spend of it was read".into()));
                    if first.as_ref().is_none_or(|(b, _)| h < *b) {
                        first = Some((h, why));
                    }
                }
            }
            // below this one only if it is the read rotation of the one before
            if made.is_some() {
                break;
            }
        }
    }
    seen.retain(|k, _| !marks.settled.contains_key(k));
    Ok((back, first, seen, learned, unheard.into_inner()))
}

/// Mark each of `spends` but the `unjudged` as settled: its vault's spender is known and judged.
fn settle(
    settled: &mut std::collections::BTreeMap<String, (u32, String)>,
    spent_by: &mut std::collections::BTreeMap<String, String>,
    spends: &[ScannedSpend],
    unjudged: &HashSet<OutPoint>,
) {
    for spend in spends.iter().filter(|s| !unjudged.contains(&s.outpoint)) {
        let block = spend.block_hash.to_string();
        settled.insert(outpoint_key(&spend.outpoint), (spend.height, block));
        spent_by.insert(outpoint_key(&spend.outpoint), spend.tx.compute_txid().to_string());
    }
}

fn outpoint_key(o: &OutPoint) -> String {
    format!("{}:{}", o.txid, o.vout)
}

fn block_at(chain: &dyn crate::chain_backend::ChainBackend, h: u32) -> Result<String, Error> {
    Ok(chain.get_block_hash(h)?.to_string())
}

/// After a reorganisation the blocks below our scan height are other blocks, and a theft in them
/// was never read: the scan height to go back to (`None`: the marks are on the chain), and the
/// settled spends that still are. A reorganisation at the mark goes back the first scan's depth.
pub(crate) fn recheck_marks(
    chain: &dyn crate::chain_backend::ChainBackend,
    marks: &ScanMarks,
) -> Result<(Option<u32>, ScanMarks), Error> {
    let mut back: Option<u32> = None;
    let mut kept = ScanMarks {
        at: marks.at.clone(),
        spent_by: marks.spent_by.clone(),
        seen: marks.seen.clone(),
        known: marks.known.clone(),
        readback: marks.readback,
        ..Default::default()
    };
    if let Some((h, hash)) = &marks.at {
        if block_at(chain, *h)? != *hash {
            back = Some(h.saturating_sub(VAULT_SCAN_DEPTH));
            kept.at = None;
        }
    }
    for (op, (h, hash)) in &marks.settled {
        if block_at(chain, *h)? == *hash {
            kept.settled.insert(op.clone(), (*h, hash.clone()));
        } else {
            back = Some(back.map_or(h.saturating_sub(1), |b| b.min(h.saturating_sub(1))));
        }
    }
    Ok((back, kept))
}

/// Whether no block from `from` can hold a spend of a vault in `begins`, read from the outputs
/// themselves, not the blocks: each `QuorumBegin`'s rungs (one only can confirm) have an output
/// unspent, or one whose spend we read below `from`, or spend a vault (the one before) that is
/// unspent, so that none of them confirmed. An output we cannot place answers no.
pub(crate) fn vaults_quiet(
    chain: &dyn crate::chain_backend::ChainBackend,
    begins: &HashMap<String, Vec<SignedLedgerUpdate>>,
    settled: &std::collections::BTreeMap<String, (u32, String)>,
    from: u32,
) -> Result<bool, Error> {
    for history in begins.values() {
        let vaults = recent_vaults(history);
        let mut seqs: Vec<u64> = vaults.iter().map(|(_, q)| *q).collect();
        seqs.dedup();
        // oldest first: a newer QuorumBegin's rungs spend the vault before
        seqs.reverse();
        let mut before_unspent = false;
        for seq in seqs {
            let mut unspent = false;
            let mut read = false;
            for (o, _) in vaults.iter().filter(|(_, q)| *q == seq) {
                match chain.is_output_unspent(&o.txid, o.vout)? {
                    Some(true) => unspent = true,
                    _ => {
                        read |= settled
                            .get(&outpoint_key(o))
                            .is_some_and(|(h, _)| *h < from)
                    }
                }
            }
            if !(unspent || read || before_unspent) {
                return Ok(false);
            }
            before_unspent = unspent;
        }
    }
    Ok(true)
}

/// The spends of `watched` that are not `settled`, asked of the backend outpoint by outpoint: a
/// backend that scans no block (esplora: its outspend; electrum: the script's history) names each
/// vault's spender itself. Only a confirmed spend is taken; a vault never confirmed, or one whose
/// spender is in the mempool, is asked again next pass. An unanswered one is logged and asked again.
pub(crate) fn spends_by_outpoint(
    chain: &dyn crate::chain_backend::ChainBackend,
    watched: &HashSet<OutPoint>,
    settled: &std::collections::BTreeMap<String, (u32, String)>,
) -> BlockScan {
    let mut scan = BlockScan::default();
    for o in watched.iter().filter(|o| !settled.contains_key(&outpoint_key(o))) {
        let found = (|| -> Result<Option<ScannedSpend>, Error> {
            if chain.is_output_unspent(&o.txid, o.vout)? != Some(false) {
                return Ok(None);
            }
            let Some(made) = chain.get_tx(&o.txid)? else {
                return Ok(None);
            };
            let Some(out) = made.output.get(o.vout as usize) else {
                return Ok(None);
            };
            let Some(tx) = chain.find_spending_tx(o, &out.script_pubkey, 0)? else {
                return Ok(None);
            };
            // what a backend names is not the spender unless it spends the vault: a wrong one
            // would settle the vault for good, its theft never judged
            if !tx.input.iter().any(|i| i.previous_output == *o) {
                return Err(Error::Wallet(format!(
                    "the backend named {} as its spender, which does not spend it",
                    tx.compute_txid()
                )));
            }
            let Some(height) = chain.get_tx_block_height(&tx.compute_txid())? else {
                return Ok(None);
            };
            let mut prevouts = Vec::new();
            for i in &tx.input {
                let p = i.previous_output;
                let Some(t) = chain.get_tx(&p.txid)? else {
                    return Ok(None);
                };
                prevouts.push(t.output[p.vout as usize].clone());
            }
            Ok(Some(ScannedSpend {
                outpoint: *o,
                block_hash: chain.get_block_hash(height)?,
                tx,
                prevouts,
                height,
            }))
        })();
        match found {
            Ok(Some(s)) => scan.spends.push(s),
            Ok(None) => {}
            Err(e) => {
                // unsettled, so asked again next pass; no block is held for it
                tracing::error!("VAULT WATCH BLIND: the spender of {} was not read ({e}); asked again next pass", outpoint_key(o));
            }
        }
    }
    scan
}

/// A theft found by the scan: which ledger's vault, the governing
/// `QuorumBegin`, the spend, and the keys that signed it.
#[derive(Debug)]
pub(crate) struct VaultTheft {
    pub ledger_id: String,
    pub governing_seq: u64,
    pub spend: ScannedSpend,
    pub signers: Vec<bitcoin::secp256k1::XOnlyPublicKey>,
    /// The tier the spend's witness uses.
    pub tier: usize,
}

/// Which of `spends` are thefts: they spend a ledger's vault, their txid is
/// none of its recorded rotations nor `known_confiscations` (the ones rebuilt from public
/// state, DEP-06), and a tier
/// witness on the vault input verifies. One per ledger per pass; spends whose
/// `vault_spend_key` is in `reported` (owed or done) are skipped.
pub(crate) fn find_vault_thefts(
    ledgers: &HashMap<String, Vec<SignedLedgerUpdate>>,
    spends: &[ScannedSpend],
    known_confiscations: &HashSet<[u8; 32]>,
    reported: &HashSet<String>,
) -> Vec<VaultTheft> {
    let mut out = Vec::new();
    for (id, history) in ledgers {
        // A fork-branch replica (`<ledger_id>_<seq>_<pk>`) shares its ledger's vault: the main
        // replica reports the spend, under the ledger id a proof must name.
        if crate::node::fork_publish::fork_key_last_valid_seq(id).is_some() {
            continue;
        }
        'vaults: for (vault, seq) in recent_vaults(history) {
            for spend in spends.iter().filter(|s| s.outpoint == vault) {
                let txid = spend.tx.compute_txid().to_byte_array();
                if reported.contains(&vault_spend_key(id, &spend.tx))
                    || known_confiscations.contains(&txid)
                {
                    continue;
                }
                let Ok((signers, tier)) = deposits_core::vault_spend::vault_spend_witness(
                    history,
                    seq,
                    &spend.tx,
                    &spend.prevouts,
                ) else {
                    continue;
                };
                // DEP-18: a vault created under a ruleset without vault-spend proofs is never
                // proven against and opens no challenge (dormant: it can only excuse).
                if signers.is_empty()
                    || !deposits_core::vault_spend::vault_spends_provable(history, seq)
                {
                    continue;
                }
                out.push(VaultTheft {
                    ledger_id: id.clone(),
                    governing_seq: seq,
                    spend: spend.clone(),
                    signers,
                    tier,
                });
                break 'vaults;
            }
        }
    }
    out
}

/// The txid of the confiscation in a `confiscation_sign` request. Its
/// witness is not yet filled, but a segwit txid excludes the witness, so it is
/// the txid of the spend that will confirm.
pub(crate) fn confiscation_txid_from_params(params: &serde_json::Value) -> Option<[u8; 32]> {
    let bytes = hex::decode(params.get("unsigned_tx")?.as_str()?).ok()?;
    let tx: bitcoin::Transaction = bitcoin::consensus::encode::deserialize(&bytes).ok()?;
    Some(tx.compute_txid().to_byte_array())
}

/// The txids of every rung in a `confiscation_sign` request's `unsigned_rungs` (DEP-03
/// §Confiscation ladder); empty when the request predates the ladder.
pub(crate) fn confiscation_rung_txids_from_params(params: &serde_json::Value) -> Vec<[u8; 32]> {
    params
        .get("unsigned_rungs")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|h| hex::decode(h.as_str()?).ok())
                .filter_map(|b| {
                    bitcoin::consensus::encode::deserialize::<bitcoin::Transaction>(&b).ok()
                })
                .map(|tx| tx.compute_txid().to_byte_array())
                .collect()
        })
        .unwrap_or_default()
}

fn proof_against(
    accused: &bitcoin::secp256k1::PublicKey,
    target_ledger_id: &str,
    theft: &VaultTheft,
    lapsed: Option<&(String, [u8; 32])>,
) -> deposits_core::fraud::FraudBroadcast {
    use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
    FraudBroadcast {
        proof: FraudProof {
            proof_type: FraudProofType::UnauthorizedVaultSpend,
            accused: hex::encode(accused.serialize()),
            ledger_id: target_ledger_id.to_string(),
            evidence: FraudEvidence::UnauthorizedVaultSpend {
                spent_ledger_id: theft.ledger_id.clone(),
                governing_quorumbegin_seq: theft.governing_seq,
                spend_tx_hex: hex::encode(bitcoin::consensus::serialize(&theft.spend.tx)),
                spend_block_hash: theft.spend.block_hash.to_byte_array(),
                prevouts: theft
                    .spend
                    .prevouts
                    .iter()
                    .map(|o| {
                        format!(
                            "{}:{}",
                            o.value.to_sat(),
                            hex::encode(o.script_pubkey.as_bytes())
                        )
                    })
                    .collect(),
                challenge_update: lapsed.map(|(c, _)| c.clone()),
                lapse_block_hash: lapsed.map(|(_, b)| *b),
            },
        },
        embedding: None,
        causal_chain: Vec::new(),
    }
}

/// One theft per (ledger, spending txid): a later theft on the same ledger is its own.
pub(crate) fn vault_spend_key(ledger_id: &str, tx: &bitcoin::Transaction) -> String {
    format!("{}:{}", ledger_id, tx.compute_txid())
}

/// Blocks after first seeing a theft during which we keep (re)publishing its proofs: to
/// targets a relay error hid, and to ledgers its signers start advertising later.
pub(crate) const VAULT_SPEND_PUBLISH_BLOCKS: u32 = 144;

/// A theft we still owe proofs for, as persisted in `{data_dir}/vault_watch.json`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct OwedTheft {
    pub ledger_id: String,
    pub governing_seq: u64,
    pub outpoint: String,
    pub tx_hex: String,
    pub prevouts: Vec<(u64, String)>,
    pub block_hash: String,
    #[serde(default)]
    pub height: u32,
    pub signers: Vec<String>,
    pub published: std::collections::BTreeSet<String>,
    pub first_tip: u32,
    /// DEP-06: "unanchored" (proven at once) or "challenge" (proven only once its challenge
    /// lapses unanswered). Absent in records kept before forms existed: judged by the anchor.
    #[serde(default)]
    pub form: Option<String>,
    /// The challenge we recorded on our own ledger (DEP-02 encoding, hex), once recorded.
    #[serde(default)]
    pub challenge_update: Option<String>,
    /// The height at which a relay first had that challenge: nobody's silence counts before.
    #[serde(default)]
    pub heard_at: Option<u32>,
    /// It was found with no relay yet.
    #[serde(default)]
    pub unheard: bool,
    #[serde(default)]
    pub tier: usize,
}

/// Answering updates of one ledger we keep of what one key published: several disputes' worth.
const UPDATES_PER_PUBLISHER: usize = 512;

/// Challenges of one ledger's spends we keep to answer, the newest: a QuorumChallenge costs a
/// stranger nothing, and one we cannot answer yet is tried again every pass.
const MAX_OPEN_CHALLENGES: usize = 4096;

impl OwedTheft {
    pub(crate) fn from_theft(t: &VaultTheft, tip: u32) -> Self {
        OwedTheft {
            ledger_id: t.ledger_id.clone(),
            governing_seq: t.governing_seq,
            outpoint: t.spend.outpoint.to_string(),
            tx_hex: hex::encode(bitcoin::consensus::serialize(&t.spend.tx)),
            prevouts: t
                .spend
                .prevouts
                .iter()
                .map(|o| (o.value.to_sat(), hex::encode(o.script_pubkey.as_bytes())))
                .collect(),
            block_hash: t.spend.block_hash.to_string(),
            height: t.spend.height,
            signers: t
                .signers
                .iter()
                .map(|x| hex::encode(x.serialize()))
                .collect(),
            published: Default::default(),
            first_tip: tip,
            form: Some(
                if deposits_core::tapscript_reserves::anchor_of(&t.spend.tx).is_some() {
                    "challenge"
                } else {
                    "unanchored"
                }
                .into(),
            ),
            challenge_update: None,
            heard_at: None,
            unheard: false,
            tier: t.tier,
        }
    }

    pub(crate) fn theft(&self) -> Option<VaultTheft> {
        use std::str::FromStr;
        let tx: bitcoin::Transaction =
            bitcoin::consensus::encode::deserialize(&hex::decode(&self.tx_hex).ok()?).ok()?;
        let prevouts = self
            .prevouts
            .iter()
            .map(|(v, spk)| {
                Some(bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(*v),
                    script_pubkey: bitcoin::ScriptBuf::from_bytes(hex::decode(spk).ok()?),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(VaultTheft {
            ledger_id: self.ledger_id.clone(),
            governing_seq: self.governing_seq,
            spend: ScannedSpend {
                outpoint: OutPoint::from_str(&self.outpoint).ok()?,
                tx,
                prevouts,
                block_hash: bitcoin::BlockHash::from_str(&self.block_hash).ok()?,
                height: self.height,
            },
            signers: self
                .signers
                .iter()
                .map(|h| bitcoin::secp256k1::XOnlyPublicKey::from_slice(&hex::decode(h).ok()?).ok())
                .collect::<Option<Vec<_>>>()?,
            tier: self.tier,
        })
    }
}

/// The persisted vault watch: how far we scanned, what we still owe, what is done.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct VaultWatchState {
    pub scanned: Option<u32>,
    #[serde(default)]
    pub marks: ScanMarks,
    pub owed: std::collections::BTreeMap<String, OwedTheft>,
    pub done: std::collections::BTreeSet<String>,
}

/// The last `cap` of `have` of each `owner`, in order.
fn keep_newest<T, K: std::hash::Hash + Eq>(have: &mut Vec<T>, cap: usize, owner: impl Fn(&T) -> K) {
    let mut left: std::collections::HashMap<K, usize> = Default::default();
    for t in have.iter() {
        *left.entry(owner(t)).or_default() += 1;
    }
    have.retain(|t| {
        let n = left.get_mut(&owner(t)).expect("counted");
        *n -= 1;
        *n < cap
    });
}

use super::confiscation_rebuild::Asker;

impl crate::Node {
    /// Every ledger we replicate (no fork) with all its `QuorumBegin`s, read off the async threads.
    pub(crate) async fn all_quorum_begins(
        &self,
    ) -> Option<HashMap<String, Vec<SignedLedgerUpdate>>> {
        let handler = std::sync::Arc::clone(&self.handler);
        tokio::task::spawn_blocking(move || {
            let mut ids: Vec<String> = handler.ledgers.lock().unwrap().keys().cloned().collect();
            ids.retain(|id| crate::node::fork_publish::fork_key_last_valid_seq(id).is_none());
            ids.into_iter()
                .map(|id| (id.clone(), handler.quorum_begins_held(&id)))
                .collect()
        })
        .await
        .ok()
    }

    /// Scan the blocks that are now `VAULT_SPEND_GRACE_BLOCKS` deep for spends
    /// of any replicated ledger's vault, and report each theft found.
    pub(crate) async fn drive_vault_watch(&self) {
        let backend = self.wallet.chain_backend();
        if !self
            .vault_watch_loaded
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            self.load_vault_watch();
        }
        let fault = self.chain_fault(); // asked whether or not anything needs judging, and said
        let tip = match backend.get_tip_height() {
            Ok(tip) => tip,
            Err(e) => {
                let why = fault.map_or(e.to_string(), |f| f.why);
                return self.await_verdict("the vault watch", &format!("no height read: {why}"));
            }
        };
        self.verdict_reached("the vault watch");
        // DEP-06 §Phase 4 (strict-lottery-v8): an acquire moves custody once its claim confirms
        // and spends the dispute's lottery outpoint. Judged here, off the co-sign path, which
        // only reads the verdicts.
        let disputed: std::collections::BTreeSet<String> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let forks = ledgers.keys().filter(|k| k.len() > 64);
            forks.map(|k| k[..64].to_string()).collect()
        };
        disputed.iter().for_each(|id| self.remember_deep_vault(id));
        let acquires = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            crate::node::cosign_policy::pending_acquires(&ledgers)
        };
        crate::node::acquire_binding::note_verdicts(backend.as_ref(), &acquires);
        // Retry what we still owe even when there is nothing new to scan.
        self.publish_owed_vault_spends(tip).await;
        let Some(to) = tip.checked_sub(VAULT_SPEND_GRACE_BLOCKS) else {
            return;
        };
        // A reorganisation below what we scanned: read those blocks again.
        let marks = self.vault_scan_marks.lock().unwrap().clone();
        let rechecked = {
            let backend = Arc::clone(&backend);
            let marks = marks.clone();
            tokio::task::spawn_blocking(move || recheck_marks(&*backend, &marks)).await
        };
        let marks = match rechecked {
            Ok(Ok((back, kept))) => {
                if let Some(back) = back {
                    let mut scanned = self.vault_scanned.lock().unwrap();
                    if scanned.is_some_and(|s| s > back) {
                        tracing::warn!(
                            "vault watch: the chain was reorganised below block {}; reading from {} again",
                            scanned.unwrap_or(0),
                            back + 1
                        );
                        *scanned = Some(back);
                    }
                }
                kept
            }
            _ => marks,
        };
        // A quorum can outlast the updates kept in memory: its vault is watched all the same. No
        // history is cloned unless a spend touches it.
        let Some(begins) = self.all_quorum_begins().await else {
            return;
        };
        let mut marks = marks;
        let checked = {
            let (backend, begins, m) = (Arc::clone(&backend), begins.clone(), marks.clone());
            tokio::task::spawn_blocking(move || outpoint_check(&*backend, &begins, &m, tip)).await
        };
        match checked {
            Ok(Ok((back, first, seen, learned, unheard))) => {
                // what the outpoints did not tell is a verdict not reached, shown in the node's status
                self.verdict_reached("the vaults' outputs");
                let name = |k: &str| format!("the vault {k}");
                for (what, _, _) in self.awaited() {
                    if what.starts_with("the vault ") && !unheard.iter().any(|(k, _)| name(k) == what) {
                        self.verdict_reached(&what);
                    }
                }
                for (k, why) in &unheard {
                    self.await_verdict(&name(k), why);
                }
                marks.seen = seen;
                marks.known.extend(learned);
                // a backend that scans no block asks for each vault's spender, whatever its age
                if let Some((h, why)) = first.filter(|_| backend.scans_blocks()) {
                    let live = self.vault_scanned.lock().unwrap().unwrap_or(to.saturating_sub(VAULT_SCAN_DEPTH + 1));
                    if h <= live {
                        let r = marks.readback.map_or((h, live), |(n, u)| (n.min(h), u.max(live)));
                        tracing::info!("vault watch: {why}; reading blocks {}..{} beside the live watch", r.0, r.1);
                        marks.readback = Some(r);
                    }
                }
                if let Some((h, why)) = back {
                    let mut scanned = self.vault_scanned.lock().unwrap();
                    if scanned.is_none_or(|s| s + 1 > h) {
                        tracing::warn!("VAULT WATCH: {why}; reading the blocks from {h} again");
                        *scanned = Some(h.saturating_sub(1));
                    }
                }
            }
            Ok(Err(e)) => {
                tracing::warn!("VAULT WATCH: the vaults' outputs were not read ({e})");
                self.await_verdict("the vaults' outputs", &e.to_string());
            }
            Err(_) => {}
        }
        let from = match *self.vault_scanned.lock().unwrap() {
            Some(done) => done + 1,
            None => to.saturating_sub(VAULT_SCAN_DEPTH),
        };
        if from > to && marks.readback.is_none() {
            *self.vault_scan_marks.lock().unwrap() = marks;
            return;
        }
        let mut hold: Option<u32> = None;
        let watched = watched_vaults(&begins);
        // Behind by more than a chunk (after an outage, or blocks mined at once): if no vault we
        // watch can have been spent since `from`, there is nothing in those blocks for us.
        let quiet = backend.scans_blocks() && from <= to && to - from >= VAULT_SCAN_CHUNK && {
            let backend = Arc::clone(&backend);
            let begins = begins.clone();
            let settled = marks.settled.clone();
            matches!(
                tokio::task::spawn_blocking(move || vaults_quiet(
                    &*backend, &begins, &settled, from
                ))
                .await,
                Ok(Ok(true))
            )
        };
        let mut settled = marks.settled.clone();
        let mut spent_by = marks.spent_by.clone();
        let mut to = to;
        // the read-back: none to do when no vault can have been spent since its first block
        let mut readback = marks.readback;
        if let Some((next, _)) = readback.filter(|_| backend.scans_blocks()) {
            let backend = Arc::clone(&backend);
            let (begins, settled) = (begins.clone(), marks.settled.clone());
            let none = tokio::task::spawn_blocking(move || vaults_quiet(&*backend, &begins, &settled, next));
            if matches!(none.await, Ok(Ok(true))) {
                tracing::info!("vault watch: the blocks read back from {next} hold no spend of our vaults; not read");
                readback = None;
            }
        }
        if !backend.scans_blocks() {
            readback = None;
        }
        if quiet && readback.is_none() {
            tracing::info!(
                "vault watch: blocks {from}..{to} hold no spend of our {} vaults (read from the vaults); \
                 not read",
                watched.len()
            );
        } else if !watched.is_empty() {
            let scans = backend.scans_blocks();
            let live = !quiet && from <= to;
            let budget = *self.vault_scan_budget.lock().unwrap();
            let scan = {
                let watched = watched.clone();
                let backend = Arc::clone(&backend);
                let settled = marks.settled.clone();
                tokio::task::spawn_blocking(move || {
                    if !scans {
                        return (spends_by_outpoint(&*backend, &watched, &settled), to, BlockScan::default(), None);
                    }
                    // a chunk at a time, for as long as the budget lasts
                    let chunks = |from: u32, to: u32| {
                        let start = std::time::Instant::now();
                        let mut scan = BlockScan::default();
                        let mut at = from;
                        loop {
                            let end = to.min(at + VAULT_SCAN_CHUNK - 1);
                            let part = spends_in_blocks(&*backend, (at, end, tip), &watched);
                            scan.spends.extend(part.spends);
                            scan.blind = part.blind.or(scan.blind);
                            scan.hold = part.hold;
                            if scan.hold.is_some() || end == to || start.elapsed() >= budget {
                                return (scan, end);
                            }
                            at = end + 1;
                        }
                    };
                    let (scan, reached) = if live { chunks(from, to) } else { (BlockScan::default(), to) };
                    // the read-back beside it, on its own budget: never instead of it
                    let (back, back_reached) = match readback {
                        Some((next, last)) if next <= last => {
                            let (b, r) = chunks(next, last);
                            (b, Some(r))
                        }
                        _ => (BlockScan::default(), None),
                    };
                    (scan, reached, back, back_reached)
                })
                .await
            };
            let Ok((mut scan, reached, back, back_reached)) = scan else {
                return;
            };
            if live || !scans {
                to = reached;
            }
            // the read-back moves on to the block after what it read, or stays at a block it could not
            if let (Some((_, last)), Some(r)) = (readback, back_reached) {
                let next = back.hold.as_ref().map_or(r + 1, |(b, _)| *b);
                readback = (next <= last).then_some((next, last));
                if let Some((b, why)) = &back.hold {
                    tracing::warn!("VAULT WATCH: block {b} read back is not read ({why}); asked again next pass");
                }
            }
            if let Some((block, why)) = back.blind {
                tracing::error!(
                    "VAULT WATCH BLIND: block {block}, read back, cannot be read ({why}); a theft in it goes unseen"
                );
            }
            scan.spends.extend(back.spends);
            if let Some((block, why)) = scan.blind {
                tracing::error!(
                    "VAULT WATCH BLIND: block {block} cannot be read ({why}) and is {} below the tip; a \
                     theft in it goes unseen",
                    tip - block
                );
            }
            match scan.hold {
                // what was found above it is owed all the same
                Some((block, why)) => {
                    self.await_verdict(
                        "the spends of our vaults",
                        &format!("block {block} is not read: {why}"),
                    );
                    hold = Some(block);
                }
                None => self.verdict_reached("the spends of our vaults"),
            }
            let spends = scan.spends;
            // Only the replicas whose vault a spend touches are judged: clone those, so the
            // judging below can await without the lock.
            let mut histories: HashMap<String, Vec<SignedLedgerUpdate>> = HashMap::new();
            for id in spent_ledgers(&begins, &spends) {
                let whole = self.whole_replica(&id).await;
                histories.insert(id, whole);
            }
            // DEP-06: a spend is a confiscation iff it is the one the rules build from public
            // state; never because we built, signed or saw it.
            let mut known: HashSet<[u8; 32]> = HashSet::new();
            for (id, history) in &histories {
                if crate::node::fork_publish::fork_key_last_valid_seq(id).is_some() {
                    continue;
                }
                let rotations = authorised_spend_txids(history);
                for (vault, _) in recent_vaults(history) {
                    for spend in spends.iter().filter(|s| s.outpoint == vault) {
                        let txid = spend.tx.compute_txid().to_byte_array();
                        if !rotations.contains(&txid)
                            && self
                                .authorised_confiscation_spend(id, &spend.tx, Some(spend.height))
                                .await
                        {
                            known.insert(txid);
                        }
                    }
                }
            }
            // a spend we hold to judge again is not settled: asked for again, and judged then
            let mut unjudged: HashSet<OutPoint> = HashSet::new();
            let mut skip = self.reported_vault_spends.lock().unwrap().clone();
            skip.extend(self.owed_vault_spends.lock().unwrap().keys().cloned());
            for theft in find_vault_thefts(&histories, &spends, &known, &skip) {
                // DEP-06 §Spend challenge: judged by its anchor. None: theft on its face. One: the
                // spend is answered by the QuorumBegin that is the child of the anchor and names
                // it, found among our replica, the relay's copies and published answers; if none
                // is found, we challenge, and prove only once the challenge lapses. A relay we
                // cannot read holds the scan below this block, to judge it again next pass.
                if let Some(anchor) = deposits_core::tapscript_reserves::anchor_of(&theft.spend.tx)
                {
                    let relay = self
                        .fetch_ledger_updates_paginated_filtered(&theft.ledger_id, &[])
                        .await;
                    if relay.is_empty() {
                        tracing::warn!(
                            "vault watch: no relay history for {}; holding the spend {} to judge again",
                            &theft.ledger_id[..8.min(theft.ledger_id.len())],
                            &theft.spend.tx.compute_txid().to_string()[..16],
                        );
                        hold = Some(
                            hold.map_or(theft.spend.height, |h: u32| h.min(theft.spend.height)),
                        );
                        unjudged.insert(theft.spend.outpoint);
                        continue;
                    }
                    if self.spend_answered(&theft, &anchor, relay).await {
                        tracing::info!(
                            "vault watch: {}'s spend {} is answered by its anchor",
                            &theft.ledger_id[..8.min(theft.ledger_id.len())],
                            &theft.spend.tx.compute_txid().to_string()[..16],
                        );
                        continue;
                    }
                    tracing::warn!(
                        "VAULT SPEND CHALLENGED: ledger {}'s reserves were spent by {}, anchored at \
                         {}, and nothing we hold answers it; challenging ({} signers)",
                        &theft.ledger_id[..8.min(theft.ledger_id.len())],
                        &theft.spend.tx.compute_txid().to_string()[..16],
                        &hex::encode(anchor)[..16],
                        theft.signers.len(),
                    );
                } else {
                    tracing::warn!(
                        "VAULT SPEND: ledger {}'s reserves were spent by {}, which carries no \
                         anchor: theft on its face; {} signers",
                        &theft.ledger_id[..8.min(theft.ledger_id.len())],
                        &theft.spend.tx.compute_txid().to_string()[..16],
                        theft.signers.len(),
                    );
                }
                // Owed BEFORE the scan height moves past its block: a publish failure or a
                // restart can no longer lose it.
                self.owed_vault_spends.lock().unwrap().insert(
                    vault_spend_key(&theft.ledger_id, &theft.spend.tx),
                    OwedTheft::from_theft(&theft, tip),
                );
            }
            // judged, each: settled now, and not asked for again
            settle(&mut settled, &mut spent_by, &spends, &unjudged);
        }
        if let Some(h) = hold.filter(|h| *h < from) {
            // a spend found reading back, held to judge again: read back from its block again
            readback = Some(readback.map_or((h, from.saturating_sub(1)), |(n, l)| (n.min(h), l)));
            hold = None;
        }
        let scanned = hold.map_or(to, |h| to.min(h.saturating_sub(1)));
        *self.vault_scanned.lock().unwrap() = Some(scanned);
        // only what we still watch
        let keys: HashSet<String> = watched.iter().map(outpoint_key).collect();
        settled.retain(|k, _| keys.contains(k));
        spent_by.retain(|k, _| keys.contains(k));
        let mut seen = marks.seen.clone();
        seen.retain(|k, _| keys.contains(k) && !settled.contains_key(k));
        let mut known = marks.known.clone();
        known.retain(|k| keys.contains(k));
        let at = {
            let backend = Arc::clone(&backend);
            tokio::task::spawn_blocking(move || block_at(&*backend, scanned).ok()).await
        };
        *self.vault_scan_marks.lock().unwrap() = ScanMarks {
            at: at.ok().flatten().map(|h| (scanned, h)),
            settled,
            spent_by,
            seen,
            known,
            readback,
        };
        self.publish_owed_vault_spends(tip).await;
        self.save_vault_watch();
    }

    fn vault_watch_path(&self) -> std::path::PathBuf {
        self.data_dir.join("vault_watch.json")
    }

    pub(crate) fn save_vault_watch(&self) {
        let state = VaultWatchState {
            scanned: *self.vault_scanned.lock().unwrap(),
            marks: self.vault_scan_marks.lock().unwrap().clone(),
            owed: self
                .owed_vault_spends
                .lock()
                .unwrap()
                .clone()
                .into_iter()
                .collect(),
            done: self
                .reported_vault_spends
                .lock()
                .unwrap()
                .iter()
                .cloned()
                .collect(),
        };
        let path = self.vault_watch_path();
        let tmp = path.with_extension("json.tmp");
        if let Ok(json) = serde_json::to_vec(&state) {
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(&tmp, &path);
            }
        }
    }

    pub(crate) fn load_vault_watch(&self) {
        let Ok(bytes) = std::fs::read(self.vault_watch_path()) else {
            return;
        };
        let Ok(state) = serde_json::from_slice::<VaultWatchState>(&bytes) else {
            return;
        };
        *self.vault_scanned.lock().unwrap() = state.scanned;
        *self.vault_scan_marks.lock().unwrap() = state.marks;
        self.owed_vault_spends.lock().unwrap().extend(state.owed);
        self.reported_vault_spends
            .lock()
            .unwrap()
            .extend(state.done);
    }

    /// (Re)publish every owed theft's proofs not yet published. A theft is done only once
    /// every target lookup succeeded and its publish window has passed.
    async fn publish_owed_vault_spends(&self, tip: u32) {
        let owed: Vec<(String, OwedTheft)> = self
            .owed_vault_spends
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (key, mut entry) in owed {
            let Some(theft) = entry.theft() else {
                tracing::error!("vault spend {}: unreadable owed record dropped", key);
                self.owed_vault_spends.lock().unwrap().remove(&key);
                continue;
            };
            // DEP-06: its block was reorganised out. Not a fault, and not proof: forget it and
            // rescan from below it, so the spend is judged again where it confirms.
            let block = theft.spend.block_hash.to_byte_array();
            if matches!(self.wallet.confirms_block(&block), Ok(None)) {
                tracing::warn!(
                    "vault spend {}: its block was reorganised out; re-checking",
                    key
                );
                self.owed_vault_spends.lock().unwrap().remove(&key);
                let mut scanned = self.vault_scanned.lock().unwrap();
                if entry.height > 0 {
                    *scanned = Some(scanned.unwrap_or(0).min(entry.height - 1));
                }
                continue;
            }
            let anchored = deposits_core::tapscript_reserves::anchor_of(&theft.spend.tx);
            let form = entry.form.clone().unwrap_or_else(|| {
                if anchored.is_some() {
                    "challenge"
                } else {
                    "unanchored"
                }
                .into()
            });
            let mut lapsed: Option<(String, [u8; 32])> = None;
            if form == "challenge" {
                let Some(anchor) = anchored else { continue };
                if entry.challenge_update.is_none() {
                    entry.challenge_update = self.open_spend_challenge(&theft, &anchor).await;
                }
                if let Some(cu) = entry.challenge_update.as_ref().and_then(|h| {
                    hex::decode(h)
                        .ok()
                        .and_then(|b| SignedLedgerUpdate::tlv_decode(&b).ok())
                }) {
                    let history = self.whole_replica(&theft.ledger_id).await;
                    let w = deposits_core::vault_spend::spend_window(&history, theft.governing_seq);
                    if entry.heard_at.is_none() {
                        if self.challenge_unheard(&theft.ledger_id, &theft.spend.tx).await {
                            entry.unheard = true;
                        } else {
                            entry.heard_at = Some(if entry.unheard { tip } else { cu.block_height });
                        }
                    }
                    let end = match entry.heard_at {
                        Some(heard) => cu.block_height.max(theft.spend.height).max(heard) + w,
                        None => u32::MAX,
                    };
                    if tip >= end {
                        if let Some(b) = self.wallet.block_hash_at(end) {
                            lapsed = Some((entry.challenge_update.clone().unwrap(), b));
                        }
                    }
                }
                // At the lapse it is judged on what is published by then, not on an earlier pass's.
                let asker = match lapsed {
                    Some(_) => Asker::Lapse,
                    None => Asker::Watch,
                };
                let relay = self
                    .fetch_ledger_updates_paginated_filtered(&theft.ledger_id, &[])
                    .await;
                let (answered, readable) = self
                    .spend_answered_read(&theft, &anchor, relay, asker)
                    .await;
                if answered {
                    tracing::info!(
                        "the challenge of {}'s spend is answered; nothing to prove",
                        key
                    );
                    self.verdict_reached(&format!("vault spend {key}"));
                    self.owed_vault_spends.lock().unwrap().remove(&key);
                    self.reported_vault_spends.lock().unwrap().insert(key);
                    continue;
                }
                // DEP-06: a lapse asserts that no answer exists, which only a judge that reads
                // where answers go can say. One that cannot reaches no verdict and judges again
                // later (regtest confiscation-answer, 2026-11-04).
                if lapsed.is_some() {
                    let what = format!("vault spend {key}");
                    let why = if readable {
                        self.unheard(&what).await
                    } else {
                        Some("whether it was answered cannot be judged yet".into())
                    };
                    if let Some(why) = why {
                        self.await_verdict(&what, &format!("its challenge has lapsed, but {why}"));
                        lapsed = None;
                    }
                }
                if lapsed.is_none() {
                    self.owed_vault_spends.lock().unwrap().insert(key, entry);
                    continue;
                }
            }
            if let Some(f) = self.chain_fault() {
                self.await_verdict(&format!("vault spend {key}"), &f.why);
                self.owed_vault_spends.lock().unwrap().insert(key, entry);
                continue;
            }
            self.verdict_reached(&format!("vault spend {key}"));
            let complete = self
                .report_vault_spend(&theft, &mut entry.published, lapsed.as_ref())
                .await;
            if complete && tip > entry.first_tip + VAULT_SPEND_PUBLISH_BLOCKS {
                self.owed_vault_spends.lock().unwrap().remove(&key);
                self.reported_vault_spends.lock().unwrap().insert(key);
            } else {
                self.owed_vault_spends.lock().unwrap().insert(key, entry);
            }
        }
    }

    /// DEP-20 §8.3: for each ledger we hold whose latest rotation migrated deposits, once the
    /// receiver has signed an update its own `service_response_blocks` after the migration
    /// confirmed without crediting every migrated entry, broadcast the UncreditedOnchainPayment
    /// proof against it. Mirrors cl-deposits' `drive-migration-watch`.
    pub(crate) async fn drive_migration_watch(&self) {
        use deposits_core::fraud::{
            latest_migration, uncredited_migration_proof, verify_uncredited_migration,
            FraudBroadcast,
        };
        // Only the ledgers whose latest rotation migrated and is not yet settled are copied out
        // (it used to clone every history every pass).
        let histories: Vec<(
            String,
            Vec<SignedLedgerUpdate>,
            SignedLedgerUpdate,
            SignedLedgerUpdate,
        )> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter_map(|(id, arc)| {
                    let l = arc.read().unwrap();
                    let (qu, nu) = latest_migration(&l.history)?;
                    let key = format!("{}:{}", id, qu.sequence_number);
                    if self.migrations_done.lock().unwrap().contains(&key) {
                        return None;
                    }
                    Some((id.clone(), l.history.clone(), qu, nu))
                })
                .collect()
        };
        let tip = self.wallet.get_block_height().unwrap_or(0);
        for (id, source, qu, nu) in histories {
            let key = format!("{}:{}", id, qu.sequence_number);
            let Ok(LedgerOperation::QuorumBegin {
                new_outpoint_txid, ..
            }) = LedgerOperation::tlv_decode(&qu.message)
            else {
                continue;
            };
            let txid = bitcoin::Txid::from_byte_array(new_outpoint_txid);
            let Ok(Some(confirmed)) = self.wallet.tx_block_height(txid) else {
                continue;
            };
            let Some(confirmed_hash) = self.wallet.block_hash_at(confirmed) else {
                continue;
            };
            let Ok(LedgerOperation::DormancyNotice {
                dormancy_accept: Some(accept),
                ..
            }) = LedgerOperation::tlv_decode(&nu.message)
            else {
                continue;
            };
            let Ok(au) = SignedLedgerUpdate::tlv_decode(&accept) else {
                continue;
            };
            let rid = hex::encode(au.ledger_id);
            let local = {
                let ledgers = self.handler.ledgers.lock().unwrap();
                ledgers
                    .get(&rid)
                    .map(|arc| arc.read().unwrap().history.clone())
            };
            let receiver = match local {
                Some(h) => self.handler.complete_history(&rid, h),
                None => self.relay_chain(&rid).await,
            };
            let view = super::request_handlers::dormancy::MigrationView(vec![self
                .handler
                .complete_history(&id, source.clone())]);
            match uncredited_migration_proof(&source, &receiver, confirmed_hash, confirmed) {
                Some(proof) => {
                    if let Err(e) =
                        verify_uncredited_migration(&proof, &receiver, &*self.wallet, &view)
                    {
                        tracing::warn!(
                            "uncredited-migration proof against {} does not verify: {}",
                            &rid[..8],
                            e
                        );
                        continue;
                    }
                    tracing::warn!(
                        "UNCREDITED MIGRATION: {} has not credited {}'s migration; proof broadcast",
                        &rid[..8],
                        &id[..8]
                    );
                    self.migrations_done.lock().unwrap().insert(key);
                    let b = FraudBroadcast {
                        proof: proof.with_source_chain(&view.0[0]),
                        embedding: None,
                        causal_chain: Vec::new(),
                    };
                    if let Err(e) = self.publish_fraud_proof(&b).await {
                        tracing::error!("migration watch: fraud broadcast failed: {}", e);
                    }
                }
                None => {
                    // All credited by the receiver's latest update: nothing more to watch.
                    if !receiver.is_empty()
                        && uncredited_migration_proof(&source, &receiver, confirmed_hash, 0)
                            .is_none()
                    {
                        self.migrations_done.lock().unwrap().insert(key);
                    }
                }
            }
        }
    }

    /// Publish `theft`'s proof to every target not in `published`; true when every target
    /// lookup succeeded and every proof found was published.
    /// DEP-06 §Confiscation obligations: for each ledger we hold whose custody changed after a
    /// confiscation while a migration to it dangled, once the new operator signs an update its
    /// residue's deadline past without crediting it, broadcast
    /// `UnhonouredObligation` (once). Mirrors cl-deposits' `drive-obligation-watch`.
    pub(crate) async fn drive_obligation_watch(&self) {
        use deposits_core::fraud::{
            unhonoured_obligation_proof, verify_unhonoured_obligation, FraudBroadcast,
        };
        type Cand = (
            String,
            Vec<SignedLedgerUpdate>,
            [u8; 32],
            Option<([u8; 32], [u8; 32])>,
        );
        let candidates: Vec<Cand> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter_map(|(id, arc)| {
                    let l = arc.read().unwrap();
                    let conf = l.state.confiscation_txid?;
                    let migration = l
                        .state
                        .accept_taken_over()
                        .filter(|a| !a.resolved)
                        .and_then(|a| a.source.map(|s| (s, a.manifest_hash)));
                    (id.len() == 64).then(|| (id.clone(), l.history.clone(), conf, migration))
                })
                .collect()
        };
        for (id, history, conf_txid, migration) in candidates {
            let Some(acquire) = history
                .iter()
                .rev()
                .find(|u| {
                    matches!(
                        LedgerOperation::tlv_decode(&u.message),
                        Ok(LedgerOperation::DisputeAcquire { .. })
                    )
                })
                .cloned()
            else {
                continue;
            };
            let Ok(Some(conf)) = self
                .wallet
                .get_transaction(bitcoin::Txid::from_byte_array(conf_txid))
            else {
                continue;
            };
            // (key, notice, qb, payment json) for each obligation the custody change left owed
            let mut owed: Vec<(
                String,
                Option<(SignedLedgerUpdate, SignedLedgerUpdate)>,
                Option<String>,
            )> = Vec::new();
            if let Some((source, manifest_hash)) = migration {
                let src = self.receiver_history(&hex::encode(source)).await;
                let nu = src.iter().rev().find(|u| {
                    matches!(LedgerOperation::tlv_decode(&u.message),
                        Ok(LedgerOperation::DormancyNotice { manifest_hash: Some(h), .. }) if h == manifest_hash)
                });
                if let Some(nu) = nu {
                    let notice_id: [u8; 32] =
                        bitcoin::hashes::sha256::Hash::hash(&nu.message).to_byte_array();
                    if let Some(qu) = src.iter().find(|u| {
                        matches!(LedgerOperation::tlv_decode(&u.message),
                            Ok(LedgerOperation::QuorumBegin { consumed_notice: Some(c), .. }) if c == notice_id)
                    }) {
                        owed.push((
                            format!("obligation:{id}:migration"),
                            Some((nu.clone(), qu.clone())),
                            None,
                        ));
                    }
                }
            }
            let mut forks = self.held_forks(&id);
            let mut records = match self.payment_records(&history, &acquire, &forks) {
                Ok((r, _)) => r,
                Err(why) => {
                    tracing::info!("obligation watch on {}: not yet: {why}", &id[..8]);
                    Vec::new()
                }
            };
            // A record of another's may stand on one of two forks it signed, and the relays have both.
            if !records.is_empty() {
                forks.extend(self.fetch_all_ledger_updates_paginated(&id).await);
                match self.payment_records(&history, &acquire, &forks) {
                    Ok((all, _)) => records.retain(|j| all.contains(j)),
                    Err(_) => records.clear(),
                }
            }
            for json in &records {
                let key = format!(
                    "obligation:{id}:{}",
                    hex::encode(bitcoin::hashes::sha256::Hash::hash(json).to_byte_array())
                );
                owed.push((key, None, String::from_utf8(json.clone()).ok()));
            }
            // A payment's cosigner is looked up in the quorums since the chain's start.
            let history = if owed.iter().any(|(_, _, p)| p.is_some()) {
                self.handler.complete_history(&id, history)
            } else {
                history
            };
            for (key, mig, payment) in owed {
                if self.migrations_done.lock().unwrap().contains(&key) {
                    continue;
                }
                let proof = unhonoured_obligation_proof(
                    &history,
                    &acquire,
                    &conf,
                    mig.as_ref().map(|(n, _)| n),
                    mig.as_ref().map(|(_, q)| q),
                    payment.as_deref(),
                    &records,
                );
                let Some(proof) = proof else {
                    continue;
                };
                if let Err(e) = verify_unhonoured_obligation(
                    &proof,
                    &history,
                    &|_| Ok(records.clone()),
                    &*self.wallet,
                    &super::request_handlers::dormancy::MigrationView(Vec::new()),
                ) {
                    tracing::warn!(
                        "unhonoured-obligation proof on {} does not verify: {}",
                        &id[..8],
                        e
                    );
                    continue;
                }
                tracing::warn!(
                    "UNHONOURED OBLIGATION: {}'s new operator left an obligation's residue uncredited; proof broadcast",
                    &id[..8]
                );
                self.migrations_done.lock().unwrap().insert(key);
                let b = FraudBroadcast {
                    proof,
                    embedding: None,
                    causal_chain: Vec::new(),
                };
                if let Err(e) = self.publish_fraud_proof(&b).await {
                    tracing::error!("obligation watch: fraud broadcast failed: {}", e);
                }
            }
        }
    }

    /// DEP-06 §Spend challenge: `theft`'s anchored spend is answered (by the QuorumBegin that is
    /// the child of `anchor` and names it, among our replica, `relay` and published answers; or by
    /// the confiscation the rules rebuild from public state).
    async fn spend_answered(
        &self,
        theft: &VaultTheft,
        anchor: &[u8; 32],
        relay: Vec<SignedLedgerUpdate>,
    ) -> bool {
        self.spend_answered_read(theft, anchor, relay, Asker::Watch)
            .await
            .0
    }

    /// [`Self::spend_answered`], and whether we could read the places answers go: the relay holds
    /// the spent ledger and its published answers (Kind 9112) could be fetched. DEP-06: a lapse is
    /// judged only where answers are read.
    pub(crate) async fn spend_answered_read(
        &self,
        theft: &VaultTheft,
        anchor: &[u8; 32],
        relay: Vec<SignedLedgerUpdate>,
        asker: Asker,
    ) -> (bool, bool) {
        let mut readable = !relay.is_empty();
        let history = self.whole_replica(&theft.ledger_id).await;
        let mut pool = history.clone();
        pool.extend(relay);
        let parties = self.parties_known(&theft.ledger_id, &pool);
        match self
            .nostr
            .fetch_challenge_answers(
                &theft.ledger_id,
                &parties,
                Some(&hex::encode(theft.spend.tx.compute_txid().to_byte_array())),
            )
            .await
        {
            Ok(answers) => self.keep_challenge_answers(&theft.ledger_id, &answers, &parties),
            Err(_) => readable = false,
        }
        pool.extend(self.handler.spend_answers_for(&theft.ledger_id));
        let txid = theft.spend.tx.compute_txid().to_byte_array();
        let answered = deposits_core::vault_spend::rotation_answer(
            &pool,
            &history,
            theft.governing_seq,
            anchor,
            &txid,
            theft.tier,
        )
        .is_some();
        if answered {
            return (true, readable);
        }
        match self
            .confiscation_verdict(
                &theft.ledger_id,
                &theft.spend.tx,
                Some(theft.spend.height),
                asker,
            )
            .await
        {
            Some(answered) => (answered, readable),
            // it may be the confiscation: no lapse is judged until we can say
            None => (false, false),
        }
    }

    /// The keys of everyone seated on or operating `ledger_id`, as our replica has it.
    pub(crate) fn parties_held(&self, ledger_id: &str) -> Vec<[u8; 32]> {
        use deposits_core::TlvDecode;
        let mut out: Vec<[u8; 32]> = Vec::new();
        let mut add = |k: &bitcoin::secp256k1::PublicKey| {
            let x = k.x_only_public_key().0.serialize();
            if !out.contains(&x) {
                out.push(x);
            }
        };
        if let Some(l) = self.handler.ledgers.lock().unwrap().get(ledger_id) {
            add(&l.read().unwrap().state.operator_key);
        }
        // Our replica is the ledger's chain: whoever one of its QuorumBegins names is a party.
        for u in self.handler.quorum_begins_held(ledger_id) {
            add(&u.operator_id);
            if let Ok(LedgerOperation::QuorumBegin { quorum_members, .. }) =
                LedgerOperation::tlv_decode(&u.message)
            {
                quorum_members.iter().for_each(|m| add(&m.pubkey));
            }
        }
        out
    }

    /// Those, and whom the chain that `read`, what a relay gave of it, proves has seated. A judge that
    /// holds no replica of the spent ledger knew nobody to ask for by name, and the thief's 32 answers,
    /// or anyone's, kept it from ever saying that nobody had answered (found 2026-12-17, on a recorded
    /// spend).
    pub(crate) fn parties_known(
        &self,
        ledger_id: &str,
        read: &[SignedLedgerUpdate],
    ) -> Vec<[u8; 32]> {
        let mut out = self.parties_held(ledger_id);
        for p in super::confiscation_rebuild::ledger_parties(read) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
        out
    }

    /// Kind 9112 contents, each with who published it: keep the answering updates of `ledger_id`,
    /// the last heard [`UPDATES_PER_PUBLISHER`] of each of `parties` ([`Self::parties_known`]) and as many
    /// of everyone else's together. By who published them, not who signed them: a stranger can
    /// publish an honest signer's own old updates, and those pushed its answer out.
    pub(crate) fn keep_challenge_answers(
        &self,
        ledger_id: &str,
        answers: &[(nostr_sdk::PublicKey, serde_json::Value)],
        parties: &[[u8; 32]],
    ) {
        use base64::Engine;
        let mut map = self.handler.spend_answers.lock().unwrap();
        let have = map.entry(ledger_id.to_string()).or_default();
        for (by, a) in answers {
            let by = by.to_bytes();
            for b in a
                .get("updates")
                .and_then(|u| u.as_array())
                .into_iter()
                .flatten()
            {
                let Some(u) = b
                    .as_str()
                    .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
                    .and_then(|b| SignedLedgerUpdate::decode_authentic(&b).ok())
                else {
                    continue;
                };
                if hex::encode(u.ledger_id) == ledger_id {
                    // Heard again, it is the last heard.
                    have.retain(|(p, h)| {
                        *p != by
                            || h.content_hash != u.content_hash
                            || h.operator_signature != u.operator_signature
                    });
                    have.push((by, u));
                }
            }
        }
        keep_newest(have, UPDATES_PER_PUBLISHER, |(by, _)| {
            parties.contains(by).then_some(*by)
        });
    }

    /// DEP-06 §Spend challenge: record a `QuorumChallenge` of `theft`'s spend on a ledger we
    /// operate, and publish it (Kind 9111). Returns the recorded update (DEP-02 encoding, hex), or
    /// `None` when we operate no ledger to record it on (or the commit failed; retried next pass).
    async fn open_spend_challenge(&self, theft: &VaultTheft, anchor: &[u8; 32]) -> Option<String> {
        use base64::Engine;
        use deposits_core::TlvEncode;
        let own: Option<String> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter(|(k, _)| k.len() == 64)
                .find(|(_, arc)| {
                    let l = arc.read().unwrap();
                    l.state.operator_key == self.node_id
                        && l.state.quorum_state == deposits_core::QuorumState::Active
                })
                .map(|(k, _)| k.clone())
        };
        let own = own?;
        let txid = theft.spend.tx.compute_txid().to_byte_array();
        let op = LedgerOperation::QuorumChallenge {
            challenged_ledger_id: hex::decode(&theft.ledger_id).ok()?.try_into().ok()?,
            challenged_txid: txid,
            challenged_anchor: *anchor,
        };
        if let Err(e) = self.commit_operation(&own, op).await {
            tracing::warn!(
                "vault watch: recording the challenge failed (retrying): {}",
                e
            );
            return None;
        }
        let u = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .get(&own)
                .and_then(|l| l.read().unwrap().history.last().cloned())?
        };
        let b64 = base64::engine::general_purpose::STANDARD.encode(u.tlv_encode());
        let _ = self
            .nostr
            .publish_spend_challenge_event(
                deposits_nostr::KIND_SPEND_CHALLENGE,
                &theft.ledger_id,
                &hex::encode(txid),
                &hex::encode(anchor),
                &[b64],
            )
            .await;
        tracing::info!(
            "vault watch: challenge of {}'s spend recorded on our ledger {} at seq {}",
            &theft.ledger_id[..8.min(theft.ledger_id.len())],
            &own[..8],
            u.sequence_number
        );
        Some(hex::encode(u.tlv_encode()))
    }

    /// DEP-06 §Spend challenge, the answering side: for every ledger we replicate, the challenges
    /// published of its spends (Kind 9111); one we hold the answer to (the rotation's
    /// QuorumBegin) is answered (Kind 9112), whoever the accused. At most once a minute.
    pub(crate) async fn answer_spend_challenges(&self) {
        use base64::Engine;
        use deposits_core::TlvEncode;
        {
            let mut last = self.handler.challenge_answer_pass.lock().unwrap();
            if last.is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(60)) {
                return;
            }
            *last = Some(std::time::Instant::now());
        }
        for (id, begins) in self.all_quorum_begins().await.unwrap_or_default() {
            let (since, mut open) = match self.handler.challenges_read.lock().unwrap().get(&id) {
                Some((at, open)) => (Some(*at), open.clone()),
                None => (None, Vec::new()),
            };
            let began = nostr_sdk::Timestamp::now().as_u64();
            let (challenges, all) = match self.nostr.fetch_spend_challenges(&id, since).await {
                Ok(read) => read,
                Err(e) => {
                    tracing::debug!("challenges of {}: {}", &id[..8], e);
                    continue;
                }
            };
            for c in &challenges {
                let (Some(txid), Some(anchor)) = (
                    c.get("txid")
                        .and_then(|v| v.as_str())
                        .and_then(|h| hex::decode(h).ok()),
                    c.get("anchor")
                        .and_then(|v| v.as_str())
                        .and_then(|h| hex::decode(h).ok()),
                ) else {
                    continue;
                };
                if txid.len() == 32
                    && anchor.len() == 32
                    && !open.contains(&(txid.clone(), anchor.clone()))
                {
                    open.push((txid, anchor));
                }
            }
            let extra = open.len().saturating_sub(MAX_OPEN_CHALLENGES);
            open.drain(..extra);
            // The next pass asks for what came since, with an hour for other clocks. One we have
            // no answer to yet (our rebuild may still lack an update) we keep, and try again.
            if all {
                let mut read = self.handler.challenges_read.lock().unwrap();
                read.insert(id.clone(), (began.saturating_sub(3600), open.clone()));
            } else {
                tracing::warn!("more challenges of {} than we read", &id[..8]);
            }
            for (txid, anchor) in open {
                let key = format!("{}:{}", id, hex::encode(&txid));
                if self
                    .handler
                    .answered_challenges
                    .lock()
                    .unwrap()
                    .contains(&key)
                {
                    continue;
                }
                // Our own manifest first: after a later arm, not even we can rebuild the spend
                // without it.
                if let Some(e) = self.kept_manifest(&id, &hex::encode(&txid)) {
                    let _ = self.nostr.send_kept_event(&id, e, None).await;
                }
                let answer = begins.iter().find(|u| {
                    u.previous_hash[..] == anchor[..]
                        && LedgerOperation::tlv_decode(&u.message)
                            .map(|op| {
                                matches!(op, LedgerOperation::QuorumBegin { .. })
                                    && deposits_core::vault_spend::quorum_begin_rungs(&op)
                                        .iter()
                                        .any(|t| t[..] == txid[..])
                            })
                            .unwrap_or(false)
                });
                let Some(answer) = answer else {
                    // DEP-06 §Spend challenge, answer 2: an authorised confiscation. Whoever
                    // holds the dispute answers with its disputants' updates, so a judge that
                    // missed them rebuilds the same rung (any holder, not only a signer).
                    if self
                        .answer_confiscation_challenge(&id, &txid, &anchor)
                        .await
                    {
                        self.handler.answered_challenges.lock().unwrap().insert(key);
                    }
                    continue;
                };
                tracing::info!(
                    "answering the challenge of {}'s spend {}: its rotation's QuorumBegin (seq {})",
                    &id[..8],
                    &hex::encode(&txid)[..16],
                    answer.sequence_number
                );
                let b64 = base64::engine::general_purpose::STANDARD.encode(answer.tlv_encode());
                if self
                    .nostr
                    .publish_spend_challenge_event(
                        deposits_nostr::KIND_CHALLENGE_ANSWER,
                        &id,
                        &hex::encode(&txid),
                        &hex::encode(&anchor),
                        &[b64],
                    )
                    .await
                    .is_ok()
                {
                    self.handler.answered_challenges.lock().unwrap().insert(key);
                }
            }
        }
    }

    /// DEP-06 §Spend challenge: if the challenged spend of `id`'s vault is the confiscation the
    /// rules build from public state, publish the dispute's disputant updates (every
    /// `DisputeEnter`, `DisputeArmed` and later update by an operator other than the ledger's
    /// origin, within the current dispute) as the Challenge Answer. Returns whether an answer
    /// was published.
    pub(crate) async fn answer_confiscation_challenge(
        &self,
        id: &str,
        txid: &[u8],
        anchor: &[u8],
    ) -> bool {
        use base64::Engine;
        use bitcoin::hashes::Hash;
        use deposits_core::TlvEncode;
        let Ok(t) = bitcoin::Txid::from_slice(txid) else {
            return false;
        };
        let chain = self.wallet.chain_backend();
        let (tx, height) = {
            let c = chain.clone();
            match tokio::task::spawn_blocking(move || {
                (
                    c.get_tx(&t).ok().flatten(),
                    c.get_tx_block_height(&t).ok().flatten(),
                )
            })
            .await
            {
                Ok((Some(tx), h)) => (tx, h),
                _ => return false,
            }
        };
        if !self.authorised_confiscation_spend(id, &tx, height).await {
            return false;
        }
        // DEP-03 §Arm manifests: the arm set it rebuilds from answers too.
        self.publish_confiscation_manifest(id, &tx, height).await;
        let updates = self.judge_updates(id).await;
        // The dispute that spend ended, whatever custody change has followed.
        let updates = super::confiscation_rebuild::before_custody_left(&updates, &tx, height);
        let Some(custody) = deposits_core::custody::Custody::of(&updates) else {
            return false;
        };
        let scoped = deposits_core::rotation_order::dispute_scope(&updates);
        let mut answer: Vec<String> = scoped
            .iter()
            .filter(|u| !custody.on_chain(u))
            .map(|u| base64::engine::general_purpose::STANDARD.encode(u.tlv_encode()))
            .collect();
        answer.sort();
        answer.dedup();
        if answer.is_empty() {
            return false;
        }
        tracing::info!(
            "answering the challenge of {}'s spend {}: its confiscation's dispute ({} updates)",
            &id[..8.min(id.len())],
            &hex::encode(txid)[..16],
            answer.len()
        );
        self.nostr
            .publish_spend_challenge_event(
                deposits_nostr::KIND_CHALLENGE_ANSWER,
                id,
                &hex::encode(txid),
                &hex::encode(anchor),
                &answer,
            )
            .await
            .is_ok()
    }

    pub(crate) async fn report_vault_spend(
        &self,
        theft: &VaultTheft,
        published: &mut std::collections::BTreeSet<String>,
        lapsed: Option<&(String, [u8; 32])>,
    ) -> bool {
        let mut complete = true;
        // DEP-19 §10: each member's own ledger, as the vault's chain seated it. Found without any
        // advertisement: a thief whose ledger nobody advertised was seen by every member and proven
        // by none (regtest, 2026-12-22).
        let seated: Vec<(bitcoin::secp256k1::PublicKey, String)> = {
            let history = self.whole_replica(&theft.ledger_id).await;
            history
                .iter()
                .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
                    Ok(LedgerOperation::QuorumAddMember {
                        quorum_member,
                        member_ledger_id,
                        ..
                    }) if member_ledger_id.len() == 64 => Some((quorum_member, member_ledger_id)),
                    _ => None,
                })
                .collect()
        };
        for x in &theft.signers {
            let mut targeted = false;
            // The operated ledgers are advertised under the full key; the
            // witness gives only its x coordinate, so try both parities.
            for parity in [0x02u8, 0x03] {
                let mut full = [parity; 33];
                full[1..].copy_from_slice(&x.serialize());
                let Ok(pk) = bitcoin::secp256k1::PublicKey::from_slice(&full) else {
                    continue;
                };
                if pk == self.node_id {
                    // Never a proof against our own key: we know our own signatures were not a
                    // theft, so a judgement that says so is our judge's error (signet soak,
                    // 2026-11-19: C's operator proved itself and its co-signers over an honest
                    // rescue it had broadcast). Mirrors cl-deposits' PUBLISH-OWED-VAULT-SPENDS.
                    let spend_txid = theft.spend.tx.compute_txid().to_string();
                    let own = format!("self:{spend_txid}");
                    if published.insert(own) {
                        tracing::warn!(
                            "VAULT SPEND JUDGEMENT DISAGREES WITH OUR OWN CONDUCT: spend {} is one \
                             we signed; no proof against ourselves",
                            &spend_txid[..16]
                        );
                    }
                    targeted = true;
                    continue;
                }
                let (mut targets, ok) = self.ledgers_operated_by_checked(&pk).await;
                complete &= ok;
                for (m, id) in &seated {
                    if *m == pk && !targets.contains(id) {
                        targets.push(id.clone());
                    }
                }
                targeted |= !targets.is_empty();
                for t in targets {
                    let pkey = format!("{}:{}", hex::encode(pk.serialize()), t);
                    if published.contains(&pkey) {
                        continue;
                    }
                    tracing::warn!(
                        "vault spend: {} signed it; proof against its ledger {}",
                        hex::encode(&x.serialize()[..4]),
                        &t[..8.min(t.len())]
                    );
                    let b = proof_against(&pk, &t, theft, lapsed);
                    match self.publish_fraud_proof(&b).await {
                        Ok(_) => {
                            published.insert(pkey);
                        }
                        Err(e) => {
                            complete = false;
                            tracing::error!(
                                "vault spend: fraud broadcast failed (retrying): {}",
                                e
                            );
                        }
                    }
                }
            }
            if !targeted {
                // Owed, never reported with nothing sent: said at every pass until a ledger is known.
                complete = false;
                tracing::error!(
                    "VAULT SPEND UNPROVEN: {} signed {}'s spend {}, and no ledger of its is known \
                     (none advertised, none held, none seated by the vault's chain); kept owed",
                    hex::encode(&x.serialize()[..4]),
                    &theft.ledger_id[..8.min(theft.ledger_id.len())],
                    &theft.spend.tx.compute_txid().to_string()[..16],
                );
            }
        }
        complete
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::sha256;
    use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
    use deposits_core::fraud::{FraudEvidence, FraudProof};
    use deposits_core::messages::QuorumMemberRef;
    use deposits_core::TlvEncode;

    const CL_PROOF_HASH: &str = "53b34dbf1df8701b5ce43b0216ec4c2967a7cf989bfadfbed950df5978bb2485";

    fn pubkey(i: u64) -> PublicKey {
        let k = 1_000_000_007u64 + i * 987_654_321;
        let mut b = [0u8; 32];
        b[24..].copy_from_slice(&k.to_be_bytes());
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&b).unwrap())
    }

    fn sha(b: &[u8]) -> [u8; 32] {
        sha256::Hash::hash(b).to_byte_array()
    }

    fn update(seq: u64, op: &LedgerOperation) -> SignedLedgerUpdate {
        SignedLedgerUpdate {
            message: op.tlv_encode(),
            message_type: op.message_type(),
            operator_id: pubkey(1),
            ledger_id: sha(&[2]),
            sequence_number: seq,
            previous_hash: [0; 32],
            content_hash: [0; 32],
            block_height: 100,
            block_hash: [0; 32],
            operator_signature: [0; 64],
            cosignatures: Vec::new(),
        }
    }

    fn history(rotation_txid: [u8; 32]) -> Vec<SignedLedgerUpdate> {
        vec![
            update(
                0,
                &LedgerOperation::LedgerOpen {
                    operator_id: pubkey(1),
                    reserves_id: String::new(),
                    genesis_block: 0,
                    reserves_amount: 0,
                    collateral_amount: 0,
                    protocol_version: None,
                },
            ),
            update(
                1,
                &LedgerOperation::QuorumBegin {
                    exit_cutoff_height: None,
                    exit_outputs: Vec::new(),
                    splice_in_outpoint: None,
                    splice_in_amount: None,
                    reference_feerate: None,
                    dormancy_outputs: Vec::new(),
                    migration_manifest: Vec::new(),
                    migration_receiver: None,
                    migration_vout: None,
                    consumed_notice: None,
                    rotation_rungs: vec![],
                    max_op_expiry_blocks: None,
                    reserves_id: String::new(),
                    spending_txid: rotation_txid,
                    new_outpoint_txid: sha(&[0xf0, 0x0d]),
                    new_outpoint_vout: 0,
                    amount: 39_000_000_000,
                    quorum_expiry: 5000,
                    ledger_hash: sha(&[0xaa]),
                    quorum_members: (2..=4)
                        .map(|i| QuorumMemberRef {
                            pubkey: pubkey(i),
                            member_ledger_id: String::new(),
                        })
                        .collect(),
                    collateral_amount: 0,
                    protocol_version: Some("anchor-ladder-v5".into()),
                },
            ),
        ]
    }

    /// cl-deposits' signed theft of the vault the history above names.
    fn cl_theft() -> (FraudProof, ScannedSpend) {
        let p: FraudProof = serde_json::from_str(include_str!(
            "../../../deposits-core/tests/vectors/vault_spend_cl.json"
        ))
        .unwrap();
        let FraudEvidence::UnauthorizedVaultSpend {
            spend_tx_hex,
            spend_block_hash,
            prevouts,
            ..
        } = &p.evidence
        else {
            panic!()
        };
        let tx: bitcoin::Transaction =
            bitcoin::consensus::deserialize(&hex::decode(spend_tx_hex).unwrap()).unwrap();
        let prevouts = prevouts
            .iter()
            .map(|s| {
                let (v, spk) = s.split_once(':').unwrap();
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(v.parse().unwrap()),
                    script_pubkey: bitcoin::ScriptBuf::from_bytes(hex::decode(spk).unwrap()),
                }
            })
            .collect();
        let spend = ScannedSpend {
            outpoint: OutPoint::new(bitcoin::Txid::from_byte_array(sha(&[0xf0, 0x0d])), 0),
            tx,
            prevouts,
            block_hash: bitcoin::BlockHash::from_byte_array(*spend_block_hash),
            height: 10,
        };
        (p, spend)
    }

    fn ledgers(rotation_txid: [u8; 32]) -> HashMap<String, Vec<SignedLedgerUpdate>> {
        HashMap::from([(hex::encode(sha(&[2])), history(rotation_txid))])
    }

    /// The fixture for the prefilter comparisons: `history`'s LedgerOpen and QuorumBegin, then a
    /// DisputeEnter, filler, a rotating QuorumBegin with rungs, messages that are not
    /// operations (one starting like a QuorumBegin and truncated, so a decode fails), and a
    /// DisputeAcquire by another key.
    fn mixed_history() -> Vec<SignedLedgerUpdate> {
        let mut h = history([9; 32]);
        h.push(update(
            2,
            &LedgerOperation::DisputeEnter {
                last_valid_sequence: 1,
                reason: "quorum_expired".into(),
                anchor_block_hash: Some([3; 32]),
                anchor_block_height: Some(6000),
                fraud_proof_hash: None,
                fraud_proof: None,
            },
        ));
        h.push(update(3, &LedgerOperation::dispute_yield()));
        let LedgerOperation::QuorumBegin { .. } =
            LedgerOperation::tlv_decode(&h[1].message).unwrap()
        else {
            panic!()
        };
        let mut rotating = LedgerOperation::tlv_decode(&h[1].message).unwrap();
        if let LedgerOperation::QuorumBegin {
            rotation_rungs,
            spending_txid,
            new_outpoint_vout,
            ..
        } = &mut rotating
        {
            *rotation_rungs = vec![sha(&[0x51]), sha(&[0x52])];
            *spending_txid = sha(&[0x53]);
            *new_outpoint_vout = 1;
        }
        h.push(update(4, &rotating));
        let mut junk = update(5, &LedgerOperation::dispute_yield());
        junk.message = vec![0, 1, 12, 0xff];
        h.push(junk);
        let mut junk = update(6, &LedgerOperation::dispute_yield());
        junk.message = vec![0xde, 0xad];
        h.push(junk);
        let mut acq = update(
            7,
            &LedgerOperation::DisputeAcquire {
                new_custodian: pubkey(3),
                claim_txid: [0x77; 32],
                new_reserves_address: "tb1qwin".into(),
                confiscation_txid: None,
            },
        );
        acq.operator_id = pubkey(3);
        h.push(acq);
        h
    }

    /// The prefiltered readers answer exactly what the full-decode ones did, on the fixture
    /// and on every prefix of it (so on histories ending at each kind of update).
    #[test]
    fn the_prefiltered_readers_answer_as_the_full_decodes_did() {
        use crate::node::acquire_binding::{acquires_in, vault_at};
        use crate::node::expiry_watch::{dispute_enter_is_expiry, dispute_enter_reason};
        // The readers as they were: every update decoded.
        fn recent_vaults_full(history: &[SignedLedgerUpdate]) -> Vec<(OutPoint, u64)> {
            let mut qbs: Vec<(u64, Vec<OutPoint>)> = history
                .iter()
                .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
                    Ok(
                        op @ LedgerOperation::QuorumBegin {
                            new_outpoint_vout, ..
                        },
                    ) => Some((
                        u.sequence_number,
                        deposits_core::vault_spend::quorum_begin_rungs(&op)
                            .into_iter()
                            .map(|t| {
                                OutPoint::new(bitcoin::Txid::from_byte_array(t), new_outpoint_vout)
                            })
                            .collect(),
                    )),
                    _ => None,
                })
                .collect();
            qbs.sort_by_key(|(seq, _)| std::cmp::Reverse(*seq));
            qbs.truncate(2);
            qbs.into_iter()
                .flat_map(|(seq, outs)| outs.into_iter().map(move |o| (o, seq)))
                .collect()
        }
        fn current_vault_full(history: &[SignedLedgerUpdate]) -> Option<(OutPoint, u64)> {
            history
                .iter()
                .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
                    Ok(LedgerOperation::QuorumBegin {
                        new_outpoint_txid,
                        new_outpoint_vout,
                        ..
                    }) => Some((
                        OutPoint::new(
                            bitcoin::Txid::from_byte_array(new_outpoint_txid),
                            new_outpoint_vout,
                        ),
                        u.sequence_number,
                    )),
                    _ => None,
                })
                .max_by_key(|(_, seq)| *seq)
        }
        fn authorised_full(history: &[SignedLedgerUpdate]) -> Vec<[u8; 32]> {
            let mut out = Vec::new();
            for u in history {
                if let Ok(op @ LedgerOperation::QuorumBegin { spending_txid, .. }) =
                    LedgerOperation::tlv_decode(&u.message)
                {
                    out.push(spending_txid);
                    out.extend(deposits_core::vault_spend::quorum_begin_rungs(&op));
                }
            }
            out
        }
        fn qb_vault(m: &[u8]) -> Option<Vec<OutPoint>> {
            match LedgerOperation::tlv_decode(m).ok()? {
                op @ LedgerOperation::QuorumBegin {
                    new_outpoint_vout, ..
                } => Some(
                    deposits_core::vault_spend::quorum_begin_rungs(&op)
                        .into_iter()
                        .map(|t| {
                            OutPoint::new(bitcoin::Txid::from_byte_array(t), new_outpoint_vout)
                        })
                        .collect(),
                ),
                _ => None,
            }
        }
        fn vault_at_full(history: &[SignedLedgerUpdate], seq: u64) -> Option<Vec<OutPoint>> {
            let acquired = history
                .iter()
                .filter(|u| u.sequence_number <= seq)
                .filter(|u| {
                    matches!(
                        LedgerOperation::tlv_decode(&u.message),
                        Ok(LedgerOperation::DisputeAcquire { .. })
                    )
                })
                .map(|u| u.sequence_number)
                .max();
            history
                .iter()
                .filter(|u| u.sequence_number <= seq)
                .filter(|u| acquired.is_none_or(|a| u.sequence_number > a))
                .filter_map(|u| Some((u.sequence_number, qb_vault(&u.message)?)))
                .max_by_key(|(s, _)| *s)
                .map(|(_, v)| v)
        }
        // acquires_in's (vault, claim, custodian), with the vault searched as it was.
        fn acquires_full(history: &[SignedLedgerUpdate]) -> Vec<(Option<Vec<OutPoint>>, [u8; 32])> {
            let mut sorted: Vec<&SignedLedgerUpdate> = history.iter().collect();
            sorted.sort_by_key(|u| u.sequence_number);
            let mut out = Vec::new();
            for i in 0..sorted.len() {
                let u = sorted[i];
                let Ok(LedgerOperation::DisputeAcquire { claim_txid, .. }) =
                    LedgerOperation::tlv_decode(&u.message)
                else {
                    continue;
                };
                let vault = sorted[..i]
                    .iter()
                    .rev()
                    .filter(|q| q.operator_id != u.operator_id)
                    .find_map(|q| qb_vault(&q.message));
                out.push((vault, claim_txid));
            }
            out
        }
        fn enter_reason_full(history: &[SignedLedgerUpdate]) -> Option<String> {
            history
                .iter()
                .rev()
                .find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
                    Ok(LedgerOperation::DisputeEnter { reason, .. }) => Some(reason),
                    _ => None,
                })
        }

        let full = mixed_history();
        let mut found_acquire = false;
        for n in 0..=full.len() {
            let h = &full[..n];
            assert_eq!(
                recent_vaults(h),
                recent_vaults_full(h),
                "recent_vaults at {n}"
            );
            assert_eq!(
                current_vault(h),
                current_vault_full(h),
                "current_vault at {n}"
            );
            assert_eq!(
                authorised_spend_txids(h),
                authorised_full(h),
                "authorised at {n}"
            );
            for seq in 0..9 {
                assert_eq!(
                    vault_at(h, seq),
                    vault_at_full(h, seq),
                    "vault_at {seq} at {n}"
                );
            }
            let got: Vec<_> = acquires_in(h, usize::MAX, None)
                .into_iter()
                .map(|a| (a.vault, a.claim.txid))
                .collect();
            assert_eq!(got, acquires_full(h), "acquires_in at {n}");
            found_acquire |= !got.is_empty() && got.iter().all(|(v, _)| v.is_some());
            assert_eq!(
                dispute_enter_reason(h),
                enter_reason_full(h),
                "reason at {n}"
            );
            assert_eq!(
                dispute_enter_is_expiry(h, Some(5000)).is_some(),
                enter_reason_full(h).is_some(),
                "is_expiry at {n}"
            );
        }
        // The fixture exercises what it means to: two QuorumBegins (rungs and no rungs), a
        // truncated QuorumBegin look-alike, an acquire that finds its vault, a DisputeEnter.
        assert_eq!(recent_vaults(&full).len(), 3);
        assert_eq!(authorised_spend_txids(&full).len(), 5);
        assert!(found_acquire);
        assert_eq!(
            dispute_enter_reason(&full).as_deref(),
            Some("quorum_expired")
        );
        assert_eq!(dispute_enter_is_expiry(&full, Some(5000)), Some(true));
    }

    /// The watch's ledger reads: the vaults it scans for are every replica's recent vaults, as
    /// from cloned histories; and judging only the replicas a spend touches
    /// (`spent_ledgers`) finds the same thefts as judging every history did, with replicas
    /// that are not spent, a fork replica, and an unrelated spend in the mix.
    #[test]
    fn judging_only_the_spent_replicas_finds_what_judging_all_did() {
        // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
        deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
        let (_, spend) = cl_theft();
        let mut other = spend.clone();
        other.outpoint = OutPoint::new(bitcoin::Txid::from_byte_array([7; 32]), 0);
        let spends = vec![spend, other];

        let theft_id = hex::encode(sha(&[2]));
        let mut quiet = mixed_history();
        quiet.remove(1); // its vault is the rotating one, which nothing spends
        let mut all: HashMap<String, Vec<SignedLedgerUpdate>> = HashMap::new();
        all.insert(theft_id.clone(), history([9; 32]));
        all.insert(
            format!("{theft_id}_000001_0123456789abcdef"),
            history([9; 32]),
        );
        all.insert("q".repeat(64), quiet);
        all.insert("e".repeat(64), Vec::new());
        let begins: HashMap<String, Vec<SignedLedgerUpdate>> = all
            .iter()
            .map(|(k, h)| {
                let qbs = h.iter().filter(|u| op_is(&u.message, QUORUM_BEGIN));
                (k.clone(), qbs.cloned().collect())
            })
            .collect();

        let watched_before: HashSet<OutPoint> = all
            .values()
            .flat_map(|h| recent_vaults(h).into_iter().map(|(o, _)| o))
            .collect();
        assert_eq!(watched_vaults(&begins), watched_before);
        assert_eq!(watched_before.len(), 3);

        let subset: HashMap<String, Vec<SignedLedgerUpdate>> = spent_ledgers(&begins, &spends)
            .into_iter()
            .map(|id| (id.clone(), all[&id].clone()))
            .collect();
        assert_eq!(
            subset.keys().collect::<Vec<_>>(),
            vec![&theft_id],
            "only the spent replica"
        );
        let show = |t: Vec<VaultTheft>| {
            let mut v: Vec<String> = t.iter().map(|t| format!("{t:?}")).collect();
            v.sort();
            v
        };
        for (known, reported) in [
            (HashSet::new(), HashSet::new()),
            (
                HashSet::from([spends[0].tx.compute_txid().to_byte_array()]),
                HashSet::new(),
            ),
            (
                HashSet::new(),
                HashSet::from([vault_spend_key(&theft_id, &spends[0].tx)]),
            ),
        ] {
            let before = show(find_vault_thefts(&all, &spends, &known, &reported));
            let after = show(find_vault_thefts(&subset, &spends, &known, &reported));
            assert_eq!(before, after);
        }
        assert_eq!(
            show(find_vault_thefts(
                &subset,
                &spends,
                &HashSet::new(),
                &HashSet::new()
            ))
            .len(),
            1
        );
        assert!(spent_ledgers(&begins, &[]).is_empty());
    }

    /// A ledger of three QuorumBegins, vaults `[0xa1]`, `[0xa2]`, `[0xa3]`, each the rotation of the one before.
    fn three_vaults() -> (Vec<SignedLedgerUpdate>, [OutPoint; 3]) {
        let mut h = history([9; 32]);
        let qb = LedgerOperation::tlv_decode(&h[1].message).unwrap();
        let mut outs = Vec::new();
        h.truncate(1);
        for (seq, b) in [(1u64, 0xa1u8), (2, 0xa2), (3, 0xa3)] {
            let mut op = qb.clone();
            if let LedgerOperation::QuorumBegin { new_outpoint_txid, .. } = &mut op {
                *new_outpoint_txid = sha(&[b]);
            }
            h.push(update(seq, &op));
            outs.push(OutPoint::new(bitcoin::Txid::from_byte_array(sha(&[b])), 0));
        }
        (h, [outs[0], outs[1], outs[2]])
    }

    /// A chain of `tip` blocks whose hashes from `fork` up are other blocks, and the outputs `unspent`
    /// (each with the block it confirmed in).
    struct Outputs {
        tip: u32,
        fork: u32,
        unspent: Vec<(OutPoint, u32)>,
        /// Outputs it fails to answer for.
        fails: Vec<OutPoint>,
    }
    impl crate::chain_backend::ChainBackend for Outputs {
        fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(self.tip)
        }
        fn get_block_hash(&self, h: u32) -> Result<bitcoin::BlockHash, Error> {
            if h > self.tip {
                return Err(Error::Wallet("no such block".into()));
            }
            let tag = if h >= self.fork { "fork" } else { "main" };
            Ok(bitcoin::BlockHash::from_byte_array(sha(format!("{tag} {h}").as_bytes())))
        }
        fn get_block_height_if_in_best_chain(&self, _: &bitcoin::BlockHash) -> Result<Option<u32>, Error> {
            Ok(None)
        }
        fn get_tx(&self, _: &bitcoin::Txid) -> Result<Option<bitcoin::Transaction>, Error> {
            Ok(None)
        }
        fn get_tx_block_height(&self, t: &bitcoin::Txid) -> Result<Option<u32>, Error> {
            Ok(self.unspent.iter().find(|(o, _)| o.txid == *t).map(|(_, h)| *h))
        }
        fn is_output_unspent(&self, t: &bitcoin::Txid, v: u32) -> Result<Option<bool>, Error> {
            if self.fails.iter().any(|o| o.txid == *t && o.vout == v) {
                return Err(Error::Wallet("no answer".into()));
            }
            Ok(self.unspent.iter().any(|(o, _)| o.txid == *t && o.vout == v).then_some(true))
        }
        fn find_unspent_output_at(&self, _: &bitcoin::Script) -> Result<Option<crate::chain_backend::UnspentOutput>, Error> {
            Ok(None)
        }
        fn find_spending_tx(&self, _: &OutPoint, _: &bitcoin::Script, _: u32) -> Result<Option<bitcoin::Transaction>, Error> {
            Ok(None)
        }
        fn broadcast_tx(&self, _: &bitcoin::Transaction) -> Result<bitcoin::Txid, Error> {
            Err(Error::Wallet("fake".into()))
        }
    }

    fn main_hash(h: u32) -> String {
        bitcoin::BlockHash::from_byte_array(sha(format!("main {h}").as_bytes())).to_string()
    }

    /// How long the outpoint check takes against a real bitcoind (TIMING_BITCOIND=url, TIMING_TXIDS=a
    /// file of confirmed txids): `n` ledgers of `qbs` QuorumBegins each, every vault an output 0 of one.
    #[test]
    #[ignore]
    fn time_the_outpoint_check() {
        let (Ok(url), Ok(file)) = (std::env::var("TIMING_BITCOIND"), std::env::var("TIMING_TXIDS")) else {
            return;
        };
        let chain = crate::bitcoind_backend::BitcoindRpcBackend::new(url, "t", "t").unwrap();
        let txids: Vec<[u8; 32]> = std::fs::read_to_string(file)
            .unwrap()
            .lines()
            .map(|l| <bitcoin::Txid as std::str::FromStr>::from_str(l.trim()).unwrap().to_byte_array())
            .collect();
        let base = history([9; 32]);
        let qb = LedgerOperation::tlv_decode(&base[1].message).unwrap();
        let tip = crate::chain_backend::ChainBackend::get_tip_height(&chain).unwrap();
        for (n, qbs) in [(300usize, 1usize), (150, 3)] {
            let mut begins: HashMap<String, Vec<SignedLedgerUpdate>> = HashMap::new();
            for l in 0..n {
                let mut h = vec![base[0].clone()];
                for q in 0..qbs {
                    let mut op = qb.clone();
                    if let LedgerOperation::QuorumBegin { new_outpoint_txid, .. } = &mut op {
                        *new_outpoint_txid = txids[(l * qbs + q) % txids.len()];
                    }
                    h.push(update(q as u64 + 1, &op));
                }
                begins.insert(format!("l{l}"), h);
            }
            let mut marks = ScanMarks::default();
            for pass in 0..3 {
                let t = std::time::Instant::now();
                let (_, _, seen, learned, _) = outpoint_check(&chain, &begins, &marks, tip).unwrap();
                println!("TIMING {n} ledgers x {qbs} QuorumBegins, pass {pass}: {:?} ({} seen)", t.elapsed(), seen.len());
                marks.seen = seen;
                marks.known.extend(learned);
            }
        }
    }

    /// One ledger's unanswered question costs only that ledger's look (review 2026-12-22: one error
    /// ended the check for every ledger that pass), and is not taken for "unspent".
    #[test]
    fn one_ledgers_unanswered_vault_costs_only_its_look() {
        let (h, [v1, v2, v3]) = three_vaults();
        let mut other = h.clone();
        other.truncate(2); // a ledger of one QuorumBegin, vault V1
        let begins: HashMap<String, Vec<SignedLedgerUpdate>> = [("a".to_string(), h), ("b".to_string(), other)].into();
        let known = [v1, v2, v3].iter().map(outpoint_key).collect();
        let marks = ScanMarks { known, ..Default::default() };
        let c = Outputs { tip: 1000, fork: 2000, unspent: vec![(v1, 900), (v3, 950)], fails: vec![v3] };
        let (_, _, seen, _, _) = outpoint_check(&c, &begins, &marks, 1000).unwrap();
        assert!(seen.contains_key(&outpoint_key(&v1)), "the other ledger's vault is read");
        assert!(!seen.contains_key(&outpoint_key(&v3)), "the unanswered one is not seen unspent");
    }

    /// The vault watch watches every QuorumBegin's vault, not the newest two (review 2026-12-22).
    #[test]
    fn every_quorum_begins_vault_is_watched() {
        let (h, [v1, v2, v3]) = three_vaults();
        let got: Vec<OutPoint> = recent_vaults(&h).into_iter().map(|(o, _)| o).collect();
        assert_eq!(got, vec![v3, v2, v1]);
    }

    /// The outpoint is the truth (review 2026-12-22): however the scan missed a theft's block, a vault we
    /// saw unspent that the chain no longer gives, with no spend of it read, has the watch read again.
    #[test]
    fn a_vault_spent_unread_has_its_blocks_read_again() {
        let (h, [v1, v2, v3]) = three_vaults();
        let begins: HashMap<String, Vec<SignedLedgerUpdate>> = [("l".to_string(), h)].into();
        let known: std::collections::BTreeSet<String> = [v1, v2, v3].iter().map(outpoint_key).collect();
        let seen_at = |at: (u32, String)| ScanMarks {
            seen: [(outpoint_key(&v3), Seen { at, confirmed: Some((900, main_hash(900))) })].into(),
            known: known.clone(),
            ..Default::default()
        };
        let back = |c: &Outputs, m: &ScanMarks| outpoint_check(c, &begins, m, c.tip).unwrap().0.map(|(h, _)| h);
        // healthy: unspent, and seen at the tip
        let c = Outputs { tip: 1000, fork: 2000, unspent: vec![(v3, 900)], fails: vec![] };
        let quiet = ScanMarks { known: known.clone(), ..Default::default() };
        let (b, _, seen, _, _) = outpoint_check(&c, &begins, &quiet, 1000).unwrap();
        assert_eq!((b, seen.get(&outpoint_key(&v3)).map(|e| e.confirmed.clone())), (None, Some(Some((900, main_hash(900))))));
        // learned of now: read from its QuorumBegin's height, less the slack, beside the live watch
        let (live, b, _, learned, _) = outpoint_check(&c, &begins, &ScanMarks::default(), 1000).unwrap();
        assert_eq!(live, None, "the live watch does not go back for it");
        let qb_at = begins["l"][1].block_height;
        assert_eq!((b.map(|(h, _)| h), learned.len()), (Some(qb_at - HEADER_SLACK), 3), "learned");
        // a reorganisation 40 deep took it, below the scan: from its confirmation
        let c = Outputs { tip: 1001, fork: 960, unspent: vec![], fails: vec![] };
        assert_eq!(back(&c, &seen_at((1000, main_hash(1000)))), Some(900), "deep");
        // a chain shorter than where we saw it
        let c = Outputs { tip: 994, fork: 970, unspent: vec![], fails: vec![] };
        assert_eq!(back(&c, &seen_at((1000, main_hash(1000)))), Some(900), "short");
        // no reorganisation, a backend that answered its block empty once: just above where we saw it
        let c = Outputs { tip: 1005, fork: 2000, unspent: vec![], fails: vec![] };
        assert_eq!(back(&c, &seen_at((1000, main_hash(1000)))), Some(1001), "one wrong answer");
        // a QuorumBegin that reached us late: the rotation into it was read, its vault never seen
        let late = ScanMarks {
            settled: [(outpoint_key(&v2), (985, main_hash(985)))].into(),
            spent_by: [(outpoint_key(&v2), v3.txid.to_string())].into(),
            known: known.clone(),
            ..Default::default()
        };
        assert_eq!(back(&c, &late), Some(985), "late");
        // the newest vault unspent, but a coin of the operator's own, not V2's spend: V2, seen and gone,
        // is still asked about
        let c = Outputs { tip: 1005, fork: 2000, unspent: vec![(v3, 950)], fails: vec![] };
        let beside = ScanMarks {
            seen: [(outpoint_key(&v2), Seen { at: (1000, main_hash(1000)), confirmed: Some((900, main_hash(900))) })].into(),
            known: known.clone(),
            ..Default::default()
        };
        assert_eq!(back(&c, &beside), Some(1001), "beside a vault funded otherwise");
        // and where V3 is V2's read rotation, the walk stops there
        let below = ScanMarks {
            settled: [(outpoint_key(&v2), (940, main_hash(940)))].into(),
            spent_by: [(outpoint_key(&v2), v3.txid.to_string())].into(),
            seen: [(outpoint_key(&v1), Seen { at: (1000, main_hash(1000)), confirmed: None })].into(),
            known: known.clone(),
            ..Default::default()
        };
        assert_eq!(back(&c, &below), None, "stops below a read rotation");
    }

    #[test]
    fn current_vault_is_the_newest_quorum_begin() {
        let (v, seq) = current_vault(&history([9; 32])).unwrap();
        assert_eq!(seq, 1);
        assert_eq!(
            v,
            OutPoint::new(bitcoin::Txid::from_byte_array(sha(&[0xf0, 0x0d])), 0)
        );
    }

    #[test]
    fn finds_the_theft_and_its_signers() {
        // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
        deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
        let (_, spend) = cl_theft();
        let t = find_vault_thefts(
            &ledgers([9; 32]),
            &[spend],
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].governing_seq, 1);
        assert!(t[0].signers.len() >= 3);
    }

    #[test]
    fn a_fork_replica_is_reported_under_its_ledger_id_once() {
        // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
        deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
        let (_, spend) = cl_theft();
        let mut both = ledgers([9; 32]);
        let (id, history) = both
            .iter()
            .next()
            .map(|(k, v)| (k.clone(), v.clone()))
            .unwrap();
        both.insert(format!("{}_000001_0123456789abcdef", id), history);
        let t = find_vault_thefts(&both, &[spend], &HashSet::new(), &HashSet::new());
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].ledger_id, id);
    }

    #[test]
    fn an_unanchored_spend_is_found_even_if_named_and_a_known_confiscation_is_not() {
        // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
        deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
        let (_, spend) = cl_theft();
        let txid = spend.tx.compute_txid().to_byte_array();
        // DEP-06: every authorised spend carries an anchor; one without is theft on its face,
        // whatever a QuorumBegin names.
        assert_eq!(
            find_vault_thefts(
                &ledgers(txid),
                std::slice::from_ref(&spend),
                &HashSet::new(),
                &HashSet::new()
            )
            .len(),
            1
        );
        assert!(find_vault_thefts(
            &ledgers([9; 32]),
            &[spend],
            &HashSet::from([txid]),
            &HashSet::new()
        )
        .is_empty());
    }

    #[test]
    fn a_cosigned_confiscation_is_excused_by_its_unsigned_txid() {
        let (_, spend) = cl_theft();
        let mut unsigned = spend.tx.clone();
        for i in unsigned.input.iter_mut() {
            i.witness = bitcoin::Witness::new();
        }
        let params = serde_json::json!({
            "unsigned_tx": hex::encode(bitcoin::consensus::serialize(&unsigned)),
        });
        let txid = confiscation_txid_from_params(&params).expect("parses");
        assert_eq!(txid, spend.tx.compute_txid().to_byte_array());
        assert!(find_vault_thefts(
            &ledgers([9; 32]),
            &[spend],
            &HashSet::from([txid]),
            &HashSet::new()
        )
        .is_empty());
        assert!(confiscation_txid_from_params(&serde_json::json!({})).is_none());
    }

    #[test]
    fn reports_each_ledger_once_and_ignores_unrelated_spends() {
        let (_, spend) = cl_theft();
        let reported = HashSet::from([vault_spend_key(&hex::encode(sha(&[2])), &spend.tx)]);
        assert!(find_vault_thefts(
            &ledgers([9; 32]),
            std::slice::from_ref(&spend),
            &HashSet::new(),
            &reported
        )
        .is_empty());
        let mut other = spend;
        other.outpoint = OutPoint::new(bitcoin::Txid::from_byte_array([7; 32]), 0);
        assert!(find_vault_thefts(
            &ledgers([9; 32]),
            &[other],
            &HashSet::new(),
            &HashSet::new()
        )
        .is_empty());
    }

    #[test]
    fn the_proof_we_build_is_cls_proof_and_verifies() {
        // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
        deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
        let (cl, spend) = cl_theft();
        let theft = find_vault_thefts(
            &ledgers([9; 32]),
            &[spend],
            &HashSet::new(),
            &HashSet::new(),
        )
        .pop()
        .unwrap();
        let accused = PublicKey::from_slice(&hex::decode(&cl.accused).unwrap()).unwrap();
        let b = proof_against(&accused, &cl.ledger_id, &theft, None);
        assert_eq!(hex::encode(b.proof.proof_hash()), CL_PROOF_HASH);
        struct Held;
        impl deposits_core::fraud::BlockOracle for Held {
            fn confirms(&self, _: &[u8; 32]) -> Option<u32> {
                Some(10)
            }
            fn output_in_block(
                &self,
                _: &[u8; 32],
                _: u32,
                _: &[u8; 32],
            ) -> deposits_core::fraud::ChainOutput {
                deposits_core::fraud::ChainOutput::Paid {
                    height: 10,
                    script: vec![],
                    sats: 0,
                }
            }
        }
        deposits_core::vault_spend::verify_unauthorized_vault_spend(
            &b.proof,
            &history([9; 32]),
            &Held,
            &|_, _, _| false,
        )
        .unwrap();
    }

    /// DEP-03 §"Rotation ordering": which vault the next QuorumBegin rotates, and a
    /// cosigner's check of the carried rotation (a valid tier witness is not enough:
    /// it must be the DEP-03 rotation the QuorumBegin names).
    #[test]
    fn a_rotating_quorum_begin_is_checked_against_its_rotation() {
        // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
        deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
        use deposits_core::rotation_order::{rotating_quorum_begin_seq, verify_rotation_rungs};
        let h = history([9; 32]);
        assert_eq!(rotating_quorum_begin_seq(&h), Some(1));
        let mut acquired = h.clone();
        acquired.push(update(
            2,
            &LedgerOperation::DisputeAcquire {
                new_custodian: pubkey(3),
                claim_txid: [0; 32],
                new_reserves_address: String::new(),
                confiscation_txid: None,
            },
        ));
        assert_eq!(rotating_quorum_begin_seq(&acquired), None);

        let (_, spend) = cl_theft();
        let txid = spend.tx.compute_txid().to_byte_array();
        let qb = |new_txid: [u8; 32]| LedgerOperation::QuorumBegin {
            exit_cutoff_height: None,
            exit_outputs: Vec::new(),
            splice_in_outpoint: None,
            splice_in_amount: None,
            reference_feerate: None,
            dormancy_outputs: Vec::new(),
            migration_manifest: Vec::new(),
            migration_receiver: None,
            migration_vout: None,
            consumed_notice: None,
            rotation_rungs: vec![],
            max_op_expiry_blocks: None,
            reserves_id: "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr".into(),
            spending_txid: new_txid,
            new_outpoint_txid: new_txid,
            new_outpoint_vout: 0,
            amount: 0,
            quorum_expiry: 6000,
            ledger_hash: sha(&[0xbb]),
            quorum_members: Vec::new(),
            collateral_amount: 0,
            protocol_version: Some("anchor-ladder-v5".into()),
        };
        let net = bitcoin::Network::Bitcoin;
        let st = deposits_core::types::LedgerState::new(
            bitcoin::secp256k1::PublicKey::from_secret_key(
                &bitcoin::secp256k1::Secp256k1::new(),
                &bitcoin::secp256k1::SecretKey::from_slice(&[1u8; 32]).unwrap(),
            ),
            String::new(),
            0,
        );
        let rungs = [spend.tx.clone()];
        assert!(
            verify_rotation_rungs(&h, &st, 0, &qb([7; 32]), &rungs, net, None, None, [0; 32])
                .unwrap_err()
                .contains("new outpoint")
        );
        // A validly signed spend of the vault that is not the DEP-03 ladder.
        let e = verify_rotation_rungs(&h, &st, 0, &qb(txid), &rungs, net, None, None, [0; 32])
            .unwrap_err();
        assert!(e.contains("differ from the DEP-03 ladder"), "{e}");
    }

    /// DEP-03 §"Rotation ordering": a node that did not cosign takes the rotation a
    /// QuorumBegin names from the published Kind 9107 candidates, by txid only.
    #[test]
    fn a_published_rotation_is_found_by_the_quorum_begin_txid() {
        use deposits_core::rotation_order::{latest_quorum_begin_txid, published_rotation};
        let (_, spend) = cl_theft();
        let hex = bitcoin::consensus::encode::serialize_hex(&spend.tx);
        let txid = spend.tx.compute_txid().to_byte_array();
        let found = published_rotation(txid, &["zz".to_string(), "00".to_string(), hex.clone()]);
        assert_eq!(found.map(|t| t.compute_txid().to_byte_array()), Some(txid));
        assert!(published_rotation([7; 32], &[hex]).is_none());
        assert_eq!(
            latest_quorum_begin_txid(&history([9; 32])),
            Some(sha(&[0xf0, 0x0d]))
        );
    }

    /// D3: a theft is owed per (ledger, txid), survives a JSON round trip (restart) with what
    /// was published, and a second theft on the same ledger is its own record.
    #[test]
    fn an_owed_theft_is_keyed_per_spend_and_survives_persistence() {
        // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
        deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
        let (_, spend) = cl_theft();
        let ts = find_vault_thefts(
            &ledgers([9; 32]),
            std::slice::from_ref(&spend),
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(ts.len(), 1);
        let mut owed = OwedTheft::from_theft(&ts[0], 1000);
        owed.published.insert("02ab:target".into());
        let mut state = VaultWatchState {
            scanned: Some(990),
            ..Default::default()
        };
        state
            .owed
            .insert(vault_spend_key(&ts[0].ledger_id, &spend.tx), owed);
        let back: VaultWatchState =
            serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        assert_eq!(back.scanned, Some(990));
        let (k, o) = back.owed.iter().next().unwrap();
        assert!(k.ends_with(&spend.tx.compute_txid().to_string()));
        assert!(o.published.contains("02ab:target"));
        let t = o.theft().expect("rebuilds");
        assert_eq!(t.spend.tx.compute_txid(), spend.tx.compute_txid());
        assert_eq!(t.signers.len(), ts[0].signers.len());
        // Owed (or done) spends are not found again; a different spend on the ledger would be.
        let skip = HashSet::from([k.clone()]);
        assert!(find_vault_thefts(
            &ledgers([9; 32]),
            std::slice::from_ref(&spend),
            &HashSet::new(),
            &skip
        )
        .is_empty());
        let other_key = format!("{}:{}", ts[0].ledger_id, "00".repeat(32));
        let skip = HashSet::from([other_key]);
        assert_eq!(
            find_vault_thefts(&ledgers([9; 32]), &[spend], &HashSet::new(), &skip).len(),
            1
        );
    }

    /// Review 2026-12-22 (`review_an_outspend_for_another_output_settles_the_vault`): a backend
    /// that names as a vault's spender a transaction that does not spend it.
    struct WrongOutspend {
        vault: OutPoint,
        other: bitcoin::Transaction,
        funding: bitcoin::Transaction,
    }
    impl crate::chain_backend::ChainBackend for WrongOutspend {
        fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(1000)
        }
        fn get_block_hash(&self, h: u32) -> Result<bitcoin::BlockHash, Error> {
            Ok(bitcoin::BlockHash::from_byte_array(sha(format!("main {h}").as_bytes())))
        }
        fn get_block_height_if_in_best_chain(&self, _: &bitcoin::BlockHash) -> Result<Option<u32>, Error> {
            Ok(None)
        }
        fn get_tx(&self, _: &bitcoin::Txid) -> Result<Option<bitcoin::Transaction>, Error> {
            Ok(Some(self.funding.clone()))
        }
        fn get_tx_block_height(&self, _: &bitcoin::Txid) -> Result<Option<u32>, Error> {
            Ok(Some(950))
        }
        fn is_output_unspent(&self, t: &bitcoin::Txid, v: u32) -> Result<Option<bool>, Error> {
            Ok(Some(!(*t == self.vault.txid && v == self.vault.vout)))
        }
        fn find_unspent_output_at(&self, _: &bitcoin::Script) -> Result<Option<crate::chain_backend::UnspentOutput>, Error> {
            Ok(None)
        }
        fn find_spending_tx(&self, _: &OutPoint, _: &bitcoin::Script, _: u32) -> Result<Option<bitcoin::Transaction>, Error> {
            Ok(Some(self.other.clone()))
        }
        fn broadcast_tx(&self, _: &bitcoin::Transaction) -> Result<bitcoin::Txid, Error> {
            Err(Error::Wallet("fake".into()))
        }
    }

    fn spending(o: OutPoint) -> bitcoin::Transaction {
        let out = bitcoin::TxOut { value: bitcoin::Amount::from_sat(1000), script_pubkey: bitcoin::ScriptBuf::new() };
        bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn { previous_output: o, ..Default::default() }],
            output: vec![out],
        }
    }

    /// A spender that does not spend the vault is no spend of it: nothing is settled, and the next
    /// pass asks again.
    #[test]
    fn an_outspend_for_another_output_is_no_spend_of_the_vault() {
        let (_, [_, _, v3]) = three_vaults();
        let mut funding = spending(OutPoint::null());
        funding.input.clear();
        let unrelated = OutPoint::new(bitcoin::Txid::from_byte_array(sha(b"someone else")), 0);
        let wrong = WrongOutspend { vault: v3, other: spending(unrelated), funding: funding.clone() };
        let watched: HashSet<OutPoint> = [v3].into();
        assert!(spends_by_outpoint(&wrong, &watched, &Default::default()).spends.is_empty());
        // the control: the vault's own spender is taken
        let right = WrongOutspend { vault: v3, other: spending(v3), funding };
        let scan = spends_by_outpoint(&right, &watched, &Default::default());
        assert_eq!(scan.spends.len(), 1);
        assert_eq!(scan.spends[0].outpoint, v3);
    }

    /// Only a judged spend is settled: one held to judge again is asked for again next pass.
    #[test]
    fn a_spend_held_unjudged_is_not_settled() {
        let (_, [v1, v2, _]) = three_vaults();
        let at = |o: OutPoint| ScannedSpend {
            outpoint: o,
            block_hash: bitcoin::BlockHash::from_byte_array(sha(b"main 950")),
            tx: spending(o),
            prevouts: Vec::new(),
            height: 950,
        };
        let (mut settled, mut spent_by) = Default::default();
        settle(&mut settled, &mut spent_by, &[at(v1), at(v2)], &[v2].into());
        assert!(settled.contains_key(&outpoint_key(&v1)) && spent_by.contains_key(&outpoint_key(&v1)));
        assert!(!settled.contains_key(&outpoint_key(&v2)) && !spent_by.contains_key(&outpoint_key(&v2)));
    }
}
