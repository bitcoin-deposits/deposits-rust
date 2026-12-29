// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Handler implementation for deposits-node
//!
//! Implements `HandlerContext` from deposits-core using BDK wallet and Nostr transport.

use bitcoin::secp256k1::{PublicKey, SecretKey};
use deposits_core::error::HandlerError;
use deposits_core::event_store::EventStore;
use deposits_core::ledger::Ledger;
use deposits_core::ledger::LedgerRole;
use deposits_core::message_validation::ProtocolEvent;
use deposits_core::message_validation::{HandlerContext, ValidationContext};
use deposits_core::messages::DepositsMessage;
use deposits_core::types::{LedgerState, SignedLedgerUpdate};
use deposits_core::validation::{LedgerConformanceValidator, LedgerExport, ValidationReport};
use deposits_signer_api::{SignContext, Signer};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::mpsc;

use crate::metrics;
use crate::wallet::Wallet;
use crate::Error;

/// Outbound message to be sent via Nostr
#[derive(Debug)]
pub struct OutboundMessage {
    pub peer: PublicKey,
    pub message: DepositsMessage,
}

/// Serializable ledger entry for persistence (legacy format)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
struct LedgerEntry {
    ledger_id: String,
    ledger: Ledger,
}

/// A ledger log rewritten without its superseded `State` rows, beside the
/// original (`<log>.strip`) until [`StateRowStrip::finish`] renames it over.
struct StateRowStrip {
    path: PathBuf,
    tmp: PathBuf,
    out: Option<std::io::BufWriter<fs::File>>,
    first: bool,
    written: u64,
    failed: bool,
}

impl StateRowStrip {
    fn open(path: &std::path::Path) -> Option<Self> {
        let tmp = path.with_extension("jsonl.strip");
        let f = fs::File::create(&tmp).ok()?;
        Some(Self {
            path: path.to_path_buf(),
            tmp,
            out: Some(std::io::BufWriter::with_capacity(1 << 20, f)),
            first: true,
            written: 0,
            failed: false,
        })
    }

    /// One row, in the log's own `\n`-separated, no-trailing-newline shape.
    fn row(&mut self, line: &str) {
        use std::io::Write;
        if self.failed {
            return;
        }
        let Some(out) = self.out.as_mut() else { return };
        let sep: &[u8] = if self.first { b"" } else { b"\n" };
        if out
            .write_all(sep)
            .and_then(|_| out.write_all(line.as_bytes()))
            .is_err()
        {
            self.failed = true;
            return;
        }
        self.written += (sep.len() + line.len()) as u64;
        self.first = false;
    }

    /// Append the one `State` row kept, make the copy durable, and rename it
    /// over the log. Returns the log's size before and after.
    fn finish(mut self, last_state: Option<&str>) -> Result<(u64, u64), String> {
        if let Some(line) = last_state {
            self.row(line);
        }
        if self.failed {
            self.abandon();
            return Err("write failed".into());
        }
        let before = fs::metadata(&self.path)
            .map(|m| m.len())
            .map_err(|e| e.to_string())?;
        let out = self.out.take().ok_or("no writer")?;
        let file = out.into_inner().map_err(|e| e.to_string())?;
        if let Err(e) = file.sync_all() {
            let _ = fs::remove_file(&self.tmp);
            return Err(e.to_string());
        }
        drop(file);
        if let Err(e) = fs::rename(&self.tmp, &self.path) {
            let _ = fs::remove_file(&self.tmp);
            return Err(e.to_string());
        }
        if let Some(dir) = self.path.parent() {
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok((before, self.written))
    }

    fn abandon(mut self) {
        self.out.take();
        let _ = fs::remove_file(&self.tmp);
    }
}

/// What every persisted `Update` row whose operation is a `QuorumBegin` contains: its message
/// is the TLV of the operation, which opens with the discriminant record `[0, 1, 12]`, written
/// by serde as a compact JSON array. A pre-filter only; the row is decoded before it counts
/// (`DepositsHandler::read_persisted_quorum_begins_at`).
pub(crate) const QUORUM_BEGIN_ROW_MARK: &str = "\"message\":[0,1,12,";

/// Whether an operation says whose a ledger is, which vault it has or what a confiscation owes:
/// `LedgerOpen`, `QuorumBegin`, a dispute's (`DisputeEnter`, `DisputeAcquire`, `DisputeYield`,
/// `DisputeArmed`) and its `ObligationRecord`s.
fn is_custody_row(message: &[u8]) -> bool {
    matches!(message, [0, 1, 1 | 12 | 54..=57 | 106, ..])
}

/// [`is_custody_row`] of a persisted `Update` row (see [`QUORUM_BEGIN_ROW_MARK`]).
fn is_custody_line(line: &str) -> bool {
    const MARK: &str = "\"message\":[0,1,";
    line.find(MARK).is_some_and(|at| {
        let rest = &line[at + MARK.len()..];
        ["1,", "12,", "54,", "55,", "56,", "57,", "106,"].iter().any(|t| rest.starts_with(t))
    })
}

/// JSONL row for append-only ledger log format
/// - First line: Role variant (LedgerRole)
/// - Second line: State variant (current LedgerState)
/// - Subsequent lines: Update variant (each SignedLedgerUpdate)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
enum LedgerLogRow {
    Role {
        role: LedgerRole,
    },
    State(LedgerState),
    Update(SignedLedgerUpdate),
    /// Nostr `created_at` (unix-seconds) for the update whose `content_hash`
    /// (hex) is given. Lets a re-broadcast after restart reuse the original
    /// timestamp so the event id is stable and relays dedupe. Last-wins on
    /// load; written incrementally on record and snapshotted on compaction.
    /// Older binaries skip this unknown row (parse error → warn+continue).
    CreatedAt {
        content_hash: String,
        ts: u64,
    },
}

/// A main ledger log's rows less the forged ones an earlier binary, which did not check
/// signatures, took for the operator's. An update names its parent by `chain_hash`, so nothing
/// genuine follows a forged one: it stands beside the genuine update at its sequence, or at the
/// log's end. Only those places are verified; the links vouch for the rest.
fn sound_rows(ledger_id: &str, rows: Vec<SignedLedgerUpdate>) -> Vec<SignedLedgerUpdate> {
    use std::collections::{BTreeMap, HashSet};
    let mut at: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (i, u) in rows.iter().enumerate() {
        at.entry(u.sequence_number).or_default().push(i);
    }
    let mut forged: HashSet<usize> = HashSet::new();
    let mut judge = |here: &[usize]| -> bool {
        let (good, bad): (Vec<usize>, Vec<usize>) = here
            .iter()
            .partition(|i| rows[**i].verify_authentic().is_ok());
        forged.extend(bad);
        !good.is_empty()
    };
    let mut end = true;
    for here in at.values().rev() {
        let first = rows[here[0]].chain_hash();
        if end {
            end = !judge(here);
        } else if here.iter().any(|i| rows[*i].chain_hash() != first) {
            judge(here);
        }
    }
    if forged.is_empty() {
        return rows;
    }
    let mut seqs: Vec<u64> = forged.iter().map(|i| rows[*i].sequence_number).collect();
    seqs.sort_unstable();
    seqs.dedup();
    tracing::error!(
        "Ledger {}: ignoring {} row(s) of its log that their author did not sign, at seq {:?}; \
         the genuine ones come from the relay",
        ledger_id,
        forged.len(),
        &seqs[..seqs.len().min(16)],
    );
    rows.into_iter()
        .enumerate()
        .filter(|(i, _)| !forged.contains(i))
        .map(|(_, u)| u)
        .collect()
}

/// A main ledger log's chain (`rows` in file order): the custodian's updates, first per
/// sequence as the loader always kept them, starting with the first update's operator; a
/// foreign-operator run joins it only as a custody transfer, i.e. when it hash-chains onto the
/// kept tail at the next sequence and carries a DisputeAcquire naming its own author, which is
/// the branch `reimport_joined_ledger`'s best-chain walk adopts. The run's author is the
/// custodian after it. Anything else foreign is a fork-branch artifact and is dropped, as before.
fn custody_chain(ledger_id: &str, rows: Vec<SignedLedgerUpdate>) -> Vec<SignedLedgerUpdate> {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::tlv::TlvDecode;
    let Some(first) = rows.first() else {
        return Vec::new();
    };
    let mut custodian = first.operator_id;
    let mut at: std::collections::BTreeMap<u64, Vec<SignedLedgerUpdate>> =
        std::collections::BTreeMap::new();
    for u in rows {
        let same = at.entry(u.sequence_number).or_default();
        if !same
            .iter()
            .any(|v| v.operator_id == u.operator_id && v.content_hash == u.content_hash)
        {
            same.push(u);
        }
    }
    let acquires_for = |u: &SignedLedgerUpdate| {
        matches!(
            LedgerOperation::tlv_decode(&u.message),
            Ok(LedgerOperation::DisputeAcquire { new_custodian, .. })
                if deposits_core::acceptance::same_party(&new_custodian, &u.operator_id)
        )
    };
    let mut kept: Vec<SignedLedgerUpdate> = Vec::new();
    let seqs: Vec<u64> = at.keys().copied().collect();
    let mut skip_through: Option<u64> = None;
    for seq in seqs {
        if skip_through.is_some_and(|s| seq <= s) {
            continue;
        }
        let here = &at[&seq];
        if let Some(u) = here
            .iter()
            .find(|u| deposits_core::acceptance::same_party(&u.operator_id, &custodian))
        {
            kept.push(u.clone());
            continue;
        }
        // DEP-23 §5, §8.4: a QuorumRemoval or an OperatorSeat, recorded by a key of the vault
        // and chained onto our tail (the replica judged it before it was written). From an
        // OperatorSeat its recorder operates the ledger.
        let record = kept
            .last()
            .filter(|t| t.sequence_number + 1 == seq)
            .and_then(|tail| {
                here.iter().find_map(|u| {
                    if u.previous_hash != tail.chain_hash() {
                        return None;
                    }
                    match LedgerOperation::tlv_decode(&u.message) {
                        Ok(LedgerOperation::QuorumRemoval { .. }) => Some((u.clone(), false)),
                        Ok(LedgerOperation::OperatorSeat { .. }) => Some((u.clone(), true)),
                        _ => None,
                    }
                })
            });
        if let Some((u, seat)) = record {
            if seat {
                custodian = u.operator_id;
            }
            kept.push(u);
            continue;
        }
        // A custody transfer: the run from a foreign update chained onto our tail.
        let run = kept
            .last()
            .filter(|t| t.sequence_number + 1 == seq)
            .and_then(|tail| {
                here.iter().find_map(|start| {
                    if start.previous_hash != tail.chain_hash() {
                        return None;
                    }
                    let mut run = vec![start.clone()];
                    loop {
                        let cur = run.last().unwrap();
                        let next = at.get(&(cur.sequence_number + 1)).and_then(|n| {
                            n.iter().find(|v| {
                                v.operator_id == start.operator_id
                                    && v.previous_hash == cur.chain_hash()
                            })
                        });
                        match next {
                            Some(v) => run.push(v.clone()),
                            None => break,
                        }
                    }
                    run.iter().any(|u| acquires_for(u)).then_some(run)
                })
            });
        match run {
            Some(run) => {
                custodian = run[0].operator_id;
                skip_through = run.last().map(|u| u.sequence_number);
                kept.extend(run);
            }
            None => {
                for u in here {
                    tracing::warn!(
                        "Ledger {} seq {}: dropping foreign-operator update {} (main operator \
                         {}). Likely fork-branch artifact from an older binary; the main jsonl \
                         should only contain main-chain updates.",
                        ledger_id,
                        u.sequence_number,
                        hex::encode(&u.operator_id.serialize()[..8]),
                        hex::encode(&custodian.serialize()[..8]),
                    );
                }
            }
        }
    }
    kept
}

/// Request to persist ledgers (sent from handler to persistence thread)
#[derive(Debug, Clone)]
enum PersistRequest {
    /// Request to save all ledgers to disk
    SaveAll,
    /// Request to save a specific ledger
    SaveOne(String),
    /// Request to shut down persistence thread
    Shutdown,
}

/// The main handler for deposits-node
///
/// This implements `HandlerContext` to enable all core protocol logic.
pub struct DepositsHandler {
    /// Our node's public key (derived from Nostr keypair)
    our_node_id: PublicKey,

    /// Signer abstraction. `LocalSigner` today; `RemoteSigner` in v1.
    /// All operator-protocol signing flows through this — the daemon does
    /// not retain the operator secret as a separate field.
    pub(crate) signer: Arc<dyn Signer>,

    /// Shared secp256k1 context
    pub secp: bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>,

    /// Ledgers indexed by ledger_id (the unique hash identifier)
    pub ledgers: Mutex<HashMap<String, Arc<RwLock<Ledger>>>>,

    /// Pending events to be processed
    events: Mutex<Vec<ProtocolEvent>>,

    /// Outbound message queue (for async sending)
    outbound_tx: mpsc::UnboundedSender<OutboundMessage>,

    /// BDK wallet for on-chain operations
    wallet: Arc<Wallet>,

    /// Data directory for persistence
    pub(crate) data_dir: PathBuf,

    /// Enable periodic deposit metrics emission (every 60 seconds)
    /// Controlled by DEPOSITS_ENABLE_METRICS_EMITTER env var
    enable_metrics_emitter: bool,

    /// Per ledger, the sequence of the first update not yet written to its
    /// JSONL (absent: the file has not been written this session, so the next
    /// persist writes it whole). A SEQUENCE, not an index into the in-memory
    /// `history`: the old index cursor was re-based by compaction and
    /// overwritten by a persist that straddled one, and each of those counted
    /// updates as written that never were (see `compact_ledger`). Only ever
    /// raised, by the persist that wrote the updates below it.
    persisted_next_seq: Mutex<HashMap<String, u64>>,

    /// One persist at a time per ledger: two appends to the same file must
    /// not interleave their rows, nor an append race a full rewrite.
    persist_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,

    /// One dispute-fork creation at a time per base ledger (see
    /// [`Self::creating_fork`]).
    fork_create_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,

    /// Ledgers whose JSONL skips sequences, with the missing ones, found at
    /// load (see [`sequence_gaps`]). A replica replayed across a hole folds
    /// into wrong balances; `Node` repairs these from the relay at startup
    /// and does not judge (dispute) one it could not repair.
    damaged_ledgers: Mutex<HashMap<String, Vec<SequenceGap>>>,

    /// Per joined ledger, the lowest sequence whose operator update this
    /// replica flagged as non-conforming when applying it (the replica still
    /// applies it and follows the chain, so its tip can be past the fault).
    /// See [`Handler::first_non_conforming`].
    flagged_non_conforming: Mutex<HashMap<String, Notes>>,

    /// Where a cosigned non-conforming update the replica finds as it applies one goes, to be
    /// disputed ([`Self::found_cosigned_fault`]); `None` until the node listens.
    faults: Mutex<Option<tokio::sync::mpsc::UnboundedSender<Fault>>>,

    /// DEP-03 §"Rotation ordering": per ledger we operate, the signed rotation
    /// awaiting its QuorumBegin (carried in that update's cosign request).
    pub pending_rotation_txs: Mutex<HashMap<String, bitcoin::Transaction>>,
    /// DEP-20 §8.3: the manifest a pending DormancyAccept's cosigners are shown.
    pub pending_migration_manifests: Mutex<HashMap<String, Vec<u8>>>,
    /// DEP-20 §3 exit cutoff each pending rotation was built under (ledger id -> height).
    pub pending_rotation_cutoffs: Mutex<HashMap<String, u32>>,
    /// DEP-20 §4 splice-in requested for a ledger's next rotation (txid internal order, vout).
    pub requested_splices: Mutex<HashMap<String, ([u8; 32], u32)>>,
    /// Ledgers of our own, loaded at this start, that we sign nothing on yet, each with why: not
    /// read back from the relays in this process, or read back and not followed
    /// ([`Self::own_ledger_refusal`]).
    pub own_unread: Mutex<HashMap<String, String>>,
    /// Ledgers of ours opened in this process: relays that hold nothing of one are no surprise.
    pub opened_here: Mutex<std::collections::HashSet<String>>,
    /// The splice a pending rotation spends (txid internal order, vout, sats).
    pub pending_rotation_splices: Mutex<HashMap<String, ([u8; 32], u32, u64)>>,

    /// Recorded rotations (ours or ones we cosigned or received as Kind 9107), by rung 0's
    /// txid: every signed rung we hold, rebroadcast and bumped until one confirms (DEP-03 §Fee
    /// ladder).
    pub inflight_rotations: Mutex<HashMap<bitcoin::Txid, InflightRotation>>,
    /// DEP-03 §"Rotation ordering" step 4: the height at which each rung of a held rotation
    /// was first broadcast by this node or seen in its mempool. The rung above it waits six
    /// blocks from there.
    pub rung_sent: Mutex<HashMap<bitcoin::Txid, u32>>,
    /// DEP-03 §Rotation ordering: per ledger we operate, the unsigned rungs of the rotation its
    /// pending QuorumBegin names (carried in that update's cosign request), and what signing them
    /// after the QuorumBegin needs.
    pub pending_rotation_plans: Mutex<HashMap<String, RotationPlan>>,
    /// DEP-03 §Rotation ordering: per ledger we operate, the members' signatures on its recorded
    /// rotation's rungs, gathered across `rotation_sign` rounds (late answers included).
    pub rung_signatures: Mutex<HashMap<String, crate::node::rung_signatures::RungSigAccumulator>>,
    /// Something a vault key acts on changed (grounds for a removal, a block, a ledger's tip):
    /// a pass of its duties is due now, not at the next periodic turn (`node::vault_watch`).
    pub vault_duties_wanted: std::sync::atomic::AtomicBool,
    /// Per ledger whose latest `QuorumBegin` has left the in-memory history: that update, read
    /// once from the disk log (a newer one would be in memory).
    pub latest_quorum_begins: Mutex<HashMap<String, Option<SignedLedgerUpdate>>>,
    /// [`Self::custody_rows_held`]'s memory: per ledger longer than the in-memory history, every
    /// `QuorumBegin` below the sequence named, read from the disk log once.
    old_custody_rows: Mutex<HashMap<String, (u64, Vec<SignedLedgerUpdate>)>>,
    /// How often [`Self::complete_history`] parsed a log.
    #[cfg(test)]
    pub(crate) whole_reads: std::sync::atomic::AtomicUsize,
    /// Rung-0 txids of recorded rotations a rung of which has the confirmations a QuorumBegin's
    /// spend is asked for (executed, for good).
    pub executed_rotations: Mutex<std::collections::HashSet<bitcoin::Txid>>,
    /// Per ledger: consecutive automatic-rotation failures and when the next attempt is due.
    pub rotation_backoff: Mutex<HashMap<String, (u32, std::time::Instant)>>,
    /// Per (ledger, sequence): when we last republished from that sequence for a member that
    /// refused a cosign as behind it ("expected seq N" / "Stale: have seq N").
    pub republished_for_refusal: Mutex<HashMap<(String, u64), std::time::Instant>>,
    /// DEP-06 §Spend challenge: updates published (Kind 9112) as answers to challenges of a
    /// ledger's vault spends, by ledger id, each with the x-only key that published it.
    #[allow(clippy::type_complexity)]
    pub spend_answers:
        Mutex<HashMap<String, Vec<([u8; 32], deposits_core::types::SignedLedgerUpdate)>>>,
    /// Challenges we answered (ledger id : txid), and when the answer pass last ran.
    pub answered_challenges: Mutex<std::collections::HashSet<String>>,
    pub challenge_answer_pass: Mutex<Option<std::time::Instant>>,
    /// Per ledger whose quorum lapsed at our tip: a whole read of the relay's updates just past it
    /// (`(tip, read)`: does it hold the operator's next?), still running when a pass gave it up.
    #[allow(clippy::type_complexity)]
    pub lapse_reads: Mutex<HashMap<String, (u64, tokio::task::JoinHandle<Result<bool, String>>)>>,
    /// Ledger id -> our replica's tip and the height we first saw it there, while its quorum has
    /// expired ([`crate::node::Node::replica_advancing`]).
    pub lapse_tips: Mutex<HashMap<String, (u64, u32)>>,
    /// Per ledger: the challenges published before this time are read; and those (txid, anchor).
    #[allow(clippy::type_complexity)]
    pub challenges_read: Mutex<HashMap<String, (u64, Vec<(Vec<u8>, Vec<u8>)>)>>,

    /// Rotation txids already looked up among Kind 9107 events (found or not).
    pub rotation_lookups: Mutex<std::collections::HashSet<bitcoin::Txid>>,

    /// Per ledger, the first non-conforming update found by scanning the
    /// history once (`find_non_conforming_update`), which covers what was
    /// applied before this process started (the JSONL loader applies without
    /// judging).
    scanned_non_conforming: Mutex<HashMap<String, Option<u64>>>,

    /// Tracks last-seen modification times for ledger JSONL files.
    /// Used to avoid re-parsing files that haven't changed.
    last_file_modtimes: Mutex<HashMap<String, std::time::SystemTime>>,

    /// Tracks appends since last compaction per ledger.
    /// Used to decide when to write a State line (every 100 appends)
    /// and when to do a full file rewrite (every 1000 appends).
    appends_since_compaction: Mutex<HashMap<String, usize>>,
    /// Per ledger: update rows and their bytes appended since the log's last `State` row.
    since_state_row: Mutex<HashMap<String, (u64, u64)>>,

    /// Content-addressed event store for ledger sync.
    /// Events are indexed by content_hash with memoized validation.
    pub event_store: Mutex<EventStore>,

    /// What each relay holds of our own ledgers, held while a pass goes on (`node::heal`).
    pub(crate) relay_checks: tokio::sync::Mutex<crate::node::heal::RelayChecks>,
}

/// The update in a row of a ledger's log.
pub(crate) fn update_row(line: &str) -> Option<SignedLedgerUpdate> {
    match serde_json::from_str::<LedgerLogRow>(line) {
        Ok(LedgerLogRow::Update(u)) => Some(u),
        _ => None,
    }
}

/// A run of sequences a ledger's JSONL skips: `first..=last` are missing
/// between two updates it holds. The neighbours' hashes pin what belongs
/// there: the run must chain from `after` (the `chain_hash` of `first - 1`)
/// to `before` (the `previous_hash` of `last + 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SequenceGap {
    pub first: u64,
    pub last: u64,
    pub after: [u8; 32],
    pub before: [u8; 32],
    /// Operator of the update before the run: who must have signed it.
    pub operator: PublicKey,
}

/// The runs of sequences missing from `history` (sorted by sequence, one
/// update per sequence, as the loader leaves it) between its first and last.
pub(crate) fn sequence_gaps(history: &[SignedLedgerUpdate]) -> Vec<SequenceGap> {
    history
        .windows(2)
        .filter(|w| w[1].sequence_number > w[0].sequence_number + 1)
        .map(|w| SequenceGap {
            first: w[0].sequence_number + 1,
            last: w[1].sequence_number - 1,
            after: w[0].chain_hash(),
            before: w[1].previous_hash,
            operator: w[0].operator_id,
        })
        .collect()
}

/// `gaps` as a short list for a log line: "53330, 60353" or "121035-122035".
pub(crate) fn describe_gaps(gaps: &[SequenceGap]) -> String {
    let mut parts: Vec<String> = gaps
        .iter()
        .take(12)
        .map(|g| {
            if g.first == g.last {
                g.first.to_string()
            } else {
                format!("{}-{}", g.first, g.last)
            }
        })
        .collect();
    if gaps.len() > 12 {
        parts.push(format!("… ({} runs)", gaps.len()));
    }
    parts.join(", ")
}

/// One append persist, between reading what to write and recording it written.
struct PersistAppend {
    history_len: usize,
    updates: Vec<SignedLedgerUpdate>,
    state: Option<LedgerState>,
}

/// DEP-03 §Fee ladder: a recorded rotation's signed rungs (rung order; `None` where unknown) and
/// its QuorumBegin's height. Which rung goes out is not read from that height: a rung waits on
/// the one below it ([`DepositsHandler::rung_sent`]).
#[derive(Clone, Debug)]
pub struct InflightRotation {
    pub rungs: Vec<Option<bitcoin::Transaction>>,
    pub qb_height: u32,
}

/// What an operator needs to sign its rotation's rungs once the QuorumBegin naming them is final.
#[derive(Clone, Debug)]
pub struct RotationPlan {
    /// The build parameters (anchor and rung filled in at the QuorumBegin).
    pub params: deposits_core::tapscript_reserves::RotationTxParams,
    /// The unsigned rungs, once built against the QuorumBegin's tip.
    pub rungs: Vec<bitcoin::Transaction>,
    pub max_rungs: usize,
    pub tier_index: usize,
    pub operator_alone: bool,
    pub cosigner_threshold: usize,
    /// DEP-06 answer floor of the spent tier: (its keys, the cosignatures by them a QuorumBegin
    /// needs to answer these rungs). The QuorumBegin is recorded only at it.
    pub answer_floor: Option<(Vec<bitcoin::secp256k1::XOnlyPublicKey>, usize)>,
    /// The spent vault's voters, prevout script and the splice prevout (if any).
    pub cur_voter_set: deposits_core::tapscript_reserves::VoterSet,
    pub prev_script_pubkey: bitcoin::ScriptBuf,
    pub leaf_script: bitcoin::ScriptBuf,
    pub control_block: Vec<u8>,
    pub splice: Option<([u8; 32], u32, bitcoin::TxOut)>,
    /// DEP-20 §4: our witness for input 1 of every rung, a splice-in at our own key, as the
    /// request to cosign the QuorumBegin carried them. Empty: none, or signed at assembly.
    pub splice_witnesses: Vec<Vec<Vec<u8>>>,
    pub active_set: Vec<bitcoin::secp256k1::PublicKey>,
}

/// [`LedgerState::custody_start`] of our replica of `ledger_id`; 0 without one.
pub(crate) fn custody_start(
    ledgers: &HashMap<String, Arc<RwLock<Ledger>>>,
    ledger_id: &str,
) -> u64 {
    ledgers
        .get(ledger_id)
        .map_or(0, |b| b.read().unwrap().state.custody_start())
}

#[cfg(test)]
thread_local! {
    /// A test's own `history_retain`: the environment is every test's, and would trim the ledgers
    /// of whole nodes another test runs.
    static TEST_RETAIN: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Of `ours`, one key's updates of one ledger, those it signed as the ledger's operator: not what it
/// signed on a dispute fork of its own (from a `DisputeEnter` up to its `DisputeAcquire`), where a
/// second entry off the same base is lawful, and a losing or replaced fork stays on the relays for
/// good (review 2026-12-24: a custodian that had replaced its expiry dispute by a punitive one read
/// that entry back as another update of its own and signed nothing more). As cl-deposits'
/// `signed-as-operator`.
pub(crate) fn as_operator(mut ours: Vec<&SignedLedgerUpdate>) -> Vec<&SignedLedgerUpdate> {
    use deposits_core::messages::LedgerOperation as Op;
    use deposits_core::TlvDecode;
    ours.sort_by_key(|u| u.sequence_number);
    let mut aside: std::collections::HashSet<[u8; 32]> = Default::default();
    ours.retain(|u| {
        let on_fork = match Op::tlv_decode(&u.message) {
            Ok(Op::DisputeAcquire { .. }) => false,
            // (by type too: the fork's entry may lie below what was read)
            Ok(Op::DisputeEnter { .. } | Op::DisputeArmed { .. } | Op::DisputeYield { .. }) => true,
            _ => aside.contains(&u.previous_hash),
        };
        if on_fork {
            aside.insert(u.chain_hash());
        }
        !on_fork
    });
    ours
}

impl DepositsHandler {

    /// DEP-06 §Spend challenge: the answers published to challenges of `ledger_id`'s spends.
    pub fn spend_answers_for(
        &self,
        ledger_id: &str,
    ) -> Vec<deposits_core::types::SignedLedgerUpdate> {
        self.spend_answers
            .lock()
            .unwrap()
            .get(ledger_id)
            .map(|have| have.iter().map(|(_, u)| u.clone()).collect())
            .unwrap_or_default()
    }

    /// Create a new handler
    ///
    /// Returns the handler and a receiver for outbound messages that should
    /// be sent via Nostr transport asynchronously.
    pub fn new(
        signer: Arc<dyn Signer>,
        wallet: Arc<Wallet>,
        data_dir: PathBuf,
        enable_metrics_emitter: bool,
    ) -> (Self, mpsc::UnboundedReceiver<OutboundMessage>) {
        use bitcoin::secp256k1::Secp256k1;
        let secp = Secp256k1::new();
        let our_node_id = signer.pubkey();

        let (outbound_tx, outbound_rx) = mpsc::unbounded_channel();

        // Load existing ledgers from disk. `load_single_ledger_from_jsonl`
        // reads the FULL append-only JSONL (the durable log holds the whole
        // chain — genesis, QuorumBegin, everything), so `ledger.history` here
        // is the complete chain, potentially larger than the in-memory cap. We
        // populate the event store from that full history first, THEN apply the
        // RAM cap (below) so the daemon comes back up in the same steady state
        // it maintains after a compaction: full chain on disk, capped in RAM.
        let ledgers = Self::load_ledgers_from_disk(&data_dir);
        // DEP-23 §8.4: who operates a one-vault ledger is what its log folds to. A seat we took
        // is ours after a restart, and a ledger we were removed from is ours no more.
        for (id, l) in &ledgers {
            let mut l = l.write().unwrap();
            if id.len() != 64 || !l.state.is_one_vault() {
                continue;
            }
            let seated = l.state.vacant.is_none()
                && deposits_core::acceptance::same_party(&l.state.parent_pubkey, &our_node_id);
            let role = if seated {
                LedgerRole::Operator
            } else {
                LedgerRole::Partner
            };
            if l.role != role {
                tracing::info!("ledger {}…: we are its {role:?} by what its log folds to", &id[..16]);
                l.role = role;
            }
        }
        // What the disk holds of a ledger of ours may be older than what we signed (a restored
        // backup, a lost write): nothing is signed on it until the relays have been read.
        let own_unread: HashMap<String, String> = ledgers
            .iter()
            .filter(|(id, l)| {
                id.len() == 64
                    && deposits_core::acceptance::same_party(
                        &l.read().unwrap().operator_key(),
                        &our_node_id,
                    )
            })
            .map(|(id, _)| (id.clone(), OWN_NOT_READ_YET.to_string()))
            .collect();

        // Populate event store from the FULL loaded history (before capping RAM)
        // so the resync/heal live cache holds every event up to the store's own
        // FIFO cap, not just the retained in-memory tail.
        let max_events: usize = std::env::var("DEPOSITS_EVENT_STORE_MAX")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(50_000);
        let event_store = {
            let mut store = EventStore::with_max_events(max_events);
            tracing::info!(
                "Event store max capacity: {}",
                if max_events == 0 {
                    "unlimited".to_string()
                } else {
                    max_events.to_string()
                }
            );
            for arc in ledgers.values() {
                let ledger = arc.read().unwrap();
                for update in &ledger.history {
                    store.insert(update.clone());
                }
                // Restore the persisted Nostr created_at so a re-broadcast
                // after this restart reuses the original timestamp (stable
                // event id → relay dedupe) instead of minting a fresh now().
                for (hash, ts) in &ledger.created_at {
                    store.record_created_at(hash, *ts);
                }
            }
            if !store.is_empty() {
                tracing::info!(
                    "Event store initialized: {} events, {} unknown",
                    store.len(),
                    store.unknown_count(),
                );
            }
            Mutex::new(store)
        };

        // Apply the in-memory cap to each freshly-loaded ledger, and start the
        // append cursor past the loaded tip: everything loaded came from the
        // file, so it is all written. Capping here (rather than waiting for
        // the next compaction) re-establishes the durable-disk / capped-RAM
        // invariant immediately on restart.
        let damaged_ledgers = Mutex::new(Self::find_damaged_ledgers(&ledgers));
        let retain = Self::history_retain();
        let persisted_next_seq = {
            let mut next = HashMap::new();
            for (id, arc) in &ledgers {
                Self::truncate_history(arc, retain);
                next.insert(
                    id.clone(),
                    Self::next_seq_after(&arc.read().unwrap().history),
                );
            }
            Mutex::new(next)
        };

        let flagged_non_conforming = Self::load_flagged_non_conforming(&data_dir);
        let handler = Self {
            our_node_id,
            signer,
            secp,
            ledgers: Mutex::new(ledgers),
            events: Mutex::new(Vec::new()),
            outbound_tx,
            wallet,
            data_dir,
            enable_metrics_emitter,
            persisted_next_seq,
            persist_locks: Mutex::new(HashMap::new()),
            fork_create_locks: Mutex::new(HashMap::new()),
            damaged_ledgers,
            flagged_non_conforming: Mutex::new(flagged_non_conforming),
            faults: Mutex::new(None),
            pending_rotation_txs: Mutex::new(HashMap::new()),
            pending_migration_manifests: Mutex::new(HashMap::new()),
            pending_rotation_cutoffs: Mutex::new(HashMap::new()),
            requested_splices: Mutex::new(HashMap::new()),
            own_unread: Mutex::new(own_unread),
            opened_here: Mutex::new(std::collections::HashSet::new()),
            pending_rotation_splices: Mutex::new(HashMap::new()),
            inflight_rotations: Mutex::new(HashMap::new()),
            rung_sent: Mutex::new(HashMap::new()),
            pending_rotation_plans: Mutex::new(HashMap::new()),
            rung_signatures: Mutex::new(HashMap::new()),
            vault_duties_wanted: std::sync::atomic::AtomicBool::new(false),
            latest_quorum_begins: Mutex::new(HashMap::new()),
            old_custody_rows: Mutex::new(HashMap::new()),
            #[cfg(test)]
            whole_reads: Default::default(),
            executed_rotations: Mutex::new(std::collections::HashSet::new()),
            rotation_backoff: Mutex::new(HashMap::new()),
            republished_for_refusal: Mutex::new(HashMap::new()),
            spend_answers: Mutex::new(HashMap::new()),
            answered_challenges: Mutex::new(std::collections::HashSet::new()),
            challenge_answer_pass: Mutex::new(None),
            challenges_read: Mutex::new(HashMap::new()),
            lapse_reads: Mutex::new(HashMap::new()),
            lapse_tips: Mutex::new(HashMap::new()),
            rotation_lookups: Mutex::new(std::collections::HashSet::new()),
            scanned_non_conforming: Mutex::new(HashMap::new()),
            last_file_modtimes: Mutex::new(HashMap::new()),
            appends_since_compaction: Mutex::new(HashMap::new()),
            since_state_row: Mutex::new(HashMap::new()),
            event_store,
            relay_checks: Default::default(),
        };

        (handler, outbound_rx)
    }

    /// Build a tracking key for a dispute fork.
    ///
    /// Format: `{ledger_id}_{fork_seq:06}_{operator_prefix_16hex}`
    /// where `fork_seq` is the last valid sequence (divergence point)
    /// and `operator_prefix` is the first 16 hex chars of the fork operator's pubkey.
    pub fn fork_tracking_key(
        ledger_id: &str,
        fork_seq: u64,
        operator_pubkey: &PublicKey,
    ) -> String {
        format!(
            "{}_{:06}_{}",
            ledger_id,
            fork_seq,
            &hex::encode(operator_pubkey.serialize())[..16]
        )
    }

    /// Find our dispute fork for a given ledger_id (if any).
    ///
    /// Returns the compound tracking key if we have a fork entry for this ledger.
    ///
    /// With several (a stale un-armed expiry fork and a punitive one at a later
    /// base, since a punitive dispute is no longer absorbed by the former), the
    /// choice is deterministic and favours the one that is acting: ours over
    /// another key's, then Armed, then a punitive Disputed, then an expiry
    /// Disputed, then a resolved one, then a tombstoned one; ties by key. It
    /// used to be the first key in HashMap order.
    /// Run `f`, which decides whether to reuse one of our forks of
    /// `ledger_id` and otherwise builds and inserts a new one, with no other
    /// fork creation for `ledger_id` in progress.
    ///
    /// A fork is found or made by check-then-insert, and building it in
    /// between (replaying the chain, possibly from disk) is slow. Two callers
    /// can reach it at once: the replica lane's non-conforming-update task
    /// and the run loop's fraud-proof handler for the same fault, on
    /// different worker threads. Unserialized, both saw no fork, both built
    /// one, and the second insert replaced the first under the same key while
    /// the first caller went on appending its DisputeEnter to the replaced
    /// one (or, at different bases, the node entered two disputes). Under
    /// this lock the second caller finds the first one's fork and reuses it,
    /// as it would have had it come second. cl-deposits fixed the same race
    /// in `enter-dispute` (e7f5a8c).
    ///
    /// `f` must not await (this is a blocking lock) nor take this lock again;
    /// it may take `ledgers`, which no holder of `ledgers` waits on this for.
    pub fn creating_fork<R>(&self, ledger_id: &str, f: impl FnOnce() -> R) -> R {
        let lock = self
            .fork_create_locks
            .lock()
            .unwrap()
            .entry(ledger_id.to_string())
            .or_default()
            .clone();
        let _creating = lock.lock().unwrap_or_else(|e| e.into_inner());
        f()
    }

    /// Ask for a pass of a vault key's duties now (DEP-23 §5, §8): the main loop starts one at
    /// its next turn, or again after the pass that is running.
    pub fn want_vault_duties(&self) {
        self.vault_duties_wanted
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Whether `k` is this node's key, in either form (DEP-02 "Keys are compared by x").
    pub fn is_me(&self, k: &PublicKey) -> bool {
        deposits_core::acceptance::same_party(k, &self.our_node_id)
    }

    /// This node's key in the form the ledger `ledger_id` (a fork's key: its base ledger) names
    /// for it; its own key where we hold no such ledger or it does not name us
    /// (`node::self_key::key_form_on`).
    pub fn key_on(&self, ledger_id: &str) -> PublicKey {
        let base = crate::node::self_key::base_id(ledger_id);
        let arc = self.ledgers.lock().unwrap().get(base).cloned();
        match arc {
            Some(a) => crate::node::self_key::key_form_in(&self.our_node_id, &a.read().unwrap()),
            None => self.our_node_id,
        }
    }

    /// The tracking key of our fork of `ledger_id` at `fork_seq`: the one we hold, under either
    /// form of our key (a fork written before a node wrote the ledger's form is under its own);
    /// else the key a new one takes, under the form the ledger names for us ([`Self::key_on`]).
    pub fn our_fork_key(&self, ledger_id: &str, fork_seq: u64) -> String {
        let named = self.key_on(ledger_id);
        let (x, parity) = named.x_only_public_key();
        let other = PublicKey::from_x_only_public_key(x, parity ^ bitcoin::secp256k1::Parity::Odd);
        let ledgers = self.ledgers.lock().unwrap();
        [named, other]
            .iter()
            .map(|k| Self::fork_tracking_key(ledger_id, fork_seq, k))
            .find(|k| ledgers.contains_key(k))
            .unwrap_or_else(|| Self::fork_tracking_key(ledger_id, fork_seq, &named))
    }

    pub fn find_our_fork(&self, ledger_id: &str) -> Option<String> {
        use deposits_core::types::DisputeState;
        let ledgers = self.ledgers.lock().unwrap();
        // A fork of a dispute the ledger has left behind never hides the one in the current dispute.
        let start = custody_start(&ledgers, ledger_id);
        ledgers
            .iter()
            .filter(|(k, _)| k.starts_with(ledger_id) && k.len() > ledger_id.len())
            .map(|(k, arc)| {
                let l = arc.read().unwrap();
                let rank = match l.state.dispute_state {
                    DisputeState::Armed => 0,
                    DisputeState::Disputed if !fork_enters_on_expiry(&l.history) => 1,
                    DisputeState::Disputed => 2,
                    DisputeState::Normal => 3,
                    DisputeState::Tombstoned => 4,
                };
                ((!crate::node::self_key::fork_key_is_of(k, &self.our_node_id), rank, k.clone()), k)
            })
            .min_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, k)| k.clone())
    }

    /// After winning a confiscation lottery, make the resolved dispute fork the
    /// daemon's authoritative copy of the BASE ledger so we actually operate it
    /// as the new custodian.
    ///
    /// A winning cosigner holds two entries for the same on-chain ledger: the
    /// stale JOINED base entry (`ledger_id`, still keyed to the fraudulent
    /// operator) and the resolved FORK entry (`<ledger_id>_<seq>_<pk16>`, whose
    /// `DisputeAcquire` rotated `operator_key` to us and cleared the dispute).
    /// Deposit-open requests resolve by BASE `ledger_id`, so without this the
    /// daemon would keep serving `wallet open` off the stale entry (old
    /// operator, disputed) and the recovered ledger stays unserviceable.
    ///
    /// Promote by pointing the base key at the fork's `Arc<RwLock<Ledger>>`
    /// (same allocation, so a later actor + our own catch-up all see one
    /// state), persist under the base filename, and return `true`. The caller
    /// must `ensure_actor_for(ledger_id)` afterward so the base ledger has a
    /// writer. Idempotent: returns `false` if there's no eligible fork or the
    /// base entry already reflects us as operator.
    pub fn promote_dispute_fork_to_base(&self, ledger_id: &str) -> Result<bool, String> {
        let our_id = self.our_node_id;

        // Find our resolved fork: same base id, operator rotated to us,
        // dispute cleared to Normal, and role Operator (it's the authoritative
        // custody copy we built + signed).
        let fork_key = {
            let ledgers = self.ledgers.lock().unwrap();
            ledgers
                .keys()
                .filter(|k| k.starts_with(ledger_id) && k.len() > ledger_id.len())
                .filter(|k| {
                    ledgers
                        .get(*k)
                        .map(|arc| {
                            let l = arc.read().unwrap();
                            deposits_core::acceptance::same_party(&l.state.operator_key, &our_id)
                                && l.state.dispute_state
                                    == deposits_core::types::DisputeState::Normal
                                && l.role == deposits_core::ledger::LedgerRole::Operator
                        })
                        .unwrap_or(false)
                })
                // of several we won, the latest
                .max_by_key(|k| ledgers[*k].read().unwrap().state.custody_start())
                .cloned()
        };

        let Some(fork_key) = fork_key else {
            return Ok(false);
        };

        // Adopt the resolved fork as the base ledger. We must NOT early-return
        // merely because the base's `operator_key` is already us: a joined-member
        // base copy can converge to us as operator via `reimport_joined_ledger`
        // (which applies the winning fork's DisputeAcquire) yet keep
        // `role = Partner` AND a stale sequence cursor / truncated history — so
        // committing a fresh op picks an already-taken sequence and the quorum
        // refuses it as an equivocation. The fork copy has the clean, consistent
        // operator state, so adopt it.
        //
        // Copy the fork's role+state+history IN PLACE into the EXISTING base
        // `Arc<RwLock<Ledger>>` rather than swapping the map entry to a new Arc.
        // The base's live `LedgerActor` (the single writer) and every reader
        // hold clones of that specific Arc; swapping the map entry would leave
        // the actor writing a now-orphaned allocation (stale sequence), which is
        // exactly what produced the seq-collision on the first fresh open. An
        // in-place overwrite keeps the actor bound to the one shared allocation
        // that now carries the resolved custody state.
        {
            let ledgers = self.ledgers.lock().unwrap();
            let Some(fork_arc) = ledgers.get(&fork_key).cloned() else {
                return Ok(false);
            };
            match ledgers.get(ledger_id) {
                Some(base_arc) if !Arc::ptr_eq(base_arc, &fork_arc) => {
                    let base_arc = base_arc.clone();
                    let mut resolved = fork_arc.read().unwrap().clone();
                    // Idempotency guard: if the base already reflects the fork's
                    // resolved tip under us as Operator, nothing to do.
                    {
                        let b = base_arc.read().unwrap();
                        if b.role == deposits_core::ledger::LedgerRole::Operator
                            && deposits_core::acceptance::same_party(&b.state.operator_key, &our_id)
                            // The promoted base grows past the fork it came from (its
                            // QuorumAddMembers, its QuorumBegin): never put the fork back.
                            && b.next_sequence() >= resolved.next_sequence()
                        {
                            return Ok(false);
                        }
                        // The ledger has changed hands again since this fork won it.
                        if b.state.custody_start() > resolved.state.custody_start() {
                            return Ok(false);
                        }
                    }
                    // The base file is rewritten below from what we hold here. A fork of a long
                    // ledger holds only the in-memory window: take what lies before it from the
                    // base's own log first, or its LedgerOpen and the dispute's QuorumBegin (which
                    // consents and the acquisition rotation read) are gone from disk for good.
                    resolved.history = self.complete_history(ledger_id, resolved.history);
                    *base_arc.write().unwrap() = resolved;
                }
                Some(_) => return Ok(false), // base IS the fork Arc — already promoted
                None => {
                    // No base entry yet — register the fork Arc under the base key.
                    drop(ledgers);
                    self.ledgers
                        .lock()
                        .unwrap()
                        .insert(ledger_id.to_string(), fork_arc);
                }
            }
        }

        // Force a FULL rewrite of the base JSONL. `persist_ledger_to_disk` is
        // append-only and only re-emits the State/Role lines every ~100
        // appends — but we just replaced the base's entire ledger (new Role,
        // new State, a different history tail), so an append would leave the
        // stale joined-copy State/Role on disk and the next daemon start would
        // reload the pre-promotion ledger. Reset the append cursor so the
        // persist does a clean rewrite from the promoted ledger.
        self.forget_persisted(ledger_id);
        self.persist_ledger_to_disk(ledger_id)?;
        tracing::info!(
            "Promoted resolved dispute fork {} to operate base ledger {} as new custodian",
            &fork_key[..32.min(fork_key.len())],
            &ledger_id[..16.min(ledger_id.len())],
        );
        Ok(true)
    }

    /// Find the original (non-fork) entry for a ledger_id.
    pub fn find_original(&self, ledger_id: &str) -> Option<String> {
        let ledgers = self.ledgers.lock().unwrap();
        if ledgers.contains_key(ledger_id) {
            Some(ledger_id.to_string())
        } else {
            None
        }
    }

    /// Emit deposit balance metrics for monitoring
    ///
    /// Computes and emits the following metrics:
    /// - Total reserves balance across all ledgers (satoshis)
    /// - Total deposit balance under management (satoshis)
    /// - Per-ledger balance (satoshis)
    pub fn emit_deposit_metrics(&self) {
        let mut reserves_total: u64 = 0;
        let mut deposits_total: u64 = 0;

        let ledgers = self.ledgers.lock().unwrap();

        for (ledger_id, ledger_arc) in ledgers.iter() {
            let ledger = ledger_arc.read().unwrap();

            // Get reserves amount from the ledger state (in millisatoshis)
            let reserves_msats = ledger.state.reserves_amount;
            // Convert to satoshis for display (divide by 1000)
            let reserves_sats = reserves_msats / 1000;
            reserves_total += reserves_sats; // reserves_total is in sats for display

            // Get deposits amount from the ledger state (HashMap<DepositId, Deposit>)
            let deposits_msats = ledger
                .state
                .deposits
                .values()
                .map(|d| d.balance)
                .sum::<u64>();
            // Convert to satoshis (divide by 1000)
            let deposits_sats = deposits_msats / 1000;
            deposits_total += deposits_sats;

            // Emit per-ledger balance metric
            let ledger_total = reserves_sats + deposits_sats;
            metrics::set_ledger_deposit_balance_sats(ledger_id, ledger_total);

            // Emit per-deposit balances
            for (deposit_id, deposit) in ledger.state.deposits.iter() {
                let deposit_id_str = hex::encode(deposit_id);
                let deposit_sats = deposit.balance / 1000;
                metrics::set_deposit_balance_sats(&deposit_id_str, deposit_sats);
            }
        }

        // Emit totals
        metrics::set_reserves_balance_sats(reserves_total);
        metrics::set_total_deposit_balance_sats(deposits_total);

        tracing::debug!(
            "Deposit metrics: reserves={} sats, deposits={} sats",
            reserves_total,
            deposits_total
        );
    }

    /// Start periodic deposit metrics emission (every 60 seconds)
    ///
    /// Only runs if `DEPOSITS_ENABLE_METRICS_EMITTER=1` is set.
    /// This is a background thread that emits metrics without blocking.
    pub fn start_metrics_emitter(self: &Arc<Self>) {
        if !self.enable_metrics_emitter {
            tracing::debug!("Deposit metrics emitter is disabled");
            return;
        }

        tracing::info!("Starting deposit metrics emitter (every 60s)");

        let handler = self.clone();

        std::thread::spawn(move || {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(60));

                // Emit metrics
                handler.emit_deposit_metrics();
            }
        });
    }

    /// Save all ledgers to disk (full rewrite / compaction).
    /// Takes a snapshot under the mutex (fast), then writes synchronously.
    /// Records each ledger written through its snapshot's tip.
    fn save_ledgers_to_disk(&self) -> Result<(), String> {
        // Take a snapshot while holding the mutex (fast - just clones the data)
        let ledgers_snapshot = {
            let ledgers = self.ledgers.lock().unwrap();
            ledgers
                .iter()
                .map(|(id, arc)| {
                    let ledger = arc.read().unwrap();
                    (id.clone(), ledger.clone())
                })
                .collect::<Vec<_>>()
        };

        // Perform disk I/O synchronously after releasing the mutex.
        // This ensures the data is on disk before returning, which is critical
        // for CLI processes (the caller must not exit before the write completes).
        Self::save_ledgers_to_disk_impl(&ledgers_snapshot, &self.data_dir);

        // Record what we just wrote: each snapshot through its tip.
        let mut next = self.persisted_next_seq.lock().unwrap();
        let mut compaction = self.appends_since_compaction.lock().unwrap();
        let mut since_state = self.since_state_row.lock().unwrap();
        for (id, ledger) in &ledgers_snapshot {
            next.insert(id.clone(), Self::next_seq_after(&ledger.history));
            compaction.insert(id.clone(), 0);
            since_state.insert(id.clone(), (0, 0));
        }
        drop(since_state);

        // Update modtimes so discover_new_ledgers() doesn't re-read our own writes
        let ledgers_dir = self.data_dir.join("ledgers");
        let mut modtimes = self.last_file_modtimes.lock().unwrap();
        for (id, _) in &ledgers_snapshot {
            let path = ledgers_dir.join(format!("{}.jsonl", id));
            if let Ok(mtime) = path.metadata().and_then(|m| m.modified()) {
                modtimes.insert(id.clone(), mtime);
            }
        }

        Ok(())
    }

    /// Implementation of save_ledgers_to_disk (full rewrite / compaction)
    fn save_ledgers_to_disk_impl(ledgers: &[(String, Ledger)], data_dir: &PathBuf) {
        // Ensure data directory exists
        if !data_dir.exists() {
            if let Err(e) = fs::create_dir_all(data_dir) {
                tracing::error!("Failed to create data dir: {}", e);
                return;
            }
        }

        // Create ledgers subdirectory for JSONL files
        let ledgers_dir = data_dir.join("ledgers");
        if !ledgers_dir.exists() {
            if let Err(e) = fs::create_dir_all(&ledgers_dir) {
                tracing::error!("Failed to create ledgers dir: {}", e);
                return;
            }
        }

        let mut saved_count = 0;

        for (ledger_id, ledger) in ledgers.iter() {
            // Serialize to JSONL: first line is role, second is state, rest are updates
            let mut lines = Vec::with_capacity(2 + ledger.history.len());

            // First line: role
            let role_row = LedgerLogRow::Role { role: ledger.role };
            if let Ok(line) = serde_json::to_string(&role_row) {
                lines.push(line);
            }

            // Second line: current state
            let state_row = LedgerLogRow::State(ledger.state.clone());
            if let Ok(line) = serde_json::to_string(&state_row) {
                lines.push(line);
            }

            // Subsequent lines: each update
            for update in &ledger.history {
                let update_row = LedgerLogRow::Update(update.clone());
                if let Ok(line) = serde_json::to_string(&update_row) {
                    lines.push(line);
                }
            }

            // Write to file
            let ledger_file = ledgers_dir.join(format!("{}.jsonl", ledger_id));
            let contents = lines.join("\n");
            if let Err(e) = fs::write(&ledger_file, contents) {
                tracing::error!("Failed to write ledger file {}: {}", ledger_id, e);
                continue;
            }

            saved_count += 1;
        }

        if saved_count > 0 {
            tracing::debug!("Persisted {} ledgers", saved_count);
        }
    }

    /// Load ledgers from disk (supports both legacy JSON and new JSONL format)
    pub(crate) fn load_ledgers_from_disk(data_dir: &PathBuf) -> HashMap<String, Arc<RwLock<Ledger>>> {
        // First, check for new JSONL format directory
        let ledgers_dir = data_dir.join("ledgers");

        if ledgers_dir.exists() && ledgers_dir.is_dir() {
            // Load from new JSONL format
            return Self::load_ledgers_from_jsonl(&ledgers_dir);
        }

        // Fall back to legacy JSON format
        let ledgers_file = data_dir.join("ledgers.json");
        if !ledgers_file.exists() {
            return HashMap::new();
        }

        let contents = match fs::read_to_string(&ledgers_file) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("Failed to read ledgers file: {}", e);
                return HashMap::new();
            }
        };

        let entries: Vec<LedgerEntry> = match serde_json::from_str(&contents) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!("Failed to parse ledgers file: {}", e);
                return HashMap::new();
            }
        };

        let mut ledgers = HashMap::new();
        for entry in entries {
            ledgers.insert(entry.ledger_id, Arc::new(RwLock::new(entry.ledger)));
        }

        tracing::debug!("Loaded {} ledgers from legacy JSON", ledgers.len());
        ledgers
    }

    /// Load ledgers from new append-only JSONL format.
    ///
    /// File: `{ledger_id}.jsonl` where:
    ///  - First line: LedgerState (type: "State")
    ///  - Subsequent lines: SignedLedgerUpdate (type: "Update")
    ///
    /// Parse a single JSONL file into a Ledger.
    /// The highest `sequence_number` among the `Update` rows in the last few
    /// megabytes of a ledger log, without parsing the file. `None` when the tail
    /// holds no `Update` row (or the file cannot be read).
    fn tail_update_seq(path: &std::path::Path) -> Option<u64> {
        use std::io::{Read, Seek, SeekFrom};
        const TAIL: u64 = 8 * 1024 * 1024;
        let mut f = fs::File::open(path).ok()?;
        let len = f.metadata().ok()?.len();
        let from = len.saturating_sub(TAIL);
        f.seek(SeekFrom::Start(from)).ok()?;
        let mut buf = Vec::with_capacity((len - from) as usize);
        f.read_to_end(&mut buf).ok()?;
        let text = String::from_utf8_lossy(&buf);
        const KEY: &str = "\"sequence_number\":";
        text.lines()
            .filter(|l| l.starts_with("{\"type\":\"Update\""))
            .filter_map(|l| {
                let at = l.find(KEY)? + KEY.len();
                let digits: String = l[at..].chars().take_while(|c| c.is_ascii_digit()).collect();
                digits.parse().ok()
            })
            .max()
    }

    /// The share of a ledger log's last `TAIL` bytes taken by `State` rows. A
    /// soaked log is ~93% snapshots (a 6.4 MB row every ~100 appends against
    /// ~3.8 KB per update: ref2's 13.7 GB log of 389k updates, signet
    /// 2026-11-18), and after a strip it is one row in a mostly-update tail.
    fn tail_state_share(path: &std::path::Path) -> f64 {
        use std::io::{Read, Seek, SeekFrom};
        const TAIL: u64 = 64 * 1024 * 1024;
        let Ok(mut f) = fs::File::open(path) else {
            return 0.0;
        };
        let Ok(len) = f.metadata().map(|m| m.len()) else {
            return 0.0;
        };
        let from = len.saturating_sub(TAIL);
        if f.seek(SeekFrom::Start(from)).is_err() {
            return 0.0;
        }
        let mut buf = Vec::with_capacity((len - from) as usize);
        if f.read_to_end(&mut buf).is_err() || buf.is_empty() {
            return 0.0;
        }
        let state_bytes: usize = buf
            .split(|&b| b == b'\n')
            .filter(|l| l.starts_with(br#"{"type":"State""#))
            .map(|l| l.len())
            .sum();
        state_bytes as f64 / buf.len() as f64
    }

    /// Strip a log's superseded `State` rows while it is read for load: only
    /// when the log is past `STRIP_MIN_BYTES` and its tail is mostly snapshots.
    /// `DEPOSITS_KEEP_STATE_ROWS=1` turns it off.
    fn should_strip_state_rows(path: &std::path::Path) -> bool {
        const STRIP_MIN_BYTES: u64 = 256 * 1024 * 1024;
        if std::env::var("DEPOSITS_KEEP_STATE_ROWS").is_ok_and(|v| v == "1") {
            return false;
        }
        fs::metadata(path).is_ok_and(|m| m.len() >= STRIP_MIN_BYTES)
            && Self::tail_state_share(path) > 0.5
    }

    pub(crate) fn load_single_ledger_from_jsonl(
        ledger_id: &str,
        path: &std::path::Path,
    ) -> Option<Ledger> {
        Self::load_ledger_log(ledger_id, path, Self::should_strip_state_rows(path))
    }

    fn load_ledger_log(
        ledger_id: &str,
        path: &std::path::Path,
        strip_state_rows: bool,
    ) -> Option<Ledger> {
        use std::io::BufRead;
        let t_read = std::time::Instant::now();
        // Streamed, not read whole: a soaked ledger's log is ~10 GB.
        let reader = match fs::File::open(path) {
            Ok(f) => std::io::BufReader::with_capacity(1 << 20, f),
            Err(e) => {
                tracing::warn!("Failed to read ledger {}: {}", ledger_id, e);
                return None;
            }
        };
        // `State` rows are snapshots (~5 MB each on a soaked ledger, ~90% of the log) that the
        // replay below does not use while seq 0 is held: parsing every one took 122 of a 9.5 GB
        // log's 124 s load, and a soak node's restart 26 min (signet, 2026-11-15). Only the last
        // is kept, as text, and parsed only if the history has no seq 0.
        let mut last_state_line: Option<String> = None;

        let mut role: Option<LedgerRole> = None;
        let mut state: Option<LedgerState> = None;
        let mut updates: Vec<SignedLedgerUpdate> = Vec::new();
        let mut created_at: HashMap<[u8; 32], u64> = HashMap::new();
        let mut seen_sequences = std::collections::HashSet::new();
        // Main-chain operator pubkey. Established from the first update
        // (or seq 0's LedgerOpen if present). Updates from a different
        // operator_id are fork-branch artifacts — earlier daemon
        // versions sometimes persisted them into the main jsonl, which
        // poisoned subsequent reimports with `wrong previous_hash`
        // errors. Heal at load time by dropping them; the next
        // persist_ledger_to_disk rewrites the file without them.
        //
        // Fork-branch jsonls (compound key `<ledger_id>_<seq>_<peer>`,
        // length > 64) legitimately contain TWO operators: the
        // original operator up to last_valid_sequence, then the
        // disputant from there on. The filter would mis-fire there and
        // strip every disputant update, so it's disabled for the
        // fork-branch file format.
        //
        // EXCEPT across a custody transfer (DEP-06 Phase 4): `reimport_joined_ledger` adopts the
        // DisputeAcquire-bearing branch as the main chain, so a resolved ledger's log legitimately
        // continues under the winner's operator_id from the fork point on. Dropping that run
        // (ref6, 9e23c858, regtest 2026-11-20: 023d42a6's Enter/Arm/Yield/Arm/Acquire at seq
        // 13..17) put every restart back on the pre-dispute chain at seq 12 until the next
        // reimport, with the dispute's updates absent from `history`. [`custody_chain`] keeps a
        // foreign run only when it hash-chains onto the kept tail and carries the DisputeAcquire
        // naming its author; any other foreign update is still the artifact and is dropped.
        let is_fork_file = ledger_id.len() > 64;
        let mut raw_updates: Vec<SignedLedgerUpdate> = Vec::new();

        // Every reader of a log (this loader, `recovery`, `discover`) uses only its LAST
        // `State` row, so a copy keeping every other row in order and that one row is the same
        // log to all of them. Written beside the log in this same pass and renamed over it;
        // any failure keeps the original.
        let mut strip = if strip_state_rows {
            StateRowStrip::open(path)
        } else {
            None
        };
        let mut read_failed = false;
        let mut state_rows = 0usize;

        for line in reader.lines() {
            let line = match line {
                Ok(l) => l,
                Err(e) => {
                    tracing::warn!("Failed to read a line of {}: {}", ledger_id, e);
                    read_failed = true;
                    break;
                }
            };
            if line.trim().is_empty() {
                continue;
            }
            if line.starts_with(r#"{"type":"State""#) {
                state_rows += 1;
                last_state_line = Some(line);
                continue;
            }
            if let Some(w) = strip.as_mut() {
                w.row(&line);
            }

            match serde_json::from_str::<LedgerLogRow>(&line) {
                Ok(LedgerLogRow::Role { role: r }) => {
                    role = Some(r);
                }
                Ok(LedgerLogRow::State(s)) => {
                    state = Some(s);
                }
                Ok(LedgerLogRow::Update(u)) => {
                    if is_fork_file {
                        if seen_sequences.insert(u.sequence_number) {
                            updates.push(u);
                        }
                    } else {
                        raw_updates.push(u);
                    }
                }
                Ok(LedgerLogRow::CreatedAt { content_hash, ts }) => {
                    // Transport metadata (Nostr created_at). Last-wins so a
                    // later snapshot/append overrides an earlier value.
                    if let Ok(bytes) = hex::decode(&content_hash) {
                        if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                            created_at.insert(arr, ts);
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!("Failed to parse line in {}: {}", ledger_id, e);
                }
            }
        }

        if let Some(w) = strip.take() {
            if read_failed || state_rows < 2 {
                w.abandon();
            } else {
                match w.finish(last_state_line.as_deref()) {
                    Ok((before, after)) => tracing::info!(
                        "ledger log {}…: dropped {} superseded State rows, {} -> {} bytes",
                        &ledger_id[..16.min(ledger_id.len())],
                        state_rows - 1,
                        before,
                        after
                    ),
                    Err(e) => tracing::warn!(
                        "ledger log {}…: State-row strip abandoned: {}",
                        &ledger_id[..16.min(ledger_id.len())],
                        e
                    ),
                }
            }
        }

        let parsed_in = t_read.elapsed();
        let ledger_role = role.unwrap_or_else(|| {
            tracing::warn!(
                "Ledger {} missing role in JSONL, defaulting to Partner",
                ledger_id
            );
            LedgerRole::Partner
        });

        if !is_fork_file {
            let held = raw_updates.iter().map(|u| u.sequence_number).max();
            updates = custody_chain(ledger_id, sound_rows(ledger_id, raw_updates));
            // Without the genesis the state comes from a snapshot, which a forged end is part of.
            if updates.iter().map(|u| u.sequence_number).max() < held
                && updates.first().is_none_or(|u| u.sequence_number != 0)
            {
                tracing::error!(
                    "Ledger {}: its log ends in forged updates and has no genesis to replay \
                     from; not loaded, to be imported again",
                    ledger_id
                );
                return None;
            }
        }
        updates.sort_by_key(|u| u.sequence_number);
        // The replay below falls back to the State row when seq 0 is missing or is not a
        // LedgerOpen.
        let needs_state_row = updates
            .iter()
            .find(|u| u.sequence_number == 0)
            .is_none_or(|u| {
                use deposits_core::tlv::TlvDecode;
                !matches!(
                    deposits_core::messages::LedgerOperation::tlv_decode(&u.message),
                    Ok(deposits_core::messages::LedgerOperation::LedgerOpen { .. })
                )
            });
        if state.is_none() && needs_state_row {
            if let Some(line) = &last_state_line {
                match serde_json::from_str::<LedgerLogRow>(line) {
                    Ok(LedgerLogRow::State(s)) => state = Some(s),
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!("Failed to parse the State row of {}: {}", ledger_id, e)
                    }
                }
            }
        }

        // Trusting the persisted `State` row was the source of a real
        // bug: persist runs on every in-memory append, and an early
        // snapshot can be written *before* a late-arriving update at an
        // earlier sequence has been applied (e.g. op7's own
        // `QuorumAddMember` at seq 3 arriving after the snapshot was
        // written at seq 6). On load we'd then trust the stale snapshot
        // and only replay seq>state_sequence, which misses the late
        // update entirely and leaves quorum_members short — auto-dispute
        // and confiscation downstream silently exclude that member.
        //
        // Reconstruct from LedgerOpen (seq 0) instead. The State row is
        // informational only.
        use deposits_core::tlv::TlvDecode;
        let mut ledger_state = if let Some(seq0) = updates.iter().find(|u| u.sequence_number == 0) {
            match deposits_core::messages::LedgerOperation::tlv_decode(&seq0.message) {
                Ok(deposits_core::messages::LedgerOperation::LedgerOpen {
                    operator_id,
                    reserves_id,
                    genesis_block,
                    ..
                }) => LedgerState::new(operator_id, reserves_id, genesis_block),
                _ => {
                    tracing::warn!(
                        "Ledger {} seq 0 is not LedgerOpen — falling back to persisted State row",
                        ledger_id
                    );
                    state?
                }
            }
        } else {
            // No seq 0 in history (truncated). Fall back to the
            // persisted State row, with the same stale-snapshot caveat.
            match state {
                Some(s) => s,
                None => {
                    tracing::warn!("Ledger {} missing state and no LedgerOpen", ledger_id);
                    return None;
                }
            }
        };

        // Replay every update we have. For ledgers where seq 0 is
        // present we start with a fresh state and apply all updates;
        // for truncated histories we start from the persisted snapshot
        // and apply updates strictly past its sequence.
        let replay_after_seq: i64 = if updates.iter().any(|u| u.sequence_number == 0) {
            -1
        } else {
            ledger_state.sequence as i64
        };

        if let Some(last_update) = updates.last() {
            ledger_state.sequence = last_update.sequence_number;
            // Use chain_hash (SHA256(content_hash || operator_signature)) so the next
            // append_operation sets prev_hash = chain_hash, matching the protocol spec.
            ledger_state.chain_tip_hash = last_update.chain_hash();
        }

        let mut ledger = Ledger {
            state: ledger_state,
            protocol: Default::default(),
            role: ledger_role,
            history: updates,
            created_at,
            pre_quorum_begin: None,
            credits_dropped: Default::default(),
            payments_dropped: Default::default(),
            verified_checkpoint: Default::default(),
        };

        let ops_to_replay: Vec<_> = ledger
            .history
            .iter()
            .enumerate()
            .filter(|(_, u)| (u.sequence_number as i64) > replay_after_seq)
            .filter_map(|(i, u)| {
                match deposits_core::messages::LedgerOperation::tlv_decode(&u.message) {
                    Ok(op) => Some((
                        i,
                        u.sequence_number,
                        u.block_height,
                        u.content_hash,
                        (u.operator_id, u.chain_hash()),
                        op,
                    )),
                    Err(e) => {
                        tracing::warn!(
                            "Ledger {} seq {}: failed to decode operation for replay: {}",
                            ledger_id,
                            u.sequence_number,
                            e
                        );
                        None
                    }
                }
            })
            .collect();

        let t_replay = std::time::Instant::now();
        let mut replayed = 0u64;
        for (i, seq, height, content_hash, (recorded_by, chain_hash), operation) in &ops_to_replay {
            if !is_fork_file && ledger.protocol.under_cosigned.is_none() {
                if let Err(why) = deposits_core::acceptance::cosigned(
                    &ledger.state,
                    operation,
                    &ledger.history[*i],
                ) {
                    tracing::warn!(
                        "Ledger {}: our log holds an update its quorum did not cosign ({}). It \
                         stays, and we vouch for nothing that stands on it: no cosignature, no \
                         proof, no dispute",
                        ledger_id,
                        why
                    );
                    ledger.protocol.under_cosigned = Some(*seq);
                }
            }
            // The state before a QuorumBegin, for a member asked to sign its rungs after a
            // restart (Ledger::pre_quorum_begin; replay from genesis is not always possible).
            if matches!(
                operation,
                deposits_core::messages::LedgerOperation::QuorumBegin { .. }
            ) {
                ledger.pre_quorum_begin = Some((*seq, ledger.state.clone()));
            }
            let ctx = deposits_core::types::ApplyCtx {
                height: *height,
                seq: *seq,
                hash: *chain_hash,
                // DEP-23: a vault's record is recorded by a key of the vault, and folds by it
                operator: Some(*recorded_by),
            };
            if let Err(e) =
                deposits_core::types::with_apply_ctx(ctx, || ledger.apply_state_changes(operation))
            {
                tracing::warn!(
                    "Ledger {} seq {}: failed to replay state change: {}",
                    ledger_id,
                    seq,
                    e
                );
            } else {
                // As LedgerState::apply_update_in_place does after a QuorumBegin.
                if matches!(
                    operation,
                    deposits_core::messages::LedgerOperation::QuorumBegin { .. }
                ) {
                    ledger.state.note_quorum_begin(*height, *seq, *content_hash);
                }
                replayed += 1;
            }
        }

        tracing::info!(
            "[PROFILE] load {}…: read+parse {:?}, decode+replay {} ops {:?}",
            &ledger_id[..16.min(ledger_id.len())],
            parsed_in,
            replayed,
            t_replay.elapsed()
        );
        // Restore fork-branch ownership after reload.
        //
        // `parent_pubkey` marks who OPERATES a dispute fork; the dispute
        // pipeline (`initiate_confiscations`, `auto_lottery_claim_or_yield`,
        // `auto_reveal_on_confiscation`) all gate on
        // `parent_pubkey == our_node_id` to decide "this is my fork."
        // But `parent_pubkey` is only ever set imperatively by
        // `auto_arm_for_dispute_with_anchor` (in-memory) — no `apply()`
        // sets it, so a plain replay from the JSONL leaves it at the
        // original operator's key (the LedgerOpen default). After a
        // daemon restart mid-dispute, every dispute stage would then skip
        // the disputer's own fork and the confiscation/lottery/continue
        // arc would silently stall.
        //
        // Heal it here: a fork-branch file (`ledger_id.len() > 64`)
        // carries the disputer's DisputeEnter/DisputeArmed past
        // `last_valid_sequence`, authored under their own `operator_id`
        // (patched at arm time). The author of the first fork-branch
        // DisputeEnter/DisputeArmed is the fork owner.
        if is_fork_file {
            use deposits_core::messages::LedgerOperation;
            let fork_owner = ledger
                .history
                .iter()
                .find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
                    Ok(LedgerOperation::DisputeEnter { .. })
                    | Ok(LedgerOperation::DisputeArmed { .. }) => Some(u.operator_id),
                    _ => None,
                });
            if let Some(owner) = fork_owner {
                if ledger.state.parent_pubkey != owner {
                    tracing::debug!(
                        "Restored fork parent_pubkey for {} to {} (was {})",
                        ledger_id,
                        owner,
                        ledger.state.parent_pubkey
                    );
                    ledger.state.parent_pubkey = owner;
                }
            }
        }

        if replayed > 0 {
            tracing::debug!(
                "Loaded ledger {} with {} updates ({} state changes replayed)",
                ledger_id,
                ledger.history.len(),
                replayed
            );
        } else {
            tracing::debug!(
                "Loaded ledger {} with {} updates",
                ledger_id,
                ledger.history.len()
            );
        }

        if let Some(dir) = path.parent() {
            Self::attach_checkpoint(&mut ledger, ledger_id, dir);
        }
        Some(ledger)
    }

    fn checkpoint_path(ledgers_dir: &std::path::Path, ledger_id: &str) -> PathBuf {
        ledgers_dir.join(format!("{}.ckpt.json", ledger_id))
    }

    /// The verified checkpoint persisted beside a ledger's log, if its digest holds and it sits
    /// on this chain (the update at its sequence has its chain hash). The next checkpoint then
    /// replays forward from it, so a state reloaded from a snapshot row is itself checked.
    fn attach_checkpoint(ledger: &mut Ledger, ledger_id: &str, ledgers_dir: &std::path::Path) {
        use bitcoin::hashes::{sha256, Hash};
        let path = Self::checkpoint_path(ledgers_dir, ledger_id);
        let Ok(text) = fs::read_to_string(&path) else {
            return;
        };
        let parsed: Result<serde_json::Value, _> = serde_json::from_str(&text);
        let Ok(v) = parsed else { return };
        let (Some(seq), Some(hash_hex), Some(digest), Some(state_v)) = (
            v.get("seq").and_then(|x| x.as_u64()),
            v.get("chain_hash").and_then(|x| x.as_str()),
            v.get("digest").and_then(|x| x.as_str()),
            v.get("state"),
        ) else {
            return;
        };
        let Ok(state_bytes) = serde_json::to_vec(state_v) else {
            return;
        };
        if hex::encode(sha256::Hash::hash(&state_bytes).to_byte_array()) != digest {
            tracing::warn!(
                "checkpoint for {}…: digest mismatch, ignored",
                &ledger_id[..16.min(ledger_id.len())]
            );
            return;
        }
        let Ok(state) = serde_json::from_value::<LedgerState>(state_v.clone()) else {
            return;
        };
        let on_chain = ledger
            .history
            .iter()
            .find(|u| u.sequence_number == seq)
            .is_some_and(|u| hex::encode(u.chain_hash()) == hash_hex);
        if !on_chain || state.sequence != seq {
            tracing::warn!(
                "checkpoint for {}… at seq {} is not on this chain; ignored",
                &ledger_id[..16.min(ledger_id.len())],
                seq
            );
            return;
        }
        let mut chain_hash = [0u8; 32];
        if let Ok(b) = hex::decode(hash_hex) {
            if b.len() == 32 {
                chain_hash.copy_from_slice(&b);
            }
        }
        ledger.verified_checkpoint = Some(deposits_core::ledger::VerifiedCheckpoint {
            seq,
            chain_hash,
            state,
            bootstrapped: false,
        });
    }

    /// Log and persist what `Ledger::verify_checkpoint` did.
    pub fn note_checkpoint(
        &self,
        ledger_id: &str,
        outcome: &deposits_core::ledger::CheckpointOutcome,
        save: Option<&deposits_core::ledger::VerifiedCheckpoint>,
    ) {
        use deposits_core::ledger::CheckpointOutcome as C;
        let short = &ledger_id[..16.min(ledger_id.len())];
        match outcome {
            C::NotDue => return,
            C::Taken => tracing::debug!("checkpoint {}…: verified", short),
            C::Bootstrapped(why) => {
                tracing::info!(
                    "checkpoint {}…: first checkpoint taken from the live state ({})",
                    short,
                    why
                )
            }
            C::Mismatch => {
                metrics::record_checkpoint_mismatch();
                tracing::warn!(
                    "CHECKPOINT MISMATCH on {}… at seq {}: the live state differs from a replay; \
                     replaced by the replay (our fault, no one accused)",
                    short,
                    save.map_or(0, |c| c.seq)
                );
            }
            C::Unavailable(why) => tracing::warn!("checkpoint {}…: not taken ({})", short, why),
        }
        let Some(cp) = save else { return };
        use bitcoin::hashes::{sha256, Hash};
        let Ok(state_v) = serde_json::to_value(&cp.state) else {
            return;
        };
        let Ok(state_bytes) = serde_json::to_vec(&state_v) else {
            return;
        };
        let doc = serde_json::json!({
            "seq": cp.seq,
            "chain_hash": hex::encode(cp.chain_hash),
            "digest": hex::encode(sha256::Hash::hash(&state_bytes).to_byte_array()),
            "bootstrapped": cp.bootstrapped,
            "state": state_v,
        });
        let dir = self.data_dir.join("ledgers");
        let path = Self::checkpoint_path(&dir, ledger_id);
        let tmp = path.with_extension("tmp");
        if fs::write(&tmp, doc.to_string())
            .and_then(|_| fs::rename(&tmp, &path))
            .is_err()
        {
            tracing::warn!("checkpoint {}…: could not be written", short);
        }
    }

    fn load_ledgers_from_jsonl(ledgers_dir: &PathBuf) -> HashMap<String, Arc<RwLock<Ledger>>> {
        let t0 = std::time::Instant::now();
        let mut ledgers = HashMap::new();

        let entries = match fs::read_dir(ledgers_dir) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!("Failed to read ledgers directory: {}", e);
                return ledgers;
            }
        };

        let files: Vec<(String, PathBuf)> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("jsonl"))
            .filter_map(|p| {
                let id = p.file_stem().and_then(|s| s.to_str())?.to_string();
                Some((id, p))
            })
            .collect();
        // Eight workers drawing from one queue, largest log first: each load is independent,
        // and a soaked node's twelve ~10 GB logs loaded one after another took 26 min (signet,
        // 2026-11-15). Fixed chunks of eight waited on their slowest member: ref2's first
        // chunk held four 200 MB fork logs done at 130 s and four main logs that ran to 3294 s,
        // and the second chunk started only then (signet cold start, 2026-11-17).
        let mut files = files;
        files
            .sort_by_key(|(_, p)| std::cmp::Reverse(fs::metadata(p).map(|m| m.len()).unwrap_or(0)));
        let next = std::sync::atomic::AtomicUsize::new(0);
        let loaded: Vec<(String, Option<Ledger>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8.min(files.len()))
                .map(|_| {
                    scope.spawn(|| {
                        let mut out = Vec::new();
                        loop {
                            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let Some((id, path)) = files.get(i) else {
                                break;
                            };
                            out.push((id.clone(), Self::load_single_ledger_from_jsonl(id, path)));
                        }
                        out
                    })
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().ok())
                .flatten()
                .collect()
        });
        for (id, ledger) in loaded {
            if let Some(ledger) = ledger {
                ledgers.insert(id, Arc::new(RwLock::new(ledger)));
            }
        }

        let total_elapsed = t0.elapsed();
        if total_elapsed.as_millis() > 5 {
            tracing::info!(
                "[PROFILE] load_ledgers_from_jsonl: {} ledgers in {:?}",
                ledgers.len(),
                total_elapsed
            );
        } else {
            tracing::debug!("Loaded {} ledgers from JSONL", ledgers.len());
        }
        ledgers
    }

    /// Reload ledgers from disk, merging with in-memory state.
    ///
    /// This allows the daemon to pick up changes made by CLI processes.
    /// For each ledger:
    /// - If the disk version has more history entries, it wins
    /// - If the in-memory version has more, keep in-memory
    /// - New ledgers on disk are added to in-memory state
    ///
    /// Returns the number of ledgers that were updated.
    /// Discover new ledger files on disk that aren't already in memory.
    /// Does NOT re-parse existing ledgers — the daemon is the sole writer
    /// for ledgers it already knows about.
    pub fn discover_new_ledgers(&self) -> usize {
        let ledgers_dir = self.data_dir.join("ledgers");
        if !ledgers_dir.exists() {
            return 0;
        }

        // Collect only files whose modtime has changed (instead of all-or-nothing).
        // persist_ledger_to_disk() updates modtimes after writing, so our own writes
        // are excluded — only files modified by external processes (CLI) appear here.
        let changed_files: Vec<(String, PathBuf)> = {
            let modtimes = self.last_file_modtimes.lock().unwrap();
            let mut changed = Vec::new();
            if let Ok(entries) = fs::read_dir(&ledgers_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|s| s.to_str()) != Some("jsonl") {
                        continue;
                    }
                    let stem = match path.file_stem().and_then(|s| s.to_str()) {
                        Some(s) => s.to_string(),
                        None => continue,
                    };
                    let current_mtime = path.metadata().ok().and_then(|m| m.modified().ok());
                    match (modtimes.get(&stem), current_mtime) {
                        (Some(prev), Some(curr)) if *prev == curr => {}
                        _ => {
                            changed.push((stem, path));
                        }
                    }
                }
            }
            changed
        };

        if changed_files.is_empty() {
            return 0;
        }

        // Collect current in-memory tip sequences for changed ledgers only.
        // Use next_sequence() instead of history.len() because in-memory history
        // may be truncated (history.len()=2000 but actual tip=50000).
        let known: std::collections::HashMap<String, u64> = {
            let ledgers = self.ledgers.lock().unwrap();
            changed_files
                .iter()
                .filter_map(|(stem, _)| {
                    ledgers.get(stem).map(|arc| {
                        let l = arc.read().unwrap();
                        (stem.clone(), l.next_sequence())
                    })
                })
                .collect()
        };

        let t0 = std::time::Instant::now();
        let mut changes = 0;
        let mut new_updates: Vec<SignedLedgerUpdate> = Vec::new();

        // A known ledger is re-read only when its file runs past our tip. The
        // daemon is the only writer of the ledgers it knows, but some of its
        // own appends (the `CreatedAt` rows) change the mtime without going
        // through the bookkeeping above, and re-reading a deep ledger's log
        // (2 GB at 140k updates) took 25 s, under the ledgers lock, on every
        // other reload (signet soak, 2026-10-24). The tail holds the newest
        // `Update` rows, so it says whether the disk is ahead.
        //
        // Files are parsed before the ledgers lock is taken, not under it.
        let mut loaded: Vec<(String, Ledger)> = Vec::new();
        for (ledger_id, path) in &changed_files {
            if let Some(&mem_tip) = known.get(ledger_id) {
                match Self::tail_update_seq(path) {
                    Some(disk_last) if disk_last >= mem_tip => {}
                    _ => continue,
                }
            }
            if let Some(l) = Self::load_single_ledger_from_jsonl(ledger_id, path) {
                loaded.push((ledger_id.clone(), l));
            }
        }

        let mut ledgers = self.ledgers.lock().unwrap();
        let mut counts = self.persisted_next_seq.lock().unwrap();

        for (ledger_id, disk_ledger) in loaded {
            let disk_tip = disk_ledger.next_sequence();
            let disk_len = disk_ledger.history.len();
            // The tip as it is now: the ledger may have advanced while the file was parsed.
            let mem_tip = ledgers
                .get(&ledger_id)
                .map(|arc| arc.read().unwrap().next_sequence());

            if let Some(mem_tip) = mem_tip {
                // Existing ledger — update if disk has higher tip sequence
                if disk_tip > mem_tip {
                    tracing::debug!(
                        "Reloaded ledger {}... from disk (seq {} -> {}, {} entries)",
                        &ledger_id[..16.min(ledger_id.len())],
                        mem_tip,
                        disk_tip,
                        disk_len
                    );
                    // Add updates that are beyond our current tip
                    for update in disk_ledger.history.iter() {
                        if update.sequence_number >= mem_tip {
                            new_updates.push(update.clone());
                        }
                    }
                    let next = Self::next_seq_after(&disk_ledger.history);
                    ledgers.insert(ledger_id.clone(), Arc::new(RwLock::new(disk_ledger)));
                    counts.insert(ledger_id.clone(), next);
                    changes += 1;
                }
            } else {
                // New ledger — all updates are new
                tracing::debug!(
                    "Discovered new ledger {}... ({} entries)",
                    &ledger_id[..16.min(ledger_id.len())],
                    disk_len
                );
                for update in &disk_ledger.history {
                    new_updates.push(update.clone());
                }
                let next = Self::next_seq_after(&disk_ledger.history);
                ledgers.insert(ledger_id.clone(), Arc::new(RwLock::new(disk_ledger)));
                counts.insert(ledger_id.clone(), next);
                changes += 1;
            }
        }

        drop(counts);
        drop(ledgers);

        // Insert discovered updates into event store (outside ledgers lock)
        if !new_updates.is_empty() {
            let mut store = self.event_store.lock().unwrap();
            let mut inserted = 0usize;
            for update in new_updates {
                if store.insert(update) {
                    inserted += 1;
                }
            }
            if inserted > 0 {
                tracing::debug!(
                    "Event store: +{} events from disk (total {}, {} unknown)",
                    inserted,
                    store.len(),
                    store.unknown_count(),
                );
            }
        }

        // Update modification times for changed files
        {
            let mut modtimes = self.last_file_modtimes.lock().unwrap();
            for (stem, path) in &changed_files {
                if let Ok(mtime) = path.metadata().and_then(|m| m.modified()) {
                    modtimes.insert(stem.clone(), mtime);
                }
            }
        }

        let elapsed = t0.elapsed();
        if changes > 0 {
            tracing::debug!(
                "[PROFILE] discover_new_ledgers: {} changes in {:?} ({} files re-read)",
                changes,
                elapsed,
                changed_files.len()
            );
        } else if elapsed.as_millis() > 10 {
            tracing::debug!(
                "[PROFILE] discover_new_ledgers: no changes from {} files in {:?}",
                changed_files.len(),
                elapsed
            );
        }

        changes
    }

    /// Process an incoming message from a peer
    pub fn handle_message(
        &self,
        message: DepositsMessage,
        _sender: PublicKey,
    ) -> Result<(), Error> {
        // The legacy `DepositsMessage::LedgerUpdate(msg)` p2p dispatch
        // path has been deleted — production senders publish ledger
        // updates as Kind 9100 Nostr events, routed through
        // `LedgerActor`. Any DepositsMessage variant arriving here is
        // unhandled by design; log and drop.
        tracing::debug!("Unhandled message type: {:?}", message.message_type());
        Ok(())
    }

    /// Get pending events and clear the queue
    pub fn drain_events(&self) -> Vec<ProtocolEvent> {
        let mut events = self.events.lock().unwrap();
        std::mem::take(&mut *events)
    }

    /// Create or get a ledger for the given operator/reserves_id pair
    ///
    /// When creating a new ledger for our own operator, automatically adds
    /// LedgerOpen operation with the UTXO value as reserves_amount.
    pub fn get_or_create_ledger(
        &self,
        operator: PublicKey,
        reserves_address: String,
    ) -> Arc<RwLock<Ledger>> {
        self.get_or_create_ledger_with_outpoint(operator, reserves_address, None, None)
    }

    /// Get or create a ledger with a specific reserves balance and outpoint.
    ///
    /// If `reserves_balance` is Some, use that for the LedgerOpen reserves_amount
    /// instead of the total wallet reserves balance.
    ///
    /// If `outpoint` is Some, include it in the ledger_id computation so multiple
    /// reserves with the same address produce distinct ledger IDs.
    /// `split_msats` is `Some((reserves_msats, collateral_msats))`
    /// when the caller wants to override the LedgerOpen split. When
    /// `None`, the entire wallet reserves balance becomes
    /// `reserves_amount` and `collateral_amount = 0` (the legacy
    /// behaviour for partner-side ledger imports where no quorum
    /// will be activated).
    pub fn get_or_create_ledger_with_outpoint(
        &self,
        operator: PublicKey,
        reserves_address: String,
        split_msats: Option<(u64, u64)>,
        outpoint: Option<String>,
    ) -> Arc<RwLock<Ledger>> {
        self.try_get_or_create_ledger_with_outpoint(operator, reserves_address, split_msats, outpoint)
            .expect("the LedgerOpen of a new ledger of ours is signed")
    }

    /// [`Self::get_or_create_ledger_with_outpoint`], for a caller that can be refused: the signer
    /// may refuse the LedgerOpen of a ledger of ours (a signed mark of this very ledger, whose
    /// data dir is gone: its sequence 0 is used). The ledger is then not held, and the refusal
    /// is the error.
    pub fn try_get_or_create_ledger_with_outpoint(
        &self,
        operator: PublicKey,
        reserves_address: String,
        split_msats: Option<(u64, u64)>,
        outpoint: Option<String>,
    ) -> Result<Arc<RwLock<Ledger>>, String> {
        use deposits_core::types::LedgerState;

        // Get current block height for genesis_block
        let genesis_block = self.wallet.get_block_height().unwrap_or(0);

        // Compute ledger_id from genesis parameters.
        // When an outpoint is provided, include it in the computation so that
        // multiple reserves with the same address produce distinct ledger IDs.
        let ledger_id = if let Some(ref op) = outpoint {
            let combined = format!("{}#{}", reserves_address, op);
            let id_bytes = LedgerState::compute_ledger_id(&operator, &combined, genesis_block);
            hex::encode(id_bytes)
        } else {
            let id_bytes =
                LedgerState::compute_ledger_id(&operator, &reserves_address, genesis_block);
            hex::encode(id_bytes)
        };

        let mut ledgers = self.ledgers.lock().unwrap();
        let is_new = !ledgers.contains_key(&ledger_id);
        let ledger = ledgers
            .entry(ledger_id.clone())
            .or_insert_with(|| {
                let role = if self.is_me(&operator) {
                    deposits_core::LedgerRole::Operator
                } else {
                    deposits_core::LedgerRole::Partner
                };
                Arc::new(RwLock::new(Ledger::new(
                    operator,
                    reserves_address.clone(),
                    role,
                    vec![],
                    genesis_block,
                )))
            })
            .clone();

        // If we created a new ledger for ourselves, add initial operations
        if is_new && self.is_me(&operator) {
            // Resolve the LedgerOpen split. Caller-provided value
            // takes precedence; otherwise this is genesis mode with
            // zero on-chain commitment yet (the first QuorumBegin will
            // populate the real amounts).
            let (reserves_msats, collateral_msats) = split_msats.unwrap_or((0, 0));

            // Add LedgerOpen operation
            {
                let mut ledger_guard = ledger.write().unwrap();
                let operation = deposits_core::messages::LedgerOperation::LedgerOpen {
                    operator_id: operator,
                    reserves_id: reserves_address.clone(),
                    genesis_block,
                    reserves_amount: reserves_msats,
                    collateral_amount: collateral_msats,
                    // DEP-18: a new ledger is under the newest ruleset from its first update.
                    protocol_version: Some(deposits_core::ruleset::CURRENT.to_string()),
                };
                // DEP-02 §Block height and hash: even the genesis names its block.
                let genesis_hash = self.wallet.get_block_hash().unwrap_or([0u8; 32]);
                if let Err(e) =
                    ledger_guard.append_operation_with_block(operation, genesis_block, genesis_hash)
                {
                    tracing::error!("Failed to append LedgerOpen: {:?}", e);
                } else if let Err(e) = self.sign_ledger_update(&mut ledger_guard) {
                    drop(ledger_guard);
                    ledgers.remove(&ledger_id);
                    return Err(format!(
                        "ledger {} is not opened: its LedgerOpen was not signed: {e}",
                        &ledger_id[..16.min(ledger_id.len())]
                    ));
                }
            }

            // Save to disk
            drop(ledgers); // Release lock before saving
            if let Err(e) = self.persist_ledger_to_disk(&ledger_id) {
                tracing::error!("Failed to save ledgers after creation: {}", e);
            }
        } else if is_new {
            // New ledger for a partner, just save
            drop(ledgers);
            if let Err(e) = self.persist_ledger_to_disk(&ledger_id) {
                tracing::error!("Failed to save ledgers after creation: {}", e);
            }
        }

        Ok(ledger)
    }

    /// Read the chain tip (last sequence_number and content_hash) from the JSONL file on disk.
    ///
    /// Returns None if the file doesn't exist or has no Update lines.
    pub fn read_disk_chain_tip(&self, ledger_id: &str) -> Option<(u64, [u8; 32])> {
        let ledger_file = self
            .data_dir
            .join("ledgers")
            .join(format!("{}.jsonl", ledger_id));
        let contents = fs::read_to_string(&ledger_file).ok()?;

        let mut best_seq: Option<u64> = None;
        let mut best_hash = [0u8; 32];

        for line in contents.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(LedgerLogRow::Update(u)) = serde_json::from_str::<LedgerLogRow>(line) {
                match best_seq {
                    None => {
                        best_seq = Some(u.sequence_number);
                        best_hash = u.content_hash;
                    }
                    Some(s) if u.sequence_number > s => {
                        best_seq = Some(u.sequence_number);
                        best_hash = u.content_hash;
                    }
                    _ => {}
                }
            }
        }

        best_seq.map(|s| (s, best_hash))
    }

    /// Read the FULL persisted update chain for a ledger from its append-only
    /// JSONL log on disk, in sequence order.
    ///
    /// The in-memory `Ledger::history` is truncated to the most recent
    /// [`Self::history_retain`] entries (a RAM optimization). The JSONL on disk,
    /// however, holds the entire chain — including the genesis `LedgerOpen`
    /// (seq 0) and the early `QuorumBegin`. Callers that need the whole chain
    /// (e.g. ledger healing, which must re-publish the old span the relay
    /// dropped) read from here rather than from the truncated `Vec`.
    ///
    /// Returns the updates de-duplicated by `content_hash` (a compacted log may
    /// legitimately contain the same update in both a State-snapshot region and
    /// a later append region) and sorted ascending by `sequence_number` so the
    /// result is a clean, oldest-first chain. Returns `None` if the file is
    /// missing or unreadable (so callers can fall back to in-memory history);
    /// returns `Some(empty)` only if the file exists but has no `Update` rows.
    /// `history` (in memory, capped at [`Self::history_retain`] entries) completed from the disk
    /// log when it no longer starts at the genesis `LedgerOpen`. A check that reads the genesis
    /// (the operator a vault's reserves are built for) or an old `QuorumBegin` needs the whole
    /// chain: on a ledger past 50k updates every reference member refused a rotating
    /// `QuorumBegin` with "governing QuorumBegin or LedgerOpen missing" (signet soak, 2026-10-23).
    pub fn complete_history(
        &self,
        ledger_id: &str,
        history: Vec<SignedLedgerUpdate>,
    ) -> Vec<SignedLedgerUpdate> {
        let Some(first) = history.first().map(|u| u.sequence_number) else {
            return history;
        };
        if first == 0 {
            return history;
        }
        #[cfg(test)]
        self.whole_reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        match self.read_persisted_history_prefix(ledger_id, first) {
            Some(mut older) => {
                older.retain(|u| u.sequence_number < first);
                older.extend(history);
                // A log written across a custody change can hold the deposed operator's updates
                // past the fork point beside the winner's at the same sequences.
                let linked = older.windows(2).all(|w| {
                    w[0].operator_id == w[1].operator_id || w[1].previous_hash == w[0].chain_hash()
                });
                if linked {
                    older
                } else {
                    self.chain_below(ledger_id, &older, first).unwrap_or(older)
                }
            }
            None => history,
        }
    }

    /// Our replica of `ledger_id`, whole ([`Self::complete_history`]); empty if we hold none. What a
    /// judge reads: one that read memory alone found no LedgerOpen on a ledger longer than it, and
    /// called honest confiscations of ledgers A and C thefts (signet rehearsal, 2026-12-17).
    pub(crate) fn whole_replica(&self, ledger_id: &str) -> Vec<SignedLedgerUpdate> {
        let Some(l) = self.ledgers.lock().unwrap().get(ledger_id).cloned() else {
            return Vec::new();
        };
        let held = l.read().unwrap().history.clone();
        self.complete_history(ledger_id, held)
    }

    /// The first update of our replica of `ledger_id`, in memory or in the log (its first row).
    pub(crate) fn ledger_open(&self, ledger_id: &str) -> Vec<SignedLedgerUpdate> {
        let Some(l) = self.ledgers.lock().unwrap().get(ledger_id).cloned() else {
            return Vec::new();
        };
        let first = l.read().unwrap().history.first().cloned();
        match first {
            Some(u) if u.sequence_number > 0 => self
                .read_persisted_history_prefix(ledger_id, 1)
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| vec![u]),
            u => u.into_iter().collect(),
        }
    }

    /// Every `QuorumBegin` of our replica of `ledger_id`, oldest first, also those older than the
    /// in-memory history.
    pub(crate) fn quorum_begins_held(&self, ledger_id: &str) -> Vec<SignedLedgerUpdate> {
        use deposits_core::vault_spend::{op_is, QUORUM_BEGIN};
        let mut qbs = self.custody_rows_held(ledger_id);
        qbs.retain(|u| op_is(&u.message, QUORUM_BEGIN));
        qbs.dedup_by_key(|u| u.sequence_number);
        qbs
    }

    /// `history` (in memory, capped) with, before it, what decides whose the ledger is and which
    /// vault it has: the `LedgerOpen`, every `QuorumBegin` and every dispute's rows of its own
    /// chain. For a check that reads nothing else. [`Self::complete_history`] parses the whole log
    /// for it: 57 to 79 s for one of 3.3 GB, at every request to cosign a rotation, while the
    /// operator waits 30 s and the ledger's other requests wait behind it (signet rehearsal,
    /// 2026-12-17).
    pub(crate) fn custody_history(
        &self,
        ledger_id: &str,
        history: Vec<SignedLedgerUpdate>,
    ) -> Vec<SignedLedgerUpdate> {
        let first = match history.first().map(|u| u.sequence_number) {
            None | Some(0) => return history,
            Some(first) => first,
        };
        let mut all = self.custody_rows_held(ledger_id);
        all.retain(|u| u.sequence_number < first);
        let below = all.len();
        all.extend(history);
        // A log written across a custody change holds the deposed operator's rows too.
        let Some(custody) = deposits_core::custody::Custody::of(&all) else {
            return all;
        };
        // A custodian that has seated no quorum yet is not among them: it wrote what is in memory.
        let tip = all.last().map(|u| u.operator_id);
        let unseated = tip.filter(|by| !deposits_core::acceptance::same_party(by, &custody.operator()));
        let mut at = 0;
        all.retain(|u| {
            at += 1;
            at > below || custody.on_chain(u) || unseated == Some(u.operator_id)
        });
        all
    }

    /// The rows of our replica of `ledger_id` that [`Self::custody_history`] keeps, oldest first.
    /// The log is read when a ledger longer than the in-memory history is first asked about, and
    /// again only if updates left memory unseen.
    fn custody_rows_held(&self, ledger_id: &str) -> Vec<SignedLedgerUpdate> {
        let Some(l) = self.ledgers.lock().unwrap().get(ledger_id).cloned() else {
            return Vec::new();
        };
        let (first, next, recent) = {
            let l = l.read().unwrap();
            let rows = l.history.iter().filter(|u| is_custody_row(&u.message));
            (
                l.history.first().map_or(0, |u| u.sequence_number),
                Self::next_seq_after(&l.history),
                rows.cloned().collect::<Vec<_>>(),
            )
        };
        if first == 0 {
            return recent;
        }
        let known = self.old_custody_rows.lock().unwrap().get(ledger_id).cloned();
        let (below, mut rows) = match known.filter(|(below, _)| *below >= first) {
            Some(k) => k,
            None => match Self::read_persisted_custody_rows_at(&self.data_dir, ledger_id, first) {
                Some(old) => (first, old),
                None => return recent,
            },
        };
        rows.extend(recent.into_iter().filter(|u| u.sequence_number >= below));
        self.old_custody_rows
            .lock()
            .unwrap()
            .insert(ledger_id.to_string(), (next, rows.clone()));
        rows
    }

    /// [`Self::complete_history`] of `held`, our in-memory updates below `seq`. When more than the
    /// in-memory window has followed `seq`, nothing below it is in memory and `held` is empty: the
    /// whole of it is on disk, not missing.
    pub fn complete_history_below(
        &self,
        ledger_id: &str,
        seq: u64,
        held: Vec<SignedLedgerUpdate>,
    ) -> Vec<SignedLedgerUpdate> {
        if !held.is_empty() {
            return self.complete_history(ledger_id, held);
        }
        let mut below = self
            .read_persisted_history_prefix(ledger_id, seq)
            .unwrap_or_default();
        below.retain(|u| u.sequence_number < seq);
        below
    }

    /// `completed` with its part below `first` re-read from the log by hash links, back from its
    /// update at `first`; `None` when the log lacks a link.
    fn chain_below(
        &self,
        ledger_id: &str,
        completed: &[SignedLedgerUpdate],
        first: u64,
    ) -> Option<Vec<SignedLedgerUpdate>> {
        let mut by_hash: HashMap<[u8; 32], SignedLedgerUpdate> =
            Self::read_persisted_history_at(&self.data_dir, ledger_id)?
            .into_iter()
            .filter(|u| u.sequence_number < first)
            .map(|u| (u.chain_hash(), u))
            .collect();
        let held = completed.partition_point(|u| u.sequence_number < first);
        let mut chain: Vec<SignedLedgerUpdate> = completed[held..].iter().rev().cloned().collect();
        while chain.last()?.sequence_number > 0 {
            let parent = by_hash.remove(&chain.last()?.previous_hash)?;
            chain.push(parent);
        }
        chain.reverse();
        Some(chain)
    }

    /// The ledger state just before sequence `seq`, from the disk log: the latest `State`
    /// snapshot row below it, advanced by the updates between. `None` when the log holds no such
    /// snapshot or a gap follows it. A member signing a rotation's rungs after a restart needs
    /// the state from before the `QuorumBegin`, and a replay from genesis is not possible on a
    /// compacted log (the snapshot kept at apply, `Ledger::pre_quorum_begin`, is in memory only).
    pub fn persisted_state_before(&self, ledger_id: &str, seq: u64) -> Option<LedgerState> {
        use std::io::BufRead;
        fn field(line: &str, key: &str) -> Option<u64> {
            let at = line.find(key)? + key.len();
            let digits: String = line[at..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            digits.parse().ok()
        }
        let ledger_file = self
            .data_dir
            .join("ledgers")
            .join(format!("{}.jsonl", ledger_id));
        let reader = std::io::BufReader::new(fs::File::open(&ledger_file).ok()?);
        let mut best: Option<(u64, String)> = None;
        let mut updates: std::collections::BTreeMap<u64, String> = Default::default();
        let window = seq.saturating_sub(5_000);
        for line in reader.lines() {
            let line = line.ok()?;
            if line.starts_with("{\"type\":\"State\"") {
                if let Some(s) = field(&line, "\"sequence\":") {
                    if s < seq && best.as_ref().is_none_or(|(b, _)| s > *b) {
                        best = Some((s, line));
                    }
                }
            } else if line.starts_with("{\"type\":\"Update\"") {
                if let Some(n) = field(&line, "\"sequence_number\":") {
                    if n < seq && n >= window {
                        updates.entry(n).or_insert(line);
                    }
                }
            }
        }
        let (from, state_line) = best?;
        let LedgerLogRow::State(mut state) =
            serde_json::from_str::<LedgerLogRow>(&state_line).ok()?
        else {
            return None;
        };
        for n in (from + 1)..seq {
            let LedgerLogRow::Update(u) =
                serde_json::from_str::<LedgerLogRow>(updates.get(&n)?).ok()?
            else {
                return None;
            };
            state.apply_update_in_place(&u).ok()?;
        }
        Some(state)
    }

    pub fn read_persisted_history(&self, ledger_id: &str) -> Option<Vec<SignedLedgerUpdate>> {
        Self::read_persisted_history_at(&self.data_dir, ledger_id)
    }

    /// Static core of [`Self::read_persisted_history`]: parse the ledger's
    /// `{data_dir}/ledgers/{ledger_id}.jsonl` into a de-duplicated,
    /// sequence-ordered chain. Split out so it can be unit-tested against a
    /// temp dir without constructing a full [`DepositsHandler`].
    pub fn read_persisted_history_at(
        data_dir: &std::path::Path,
        ledger_id: &str,
    ) -> Option<Vec<SignedLedgerUpdate>> {
        let ledger_file = data_dir
            .join("ledgers")
            .join(format!("{}.jsonl", ledger_id));
        let contents = fs::read_to_string(&ledger_file).ok()?;

        let mut by_hash: HashMap<[u8; 32], SignedLedgerUpdate> = HashMap::new();
        for line in contents.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(LedgerLogRow::Update(u)) = serde_json::from_str::<LedgerLogRow>(line) {
                by_hash.entry(u.chain_hash()).or_insert(u);
            }
        }

        let mut updates: Vec<SignedLedgerUpdate> = by_hash.into_values().collect();
        updates.sort_by_key(|u| u.sequence_number);
        if ledger_id.len() <= 64 {
            updates = sound_rows(ledger_id, updates);
        }
        Some(updates)
    }

    /// The `QuorumBegin` updates of a ledger's persisted log with sequence in `(after, below)`,
    /// in sequence order, one per sequence.
    ///
    /// The in-memory history is capped at [`Self::HISTORY_RETAIN`] updates, so a question about
    /// a rotation older than that (the expiry stand-down's "a QuorumBegin after our fork point
    /// whose spend confirmed", `expiry_watch`) cannot be answered from RAM. Streams the log and
    /// decodes only the rows whose message is a `QuorumBegin` ([`QUORUM_BEGIN_ROW_MARK`]), so a
    /// 2 GB log costs one sequential read and a handful of decodes, not a full parse.
    pub fn read_persisted_quorum_begins_at(
        data_dir: &std::path::Path,
        ledger_id: &str,
        after: u64,
        below: u64,
    ) -> Option<Vec<SignedLedgerUpdate>> {
        let rows = Self::read_persisted_ops_at(data_dir, ledger_id, &[12])?;
        let mut by_seq: std::collections::BTreeMap<u64, SignedLedgerUpdate> = Default::default();
        for u in rows {
            if u.sequence_number > after && u.sequence_number < below {
                by_seq.entry(u.sequence_number).or_insert(u);
            }
        }
        Some(by_seq.into_values().collect())
    }

    /// The rows below sequence `below` that [`is_custody_row`] names, by sequence, in the log's order
    /// where two share one. Streamed and pre-filtered as [`Self::read_persisted_quorum_begins_at`].
    pub(crate) fn read_persisted_custody_rows_at(
        data_dir: &std::path::Path,
        ledger_id: &str,
        below: u64,
    ) -> Option<Vec<SignedLedgerUpdate>> {
        use std::io::BufRead;
        let ledger_file = data_dir.join("ledgers").join(format!("{}.jsonl", ledger_id));
        let mut reader =
            std::io::BufReader::with_capacity(1 << 20, fs::File::open(&ledger_file).ok()?);
        let (mut rows, mut seen, mut line) = (Vec::new(), std::collections::HashSet::new(), String::new());
        while reader.read_line(&mut line).ok()? > 0 {
            if line.starts_with("{\"type\":\"Update\"") && is_custody_line(&line) {
                if let Ok(LedgerLogRow::Update(u)) = serde_json::from_str::<LedgerLogRow>(&line) {
                    if u.sequence_number < below
                        && is_custody_row(&u.message)
                        && u.verify_authentic().is_ok()
                        && seen.insert(u.chain_hash())
                    {
                        rows.push(u);
                    }
                }
            }
            line.clear();
        }
        rows.sort_by_key(|u: &SignedLedgerUpdate| u.sequence_number);
        Some(rows)
    }

    /// The authentic updates of a ledger's persisted log whose operation is one of `ops` (by
    /// discriminant), in the log's order: one sequential read, decoding only those rows
    /// ([`QUORUM_BEGIN_ROW_MARK`]).
    pub fn read_persisted_ops_at(
        data_dir: &std::path::Path,
        ledger_id: &str,
        ops: &[u8],
    ) -> Option<Vec<SignedLedgerUpdate>> {
        let log = format!("{}.jsonl", ledger_id);
        Self::read_persisted_rows_at(&data_dir.join("ledgers").join(log), ops, &[])
    }

    /// The authentic updates of the log `ledger_file` whose operation is one of `ops`, or whose
    /// sequence is one of `seqs`.
    pub fn read_persisted_rows_at(
        ledger_file: &std::path::Path,
        ops: &[u8],
        seqs: &[u64],
    ) -> Option<Vec<SignedLedgerUpdate>> {
        use deposits_core::messages::LedgerOperation;
        use deposits_core::tlv::TlvDecode;
        use std::io::BufRead;
        let mut marks: Vec<String> =
            ops.iter().map(|o| format!("\"message\":[0,1,{o},")).collect();
        marks.extend(seqs.iter().map(|n| format!("\"sequence_number\":{n},")));
        let reader = std::io::BufReader::new(fs::File::open(ledger_file).ok()?);
        let mut out = Vec::new();
        for line in reader.lines() {
            let line = line.ok()?;
            if !line.starts_with("{\"type\":\"Update\"") || !marks.iter().any(|m| line.contains(m)) {
                continue;
            }
            if let Ok(LedgerLogRow::Update(u)) = serde_json::from_str::<LedgerLogRow>(&line) {
                let op = LedgerOperation::tlv_decode(&u.message);
                if (seqs.contains(&u.sequence_number)
                    || op.is_ok_and(|o| ops.contains(&o.discriminant())))
                    && u.verify_authentic().is_ok()
                {
                    out.push(u);
                }
            }
        }
        Some(out)
    }

    /// The first `n` updates (sequence 0..n) of a ledger's persisted chain,
    /// in order, reading the JSONL only as far as it must.
    ///
    /// [`Self::read_persisted_history`] reads and parses the whole file, which
    /// for a busy ledger is gigabytes (2.1 GB for a 141k-update ledger on the
    /// cl-deposits devnet): 20 s and as much RAM per call. The genesis prefix
    /// sits at the top of an append-only log, so stream it, parse only
    /// `Update` rows, and stop once 0..n are all present. A log whose early
    /// updates are scattered (compaction) is read to the end, as before.
    pub fn read_persisted_history_prefix(
        &self,
        ledger_id: &str,
        n: u64,
    ) -> Option<Vec<SignedLedgerUpdate>> {
        Self::read_persisted_history_prefix_at(&self.data_dir, ledger_id, n)
    }

    /// Static core of [`Self::read_persisted_history_prefix`], for tests.
    pub fn read_persisted_history_prefix_at(
        data_dir: &std::path::Path,
        ledger_id: &str,
        n: u64,
    ) -> Option<Vec<SignedLedgerUpdate>> {
        use std::io::BufRead;
        let ledger_file = data_dir
            .join("ledgers")
            .join(format!("{}.jsonl", ledger_id));
        let reader = std::io::BufReader::new(fs::File::open(&ledger_file).ok()?);
        let mut by_seq: std::collections::BTreeMap<u64, SignedLedgerUpdate> = Default::default();
        for line in reader.lines() {
            let line = line.ok()?;
            if !line.starts_with("{\"type\":\"Update\"") {
                continue;
            }
            if let Ok(LedgerLogRow::Update(u)) = serde_json::from_str::<LedgerLogRow>(&line) {
                if u.sequence_number < n {
                    // the first at its sequence, unless it is forged (see `sound_rows`)
                    match by_seq.entry(u.sequence_number) {
                        std::collections::btree_map::Entry::Vacant(e) => {
                            e.insert(u);
                        }
                        std::collections::btree_map::Entry::Occupied(mut e) => {
                            if e.get().chain_hash() != u.chain_hash()
                                && e.get().verify_authentic().is_err()
                            {
                                e.insert(u);
                            }
                        }
                    }
                    // Genuine rows after a forged end are further on.
                    let ended = |u: &SignedLedgerUpdate| u.verify_authentic().is_ok();
                    if by_seq.len() as u64 == n && by_seq.values().last().is_some_and(ended) {
                        break;
                    }
                }
            }
        }
        Some(by_seq.into_values().collect())
    }

    /// Append accepted updates to `{data_dir}/ledgers/{ledger_id}.jsonl` in the
    /// same append-only `LedgerLogRow::Update` format the daemon persists —
    /// deduped by `content_hash` against what the file already holds, and NEVER
    /// truncating the file (a fork-branch key gets its own file). Returns the
    /// number of new rows written.
    ///
    /// This is the durable-write half of the `archive` subcommand's reuse of the
    /// daemon's persistence: the file it produces is byte-compatible with
    /// [`Self::read_persisted_history_at`], so a diff/backfill pass round-trips
    /// through the exact same reader the daemon's healer uses. The `Update`
    /// variant is private to this module, so the archivist writes through here
    /// rather than re-deriving the JSONL shape.
    ///
    /// Safety: only ever appends the rows handed to it. The archivist only hands
    /// it updates that have already passed [`crate::node_cli::archive`]'s
    /// quorum-cosig + hash-chain validation, so a compromised relay can never
    /// get uncosigned/forged bytes into the archive through this path.
    pub fn archive_append_updates_at(
        data_dir: &std::path::Path,
        ledger_id: &str,
        updates: &[SignedLedgerUpdate],
    ) -> std::io::Result<usize> {
        use std::io::Write;

        let ledgers_dir = data_dir.join("ledgers");
        fs::create_dir_all(&ledgers_dir)?;
        let ledger_file = ledgers_dir.join(format!("{}.jsonl", ledger_id));

        // Dedup against what's already on disk (append-only, so we never rewrite
        // or drop existing rows) — matches the daemon's content_hash dedup.
        let existing: std::collections::HashSet<[u8; 32]> =
            Self::read_persisted_history_at(data_dir, ledger_id)
                .unwrap_or_default()
                .iter()
                .map(|u| u.content_hash)
                .collect();

        let to_write: Vec<&SignedLedgerUpdate> = updates
            .iter()
            .filter(|u| !existing.contains(&u.content_hash))
            .collect();
        if to_write.is_empty() {
            return Ok(0);
        }

        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&ledger_file)?;
        let mut writer = std::io::BufWriter::new(file);
        let mut written = 0usize;
        for update in to_write {
            let row = LedgerLogRow::Update((*update).clone());
            let line = serde_json::to_string(&row)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            writeln!(writer, "{}", line)?;
            written += 1;
        }
        writer.flush()?;
        Ok(written)
    }

    /// Insert a signed ledger update into the event store.
    /// Returns true if the event was new (not a duplicate).
    pub fn insert_event(&self, update: &SignedLedgerUpdate) -> bool {
        let t0 = std::time::Instant::now();
        let mut store = self.event_store.lock().unwrap();
        let is_new = store.insert(update.clone());
        let elapsed = t0.elapsed();
        crate::metrics::record_insert_event_duration(elapsed);
        is_new
    }

    /// Record (and durably persist) the Nostr `created_at` of the kind:9100
    /// event for `content_hash` on `ledger_id`. Writes to three places:
    ///   1. the in-memory `EventStore` (live cache the resync path reads), and
    ///   2. the owning `Ledger`'s `created_at` map (the carrier that travels
    ///      with the ledger clone into the persist thread + full-write
    ///      snapshots), and
    ///   3. an incremental `CreatedAt` jsonl row on disk so the timestamp
    ///      survives an immediate restart, not just the next compaction.
    /// First-write-wins per hash, matching `EventStore::record_created_at`.
    pub fn record_created_at(&self, ledger_id: &str, content_hash: [u8; 32], ts: u64) {
        // 1. Live cache for resync.
        self.event_store
            .lock()
            .unwrap()
            .record_created_at(&content_hash, ts);

        // 2. Persistence carrier on the ledger. Skip the disk append if this
        //    hash was already recorded (idempotent re-broadcast).
        let newly_recorded = {
            let ledgers = self.ledgers.lock().unwrap();
            match ledgers.get(ledger_id) {
                Some(arc) => {
                    let mut ledger = arc.write().unwrap();
                    if let std::collections::hash_map::Entry::Vacant(e) =
                        ledger.created_at.entry(content_hash)
                    {
                        e.insert(ts);
                        true
                    } else {
                        false
                    }
                }
                None => false,
            }
        };

        // 3. Durable incremental row (outside the ledgers lock).
        if newly_recorded {
            Self::append_created_at_to_disk(ledger_id, &content_hash, ts, &self.data_dir);
        }
    }

    /// Persist a specific ledger to disk using append-only strategy.
    ///
    /// On first save (or when no tracking exists), does a full rewrite.
    /// On subsequent saves, only appends new Update lines to the JSONL file.
    /// State line is written every 100 appends (not every time) to reduce file bloat.
    /// Full compaction (rewrite) triggers every 1000 appends to cap file size.
    #[tracing::instrument(name = "persist_ledger_to_disk", skip(self), fields(ledger = &ledger_id[..16.min(ledger_id.len())]))]
    pub fn persist_ledger_to_disk(&self, ledger_id: &str) -> Result<(), String> {
        self.persist_ledger_durable(ledger_id, false)
    }

    /// Persist `ledger_id`, reporting any write failure; with `sync`, fsync'd before returning.
    /// Write-ahead (DEP-02 §Signing): an update we signed is persisted through this, and
    /// published only when it returns `Ok`.
    pub fn persist_ledger_durable(&self, ledger_id: &str, sync: bool) -> Result<(), String> {
        // One persist at a time for this ledger, held across the I/O. Only
        // persists take it, and a persist takes no other lock while holding a
        // ledger lock, so it cannot deadlock with compaction or the actor.
        let persist_lock = self
            .persist_locks
            .lock()
            .unwrap()
            .entry(ledger_id.to_string())
            .or_default()
            .clone();
        let _persisting = persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.persist_locked(ledger_id, sync)
    }

    /// [`Self::persist_ledger_durable`], for a caller holding the ledger's persist lock.
    fn persist_locked(&self, ledger_id: &str, sync: bool) -> Result<(), String> {
        let t0 = std::time::Instant::now();
        let next_seq = self
            .persisted_next_seq
            .lock()
            .unwrap()
            .get(ledger_id)
            .copied();

        // Get Arc clone
        let ledger_arc = {
            let ledgers = self.ledgers.lock().unwrap();
            ledgers
                .get(ledger_id)
                .ok_or_else(|| format!("Ledger not found: {}", ledger_id))?
                .clone()
        };

        if next_seq.is_none() {
            // First save — write State + the FULL in-memory history to disk.
            //
            // DURABILITY: the on-disk JSONL must hold the complete chain. In
            // the common case first-save runs on a fresh, small ledger whose
            // in-memory `history` IS the full chain, so `retain=None` (write
            // everything) is exactly right. On the reload path the append
            // cursor is initialized past the loaded tip (see `Self::new`), so
            // this branch only fires when the file has never been written —
            // never after a truncating reload — or when a caller replaced the
            // chain and asked for a rewrite (`forget_persisted`). Writing the
            // untruncated history here is what keeps genesis/QuorumBegin
            // durable from the start.
            let ledger = ledger_arc.read().unwrap();
            let history_len = ledger.history.len();
            let written_next = Self::next_seq_after(&ledger.history);
            Self::save_ledger_to_disk_checked(ledger_id, &ledger, &self.data_dir, None, sync)?;
            drop(ledger);
            self.mark_persisted(ledger_id, written_next);

            // Cap ONLY RAM; the disk file above holds the full chain.
            let final_len = self.cap_history(ledger_id, &ledger_arc, Self::history_retain());
            self.appends_since_compaction
                .lock()
                .unwrap()
                .insert(ledger_id.to_string(), 0);
            self.since_state_row
                .lock()
                .unwrap()
                .insert(ledger_id.to_string(), (0, 0));

            let total_elapsed = t0.elapsed();
            if total_elapsed.as_millis() > 1 {
                tracing::info!(
                    "[PROFILE] persist_ledger_to_disk: disk={}, RAM={} entries, total={:?}, mode=full_write",
                    history_len,
                    final_len,
                    total_elapsed
                );
            }
        } else if let Some(append) =
            self.persist_append_snapshot(ledger_id, &ledger_arc, next_seq.unwrap_or(0))
        {
            // On failure the cursor does not advance, so the next persist rewrites from here.
            let bytes = Self::append_updates_to_disk_checked(
                ledger_id,
                append.state.as_ref(),
                &append.updates,
                &self.data_dir,
                sync,
            )
            .map_err(|(_, e)| e)?;
            self.persist_append_commit(ledger_id, &append, bytes);
            let total_elapsed = t0.elapsed();
            if total_elapsed.as_millis() > 1 {
                tracing::info!(
                    "[PROFILE] persist_ledger_to_disk: {} entries (+{}), total={:?}, mode=append{}",
                    append.history_len,
                    append.updates.len(),
                    total_elapsed,
                    if append.state.is_some() {
                        " (with state)"
                    } else {
                        ""
                    }
                );
            }
        }

        // Update modtime so discover_new_ledgers() doesn't re-read our own writes
        let ledger_file = self
            .data_dir
            .join("ledgers")
            .join(format!("{}.jsonl", ledger_id));
        if let Ok(mtime) = ledger_file.metadata().and_then(|m| m.modified()) {
            self.last_file_modtimes
                .lock()
                .unwrap()
                .insert(ledger_id.to_string(), mtime);
        }

        crate::metrics::record_persist_ledger_duration(t0.elapsed());
        Ok(())
    }

    /// Every loaded ledger whose JSONL skips sequences, logged loudly: its
    /// replay folded across the hole, so its balances are wrong from there.
    fn find_damaged_ledgers(
        ledgers: &HashMap<String, Arc<RwLock<Ledger>>>,
    ) -> HashMap<String, Vec<SequenceGap>> {
        let mut damaged = HashMap::new();
        for (id, arc) in ledgers {
            let gaps = sequence_gaps(&arc.read().unwrap().history);
            if gaps.is_empty() {
                continue;
            }
            let missing: u64 = gaps.iter().map(|g| g.last - g.first + 1).sum();
            tracing::error!(
                "Ledger {} JSONL is missing {} update(s): {}. Its state is replayed across \
                 the hole and is wrong from seq {}; repairing from the relay",
                id,
                missing,
                describe_gaps(&gaps),
                gaps[0].first
            );
            damaged.insert(id.clone(), gaps);
        }
        damaged
    }

    /// Ledgers whose JSONL skips sequences, as found at load (or left after
    /// a repair).
    pub(crate) fn damaged_ledgers(&self) -> Vec<(String, Vec<SequenceGap>)> {
        self.damaged_ledgers
            .lock()
            .unwrap()
            .iter()
            .map(|(id, gaps)| (id.clone(), gaps.clone()))
            .collect()
    }

    /// Record that the replica found the update at `seq` on `ledger_id` (whose content hash is
    /// `hash`, where known) non-conforming while applying it. Every fault found is kept, not only
    /// the lowest: one note that turned out wrong hid every later fault and stopped our cosigning
    /// for good (found in review, 2026-12-22). A note stands until the node has judged it from the
    /// history ([`Self::drop_fault`] when that does not prove it). Takes no ledger lock, so the
    /// ledger actor can call it while holding the ledger's write lock.
    ///
    /// The notes are kept on disk too (`ledgers/<id>.rulebreak`, a line `seq [hash]` each): the
    /// replica's tip is past the fault, so after a restart nothing else says the chain it holds
    /// is one a member must not cosign on (DEP-05 §Co-signing), and a start judges them again.
    pub(crate) fn note_non_conforming(&self, ledger_id: &str, seq: u64) {
        self.note_fault(ledger_id, seq, None)
    }

    /// `update` noted as a fault, its bytes kept beside the note (`ledgers/<id>.faults/<seq>-<hash>`):
    /// judging it never depends on the history or on a relay, and nothing that rewrites the log, nor
    /// relays that no longer give the update, can take the evidence away. Only our own copy failing
    /// to prove a fault drops the note.
    /// `update` with each header key in the form our replica of its ledger and that ledger's
    /// dispute forks seat that party in (`acceptance::restored_update`); as it came when we hold
    /// no record of the ledger. `ledger_id` may be a fork's key: the forms are the ledger's.
    /// `Node::restored_at_the_door` is this. It locks the ledgers and reads each: never to be called
    /// with one locked (a whole-lib run hung in thirteen tests when `note_fault_kept` did).
    pub(crate) fn restored(&self, ledger_id: &str, update: SignedLedgerUpdate) -> SignedLedgerUpdate {
        let base = ledger_id.split('_').next().unwrap_or(ledger_id);
        let known: Vec<_> = {
            let ledgers = self.ledgers.lock().unwrap();
            // the base first: a party keeps the form its ledger gives it
            let mut keys: Vec<_> = ledgers.keys().filter(|k| k.starts_with(base)).cloned().collect();
            keys.sort();
            keys.iter()
                .flat_map(|k| deposits_core::acceptance::seated_keys(&ledgers[k].read().unwrap().state))
                .collect()
        };
        if known.is_empty() {
            return update;
        }
        let forms = deposits_core::acceptance::key_forms_from(&[], &known);
        // one update is a part of its ledger: a key our seats do not name stays as written
        deposits_core::acceptance::restored_update(update, &forms, false)
    }

    pub(crate) fn note_fault_kept(&self, ledger_id: &str, update: &SignedLedgerUpdate) {
        use deposits_core::TlvEncode;
        // (called with the ledger locked: no restore here. A parity copy has the update's hash, so
        // its file: whichever was kept, `Node::judge_fault` judges the update it copies.)
        let path = self.kept_fault_path(ledger_id, update.sequence_number, &update.content_hash);
        let written = path
            .parent()
            .map_or(Ok(()), fs::create_dir_all)
            .and_then(|()| fs::write(&path, hex::encode(update.tlv_encode())));
        if let Err(e) = written {
            tracing::error!("could not keep the faulty update at seq {} of {}: {}", update.sequence_number, ledger_id, e);
        }
        self.note_fault(ledger_id, update.sequence_number, Some(update.content_hash));
    }

    fn kept_fault_path(&self, ledger_id: &str, seq: u64, hash: &[u8; 32]) -> PathBuf {
        (self.data_dir.join("ledgers").join(format!("{ledger_id}.faults")))
            .join(format!("{seq}-{}", hex::encode(hash)))
    }

    /// Our own copy of the update noted at `seq` of `ledger_id` (by its hash, where the note has
    /// one), if we kept one.
    pub(crate) fn kept_fault(&self, ledger_id: &str, seq: u64, hash: Option<[u8; 32]>) -> Option<SignedLedgerUpdate> {
        use deposits_core::TlvDecode;
        let dir = self.data_dir.join("ledgers").join(format!("{ledger_id}.faults"));
        let prefix = format!("{seq}-");
        let want = hash.map(hex::encode);
        fs::read_dir(dir).ok()?.flatten().find_map(|e| {
            let name = e.file_name().to_str()?.to_string();
            let h = name.strip_prefix(&prefix)?;
            if want.as_deref().is_some_and(|w| w != h) {
                return None;
            }
            let bytes = hex::decode(fs::read_to_string(e.path()).ok()?.trim()).ok()?;
            let u = SignedLedgerUpdate::tlv_decode(&bytes).ok()?;
            // a fork's notes (`<id>_<n>_<who>`) are of the ledger `<id>`
            let ledger = ledger_id.split('_').next().unwrap_or(ledger_id);
            (u.sequence_number == seq && hex::encode(u.content_hash) == h && u.ledger_id_hex() == ledger)
                .then_some(u)
        })
    }

    pub(crate) fn note_fault(&self, ledger_id: &str, seq: u64, hash: Option<[u8; 32]>) {
        let mut flagged = self.flagged_non_conforming.lock().unwrap();
        let notes = flagged.entry(ledger_id.to_string()).or_default();
        // a note is one update, (sequence, hash): two noted at one sequence are two notes. One
        // without a hash (older builds) says only "something at seq": a hashed one replaces it,
        // and it adds nothing beside one.
        let at_seq = |n: &Notes| n.range((seq, None)..=(seq, Some([0xff; 32]))).count();
        match hash {
            None if at_seq(notes) > 0 => return,
            Some(_) if notes.contains(&(seq, hash)) => return,
            Some(_) => {
                notes.remove(&(seq, None));
            }
            None => {}
        }
        notes.insert((seq, hash));
        self.write_faults(ledger_id, notes);
    }

    /// The note of `seq` on `ledger_id` is not a fault: a replay of the history accepts the update.
    pub(crate) fn drop_fault(&self, ledger_id: &str, seq: u64, hash: Option<[u8; 32]>) {
        let mut flagged = self.flagged_non_conforming.lock().unwrap();
        let Some(notes) = flagged.get_mut(ledger_id) else {
            return;
        };
        if !notes.remove(&(seq, hash)) {
            return;
        }
        if let Some(h) = hash {
            let _ = fs::remove_file(self.kept_fault_path(ledger_id, seq, &h));
        }
        tracing::warn!(
            "{}... seq {}: noted as a fault, but the history accepts it: the note is dropped",
            &ledger_id[..16.min(ledger_id.len())],
            seq
        );
        self.write_faults(ledger_id, notes);
        if notes.is_empty() {
            flagged.remove(ledger_id);
        }
        self.scanned_non_conforming.lock().unwrap().remove(ledger_id);
    }

    fn write_faults(&self, ledger_id: &str, notes: &Notes) {
        let path = Self::flagged_path(&self.data_dir, ledger_id);
        let written = if notes.is_empty() {
            fs::remove_file(&path).or_else(|e| match e.kind() {
                std::io::ErrorKind::NotFound => Ok(()),
                _ => Err(e),
            })
        } else {
            let text: String = (notes.iter())
                .map(|(seq, h)| match h {
                    Some(h) => format!("{seq} {}\n", hex::encode(h)),
                    None => format!("{seq}\n"),
                })
                .collect();
            path.parent()
                .map_or(Ok(()), fs::create_dir_all)
                .and_then(|()| fs::write(&path, text))
        };
        if let Err(e) = written {
            tracing::error!(
                "could not record the rule breaks of {}: {} (they are forgotten on restart)",
                ledger_id,
                e
            );
        }
    }

    /// The faults noted on `ledger_id`, by sequence, with the content hash of each where known.
    pub(crate) fn noted_faults(&self, ledger_id: &str) -> Vec<(u64, Option<[u8; 32]>)> {
        (self.flagged_non_conforming.lock().unwrap().get(ledger_id))
            .map(|n| n.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Every fault found from now on is sent to `to`, to be judged and, if cosigned, disputed.
    pub(crate) fn report_faults_to(&self, to: tokio::sync::mpsc::UnboundedSender<Fault>) {
        *self.faults.lock().unwrap() = Some(to);
    }

    /// `update`, which the signed evidence proves breaks a rule (its header, or a violation
    /// `proves_non_conformance` names), applied onto a ledger whose operator and under-cosigned
    /// mark were `before` and whose history (not yet holding `update`) is `history`: the fault is
    /// noted and sent to the node, which judges it from the history and, where the quorum cosigned
    /// it, the operator's, disputes it (DEP-06). Every way an update is applied meets here: the
    /// ledger actor, catch-up and a gap that closes (`apply_updates_to_ledger`). Only reading what
    /// the replica found in `handle_ledger_update`, after the actor was handed the update, missed
    /// every fault the actor applied first (found 2026-12-22). A replica replayed across a hole in
    /// its JSONL holds wrong balances: it notes nothing (ref3 disputed C at 67860 so). Takes no
    /// ledger lock: the caller holds the write lock.
    pub(crate) fn found_cosigned_fault(
        &self,
        ledger_id: &str,
        before: (bitcoin::secp256k1::PublicKey, Option<u64>),
        history: &[SignedLedgerUpdate],
        update: &SignedLedgerUpdate,
    ) {
        if self.is_damaged(ledger_id) {
            tracing::warn!(
                "{}... seq {}: found non-conforming on a damaged replica: not noted",
                &ledger_id[..16.min(ledger_id.len())],
                update.sequence_number
            );
            return;
        }
        self.note_fault_kept(ledger_id, update);
        let fault = Fault {
            ledger_id: ledger_id.to_string(),
            update: update.clone(),
            governing_qb: deposits_core::fraud::governing_quorum_begin_seq(history, update),
            cosigned: !update.cosignatures.is_empty()
                && update.operator_id == before.0
                && before.1.is_none(),
            note: Some(update.content_hash),
        };
        if let Some(to) = self.faults.lock().unwrap().as_ref() {
            let _ = to.send(fault);
        }
    }

    /// Every fault noted (before this start, or since) as [`Self::found_cosigned_fault`] sends it,
    /// where the update at its sequence is in the replica's history (by its hash, where the note
    /// has one), the in-memory part or, past [`Self::history_retain`], the log on disk; with
    /// whether a dispute fork of ours exists for the ledger. A restart between noting a fault and
    /// disputing it left the replica past the update and nobody to find it again; notes from
    /// builds that only noted have no hash and are judged the same way. Second: the notes whose
    /// update is in neither (a ledger we no longer hold, a log rewritten since), to be looked for
    /// on the relays.
    pub(crate) fn noted_faults_to_judge(&self) -> (Vec<(Fault, bool)>, Vec<(String, u64, Option<[u8; 32]>)>) {
        let flagged: Vec<(String, Vec<(u64, Option<[u8; 32]>)>)> =
            (self.flagged_non_conforming.lock().unwrap().iter())
                .map(|(k, v)| (k.clone(), v.iter().copied().collect()))
                .collect();
        let ledgers = self.ledgers.lock().unwrap().clone();
        let (mut out, mut missing) = (Vec::new(), Vec::new());
        for (id, notes) in flagged {
            let fork = format!("{id}_");
            let forked = ledgers.keys().any(|k| k.starts_with(&fork));
            let Some(l) = ledgers.get(&id) else {
                for (seq, hash) in notes {
                    match self.kept_fault(&id, seq, hash) {
                        Some(kept) => out.push((Fault::at(&id, &[], &kept, hash), forked)),
                        None => missing.push((id.clone(), seq, hash)),
                    }
                }
                continue;
            };
            let held = l.read().unwrap().history.clone();
            let mut whole: Option<Vec<SignedLedgerUpdate>> = None;
            for (seq, hash) in notes {
                // our own copy first: it needs neither the history nor a relay
                if let Some(kept) = self.kept_fault(&id, seq, hash) {
                    // what was kept may be a parity copy of the update (no lock is held here)
                    let kept = self.restored(&id, kept);
                    let before: Vec<_> = {
                        let history = if held.first().is_some_and(|u| u.sequence_number < seq) {
                            &held
                        } else {
                            whole.get_or_insert_with(|| self.complete_history(&id, held.clone()))
                        };
                        history.iter().filter(|u| u.sequence_number < seq).cloned().collect()
                    };
                    out.push((Fault::at(&id, &before, &kept, hash), forked));
                    continue;
                }
                let is = |u: &SignedLedgerUpdate| {
                    u.sequence_number == seq && hash.is_none_or(|h| h == u.content_hash)
                };
                let history = if held.iter().any(is) {
                    &held
                } else {
                    whole.get_or_insert_with(|| self.complete_history(&id, held.clone()))
                };
                let Some(at) = history.iter().position(is) else {
                    missing.push((id.clone(), seq, hash));
                    continue;
                };
                out.push((Fault::at(&id, &history[..at], &history[at], hash), forked));
            }
        }
        (out, missing)
    }

    fn flagged_path(data_dir: &std::path::Path, ledger_id: &str) -> PathBuf {
        data_dir.join("ledgers").join(format!("{ledger_id}.rulebreak"))
    }

    /// What [`Self::note_non_conforming`] recorded before this start: `seq [hash]` lines, or one
    /// sequence alone as older builds wrote it; and a note for every update copy kept in
    /// `<id>.faults/`, whether or not its line was written, so that every kept copy is judged.
    fn load_flagged_non_conforming(data_dir: &std::path::Path) -> HashMap<String, Notes> {
        let Ok(entries) = fs::read_dir(data_dir.join("ledgers")) else {
            return HashMap::new();
        };
        let mut out: HashMap<String, Notes> = HashMap::new();
        for e in entries.flatten() {
            let path = e.path();
            let (Some(id), Some(ext)) = (
                path.file_stem().and_then(|s| s.to_str()).map(str::to_string),
                path.extension().and_then(|s| s.to_str()),
            ) else {
                continue;
            };
            let found: Vec<(u64, Option<[u8; 32]>)> = match ext {
                "rulebreak" => (fs::read_to_string(&path).unwrap_or_default().lines())
                    .filter_map(|line| {
                        let mut w = line.split_whitespace();
                        let seq = w.next()?.parse().ok()?;
                        let hash = w
                            .next()
                            .and_then(|h| hex::decode(h).ok())
                            .and_then(|b| <[u8; 32]>::try_from(b).ok());
                        Some((seq, hash))
                    })
                    .collect(),
                "faults" => (fs::read_dir(&path).into_iter().flatten().flatten())
                    .filter_map(|f| {
                        let name = f.file_name().to_str()?.to_string();
                        let (seq, h) = name.split_once('-')?;
                        let h = <[u8; 32]>::try_from(hex::decode(h).ok()?).ok()?;
                        Some((seq.parse().ok()?, Some(h)))
                    })
                    .collect(),
                _ => continue,
            };
            out.entry(id).or_default().extend(found);
        }
        // a hashless note adds nothing beside a hashed one at its sequence
        for notes in out.values_mut() {
            let hashed: std::collections::HashSet<u64> =
                notes.iter().filter(|(_, h)| h.is_some()).map(|(s, _)| *s).collect();
            notes.retain(|(s, h)| h.is_some() || !hashed.contains(s));
        }
        out.retain(|_, n| !n.is_empty());
        out
    }

    /// The lowest sequence this replica flagged while applying `ledger_id`'s chain, since it
    /// started: no scan, so it is cheap enough to ask on every cosign request.
    pub(crate) fn flagged_non_conforming(&self, ledger_id: &str) -> Option<u64> {
        (self.flagged_non_conforming.lock().unwrap().get(ledger_id))
            .and_then(|n| n.first().map(|(s, _)| *s))
    }

    /// The first sequence on `ledger_id`'s original operator chain known to be
    /// non-conforming: the lowest this replica flagged on apply, or found by a
    /// one-time scan of its history. A dispute must fork before it: the
    /// replica applies flagged updates and follows the fraudulent chain, so
    /// its tip is not a valid base.
    pub(crate) fn first_non_conforming(&self, ledger_id: &str) -> Option<u64> {
        let flagged = self.flagged_non_conforming(ledger_id);
        let cached = self
            .scanned_non_conforming
            .lock()
            .unwrap()
            .get(ledger_id)
            .copied();
        let scanned = match cached {
            Some(s) => s,
            None => {
                let arc = self.ledgers.lock().unwrap().get(ledger_id).cloned();
                let s = arc.and_then(|arc| {
                    let l = arc.read().unwrap();
                    l.history.first().filter(|g| g.sequence_number == 0)?;
                    // Whoever operates it now: a past custodian's faults were its dispute's.
                    let operator = l.state.operator_key;
                    // The dep-16 descriptor verifier, as the replica's
                    // apply_and_check uses: a forged witness is a fault.
                    deposits_core::fraud::find_non_conforming_update(
                        &l.history,
                        &operator,
                        &deposits_core::dep16::Dep16Authorizer::new(),
                    )
                    .map(|(seq, _)| seq)
                });
                self.scanned_non_conforming
                    .lock()
                    .unwrap()
                    .insert(ledger_id.to_string(), s);
                s
            }
        };
        match (flagged, scanned) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Whether `ledger_id`'s replica was replayed across a hole in its JSONL
    /// and is not repaired: its balances and quorum are not to be judged.
    pub(crate) fn is_damaged(&self, ledger_id: &str) -> bool {
        self.damaged_ledgers.lock().unwrap().contains_key(ledger_id)
    }

    /// Why we do not vouch for `ledger_id`'s chain through `seq`: our log holds an update at or
    /// below it that the ledger's quorum did not cosign ([`deposits_core::acceptance`]).
    pub(crate) fn unvouched(&self, ledger_id: &str, seq: u64) -> Option<String> {
        let ledger = self.ledgers.lock().unwrap().get(ledger_id).cloned()?;
        let at = ledger.read().unwrap().protocol.under_cosigned?;
        (at <= seq).then(|| deposits_core::acceptance::not_vouched(ledger_id, at))
    }

    /// Write `fills` (verified updates for `ledger_id`'s holes) into its JSONL
    /// and rebuild the ledger from the file in place, so its state is folded
    /// over the whole chain. The `Arc` is kept (the actor holds it). For
    /// startup, before anything is applied to the ledger: the rebuild takes
    /// the file as the truth. Returns the gaps still left.
    pub(crate) fn repair_ledger_gaps(
        &self,
        ledger_id: &str,
        fills: &[SignedLedgerUpdate],
    ) -> Result<Vec<SequenceGap>, String> {
        let persist_lock = self
            .persist_locks
            .lock()
            .unwrap()
            .entry(ledger_id.to_string())
            .or_default()
            .clone();
        let _persisting = persist_lock.lock().unwrap_or_else(|e| e.into_inner());

        // The daemon's own append (a leading newline per row): the file ends
        // without one, so a row-then-newline append would glue onto its last.
        Self::append_updates_to_disk(ledger_id, None, fills, &self.data_dir);
        let path = self
            .data_dir
            .join("ledgers")
            .join(format!("{}.jsonl", ledger_id));
        let mut fresh = Self::load_single_ledger_from_jsonl(ledger_id, &path)
            .ok_or_else(|| format!("reload {}", ledger_id))?;
        let gaps = sequence_gaps(&fresh.history);
        let next = Self::next_seq_after(&fresh.history);
        let retain = Self::history_retain();
        let len = fresh.history.len();
        if len > retain {
            fresh.drop_history(len - retain);
        }
        let arc = self
            .ledgers
            .lock()
            .unwrap()
            .get(ledger_id)
            .cloned()
            .ok_or_else(|| format!("Ledger not found: {}", ledger_id))?;
        *arc.write().unwrap() = fresh;
        self.mark_persisted(ledger_id, next);
        let mut damaged = self.damaged_ledgers.lock().unwrap();
        if gaps.is_empty() {
            damaged.remove(ledger_id);
        } else {
            damaged.insert(ledger_id.to_string(), gaps.clone());
        }
        Ok(gaps)
    }

    /// The sequence after the last update in `history` (0 if empty): what an
    /// append cursor reads once `history` is all written.
    fn next_seq_after(history: &[SignedLedgerUpdate]) -> u64 {
        history.last().map_or(0, |u| u.sequence_number + 1)
    }

    /// Record `ledger_id`'s JSONL as written below `next_seq`. Never lowers
    /// the cursor: a persist that finishes after a later one has nothing to
    /// take back.
    fn mark_persisted(&self, ledger_id: &str, next_seq: u64) {
        let mut next = self.persisted_next_seq.lock().unwrap();
        let entry = next.entry(ledger_id.to_string()).or_insert(next_seq);
        *entry = (*entry).max(next_seq);
    }

    /// Our copy of `ledger_id` becomes `history` and `state`, which differ from it from
    /// sequence `from` on: the branch that stands where its operator signed twice
    /// (`node/built_on.rs`). A second writer beside the ledger's actor, as
    /// [`Self::apply_updates_to_ledger`] is, and serialized with it the same way: a sync fn
    /// that holds the write lock throughout and gives way when the copy's tip is no longer
    /// `tip_before`, the one the branch was read against. Returns what the copy held from
    /// `from` on.
    pub(crate) fn replica_takes(
        &self,
        ledger_id: &str,
        from: u64,
        tip_before: [u8; 32],
        history: Vec<SignedLedgerUpdate>,
        state: LedgerState,
    ) -> Result<Vec<SignedLedgerUpdate>, String> {
        let arc = (self.ledgers.lock().unwrap().get(ledger_id).cloned())
            .ok_or("ledger not locally held")?;
        let left: Vec<SignedLedgerUpdate> = {
            let mut l = arc.write().unwrap();
            if l.state.chain_tip_hash != tip_before {
                return Err("not yet: our replica moved while the branch was read; retry".into());
            }
            let left = (l.history.iter())
                .filter(|u| u.sequence_number >= from)
                .cloned()
                .collect();
            if l.verified_checkpoint.as_ref().is_some_and(|cp| cp.seq >= from) {
                l.verified_checkpoint = None;
            }
            l.history = history;
            l.state = state;
            l.pre_quorum_begin = None;
            left
        };
        self.replica_replaced_from(ledger_id, from);
        if let Err(e) = self.persist_ledger_to_disk(ledger_id) {
            tracing::warn!(
                "{}…: persist after taking the standing branch failed: {e}",
                &ledger_id[..16.min(ledger_id.len())]
            );
        }
        Ok(left)
    }

    /// The node's own directory, which ours is the `wallet` of (`Node::new`): what the node
    /// keeps by directory beside its ledgers (removal grounds, what is held beside a ledger)
    /// is keyed by it.
    pub(crate) fn node_dir(&self) -> &std::path::Path {
        match self.data_dir.file_name() {
            Some(n) if n == "wallet" => self.data_dir.parent().unwrap_or(&self.data_dir),
            _ => &self.data_dir,
        }
    }

    /// Our copy of `ledger_id` was replaced from sequence `from` on (it took the branch that
    /// stands, DEP-06 §Acting on a proof): the log is rewritten at the next persist, and what
    /// was noted of the updates that left it is dropped.
    pub(crate) fn replica_replaced_from(&self, ledger_id: &str, from: u64) {
        self.forget_persisted(ledger_id);
        {
            let mut flagged = self.flagged_non_conforming.lock().unwrap();
            if let Some(notes) = flagged.get_mut(ledger_id) {
                notes.retain(|(seq, _)| *seq < from);
                let notes = notes.clone();
                self.write_faults(ledger_id, &notes);
                if notes.is_empty() {
                    flagged.remove(ledger_id);
                }
            }
        }
        self.scanned_non_conforming.lock().unwrap().remove(ledger_id);
    }

    /// Forget what was written for `ledger_id`, so its next persist rewrites
    /// the whole file from memory: for a caller that replaced the chain (a
    /// promoted fork, a re-import from genesis) rather than extending it.
    pub(crate) fn forget_persisted(&self, ledger_id: &str) {
        self.persisted_next_seq.lock().unwrap().remove(ledger_id);
        // The chain is being replaced: the QuorumBegin remembered for it may not be on the new one.
        self.latest_quorum_begins.lock().unwrap().remove(ledger_id);
        self.old_custody_rows.lock().unwrap().remove(ledger_id);
    }

    /// Another chain takes the place of `key`'s in memory: its next persist rewrites the log. The
    /// log as it is stays there until then, and beside it as `.jsonl.void`. Returns how far it was
    /// written, for [`Self::put_log_back`].
    pub(crate) fn set_log_aside(&self, key: &str) -> Option<u64> {
        let log = self.data_dir.join("ledgers").join(format!("{key}.jsonl"));
        if let Err(e) = fs::copy(&log, log.with_extension("jsonl.void")) {
            tracing::warn!("{key}: no copy of its log kept: {e}");
        }
        let written = self.persisted_next_seq.lock().unwrap().get(key).copied();
        self.forget_persisted(key);
        written
    }

    /// Undo [`Self::set_log_aside`]; `written` is what it returned.
    pub(crate) fn put_log_back(&self, key: &str, written: Option<u64>) {
        self.forget_persisted(key);
        let Some(written) = written else { return };
        let log = self.data_dir.join("ledgers").join(format!("{key}.jsonl"));
        match fs::rename(log.with_extension("jsonl.void"), &log) {
            Ok(()) => self.mark_persisted(key, written),
            // the next persist writes it whole, from memory
            Err(e) => tracing::warn!("{key}: its log not put back: {e}"),
        }
    }

    /// A `State` row is a snapshot of the whole ledger state (6.4 MB on a soaked signet ledger)
    /// that a load uses only without seq 0. One every 100 appends cost ~64 KB of log per
    /// update: 90% of a 13.7 GB log (signet, 2026-11-18). Write one by volume instead, after
    /// this many update rows or bytes of them since the last, whichever comes first; a load
    /// replays forward from it (389k ops in ~90 ms), so a sparser snapshot costs it nothing.
    const STATE_ROW_EVERY_UPDATES: u64 = 10_000;
    const STATE_ROW_EVERY_BYTES: u64 = 64 * 1024 * 1024;

    fn state_row_due(rows_since: u64, bytes_since: u64) -> bool {
        rows_since >= Self::STATE_ROW_EVERY_UPDATES || bytes_since >= Self::STATE_ROW_EVERY_BYTES
    }

    /// Step 1 of an append persist: the updates at or past `next_seq`, read
    /// under the ledger lock. Found from the tail, by sequence, so nothing
    /// that trims the front of `history` in the meantime can shift it.
    fn persist_append_snapshot(
        &self,
        ledger_id: &str,
        ledger_arc: &Arc<RwLock<Ledger>>,
        next_seq: u64,
    ) -> Option<PersistAppend> {
        let ledger = ledger_arc.read().unwrap();
        let history_len = ledger.history.len();
        let start = ledger
            .history
            .iter()
            .rposition(|u| u.sequence_number < next_seq)
            .map_or(0, |i| i + 1);
        if start == history_len {
            return None;
        }
        let (rows, bytes) = self
            .since_state_row
            .lock()
            .unwrap()
            .get(ledger_id)
            .copied()
            .unwrap_or((0, 0));
        let state = Self::state_row_due(rows, bytes).then(|| ledger.state.clone());
        Some(PersistAppend {
            history_len,
            updates: ledger.history[start..].to_vec(),
            state,
        })
    }

    /// Step 3 of an append persist, after the rows are on disk: raise the
    /// cursor past what this persist wrote, whatever ran meanwhile.
    fn persist_append_commit(&self, ledger_id: &str, append: &PersistAppend, bytes: u64) {
        self.mark_persisted(ledger_id, Self::next_seq_after(&append.updates));
        {
            let mut since = self.since_state_row.lock().unwrap();
            let e = since.entry(ledger_id.to_string()).or_insert((0, 0));
            let rows = append.updates.len() as u64;
            *e = if append.state.is_some() {
                (rows, bytes)
            } else {
                (e.0 + rows, e.1 + bytes)
            };
        }
        *self
            .appends_since_compaction
            .lock()
            .unwrap()
            .entry(ledger_id.to_string())
            .or_insert(0) += append.updates.len();
    }

    /// Full-compaction threshold (appends since last compaction). PROD DEFAULT:
    /// 1000. `DEPOSITS_COMPACT_THRESHOLD` overrides it ONLY for tests — paired
    /// with `DEPOSITS_HISTORY_RETAIN`, it lets a regtest reproduce the real
    /// deep-ledger condition (compaction fires → in-memory history truncated
    /// past seq 0 / QuorumBegin while the full chain stays on disk) on a shallow
    /// ledger, instead of having to build 1000+ real updates. Never set in prod.
    const COMPACT_THRESHOLD: usize = 1000;

    fn compact_threshold() -> usize {
        std::env::var("DEPOSITS_COMPACT_THRESHOLD")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n >= 1)
            .unwrap_or(Self::COMPACT_THRESHOLD)
    }

    /// Returns ledger IDs that need compaction (>= [`Self::compact_threshold`]
    /// appends since last compaction; prod default 1000).
    pub fn ledgers_needing_compaction(&self) -> Vec<String> {
        let threshold = Self::compact_threshold();
        let compaction = self.appends_since_compaction.lock().unwrap();
        compaction
            .iter()
            .filter(|(_, &count)| count >= threshold)
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Run compaction for a single ledger. Call from background task.
    ///
    /// DURABILITY INVARIANT: compaction caps ONLY the in-memory `history` Vec;
    /// it MUST NOT truncate the on-disk JSONL. The JSONL is append-only and
    /// [`persist_ledger_to_disk`] has already appended every update up to the
    /// current tip, so the full chain — genesis `LedgerOpen` (seq 0), early
    /// `QuorumBegin` and all — is already durable on disk. A custody ledger's
    /// full history is only a few MB; unbounded on-disk growth is acceptable
    /// and correct because depositors reconstruct from genesis and the daemon
    /// must be able to re-publish the whole chain (heal) after relay retention
    /// expires the old span. Truncating disk here (the old behavior) deleted
    /// seq 0 / QuorumBegin from the durable log once a ledger passed the retain
    /// window — the data-loss bug this closes.
    ///
    /// So compaction's job is purely to cap RAM, and it drops only updates
    /// already written ([`Self::cap_history`]). It no longer touches the
    /// append cursor. When the cursor was an index into the in-memory Vec,
    /// compaction re-based it to the capped length, and two things lost
    /// updates from replicas' JSONLs (whose applies come from the actor, the
    /// relay reimport and the event store, concurrently with this task):
    ///   - an update applied but not yet persisted when compaction ran was
    ///     re-based as written and never was (ref3's C: seqs 53330, 60353);
    ///   - a persist straddling the compaction stored its pre-compaction
    ///     length as the cursor afterwards, so the next ~1000 appends were
    ///     skipped (ref2's F: 121035-122035, after `compact_ledger: RAM
    ///     51001→50000` then `persist_ledger_to_disk: 51001 entries`).
    /// The cursor is now a sequence only persists raise.
    pub fn compact_ledger(&self, ledger_id: &str) -> Result<(), String> {
        let t0 = std::time::Instant::now();

        let ledger_arc = {
            let ledgers = self.ledgers.lock().unwrap();
            ledgers
                .get(ledger_id)
                .ok_or_else(|| format!("Ledger not found: {}", ledger_id))?
                .clone()
        };

        let history_len = ledger_arc.read().unwrap().history.len();

        // Cap ONLY RAM, and only what is written. Disk keeps the full
        // append-only chain untouched.
        let final_len = self.cap_history(ledger_id, &ledger_arc, Self::history_retain());

        self.appends_since_compaction
            .lock()
            .unwrap()
            .insert(ledger_id.to_string(), 0);
        crate::metrics::record_ledger_compaction();

        // NOTE: intentionally do NOT touch the JSONL modtime here. We didn't
        // write the file, so leaving the modtime as-is is correct; there is no
        // self-write for `discover_new_ledgers` to skip.

        tracing::info!(
            "[PROFILE] compact_ledger: RAM {}→{} entries (disk keeps full chain), total={:?}",
            history_len,
            final_len,
            t0.elapsed()
        );

        Ok(())
    }

    /// Truncate in-memory history to at most `retain` entries, all of which
    /// must be on disk (the load path: everything came from the file).
    /// Returns the new history length.
    fn truncate_history(ledger_arc: &Arc<RwLock<Ledger>>, retain: usize) -> usize {
        Self::truncate_history_below(ledger_arc, retain, u64::MAX)
    }

    /// Truncate in-memory history to at most `retain` entries, dropping only
    /// updates below sequence `written_below`: one not yet written stays in
    /// RAM until a persist has it on disk. Returns the new history length.
    fn truncate_history_below(
        ledger_arc: &Arc<RwLock<Ledger>>,
        retain: usize,
        written_below: u64,
    ) -> usize {
        let mut ledger = ledger_arc.write().unwrap();
        let len = ledger.history.len();
        if len > retain {
            let written = ledger
                .history
                .iter()
                .take(len - retain)
                .take_while(|u| u.sequence_number < written_below)
                .count();
            ledger.drop_history(written);
        }
        ledger.history.len()
    }

    /// Cap `ledger_id`'s in-memory history at `retain`, keeping anything its
    /// JSONL does not yet hold. Every RAM trim of a live ledger goes through
    /// here. Returns the new history length.
    pub(crate) fn cap_history(
        &self,
        ledger_id: &str,
        ledger_arc: &Arc<RwLock<Ledger>>,
        retain: usize,
    ) -> usize {
        let written_below = self
            .persisted_next_seq
            .lock()
            .unwrap()
            .get(ledger_id)
            .copied()
            .unwrap_or(0);
        Self::truncate_history_below(ledger_arc, retain, written_below)
    }

    /// Maximum history entries to retain IN MEMORY. This caps ONLY the
    /// in-memory `Ledger::history` Vec — the on-disk JSONL is append-only and
    /// always holds the FULL chain (see [`Self::compact_ledger`]). The State
    /// snapshot captures all balances/deposits; the in-memory history tail is
    /// needed only for chain continuity and a recent audit trail. Any path that
    /// needs the whole chain (heal / reconstruction) sources it from disk via
    /// [`Self::read_persisted_history`].
    ///
    /// PROD DEFAULT: 50_000 — matches the EventStore FIFO cap and keeps even a
    /// ~12k-update ledger (e.g. mainnet `57f60e1d`) fully in memory, so only
    /// pathologically huge ledgers ever truncate in RAM. Raised from 2000,
    /// which truncated deep ledgers in RAM far too eagerly. The
    /// `DEPOSITS_HISTORY_RETAIN` env var overrides it ONLY for tests — it lets a
    /// regtest reproduce the deep/truncated-ledger case (in-memory history drops
    /// seq 0 / QuorumBegin while the full chain stays on disk) without building
    /// 50k+ real updates. Never set it in production; the default is what ships.
    const HISTORY_RETAIN: usize = 50_000;

    /// Effective in-memory history retention. Reads the
    /// `DEPOSITS_HISTORY_RETAIN` test override, falling back to the prod
    /// default [`Self::HISTORY_RETAIN`] (50_000). A value of 0 or an unparseable
    /// value falls back to the default (retain must be >= 1 for chain continuity).
    fn history_retain() -> usize {
        #[cfg(test)]
        if let Some(n) = TEST_RETAIN.get() {
            return n;
        }
        std::env::var("DEPOSITS_HISTORY_RETAIN")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n >= 1)
            .unwrap_or(Self::HISTORY_RETAIN)
    }

    fn save_ledger_to_disk_streaming(
        ledger_id: &str,
        ledger: &Ledger,
        data_dir: &PathBuf,
        retain: Option<usize>,
    ) {
        if let Err(e) =
            Self::save_ledger_to_disk_checked(ledger_id, ledger, data_dir, retain, false)
        {
            tracing::error!("{}", e);
        }
    }

    /// `save_ledger_to_disk_streaming`, reporting failure; with `sync`, the temp file is
    /// fsync'd before the rename and the directory after it, so the write survives power loss.
    fn save_ledger_to_disk_checked(
        ledger_id: &str,
        ledger: &Ledger,
        data_dir: &PathBuf,
        retain: Option<usize>,
        sync: bool,
    ) -> Result<(), String> {
        let t0 = std::time::Instant::now();
        let ledgers_dir = data_dir.join("ledgers");
        if !ledgers_dir.exists() {
            if let Err(e) = fs::create_dir_all(&ledgers_dir) {
                return Err(format!("Failed to create ledgers dir: {}", e));
            }
        }

        let history_len = ledger.history.len();
        let start = match retain {
            Some(k) => history_len.saturating_sub(k),
            None => 0,
        };
        let written = history_len - start;
        let ledger_file = ledgers_dir.join(format!("{}.jsonl", ledger_id));

        // Write to a temp file, then rename for atomicity
        let tmp_file = ledgers_dir.join(format!("{}.jsonl.tmp", ledger_id));
        let file = match fs::File::create(&tmp_file) {
            Ok(f) => f,
            Err(e) => {
                return Err(format!(
                    "Failed to create temp ledger file {}: {}",
                    ledger_id, e
                ));
            }
        };

        use std::io::Write;
        let mut writer = std::io::BufWriter::new(file);

        // Stream role + state + updates directly to file — no intermediate Vec<String>
        let role_row = LedgerLogRow::Role { role: ledger.role };
        if let Ok(line) = serde_json::to_string(&role_row) {
            writeln!(writer, "{}", line).map_err(|e| format!("write {}: {}", ledger_id, e))?;
        }

        let state_row = LedgerLogRow::State(ledger.state.clone());
        if let Ok(line) = serde_json::to_string(&state_row) {
            writeln!(writer, "{}", line).map_err(|e| format!("write {}: {}", ledger_id, e))?;
        }

        // Write only the retained tail of history (or all if retain is None)
        for update in &ledger.history[start..] {
            let update_row = LedgerLogRow::Update(update.clone());
            if let Ok(line) = serde_json::to_string(&update_row) {
                writeln!(writer, "{}", line).map_err(|e| format!("write {}: {}", ledger_id, e))?;
            }
        }

        // Snapshot the Nostr created_at for each retained update so a
        // re-broadcast after restart reuses the original timestamp (stable
        // event id → relay dedupe). Only the retained tail is kept, which
        // also compacts the incremental CreatedAt rows appended since the
        // last full write. Hashes outside the tail are dropped as orphans.
        for update in &ledger.history[start..] {
            if let Some(ts) = ledger.created_at.get(&update.content_hash) {
                let row = LedgerLogRow::CreatedAt {
                    content_hash: hex::encode(update.content_hash),
                    ts: *ts,
                };
                if let Ok(line) = serde_json::to_string(&row) {
                    writeln!(writer, "{}", line)
                        .map_err(|e| format!("write {}: {}", ledger_id, e))?;
                }
            }
        }

        if let Err(e) = writer.flush() {
            let _ = fs::remove_file(&tmp_file);
            return Err(format!("Failed to flush ledger file {}: {}", ledger_id, e));
        }
        // Over a file that holds something, the new one is on the disk before it takes its place.
        let replaces = fs::metadata(&ledger_file).is_ok_and(|m| m.len() > 0);
        let sync = sync || replaces;
        if sync {
            if let Err(e) = writer.get_ref().sync_all() {
                let _ = fs::remove_file(&tmp_file);
                return Err(format!("Failed to fsync ledger file {}: {}", ledger_id, e));
            }
        }
        drop(writer);
        if replaces {
            if let Err(e) = Self::set_aside_cut(&ledger_file, &tmp_file) {
                let _ = fs::remove_file(&tmp_file);
                return Err(format!(
                    "{}: rewriting its log would lose updates, and the old log could not be set \
                     aside: {}",
                    ledger_id, e
                ));
            }
        }

        // Atomic rename
        if let Err(e) = fs::rename(&tmp_file, &ledger_file) {
            let _ = fs::remove_file(&tmp_file);
            return Err(format!("Failed to rename ledger file {}: {}", ledger_id, e));
        }
        if sync {
            sync_dir(&ledgers_dir).map_err(|e| format!("Failed to fsync ledgers dir: {}", e))?;
        }

        let total_elapsed = t0.elapsed();
        if total_elapsed.as_millis() > 1 {
            tracing::info!(
                "[PROFILE] save_ledger_to_disk_streaming: {}/{} entries, total={:?}",
                written,
                history_len,
                total_elapsed
            );
        }
        Ok(())
    }

    /// Before the log at `new` takes the place of the one at `path`: the updates only the old one
    /// holds are set aside, with their `CreatedAt` rows, as `<id>.jsonl.cut-<first>-<last>-<hash of
    /// the file>`, whatever the reason for the rewrite. The old log is, at each sequence, the row
    /// set aside, else the new log's. (A replica of 722 081 updates was once rewritten as its first
    /// 12 423: signet, 2026-12-15.) Only those rows, not the whole old log: every member that
    /// follows a winner rewrites one, 50 GB over signet's nodes at once.
    fn set_aside_cut(path: &std::path::Path, new: &std::path::Path) -> std::io::Result<()> {
        use bitcoin::hashes::{sha256, Hash, HashEngine};
        use std::io::{BufRead, Write};
        const UPDATE: &str = "{\"type\":\"Update\"";
        fn field<'l>(line: &'l str, key: &str) -> Option<&'l str> {
            let rest = &line[line.find(key)? + key.len()..];
            rest.split(['"', ',', '}']).next()
        }
        fn seq(line: &str) -> Option<u64> {
            field(line, "\"sequence_number\":")?.parse().ok()
        }
        let lines = |p: &std::path::Path| -> std::io::Result<_> {
            let f = std::io::BufReader::with_capacity(1 << 20, fs::File::open(p)?);
            Ok(f.lines())
        };
        let tmp = path.with_extension("jsonl.cut.tmp");
        let mut out = std::io::BufWriter::new(fs::File::create(&tmp)?);
        let mut hash = sha256::Hash::engine();
        let mut put = |line: &str| -> std::io::Result<()> {
            hash.input(line.as_bytes());
            hash.input(b"\n");
            writeln!(out, "{line}")
        };
        // Both are in sequence order; a row of the old one out of order is set aside too.
        let mut written = lines(new)?.filter(|l| !matches!(l, Ok(l) if !l.starts_with(UPDATE)));
        let mut at = written.next().transpose()?;
        let mut cut: Option<(u64, u64)> = None;
        let mut hashes = std::collections::HashSet::new();
        for line in lines(path)? {
            let line = line?;
            if !line.starts_with(UPDATE) {
                continue;
            }
            // a torn last row is no update
            let Some(s) = seq(&line) else { continue };
            while at.as_deref().is_some_and(|l| seq(l) < Some(s)) {
                at = written.next().transpose()?;
            }
            if at.as_deref() == Some(line.as_str()) {
                continue;
            }
            let update = |l: &str| match serde_json::from_str(l) {
                Ok(LedgerLogRow::Update(u)) => Some(u),
                _ => None,
            };
            let Some(u) = update(&line) else { continue };
            // The same update, written with its cosignatures in another order.
            if at
                .as_deref()
                .and_then(update)
                .is_some_and(|n| n.chain_hash() == u.chain_hash())
            {
                continue;
            }
            hashes.insert(hex::encode(u.content_hash));
            cut = Some(cut.map_or((s, s), |(a, b)| (a.min(s), b.max(s))));
            put(&line)?;
        }
        let Some((first, last)) = cut else {
            drop(out);
            return fs::remove_file(&tmp);
        };
        for line in lines(path)? {
            let line = line?;
            if line.starts_with("{\"type\":\"CreatedAt\"")
                && field(&line, "\"content_hash\":\"").is_some_and(|h| hashes.contains(h))
            {
                put(&line)?;
            }
        }
        out.flush()?;
        out.get_ref().sync_all()?;
        let id = hex::encode(&sha256::Hash::from_engine(hash).to_byte_array()[..8]);
        let kept = path.with_extension(format!("jsonl.cut-{first}-{last}-{id}"));
        tracing::error!(
            "{}: the log being written lacks {} update(s) of the one on disk, seqs {}..{}: set aside \
             as {}",
            path.display(),
            hashes.len(),
            first,
            last,
            kept.display()
        );
        fs::rename(&tmp, &kept)?;
        path.parent().map_or(Ok(()), sync_dir)
    }

    // Keep old signature for callers that pass owned data
    fn save_single_ledger_to_disk((ledger_id, ledger): (String, Ledger), data_dir: &PathBuf) {
        Self::save_ledger_to_disk_streaming(&ledger_id, &ledger, data_dir, None);
    }

    /// Append new updates (and optionally a State snapshot) to an existing ledger JSONL file.
    ///
    /// When `current_state` is Some, writes a State line first so reloads see current state.
    /// The loader takes the last-seen State line and replays updates after it, so State lines
    /// only need to be written periodically (every ~100 appends) rather than on every persist.
    fn append_updates_to_disk(
        ledger_id: &str,
        current_state: Option<&LedgerState>,
        new_updates: &[SignedLedgerUpdate],
        data_dir: &PathBuf,
    ) -> u64 {
        match Self::append_updates_to_disk_checked(
            ledger_id,
            current_state,
            new_updates,
            data_dir,
            false,
        ) {
            Ok(n) => n,
            Err((n, e)) => {
                tracing::error!("{}", e);
                n
            }
        }
    }

    /// `append_updates_to_disk`, reporting failure (with the bytes written before it); with
    /// `sync`, the file is fsync'd after the append.
    fn append_updates_to_disk_checked(
        ledger_id: &str,
        current_state: Option<&LedgerState>,
        new_updates: &[SignedLedgerUpdate],
        data_dir: &PathBuf,
        sync: bool,
    ) -> Result<u64, (u64, String)> {
        let ledgers_dir = data_dir.join("ledgers");
        let ledger_file = ledgers_dir.join(format!("{}.jsonl", ledger_id));
        let mut written = 0u64;

        let file = match fs::OpenOptions::new().append(true).open(&ledger_file) {
            Ok(f) => f,
            Err(e) => {
                return Err((
                    written,
                    format!("Failed to open ledger file for append {}: {}", ledger_id, e),
                ));
            }
        };

        use std::io::Write;
        let mut writer = std::io::BufWriter::new(file);

        // Optionally write State line (only every ~100 appends to reduce file bloat)
        if let Some(state) = current_state {
            let state_row = LedgerLogRow::State(state.clone());
            if let Ok(line) = serde_json::to_string(&state_row) {
                if let Err(e) = write!(writer, "\n{}", line) {
                    return Err((
                        written,
                        format!("Failed to append state to ledger {}: {}", ledger_id, e),
                    ));
                }
            }
        }

        for update in new_updates {
            let update_row = LedgerLogRow::Update(update.clone());
            if let Ok(line) = serde_json::to_string(&update_row) {
                if let Err(e) = write!(writer, "\n{}", line) {
                    return Err((
                        written,
                        format!("Failed to append to ledger {}: {}", ledger_id, e),
                    ));
                }
                written += 1 + line.len() as u64;
            }
        }

        if let Err(e) = writer.flush() {
            return Err((
                written,
                format!("Failed to flush ledger file {}: {}", ledger_id, e),
            ));
        }
        if sync {
            if let Err(e) = writer.get_ref().sync_data() {
                return Err((
                    written,
                    format!("Failed to fsync ledger file {}: {}", ledger_id, e),
                ));
            }
        }
        Ok(written)
    }

    /// Append a single Nostr `created_at` row to an existing ledger JSONL.
    /// Cheap (one line, append mode) so it can run every time we mint a fresh
    /// timestamp on first broadcast. Snapshotted/compacted on the next full
    /// write. No-op if the file doesn't exist yet (first persist writes it).
    fn append_created_at_to_disk(
        ledger_id: &str,
        content_hash: &[u8; 32],
        ts: u64,
        data_dir: &PathBuf,
    ) {
        let ledger_file = data_dir
            .join("ledgers")
            .join(format!("{}.jsonl", ledger_id));
        let file = match fs::OpenOptions::new().append(true).open(&ledger_file) {
            Ok(f) => f,
            // Not yet persisted — the first full write will snapshot it.
            Err(_) => return,
        };
        use std::io::Write;
        let mut writer = std::io::BufWriter::new(file);
        let row = LedgerLogRow::CreatedAt {
            content_hash: hex::encode(content_hash),
            ts,
        };
        if let Ok(line) = serde_json::to_string(&row) {
            let _ = write!(writer, "\n{}", line);
        }
        let _ = writer.flush();
    }

    /// Sign the last update in a ledger with our operator key.
    ///
    /// Signs `update.operator_digest()` — tagged BIP-340 hash
    /// with length-prefixed `message`. See `SignedLedgerUpdate::
    /// operator_digest` for the layout and the rationale
    /// (closes the `message ↔ cosignatures` boundary ambiguity and
    /// adds domain separation against cross-protocol sig replay).
    fn sign_ledger_update(&self, ledger: &mut Ledger) -> Result<(), deposits_signer_api::SignerError> {
        let ledger_id = ledger.ledger_id();
        if let Some(update) = ledger.history.last_mut() {
            let digest = update.operator_digest();
            let ctx = SignContext::operator_update(ledger_id, update.sequence_number);
            // a signer refuses: its policy (a sequence at or below its mark), or it is gone
            let sig = self.signer.bip340_sign(&ctx, &digest)?;

            update.operator_signature = sig;
            tracing::debug!("Signed update seq={}", update.sequence_number);
        }

        // Finalize state.hash = chain_hash = SHA256(content_hash || operator_signature)
        // so the next append_operation uses chain_hash as prev_hash (per protocol spec).
        ledger.finalize_chain_hash();
        Ok(())
    }

    /// Import a ledger from an export file (JSON or binary)
    ///
    /// This validates the ledger using LedgerConformanceValidator before storing it.
    /// The ledger will be stored with the Partner role since it's from another operator.
    ///
    /// If the ledger already exists locally, this will apply any newer updates
    /// from the export instead of failing. This is essential for custody recovery
    /// scenarios where a quorum member already has the ledger but needs the
    /// DisputeAcquire updates to become the new operator.
    pub fn import_ledger(
        &self,
        export: LedgerExport,
    ) -> Result<(ValidationReport, Arc<RwLock<Ledger>>), String> {
        // Check if this is our own ledger (not allowed to import our own)
        if self.is_me(&export.operator_id) {
            return Err("Cannot import your own ledger. Use 'ledger open' instead.".to_string());
        }

        // Compute the ledger_id from export parameters
        let ledger_id_bytes = LedgerState::compute_ledger_id(
            &export.operator_id,
            &export.reserves_id,
            export.genesis_block,
        );
        let ledger_id = hex::encode(ledger_id_bytes);

        // Check if ledger already exists
        let existing_ledger = {
            let ledgers = self.ledgers.lock().unwrap();
            ledgers.get(&ledger_id).cloned()
        };

        // Validate the export
        let report = LedgerConformanceValidator::validate(&export)
            .map_err(|e| format!("Validation failed: {}", e))?;

        // Log warnings if ledger has issues, but still allow import
        // This is important for recovery scenarios where we import a ledger
        // that may have been corrupted by a malicious operator
        if !report.is_valid {
            tracing::warn!(
                "Importing non-conforming ledger: {} warnings, {} invalid signatures",
                report.warnings.len(),
                report.signatures.invalid_signatures.len()
            );
        }

        // If ledger exists, apply newer updates instead of creating new
        if let Some(ledger_arc) = existing_ledger {
            let local_seq = {
                let ledger = ledger_arc.read().unwrap();
                ledger.sequence()
            };

            // Find updates that are newer than our local copy
            let new_updates: Vec<_> = export
                .updates
                .iter()
                .filter(|u| u.sequence_number > local_seq)
                .cloned()
                .collect();

            if new_updates.is_empty() {
                tracing::info!(
                    "Ledger {} already up to date (seq {})",
                    &ledger_id[..16],
                    local_seq
                );
                return Ok((report, ledger_arc));
            }

            // Sort by sequence number
            let mut sorted_updates = new_updates;
            sorted_updates.sort_by_key(|u| u.sequence_number);

            tracing::info!(
                "Ledger {} exists with {} entries, applying {} new updates",
                &ledger_id[..16],
                local_seq,
                sorted_updates.len()
            );

            // Through the state machine, not merely onto the history: a replica whose history
            // ran ahead of its state (a consent request carrying an update we lacked) had its
            // actor refuse every later update, and could cosign nothing for that ledger again.
            self.apply_updates_to_ledger(&ledger_id, sorted_updates)?;

            // Persist only this ledger (append-only)
            self.persist_ledger_to_disk(&ledger_id)?;

            return Ok((report, ledger_arc));
        }

        // Create the ledger from the validated export
        let ledger = Ledger::from_export(export)
            .map_err(|e| format!("Failed to reconstruct ledger: {}", e))?;

        // Store the ledger
        let ledger_arc = Arc::new(RwLock::new(ledger));
        let ledger_id_for_persist = ledger_id.clone();
        {
            let mut ledgers = self.ledgers.lock().unwrap();
            ledgers.insert(ledger_id, ledger_arc.clone());
        }

        // Persist only this ledger (append-only)
        self.persist_ledger_to_disk(&ledger_id_for_persist)?;

        Ok((report, ledger_arc))
    }

    /// Put `export`'s chain in the place of the replica we hold, in memory and on disk. The caller
    /// has judged that it may. In place: the ledger's actor and every reader hold this `Arc`, and
    /// no one finds the ledger missing meanwhile (a consent request then imported its short prefix).
    pub(crate) fn replace_ledger(&self, export: LedgerExport) -> Result<(), String> {
        let ledger_id = hex::encode(LedgerState::compute_ledger_id(
            &export.operator_id,
            &export.reserves_id,
            export.genesis_block,
        ));
        LedgerConformanceValidator::validate(&export)
            .map_err(|e| format!("Validation failed: {}", e))?;
        let ledger = Ledger::from_export(export)
            .map_err(|e| format!("Failed to reconstruct ledger: {}", e))?;
        let arc = self.ledgers.lock().unwrap().get(&ledger_id).cloned();
        let arc = arc.ok_or_else(|| format!("Ledger not found: {}", ledger_id))?;
        let persist_lock = self
            .persist_locks
            .lock()
            .unwrap()
            .entry(ledger_id.clone())
            .or_default()
            .clone();
        let _persisting = persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        // Forgotten first: until it is written, no trim may take the new chain for on disk.
        self.forget_persisted(&ledger_id);
        *arc.write().unwrap() = ledger;
        self.persist_locked(&ledger_id, true)
    }

    /// Apply new updates to an existing ledger.
    /// Returns the number of updates applied.
    pub fn apply_updates_to_ledger(
        &self,
        ledger_id: &str,
        updates: Vec<SignedLedgerUpdate>,
    ) -> Result<usize, String> {
        // Find the ledger by ledger_id
        let ledgers = self.ledgers.lock().unwrap();
        let ledger_arc = ledgers
            .get(ledger_id)
            .cloned()
            .ok_or_else(|| format!("Ledger not found: {}", ledger_id))?;
        drop(ledgers); // Release lock before modifying

        use deposits_core::tlv::TlvDecode;

        // Signatures first, and not under the write lock. What fails here, or is refused below, is
        // passed over: the genuine update may follow it at the same sequence.
        let next = ledger_arc.read().unwrap().next_sequence();
        let mut updates: Vec<_> = updates
            .into_iter()
            .filter(|u| u.sequence_number >= next)
            .collect();
        let held = updates.len();
        updates.retain(|u| u.verify_authentic().is_ok());
        if updates.len() < held {
            tracing::warn!(
                "apply_updates_to_ledger {ledger_id}: passing over {} update(s) that are not \
                 authentic",
                held - updates.len()
            );
        }

        let mut ledger = ledger_arc.write().unwrap();
        let mut applied = 0;

        for update in updates {
            // Already applied (by the ledger actor, while a catch-up fetch ran
            // off the run loop): skip it rather than take it for a chain break.
            if update.sequence_number < ledger.next_sequence() {
                continue;
            }
            // One that follows another update at its predecessor's sequence than ours.
            if update.sequence_number == ledger.next_sequence()
                && update.previous_hash != ledger.tail_hash()
            {
                tracing::warn!(
                    "apply_updates_to_ledger {ledger_id}: seq {} does not follow ours",
                    update.sequence_number
                );
                continue;
            }
            // Verify this update follows the current chain. Stop (don't error
            // out) at the first non-chaining update so the validated prefix
            // before it is still applied and persisted — a single broken/forked
            // update partway through a relay batch must not discard the real,
            // cosigned updates ahead of it (otherwise a node behind the relay
            // never catches up past the break).
            if update.previous_hash != ledger.tail_hash() {
                tracing::warn!(
                    "apply_updates_to_ledger {}: chain break at seq {} (expected prev {}, got {}) — \
                     applied {} so far, stopping",
                    ledger_id,
                    update.sequence_number,
                    hex::encode(&ledger.tail_hash()[..8]),
                    hex::encode(&update.previous_hash[..8]),
                    applied,
                );
                break;
            }

            // Run the state machine — don't just append. Appending to history
            // alone advanced the chain (sequence/tip) but left derived state
            // (deposits, balances, quorum) untouched, so a joined member's
            // re-imported replica sat at the right seq with an empty deposits
            // map — and a later dependent op (e.g. a drip InvoiceCredit against
            // the buffer's DepositOpen) was rejected DepositNotFound. Mirror
            // ledger_actor::apply_inbound: apply the op through the state
            // machine + conformance verifier, then advance chain + push.
            let op = match deposits_core::messages::LedgerOperation::tlv_decode(&update.message) {
                Ok(o) => o,
                Err(e) => {
                    return Err(format!(
                        "decode op at seq {}: {}",
                        update.sequence_number, e
                    ))
                }
            };
            let after = ledger.history.last().map(|u| u.operator_id);
            if let Err(why) = deposits_core::acceptance::may_follow(&ledger.state, after, &update) {
                tracing::warn!("apply_updates_to_ledger {ledger_id}: refused ({why})");
                continue;
            }
            let before = (ledger.state.parent_pubkey, ledger.protocol.under_cosigned);
            // As the actor judges it (DEP-02 §Block height and hash, then the rules).
            let mut proven = deposits_core::fraud::header_violation(
                ledger.history.last(),
                &update,
                deposits_core::fraud::signed_header_applies(Some(&ledger.state), &update),
            )
            .is_some();
            match ledger.apply_and_check_at(
                &op,
                update.block_height,
                update.block_height,
                update.sequence_number,
            ) {
                Ok(violations) if !violations.is_empty() => {
                    proven |= violations
                        .iter()
                        .any(deposits_core::fraud::proves_non_conformance);
                    tracing::warn!(
                        "apply_updates_to_ledger {}: conformance violations at seq {}: {:?}",
                        ledger_id,
                        update.sequence_number,
                        violations
                    );
                }
                Err(e) => {
                    // Stop at the first un-appliable update; keep prior progress.
                    tracing::warn!(
                        "apply_updates_to_ledger {}: apply failed at seq {}: {} — stopping",
                        ledger_id,
                        update.sequence_number,
                        e
                    );
                    break;
                }
                _ => {}
            }
            if proven {
                let history = &ledger.history;
                self.found_cosigned_fault(ledger_id, before, history, &update);
            }
            // As the actor and a replay do.
            if matches!(
                op,
                deposits_core::messages::LedgerOperation::QuorumBegin { .. }
            ) {
                ledger.state.note_quorum_begin(
                    update.block_height,
                    update.sequence_number,
                    update.content_hash,
                );
            }
            ledger.state.sequence = update.sequence_number;
            ledger.state.chain_tip_hash = update.chain_hash();
            ledger.history.push(update);
            applied += 1;
        }

        drop(ledger); // Release write lock

        // Persist only this ledger (append-only)
        self.persist_ledger_to_disk(ledger_id)?;

        Ok(applied)
    }

    /// Apply + persist an update we authored ourselves onto `ledger_id`,
    /// running the state machine so derived state (custody, dispute state,
    /// tip, sequence) advances, then flushing to disk.
    ///
    /// Unlike `apply_updates_to_ledger`, this does NOT re-verify chain
    /// continuity against `tail_hash()`. It exists for the winner's
    /// `DisputeAcquire` on its own dispute fork: that update chains off the
    /// fork's `DisputeArmed` using the SAME `previous_hash` we broadcast to
    /// the relay (see `dispute::claim_lottery`), so the local copy and the
    /// wire copy are byte-identical — but the fork's in-memory `tail_hash()`
    /// is the DisputeArmed's `chain_hash()`, which the broadcast update does
    /// not (by the existing dispute wire convention) reference. Re-deriving
    /// `previous_hash` here would fork the local copy away from the published
    /// one, so we take the authored update verbatim and only run the state
    /// machine + advance the tip.
    ///
    /// Safe against the fork's actor for the same reasons
    /// `apply_updates_to_ledger` is: it holds the ledger write lock
    /// atomically with no awaits mid-apply, and it's idempotent (a duplicate
    /// seq+content_hash is a no-op). Returns `Ok(true)` if it appended,
    /// `Ok(false)` if the update was already present.
    pub fn commit_self_authored_update(
        &self,
        ledger_id: &str,
        operation: &deposits_core::messages::LedgerOperation,
        update: SignedLedgerUpdate,
        block_height: u32,
    ) -> Result<bool, String> {
        let ledger_arc = {
            let ledgers = self.ledgers.lock().unwrap();
            ledgers
                .get(ledger_id)
                .cloned()
                .ok_or_else(|| format!("Ledger not found: {}", ledger_id))?
        };

        {
            let mut ledger = ledger_arc.write().unwrap();

            // Idempotent across periodic retries of the claim task.
            let already =
                deposits_core::ledger::updates_at_seq(&ledger.history, update.sequence_number)
                    .iter()
                    .any(|u| u.content_hash == update.content_hash);
            if already {
                return Ok(false);
            }
            // The fold's dispute-state gate, which every member replaying this fork applies
            // (`Ledger::validate_incoming_update`): an update it refuses must not enter OUR
            // record either, or our fork holds what nobody else accepts (an acquire after our
            // own yield: ref7 / c8b9b7b1, regtest 2026-11-21).
            if !ledger.dispute_state_allows(operation) {
                return Err(format!(
                    "seq {}: operation {} not allowed in {:?} state",
                    update.sequence_number,
                    operation.discriminant(),
                    ledger.state.dispute_state
                ));
            }

            // Run the state machine + conformance verifier so custody /
            // dispute state / balances advance (not just the chain tip).
            match ledger.apply_and_check_at(
                operation,
                block_height,
                update.block_height,
                update.sequence_number,
            ) {
                Ok(violations) if !violations.is_empty() => {
                    tracing::warn!(
                        "commit_self_authored_update {}: conformance violations at seq {}: {:?}",
                        ledger_id,
                        update.sequence_number,
                        violations
                    );
                }
                Err(e) => {
                    return Err(format!(
                        "apply failed at seq {}: {}",
                        update.sequence_number, e
                    ));
                }
                _ => {}
            }

            ledger.state.sequence = update.sequence_number;
            ledger.state.chain_tip_hash = update.chain_hash();
            ledger.history.push(update);
        }

        // Dispute updates (yield, acquire): durable before anyone publishes them.
        self.persist_ledger_durable(ledger_id, true)?;
        Ok(true)
    }

    /// Why we sign nothing on our own ledger `ledger_id` for now, in words a client can show; `None`
    /// once it has been read back from the relays in this process and followed. A disk that is
    /// behind what we signed (an older backup, a lost write) would otherwise have us sign a
    /// sequence a second time: an Equivocation (DEP-06 proof 3). As cl-deposits'
    /// read-own-ledger-back.
    /// A ledger of ours opened in this process is read back like any other before its next
    /// signature: from an empty data dir, at the block it was first opened at, it is the same
    /// ledger again, and the relays hold what the key signed on it.
    pub fn own_ledger_opened(&self, ledger_id: &str) {
        self.opened_here.lock().unwrap().insert(ledger_id.to_string());
        self.own_unread
            .lock()
            .unwrap()
            .insert(ledger_id.to_string(), OWN_NOT_READ_YET.to_string());
    }

    pub fn own_ledger_refusal(&self, ledger_id: &str) -> Option<String> {
        self.own_unread.lock().unwrap().get(ledger_id).map(|why| {
            format!(
                "not signing on our ledger {} yet: {why}",
                &ledger_id[..16.min(ledger_id.len())]
            )
        })
    }

    /// The read of our own ledger `ledger_id` failed: it stays unsigned-on, and says why.
    pub fn own_ledger_unreadable(&self, ledger_id: &str, why: String) {
        if let Some(w) = self.own_unread.lock().unwrap().get_mut(ledger_id) {
            *w = why;
        }
    }

    /// A read of our own ledger `ledger_id` from the relays has ended (`fetched`, what they gave of
    /// it) and what we could follow of it has been adopted. We sign on it again unless:
    /// - the signer's mark (the highest sequence it signed as this ledger's operator, kept where
    ///   the data dir is not, [`Signer::operator_mark`]) is beyond our tip, whatever the relays
    ///   gave: a read cut short looks like a whole one;
    /// - the relays gave nothing of it, and no mark equal to our tip says the data dir is whole
    ///   (with one, we sign, and `true` is returned: the ledger is to be sent to the relays again);
    /// - they hold an update of ours beyond our tip, or another update of ours than the one we
    ///   hold at a sequence (same parent, other content).
    /// Our ledger `ledger_id` is exactly one update behind the signer's mark, and the mark keeps
    /// the digest signed there: we asked for that signature and died before the update was kept
    /// (or this data dir is a copy one short of it). The draft as it was signed is in the data
    /// dir (`write_ahead::write_draft`, fsynced before the signer was asked): the signer signs
    /// that digest again and no other, and the very update is applied and kept. `Ok(Some)`: it
    /// is to be published. `Err`: the draft is not here, or is not what the mark names; nothing
    /// may be signed at that sequence, and the words say what to restore.
    pub fn complete_signed_draft(&self, ledger_id: &str) -> Result<Option<SignedLedgerUpdate>, String> {
        // only before this process signs on the ledger: later, one behind the mark is a commit
        // of our own between its signature and its keeping
        if !self.own_unread.lock().unwrap().contains_key(ledger_id) {
            return Ok(None);
        }
        let (lid, tip, tail) = {
            let ledgers = self.ledgers.lock().unwrap();
            let Some(l) = ledgers.get(ledger_id) else { return Ok(None) };
            let l = l.read().unwrap();
            (l.ledger_id(), l.state.sequence, l.tail_hash())
        };
        let (Ok(Some(n)), Ok(Some(marked))) =
            (self.signer.operator_mark(&lid), self.signer.operator_mark_digest(&lid))
        else {
            return Ok(None);
        };
        if tip + 1 != n {
            return Ok(None);
        }
        let at = crate::node::write_ahead::draft_path(&self.data_dir, ledger_id);
        let draft = crate::node::write_ahead::read_draft(&self.data_dir, ledger_id);
        let fits = |u: &SignedLedgerUpdate| {
            u.sequence_number == n && u.operator_digest() == marked && u.previous_hash == tail
        };
        let Some(mut update) = draft.clone().filter(fits) else {
            return Err(format!(
                "this data dir (seq {tip}) is one behind its signed mark (seq {n}), and the update signed there is {} ({}): nothing else may be signed at seq {n}; restore the data dir that holds seq {n}, or that draft as it was when the update was signed, or relays that hold the update",
                if draft.is_some() { "another than the draft kept here" } else { "not kept here" },
                at.display()
            ));
        };
        let ctx = SignContext::operator_update(lid, n);
        update.operator_signature = self.signer.bip340_sign(&ctx, &marked).map_err(|e| {
            format!("this data dir (seq {tip}) is one behind its signed mark (seq {n}) and the signer did not sign the update kept for it again: {e}")
        })?;
        if self.adopt_owned_updates(ledger_id, vec![update.clone()]) != 1 {
            return Err(format!(
                "this data dir (seq {tip}) is one behind its signed mark (seq {n}) and the update kept for it ({}) does not apply here: restore the data dir that holds seq {n}",
                at.display()
            ));
        }
        tracing::warn!(
            "our ledger {}: seq {n} was signed and never kept (a crash before the write); completed from {}, the very update",
            &ledger_id[..16.min(ledger_id.len())],
            at.display()
        );
        Ok(Some(update))
    }

    pub fn own_ledger_read(&self, ledger_id: &str, fetched: &[SignedLedgerUpdate]) -> bool {
        if !self.own_unread.lock().unwrap().contains_key(ledger_id) {
            return false;
        }
        let mut resend = false;
        let verdict = (|| {
            let ledgers = self.ledgers.lock().unwrap();
            let l = ledgers.get(ledger_id)?.read().unwrap();
            let tip = l.state.sequence;
            let mark = self.signer.operator_mark(&l.ledger_id());
            if let Err(deposits_signer_api::SignerError::Unsupported(why)) = &mark {
                // no floor from the signer's record: say so once per read
                tracing::warn!(
                    "our ledger {}: no signed mark to hold this data dir to: {why}",
                    &ledger_id[..16.min(ledger_id.len())]
                );
            }
            // what was signed at the mark, where the record keeps it
            let marked = self.signer.operator_mark_digest(&l.ledger_id()).ok().flatten();
            if let Ok(Some(n)) = mark {
                // (One behind a mark that keeps its digest, with the draft signed there in the
                // data dir, was completed before this: `complete_signed_draft`.)
                if tip < n {
                    return Some(format!(
                        "this data dir (seq {tip}) is behind its signed mark (seq {n}): not signing"
                    ));
                }
            }
            if fetched.is_empty() && tip == 0 && self.opened_here.lock().unwrap().contains(ledger_id) {
                // opened in this process and nothing of it anywhere: a new ledger
                return None;
            }
            if fetched.is_empty() {
                return match mark {
                    Ok(Some(n))
                        if n == tip
                            && marked.is_some_and(|d| {
                                l.history.last().is_some_and(|u| u.operator_digest() != d)
                            }) =>
                    {
                        Some(format!(
                            "its relays gave nothing of it (unreachable, or they do not hold it), and its signed mark (seq {n}) is of another update than this data dir's tip: not signing"
                        ))
                    }
                    Ok(Some(n)) if n == tip => {
                        tracing::warn!(
                            "the relays hold nothing of our ledger {}; the signed mark is our tip (seq {n}): signing, and sending the ledger to the relays again",
                            &ledger_id[..16.min(ledger_id.len())]
                        );
                        resend = true;
                        None
                    }
                    Ok(Some(n)) => Some(format!(
                        "its relays gave nothing of it (unreachable, or they do not hold it), and its signed mark (seq {n}) is not this data dir's tip (seq {tip}): nothing says this data dir is whole, not signing"
                    )),
                    Err(deposits_signer_api::SignerError::Unsupported(why)) => Some(format!(
                        "its relays gave nothing of it (unreachable, or they do not hold it), and no signed mark says this data dir is whole: {why}"
                    )),
                    Ok(None) => Some(
                        "its relays gave nothing of it (unreachable, or they do not hold it), and there is no signed mark for it: nothing says this data dir is whole, not signing"
                            .to_string(),
                    ),
                    Err(e) => Some(format!(
                        "its relays gave nothing of it (unreachable, or they do not hold it), and the signer could not be asked for its mark ({e}): not signing"
                    )),
                };
            }
            let signed_as_operator = as_operator(
                fetched
                    .iter()
                    .filter(|u| {
                        deposits_core::acceptance::same_party(&u.operator_id, &self.our_node_id)
                            && u.verify_authentic().is_ok()
                    })
                    .collect(),
            );
            let ours = || signed_as_operator.iter().copied();
            if let Some(u) = ours().filter(|u| u.sequence_number > tip).max_by_key(|u| u.sequence_number) {
                return Some(format!(
                    "its relays hold our update {} and we could follow them only to {tip}",
                    u.sequence_number
                ));
            }
            for held in &l.history {
                if let Some(u) = ours().find(|u| {
                    u.sequence_number == held.sequence_number
                        && u.previous_hash == held.previous_hash
                        && u.content_hash != held.content_hash
                }) {
                    return Some(format!(
                        "its relays hold another update of ours at sequence {} ({}) than the one we hold ({})",
                        held.sequence_number,
                        &hex::encode(u.content_hash)[..8],
                        &hex::encode(held.content_hash)[..8]
                    ));
                }
            }
            None
        })();
        let mut unread = self.own_unread.lock().unwrap();
        match verdict {
            Some(why) => {
                tracing::error!(
                    "our ledger {}: read back from the relays, not signing on it: {why}",
                    &ledger_id[..16.min(ledger_id.len())]
                );
                unread.insert(ledger_id.to_string(), why);
            }
            None => {
                unread.remove(ledger_id);
            }
        }
        resend
    }

    /// Adopt the relay's newer cosigned updates for a ledger we operate, IN
    /// PLACE on the shared `Arc<RwLock<Ledger>>` (the same one the ledger's
    /// actor holds — so this advances the operator's writer view, never a second
    /// copy). `fetched` is the relay's chain for this ledger; we keep only the
    /// real operator's signed updates beyond our tip, require the first to chain
    /// onto our tip (else it's a fork at the tip → adopt nothing, never purge an
    /// operated ledger), and apply via `apply_updates_to_ledger` (prefix-safe).
    ///
    /// This is the load-bearing recovery for an operator that restarted behind
    /// its own already-cosigned chain (local state regressed). A cosigned update
    /// is authentic — only the operator could have signed it and the quorum
    /// cosigned it — so adopting it is correct, not a trust concession. Returns
    /// the number of updates applied. Split from the relay fetch (in
    /// `Node::catch_up_owned_ledger`) so the decision is unit-testable.
    pub fn adopt_owned_updates(&self, ledger_id: &str, fetched: Vec<SignedLedgerUpdate>) -> usize {
        let (local_next_seq, local_tip_hash, operator) = {
            let ledgers = self.ledgers.lock().unwrap();
            let Some(arc) = ledgers.get(ledger_id) else {
                return 0;
            };
            let l = arc.read().unwrap();
            (l.next_sequence(), l.tail_hash(), l.state.operator_key)
        };

        let mut new_updates: Vec<_> = fetched
            .into_iter()
            .filter(|u| u.sequence_number >= local_next_seq && u.operator_id == operator)
            .collect();
        new_updates.retain(|u| u.verify_authentic().is_ok());
        new_updates.sort_by_key(|u| u.sequence_number);
        if new_updates.is_empty() {
            return 0; // already at or ahead of the relay — nothing to adopt
        }

        let mut next = new_updates
            .iter()
            .filter(|u| u.sequence_number == local_next_seq)
            .peekable();
        if next.peek().is_some() && next.all(|u| u.previous_hash != local_tip_hash) {
            tracing::error!(
                "adopt_owned_updates {}…: relay diverges from our tip at seq {} — not adopting (manual reconciliation needed)",
                &ledger_id[..16.min(ledger_id.len())],
                local_next_seq,
            );
            return 0;
        }

        match self.apply_updates_to_ledger(ledger_id, new_updates) {
            Ok(applied) => {
                if applied > 0 {
                    let tip = self
                        .ledgers
                        .lock()
                        .unwrap()
                        .get(ledger_id)
                        .map(|a| a.read().unwrap().state.sequence)
                        .unwrap_or(0);
                    tracing::info!(
                        "adopt_owned_updates {}…: adopted {} cosigned update(s) from relay, tip now seq {}",
                        &ledger_id[..16.min(ledger_id.len())],
                        applied,
                        tip,
                    );
                }
                applied
            }
            Err(e) => {
                tracing::warn!(
                    "adopt_owned_updates {}…: apply failed: {}",
                    &ledger_id[..16.min(ledger_id.len())],
                    e
                );
                0
            }
        }
    }
}

// ============================================================================
// ValidationContext Implementation
// ============================================================================

impl ValidationContext for DepositsHandler {
    fn get_ledger(&self, operator: &PublicKey, reserves_id: &str) -> Option<Arc<RwLock<Ledger>>> {
        // Search ledgers by operator and reserves_key (reserves_id)
        let ledgers = self.ledgers.lock().unwrap();
        for ledger_arc in ledgers.values() {
            let ledger = ledger_arc.read().unwrap();
            if ledger.operator_key() == *operator && ledger.reserves_key() == reserves_id {
                return Some(ledger_arc.clone());
            }
        }
        None
    }

    fn our_node_id(&self) -> PublicKey {
        self.our_node_id
    }

    fn get_commitment_tx_reserves_amount(&self, _operator: PublicKey) -> Option<u64> {
        // Legacy P2WSH reserves are gone; the per-ledger Taproot vault carries
        // its own committed amount in `LedgerOpen.reserves_amount`. This hook
        // is no longer the authoritative source.
        None
    }
}

// ============================================================================
// HandlerContext Implementation
// ============================================================================

impl HandlerContext for DepositsHandler {
    fn queue_message(&self, peer: PublicKey, msg: DepositsMessage) -> Result<(), HandlerError> {
        // Queue the message for async sending
        self.outbound_tx
            .send(OutboundMessage { peer, message: msg })
            .map_err(|_| HandlerError::Internal("Outbound channel closed".to_string()))
    }

    fn emit_event(&self, event: ProtocolEvent) {
        let mut events = self.events.lock().unwrap();
        events.push(event);
    }

    fn our_secret_key(&self) -> Option<SecretKey> {
        // The daemon no longer retains the operator secret directly — all
        // signing flows through `self.signer`. The `HandlerContext` trait
        // method's default-impl callers (sign_message / sign_schnorr) will
        // see `None` and bail out; in deposits-rust those defaults are not
        // wired into any active daemon path.
        None
    }

    fn current_block_height(&self) -> u32 {
        self.wallet.get_block_height().unwrap_or(0)
    }

    fn persist_ledger(&self, operator: &PublicKey, reserves_id: &str) -> Result<(), String> {
        // Find the ledger_id for this operator/reserves_id pair
        let ledger_id = {
            let ledgers = self.ledgers.lock().unwrap();
            ledgers
                .iter()
                .find(|(_, arc)| {
                    let l = arc.read().unwrap();
                    l.operator_key() == *operator && l.reserves_key() == reserves_id
                })
                .map(|(id, _)| id.clone())
        };

        if let Some(id) = ledger_id {
            self.persist_ledger_to_disk(&id)
        } else {
            Err("Ledger not found for operator/reserves_id".to_string())
        }
    }
}

/// Whether the latest `DisputeEnter` in a fork's history is an expiry dispute
/// by its own label (an anchor, or the `quorum_expired` reason). Used only to
/// rank forks; the stand-down judges by `dispute_is_expiry` against the base.
/// Why an own ledger loaded from disk is not signed on before its first read from the relays.
pub const OWN_NOT_READ_YET: &str =
    "this node has not read it back from its relays since it started; ask again shortly";

pub(crate) fn fork_enters_on_expiry(history: &[SignedLedgerUpdate]) -> bool {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::TlvDecode;
    history
        .iter()
        .rev()
        .find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::DisputeEnter {
                reason,
                anchor_block_height,
                ..
            }) => Some(anchor_block_height.is_some() || reason == "quorum_expired"),
            _ => None,
        })
        .unwrap_or(false)
}

// ============================================================================
// Tests
// ============================================================================

/// `u`, hashed and signed by its `operator_id`, one of the keys these tests use.
#[cfg(test)]
fn sealed(mut u: SignedLedgerUpdate) -> SignedLedgerUpdate {
    use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
    let secp = Secp256k1::new();
    let key = [1u8, 2, 7, 0x33]
        .iter()
        .map(|b| Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[*b; 32]).unwrap()))
        .find(|k| k.public_key() == u.operator_id);
    if let Some(key) = key {
        u.operator_signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(u.operator_digest()), &key)
            .serialize();
    }
    u.content_hash = u.compute_hash();
    u
}

#[cfg(test)]
mod load_tests {
    use super::{DepositsHandler, LedgerLogRow, LedgerRole};
    use deposits_core::messages::LedgerOperation;
    use deposits_core::types::LedgerState;
    use deposits_core::{SignedLedgerUpdate, TlvEncode};
    use std::io::Write;

    fn key() -> bitcoin::secp256k1::PublicKey {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        bitcoin::secp256k1::PublicKey::from_secret_key(
            &secp,
            &bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap(),
        )
    }

    fn update(seq: u64, op: &LedgerOperation) -> SignedLedgerUpdate {
        super::sealed(SignedLedgerUpdate {
            message: op.tlv_encode(),
            message_type: 0,
            operator_id: key(),
            ledger_id: [7u8; 32],
            sequence_number: seq,
            previous_hash: [0u8; 32],
            content_hash: [seq as u8; 32],
            block_height: 100 + seq as u32,
            block_hash: [1u8; 32],
            operator_signature: [0u8; 64],
            cosignatures: Vec::new(),
        })
    }

    fn open() -> LedgerOperation {
        LedgerOperation::LedgerOpen {
            operator_id: key(),
            reserves_id: "from-ledger-open".into(),
            genesis_block: 100,
            reserves_amount: 1,
            collateral_amount: 1,
            protocol_version: None,
        }
    }

    fn state_row(marker: &str) -> String {
        serde_json::to_string(&LedgerLogRow::State(LedgerState::new(
            key(),
            marker.into(),
            100,
        )))
        .unwrap()
    }

    fn write(dir: &std::path::Path, name: &str, lines: &[String]) -> std::path::PathBuf {
        let path = dir.join(format!("{}.jsonl", name));
        let mut f = std::fs::File::create(&path).unwrap();
        for l in lines {
            writeln!(f, "{}", l).unwrap();
        }
        path
    }

    fn row(r: &LedgerLogRow) -> String {
        serde_json::to_string(r).unwrap()
    }

    #[test]
    fn state_rows_are_skipped_while_seq_0_is_held() {
        let dir = tempfile::tempdir().unwrap();
        // The State rows are snapshots the replay does not use; a garbled one is never parsed.
        let lines = vec![
            row(&LedgerLogRow::Role {
                role: LedgerRole::Partner,
            }),
            row(&LedgerLogRow::Update(update(0, &open()))),
            state_row("from-state-row"),
            r#"{"type":"State","garbled": [1,2,"#.to_string(),
            row(&LedgerLogRow::Update(update(
                1,
                &LedgerOperation::dispute_yield(),
            ))),
        ];
        let path = write(dir.path(), "a", &lines);
        let l = DepositsHandler::load_single_ledger_from_jsonl("a", &path).unwrap();
        assert_eq!(l.history.len(), 2);
        assert_eq!(l.state.sequence, 1);
        assert_eq!(l.state.reserves_key, "from-ledger-open");
    }

    #[test]
    fn a_truncated_history_starts_from_the_last_state_row() {
        let dir = tempfile::tempdir().unwrap();
        let lines = vec![
            row(&LedgerLogRow::Role {
                role: LedgerRole::Partner,
            }),
            state_row("first"),
            row(&LedgerLogRow::Update(update(
                5,
                &LedgerOperation::dispute_yield(),
            ))),
            state_row("last"),
        ];
        let path = write(dir.path(), "b", &lines);
        let l = DepositsHandler::load_single_ledger_from_jsonl("b", &path).unwrap();
        assert_eq!(l.state.reserves_key, "last");
        assert_eq!(l.history.len(), 1);
    }

    /// The strip keeps the log every reader sees: the same rows in order,
    /// and only the last `State` row, which is the one each reader uses.
    #[test]
    fn stripping_state_rows_keeps_the_log_a_loader_sees() {
        let dir = tempfile::tempdir().unwrap();
        // Truncated history: the replay starts from the LAST State row.
        let lines = vec![
            row(&LedgerLogRow::Role {
                role: LedgerRole::Partner,
            }),
            state_row("first"),
            row(&LedgerLogRow::Update(update(
                5,
                &LedgerOperation::dispute_yield(),
            ))),
            state_row("middle"),
            row(&LedgerLogRow::Update(update(
                6,
                &LedgerOperation::dispute_yield(),
            ))),
            state_row("last"),
            row(&LedgerLogRow::Update(update(
                7,
                &LedgerOperation::dispute_yield(),
            ))),
        ];
        let path = write(dir.path(), "s", &lines);
        let before = std::fs::metadata(&path).unwrap().len();
        let kept = DepositsHandler::load_ledger_log("s", &path, false).unwrap();
        let stripped = DepositsHandler::load_ledger_log("s", &path, true).unwrap();
        let after = std::fs::metadata(&path).unwrap().len();
        assert!(after < before, "{} -> {}", before, after);
        assert!(!dir.path().join("s.jsonl.strip").exists());

        let text = std::fs::read_to_string(&path).unwrap();
        let rows: Vec<&str> = text.split('\n').collect();
        assert_eq!(rows.len(), 5, "{:?}", rows);
        assert!(rows[0].starts_with(r#"{"type":"Role""#));
        assert_eq!(
            rows.iter()
                .filter(|r| r.starts_with(r#"{"type":"State""#))
                .count(),
            1
        );
        assert!(rows[4].contains("last"));

        // Reloading the stripped log gives the same ledger as the original.
        let again = DepositsHandler::load_ledger_log("s", &path, false).unwrap();
        for l in [&stripped, &again] {
            assert_eq!(l.state.reserves_key, kept.state.reserves_key);
            assert_eq!(l.state.reserves_key, "last");
            assert_eq!(l.state.sequence, kept.state.sequence);
            assert_eq!(
                l.history
                    .iter()
                    .map(|u| u.sequence_number)
                    .collect::<Vec<_>>(),
                vec![5, 6, 7]
            );
        }

        // An append after the strip lands as a row of its own.
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        write!(
            f,
            "\n{}",
            row(&LedgerLogRow::Update(update(
                8,
                &LedgerOperation::dispute_yield()
            )))
        )
        .unwrap();
        drop(f);
        let appended = DepositsHandler::load_ledger_log("s", &path, false).unwrap();
        assert_eq!(appended.history.last().unwrap().sequence_number, 8);

        // One State row: nothing to drop, the log is left as it is.
        let one = write(dir.path(), "one", &lines[..3]);
        let mtime = std::fs::metadata(&one).unwrap().len();
        DepositsHandler::load_ledger_log("one", &one, true).unwrap();
        assert_eq!(std::fs::metadata(&one).unwrap().len(), mtime);
        assert!(!dir.path().join("one.jsonl.strip").exists());
    }

    /// Only a log that is mostly snapshots in its tail is stripped.
    #[test]
    fn the_tail_state_share_tells_a_snapshot_log_from_a_stripped_one() {
        let dir = tempfile::tempdir().unwrap();
        let fat = "x".repeat(10_000);
        let snap = format!(r#"{{"type":"State","pad":"{}"}}"#, fat);
        let upd = row(&LedgerLogRow::Update(update(
            1,
            &LedgerOperation::dispute_yield(),
        )));
        let mut soaked = vec![row(&LedgerLogRow::Role {
            role: LedgerRole::Partner,
        })];
        for _ in 0..20 {
            soaked.push(snap.clone());
            soaked.push(upd.clone());
        }
        let p = write(dir.path(), "soaked", &soaked);
        assert!(DepositsHandler::tail_state_share(&p) > 0.5);
        let mut lean = vec![row(&LedgerLogRow::Role {
            role: LedgerRole::Partner,
        })];
        lean.extend(std::iter::repeat_n(upd.clone(), 400));
        lean.push(snap);
        let p = write(dir.path(), "lean", &lean);
        assert!(DepositsHandler::tail_state_share(&p) < 0.5);
        // Small logs are never stripped, whatever their shape.
        assert!(!DepositsHandler::should_strip_state_rows(
            &dir.path().join("soaked.jsonl")
        ));
    }

    #[test]
    fn a_directory_of_ledgers_loads_every_one() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..11 {
            write(
                dir.path(),
                &format!("l{:02}", i),
                &[
                    row(&LedgerLogRow::Role {
                        role: LedgerRole::Partner,
                    }),
                    row(&LedgerLogRow::Update(update(0, &open()))),
                ],
            );
        }
        let ledgers = DepositsHandler::load_ledgers_from_jsonl(&dir.path().to_path_buf());
        assert_eq!(ledgers.len(), 11);
        assert!(ledgers.contains_key("l10"));
    }

    /// ref6's own log of 9e23c858 (regtest 2026-11-20), written by `reimport_joined_ledger`
    /// after 023d42a6 acquired it: the operator 02cb2524's seq 0..12, then the winner's
    /// DisputeEnter, DisputeArmed, DisputeYield, DisputeArmed and DisputeAcquire at 13..17.
    const CUSTODY_TRANSFER_ID: &str =
        "9e23c858c7537cd1c61476d0122ba056cf16607716f54aa31e3e6a2dc21f6689";
    const CUSTODY_TRANSFER_LOG: &str =
        include_str!("../tests/vectors/custody_transfer_9e23c858.jsonl");

    fn op_name(u: &SignedLedgerUpdate) -> &'static str {
        use deposits_core::tlv::TlvDecode;
        match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::DisputeEnter { .. }) => "enter",
            Ok(LedgerOperation::DisputeArmed { .. }) => "armed",
            Ok(LedgerOperation::DisputeYield { .. }) => "yield",
            Ok(LedgerOperation::DisputeAcquire { .. }) => "acquire",
            Ok(_) => "other",
            Err(_) => "undecodable",
        }
    }

    /// A restart reads a custody-transferred ledger back as it was written: the winner's run
    /// is the main chain, not a fork-branch artifact. Before, every restart dropped seq 13..17
    /// and left `history` (and the dispute's updates with it) at seq 12 until a reimport.
    #[test]
    fn a_restart_keeps_the_custody_transfer_reimport_adopted() {
        let data = tempfile::tempdir().unwrap();
        let ledgers_dir = data.path().join("ledgers");
        std::fs::create_dir_all(&ledgers_dir).unwrap();
        std::fs::write(
            ledgers_dir.join(format!("{CUSTODY_TRANSFER_ID}.jsonl")),
            CUSTODY_TRANSFER_LOG,
        )
        .unwrap();
        // The restart path: the whole data directory, as `DepositsHandler::new` loads it.
        let ledgers = DepositsHandler::load_ledgers_from_disk(&data.path().to_path_buf());
        let l = ledgers[CUSTODY_TRANSFER_ID].read().unwrap();
        let seqs: Vec<u64> = l.history.iter().map(|u| u.sequence_number).collect();
        assert_eq!(seqs, (0..=17).collect::<Vec<u64>>());
        let winner = l.history[13].operator_id;
        assert_eq!(hex::encode(&winner.serialize()[..4]), "023d42a6");
        assert!(l.history[..13].iter().all(|u| u.operator_id != winner));
        assert!(l.history[13..].iter().all(|u| u.operator_id == winner));
        let ops: Vec<&str> = l.history[13..].iter().map(op_name).collect();
        assert_eq!(ops, ["enter", "armed", "yield", "armed", "acquire"]);
        for w in l.history.windows(2) {
            assert_eq!(
                w[1].previous_hash,
                w[0].chain_hash(),
                "seq {}",
                w[1].sequence_number
            );
        }
        assert_eq!(l.state.sequence, 17);
        assert_eq!(l.state.chain_tip_hash, l.history[17].chain_hash());
        // The state is the one `reimport_joined_ledger` built when it wrote this log: the
        // same chain through `Ledger::from_export`.
        let open = l.history[0].clone();
        let Ok(LedgerOperation::LedgerOpen {
            operator_id,
            reserves_id,
            genesis_block,
            ..
        }) = <LedgerOperation as deposits_core::tlv::TlvDecode>::tlv_decode(&open.message)
        else {
            panic!("seq 0 is not a LedgerOpen");
        };
        let mut id = [0u8; 32];
        id.copy_from_slice(&hex::decode(CUSTODY_TRANSFER_ID).unwrap());
        let imported = deposits_core::ledger::Ledger::from_export(
            deposits_core::validation::LedgerExport::new(
                id,
                genesis_block,
                operator_id,
                reserves_id,
                l.history.clone(),
                0,
            ),
        )
        .expect("reimport's import of the same chain");
        // Less the QuorumBegin anchor, which only the loader's replay records (as for any
        // ledger, custody transfer or not).
        let state_of = |s: &LedgerState| {
            let mut v = serde_json::to_value(s).unwrap();
            for k in [
                "quorum_begin_block",
                "quorum_begin_sequence",
                "quorum_begin_hash",
            ] {
                v.as_object_mut().unwrap().remove(k);
            }
            v
        };
        assert_eq!(state_of(&l.state), state_of(&imported.state));
        assert_eq!(l.state.operator_key, winner);
        assert_eq!(l.state.quorum_begin_sequence, Some(12));
        // The dispute's own updates are in the history a reader of it sees.
        let scope = deposits_core::rotation_order::dispute_scope(&l.history);
        assert!(scope
            .iter()
            .any(|u| u.operator_id == winner && op_name(u) == "enter"));
        assert!(scope
            .iter()
            .any(|u| u.operator_id == winner && op_name(u) == "acquire"));
    }

    /// The heal the filter was written for still holds: a foreign run with no acquire for its
    /// author (the same log less its DisputeAcquire) is a fork-branch artifact and is dropped.
    #[test]
    fn a_foreign_run_without_its_acquire_is_still_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let lines: Vec<String> = CUSTODY_TRANSFER_LOG
            .lines()
            .filter(|l| !l.contains(r#""sequence_number":17,"#))
            .map(str::to_string)
            .collect();
        assert_eq!(lines.len(), CUSTODY_TRANSFER_LOG.lines().count() - 1);
        let path = write(dir.path(), CUSTODY_TRANSFER_ID, &lines);
        let l = DepositsHandler::load_single_ledger_from_jsonl(CUSTODY_TRANSFER_ID, &path).unwrap();
        let seqs: Vec<u64> = l.history.iter().map(|u| u.sequence_number).collect();
        assert_eq!(seqs, (0..=12).collect::<Vec<u64>>());
        assert_eq!(l.state.sequence, 12);
    }

    /// A foreign run that does not chain onto the kept tail is no transfer either, acquire or not.
    #[test]
    fn a_foreign_run_off_the_tail_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let lines: Vec<String> = CUSTODY_TRANSFER_LOG
            .lines()
            .filter(|l| !l.contains(r#""sequence_number":12,"#))
            .map(str::to_string)
            .collect();
        let path = write(dir.path(), CUSTODY_TRANSFER_ID, &lines);
        let l = DepositsHandler::load_single_ledger_from_jsonl(CUSTODY_TRANSFER_ID, &path).unwrap();
        let seqs: Vec<u64> = l.history.iter().map(|u| u.sequence_number).collect();
        assert_eq!(seqs, (0..=11).collect::<Vec<u64>>());
    }
}

#[cfg(test)]
mod load_profile {
    /// Times a real ledger log's load: `LOAD_PROFILE_JSONL=<path> cargo test --release -p
    /// deposits-node load_profile -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn load_profile() {
        let _ = tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .try_init();
        if let Ok(d) = std::env::var("LOAD_PROFILE_DIR") {
            let t = std::time::Instant::now();
            let n =
                super::DepositsHandler::load_ledgers_from_jsonl(&std::path::PathBuf::from(d)).len();
            eprintln!("loaded {} ledgers in {:?}", n, t.elapsed());
            return;
        }
        let Ok(p) = std::env::var("LOAD_PROFILE_JSONL") else {
            return;
        };
        let _ = tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .try_init();
        let path = std::path::PathBuf::from(&p);
        let id = path.file_stem().unwrap().to_str().unwrap().to_string();
        let t = std::time::Instant::now();
        let l = super::DepositsHandler::load_single_ledger_from_jsonl(&id, &path).unwrap();
        eprintln!(
            "loaded {} updates to seq {} in {:?}",
            l.history.len(),
            l.state.sequence,
            t.elapsed()
        );
    }
}

/// fsync a directory, so a rename or a new file in it survives power loss.
pub(crate) fn sync_dir(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// Serializes tests that mutate the process-global `DEPOSITS_HISTORY_RETAIN`
    /// env var so a small override from one test can't leak into another's
    /// handler construction (which reads the var on load/persist).
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn test_secret_key() -> SecretKey {
        SecretKey::from_slice(&[1u8; 32]).unwrap()
    }

    fn test_pubkey() -> PublicKey {
        use bitcoin::secp256k1::Secp256k1;
        let secp = Secp256k1::new();
        PublicKey::from_secret_key(&secp, &test_secret_key())
    }

    fn test_local_signer() -> Arc<dyn Signer> {
        Arc::new(deposits_signer_api::LocalSigner::new(test_secret_key()))
    }

    fn create_mock_wallet(temp_dir: &TempDir) -> Arc<Wallet> {
        // Create a minimal wallet for testing
        Arc::new(Wallet::new_mock(temp_dir.path().to_path_buf()))
    }

    /// Two callers that both need a dispute fork of one ledger, at once (the
    /// replica lane's non-conforming-update task and the run loop's
    /// fraud-proof handler on one fault): the second must get the first's
    /// fork, not build its own and replace it under the same key. The body is
    /// `create_dispute_fork`'s shape: look for one of our forks, build (slow:
    /// a replay, maybe from disk), insert.
    #[test]
    fn concurrent_fork_creation_builds_one_fork() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let temp_dir = TempDir::new().unwrap();
        let wallet = create_mock_wallet(&temp_dir);
        let (handler, _rx) = DepositsHandler::new(
            test_local_signer(),
            wallet,
            temp_dir.path().to_path_buf(),
            false,
        );
        let other_pk = {
            let sk = SecretKey::from_slice(&[2u8; 32]).unwrap();
            PublicKey::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &sk)
        };
        let base = handler.get_or_create_ledger(other_pk, "tb1qtest".to_string());
        let ledger_id = hex::encode(base.read().unwrap().ledger_id());
        let fork_key = DepositsHandler::fork_tracking_key(&ledger_id, 9, &test_pubkey());

        let built = AtomicUsize::new(0);
        let start = std::sync::Barrier::new(2);
        let enter = || {
            start.wait();
            handler.creating_fork(&ledger_id, || {
                if let Some(existing) = handler.find_our_fork(&ledger_id) {
                    return handler
                        .ledgers
                        .lock()
                        .unwrap()
                        .get(&existing)
                        .cloned()
                        .unwrap();
                }
                let fork = base.read().unwrap().clone();
                std::thread::sleep(std::time::Duration::from_millis(200));
                built.fetch_add(1, Ordering::SeqCst);
                let arc = Arc::new(RwLock::new(fork));
                handler
                    .ledgers
                    .lock()
                    .unwrap()
                    .insert(fork_key.clone(), arc.clone());
                arc
            })
        };
        let (a, b) = std::thread::scope(|s| {
            let a = s.spawn(enter);
            let b = s.spawn(enter);
            (a.join().unwrap(), b.join().unwrap())
        });

        assert_eq!(built.load(Ordering::SeqCst), 1, "both callers built a fork");
        assert!(Arc::ptr_eq(&a, &b), "the callers hold different forks");
        let in_table = handler
            .ledgers
            .lock()
            .unwrap()
            .get(&fork_key)
            .cloned()
            .unwrap();
        assert!(
            Arc::ptr_eq(&a, &in_table),
            "a caller holds a fork the table replaced"
        );
    }

    #[test]
    fn test_handler_creation() {
        let temp_dir = TempDir::new().unwrap();
        let wallet = create_mock_wallet(&temp_dir);
        let data_dir = temp_dir.path().to_path_buf();

        let (handler, _rx) = DepositsHandler::new(test_local_signer(), wallet, data_dir, false);

        assert_eq!(handler.our_node_id, test_pubkey());
        assert!(handler.ledgers.lock().unwrap().is_empty());
    }

    #[test]
    fn test_ledger_creation_and_persistence() {
        let temp_dir = TempDir::new().unwrap();
        let wallet = create_mock_wallet(&temp_dir);
        let data_dir = temp_dir.path().to_path_buf();

        let reserves_id = "tb1qtest".to_string();

        // Create handler and ledger
        {
            let (handler, _rx) =
                DepositsHandler::new(test_local_signer(), wallet.clone(), data_dir.clone(), false);

            // Create a ledger (as partner, so we control when it's created)
            let other_pk = {
                let sk = SecretKey::from_slice(&[2u8; 32]).unwrap();
                let secp = bitcoin::secp256k1::Secp256k1::new();
                PublicKey::from_secret_key(&secp, &sk)
            };

            let ledger = handler.get_or_create_ledger(other_pk, reserves_id.clone());
            assert!(ledger.read().unwrap().history.is_empty());

            // Save to disk
            handler.save_ledgers_to_disk().unwrap();
        }

        // Reload and verify
        {
            let (handler, _rx) = DepositsHandler::new(test_local_signer(), wallet, data_dir, false);

            let ledgers = handler.ledgers.lock().unwrap();
            assert_eq!(ledgers.len(), 1);
        }
    }

    /// A minimal signed update for a given operator/seq, told apart by its `message`, `[tag]`.
    fn mk_update(operator_id: PublicKey, seq: u64, tag: u8) -> SignedLedgerUpdate {
        super::sealed(SignedLedgerUpdate {
            message: vec![tag],
            message_type: 0x0001,
            operator_id,
            ledger_id: [tag; 32],
            sequence_number: seq,
            previous_hash: [0u8; 32],
            content_hash: [tag; 32],
            block_height: 100 + seq as u32,
            block_hash: [0u8; 32],
            operator_signature: [0u8; 64],
            cosignatures: Vec::new(),
        })
    }

    /// Promotion rewrites the base's log from memory, and a fork of a long ledger holds only the
    /// in-memory window: the log must still reach the LedgerOpen afterwards. A second pass, once
    /// the base has grown, must not put the fork back.
    #[test]
    fn promotion_keeps_the_history_below_the_forks_window() {
        let temp_dir = TempDir::new().unwrap();
        let wallet = create_mock_wallet(&temp_dir);
        let data_dir = temp_dir.path().to_path_buf();
        let (handler, _rx) =
            DepositsHandler::new(test_local_signer(), wallet, data_dir.clone(), false);
        let old = {
            let sk = SecretKey::from_slice(&[2u8; 32]).unwrap();
            PublicKey::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &sk)
        };
        let us = handler.our_node_id;
        let chain: Vec<SignedLedgerUpdate> =
            (0..8).map(|i| mk_update(old, i, i as u8 + 1)).collect();

        let mut base = Ledger::new_as_partner(old, "tb1qtest".into(), 0);
        base.history = chain.clone();
        base.state.sequence = 7;
        let id = hex::encode(base.state.ledger_id);
        let mut fork = base.clone();
        handler
            .ledgers
            .lock()
            .unwrap()
            .insert(id.clone(), Arc::new(RwLock::new(base)));
        handler.forget_persisted(&id);
        handler.persist_ledger_to_disk(&id).unwrap();

        // our fork: the window 4..=7, then two updates of our own
        fork.history = chain[4..].to_vec();
        fork.history.push(mk_update(us, 8, 0x51));
        fork.history.push(mk_update(us, 9, 0x52));
        fork.state.sequence = 9;
        fork.state.operator_key = us;
        fork.role = deposits_core::ledger::LedgerRole::Operator;
        handler
            .ledgers
            .lock()
            .unwrap()
            .insert(format!("{id}_7_ours"), Arc::new(RwLock::new(fork)));

        // a QuorumBegin remembered from the deposed operator's chain is forgotten with it
        handler
            .latest_quorum_begins
            .lock()
            .unwrap()
            .insert(id.clone(), Some(chain[7].clone()));
        assert!(handler.promote_dispute_fork_to_base(&id).unwrap());
        assert!(handler.latest_quorum_begins.lock().unwrap().is_empty());
        let on_disk: Vec<u64> = handler
            .read_persisted_history_prefix(&id, 100)
            .unwrap()
            .iter()
            .map(|u| u.sequence_number)
            .collect();
        assert_eq!(on_disk, (0..10).collect::<Vec<u64>>());

        let arc = handler.ledgers.lock().unwrap()[&id].clone();
        arc.write().unwrap().history.push(mk_update(us, 10, 0x53));
        arc.write().unwrap().state.sequence = 10;
        assert!(!handler.promote_dispute_fork_to_base(&id).unwrap());
        assert_eq!(arc.read().unwrap().history.last().unwrap().sequence_number, 10);
    }

    /// Regression: the Nostr `created_at` recorded on first broadcast must
    /// survive a restart so a re-broadcast reuses the same timestamp (stable
    /// event id → relay dedupe). Before the fix it lived only in the in-memory
    /// EventStore and was lost on reload, so every post-redeploy republish
    /// minted a fresh now() and fanned out a duplicate.
    #[test]
    fn created_at_persists_across_restart() {
        let temp_dir = TempDir::new().unwrap();
        let wallet = create_mock_wallet(&temp_dir);
        let data_dir = temp_dir.path().to_path_buf();

        let op_pk = {
            let sk = SecretKey::from_slice(&[2u8; 32]).unwrap();
            let secp = bitcoin::secp256k1::Secp256k1::new();
            PublicKey::from_secret_key(&secp, &sk)
        };

        let update = mk_update(op_pk, 0, 0xAB);
        let pinned_ts = 1_700_000_000u64;

        // Session 1: create ledger, add an update, persist, then record the
        // Nostr created_at (as the broadcast path does after minting now()).
        {
            let (handler, _rx) =
                DepositsHandler::new(test_local_signer(), wallet.clone(), data_dir.clone(), false);
            let arc = handler.get_or_create_ledger(op_pk, "tb1qtest".to_string());
            let ledger_id = handler
                .ledgers
                .lock()
                .unwrap()
                .keys()
                .next()
                .unwrap()
                .clone();
            arc.write().unwrap().history.push(update.clone());
            // The commit path inserts into the EventStore before broadcasting;
            // mirror that so record_created_at's live-cache write lands.
            handler.insert_event(&update);
            handler.persist_ledger_to_disk(&ledger_id).unwrap();

            handler.record_created_at(&ledger_id, update.content_hash, pinned_ts);
            // Recorded in the live cache this session.
            assert_eq!(
                handler
                    .event_store
                    .lock()
                    .unwrap()
                    .get(&update.content_hash)
                    .and_then(|s| s.created_at),
                Some(pinned_ts),
            );
        }

        // Session 2: fresh handler over the same data dir — simulates the
        // `deposits-hub bootstrap` restart. The timestamp must come back.
        {
            let (handler, _rx) = DepositsHandler::new(test_local_signer(), wallet, data_dir, false);
            let restored = handler
                .event_store
                .lock()
                .unwrap()
                .get(&update.content_hash)
                .and_then(|s| s.created_at);
            assert_eq!(
                restored,
                Some(pinned_ts),
                "created_at should survive restart so re-broadcast reuses it"
            );
        }
    }

    /// A log rewritten without some of its updates (its end, its beginning, or a branch of it) loses
    /// none: those set aside and the new log make the old one again, exactly.
    #[test]
    fn what_a_rewritten_log_lacks_is_set_aside() {
        let sk = SecretKey::from_slice(&[2u8; 32]).unwrap();
        let op = PublicKey::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &sk);
        // `branch`: where the updates become others than the first log's
        let ledger = |r: std::ops::Range<u64>, branch: u64| {
            let mut l = Ledger::new_as_partner(op, "tb1qtest".to_string(), 100);
            l.history = r.map(|s| mk_update(op, s, u8::from(s >= branch))).collect();
            for u in &l.history {
                l.created_at.insert(u.content_hash, 7 + u.sequence_number);
            }
            l
        };
        let updates = |p: &std::path::Path| -> Vec<SignedLedgerUpdate> {
            let rows = std::fs::read_to_string(p).unwrap();
            rows.lines()
                .filter_map(|l| match serde_json::from_str(l) {
                    Ok(LedgerLogRow::Update(u)) => Some(u),
                    _ => None,
                })
                .collect()
        };
        for (r, branch, lost) in [
            (0..3, 99, 7),
            (3..10, 99, 3),
            (0..8, 6, 4),
            (0..14, 6, 4),
            (0..10, 99, 0),
            (0..12, 99, 0),
        ] {
            let temp_dir = TempDir::new().unwrap();
            let dir = temp_dir.path().to_path_buf();
            let log = dir.join("ledgers/ab.jsonl");
            let save = |l: &Ledger| {
                DepositsHandler::save_ledger_to_disk_checked("ab", l, &dir, None, false).unwrap()
            };
            save(&ledger(0..10, 99));
            let old = updates(&log);
            save(&ledger(r.clone(), branch));
            save(&ledger(r.clone(), branch));
            let cut: Vec<_> = std::fs::read_dir(dir.join("ledgers"))
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| *p != log)
                .collect();
            assert_eq!(cut.len(), usize::from(lost > 0), "{r:?} {branch}: {cut:?}");
            let aside = cut.first().map(|p| updates(p)).unwrap_or_default();
            assert_eq!(aside.len(), lost);
            let mut again: std::collections::BTreeMap<u64, SignedLedgerUpdate> =
                updates(&log).into_iter().map(|u| (u.sequence_number, u)).collect();
            again.extend(aside.into_iter().map(|u| (u.sequence_number, u)));
            again.retain(|s, _| *s < 10);
            assert_eq!(again.into_values().collect::<Vec<_>>(), old);
        }
    }

    /// `tail_update_seq` reads the newest `Update` sequence from the end of the
    /// log without parsing it: other row types and a torn first line are ignored.
    #[test]
    fn tail_update_seq_reads_the_newest_update_row() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("l.jsonl");
        std::fs::write(
            &path,
            concat!(
                "{\"type\":\"Role\",\"role\":\"Operator\"}\n",
                "{\"type\":\"State\",\"sequence\":9}\n",
                "{\"type\":\"Update\",\"x\":[1],\"sequence_number\":10,\"y\":2}\n",
                "{\"type\":\"Update\",\"x\":[1],\"sequence_number\":12,\"y\":2}\n",
                "{\"type\":\"Update\",\"x\":[1],\"sequence_number\":11,\"y\":2}\n",
                "{\"type\":\"CreatedAt\",\"content_hash\":\"00\",\"ts\":5}",
            ),
        )
        .unwrap();
        assert_eq!(DepositsHandler::tail_update_seq(&path), Some(12));

        std::fs::write(&path, "{\"type\":\"State\",\"sequence\":9}\n").unwrap();
        assert_eq!(DepositsHandler::tail_update_seq(&path), None);
        assert_eq!(
            DepositsHandler::tail_update_seq(&temp_dir.path().join("none")),
            None
        );
    }

    /// A known ledger whose file changed without running past our tip (a
    /// `CreatedAt` append) is not re-read: the in-memory ledger stays the same
    /// object. Re-reading a 2 GB log there cost 25 s under the ledgers lock.
    #[test]
    fn discover_does_not_reread_a_known_ledger_the_disk_is_not_ahead_of() {
        let temp_dir = TempDir::new().unwrap();
        let wallet = create_mock_wallet(&temp_dir);
        let data_dir = temp_dir.path().to_path_buf();
        let op_pk = {
            let sk = SecretKey::from_slice(&[2u8; 32]).unwrap();
            let secp = bitcoin::secp256k1::Secp256k1::new();
            PublicKey::from_secret_key(&secp, &sk)
        };
        let (handler, _rx) =
            DepositsHandler::new(test_local_signer(), wallet, data_dir.clone(), false);
        let arc = handler.get_or_create_ledger(op_pk, "tb1qtest".to_string());
        let ledger_id = handler
            .ledgers
            .lock()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone();
        for seq in 0..5u64 {
            let u = mk_update(op_pk, seq, seq as u8);
            arc.write().unwrap().history.push(u.clone());
            handler.insert_event(&u);
        }
        handler.persist_ledger_to_disk(&ledger_id).unwrap();
        handler.record_created_at(&ledger_id, [4u8; 32], 1_700_000_000);
        // As if the append had moved the mtime past the one we recorded.
        handler.last_file_modtimes.lock().unwrap().clear();

        assert_eq!(handler.discover_new_ledgers(), 0);
        let now = handler
            .ledgers
            .lock()
            .unwrap()
            .get(&ledger_id)
            .cloned()
            .unwrap();
        assert!(
            Arc::ptr_eq(&arc, &now),
            "the ledger was not replaced by a re-read"
        );
        // The change is now recorded, so the next pass does not look again.
        assert!(handler
            .last_file_modtimes
            .lock()
            .unwrap()
            .contains_key(&ledger_id));
    }

    /// Deep-ledger healing: the heal must diff+republish against the FULL
    /// on-disk chain, not the truncated in-memory `Vec`. This reproduces the
    /// `57f60e1d` failure shape in miniature — an in-memory history truncated
    /// past its genesis `LedgerOpen` (seq 0) and early `QuorumBegin` (seq 4),
    /// while the JSONL on disk still holds the whole chain — and asserts:
    ///   1. in-memory history really is truncated (seq 0/4 gone),
    ///   2. `read_persisted_history` returns the full chain (seq 0/4 present),
    ///   3. the heal's missing-set, computed from the DISK history against an
    ///      empty relay, INCLUDES the old genesis+QuorumBegin span,
    ///   4. contrast: the same diff over the truncated IN-MEMORY history omits
    ///      them — i.e. sourcing from disk is exactly what restores them.
    #[test]
    fn heal_sources_full_on_disk_history_including_genesis_and_quorumbegin() {
        use crate::node::heal::missing_updates;

        let temp_dir = TempDir::new().unwrap();
        let wallet = create_mock_wallet(&temp_dir);
        let data_dir = temp_dir.path().to_path_buf();

        let op_pk = {
            let sk = SecretKey::from_slice(&[2u8; 32]).unwrap();
            let secp = bitcoin::secp256k1::Secp256k1::new();
            PublicKey::from_secret_key(&secp, &sk)
        };

        let (handler, _rx) =
            DepositsHandler::new(test_local_signer(), wallet, data_dir.clone(), false);
        let arc = handler.get_or_create_ledger(op_pk, "tb1qtest".to_string());
        let ledger_id = handler
            .ledgers
            .lock()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone();

        // Build a 10-deep chain. seq 0 stands in for the genesis LedgerOpen,
        // seq 4 for the early QuorumBegin; both use distinct tags.
        const CHAIN_LEN: u64 = 10;
        const GENESIS_TAG: u8 = 0x00; // seq 0 → LedgerOpen
        const QUORUM_TAG: u8 = 0x04; // seq 4 → QuorumBegin
        for seq in 0..CHAIN_LEN {
            let tag = seq as u8;
            let u = mk_update(op_pk, seq, tag);
            arc.write().unwrap().history.push(u.clone());
            handler.insert_event(&u);
        }
        // Persist the FULL chain to disk (first save writes State + history).
        handler.persist_ledger_to_disk(&ledger_id).unwrap();

        // Simulate the RAM truncation that a deep ledger undergoes: keep only
        // the most-recent 3 in memory, dropping seq 0..=6 (genesis + QuorumBegin).
        let retain = 3usize;
        let in_mem_len = DepositsHandler::truncate_history(&arc, retain);
        assert_eq!(in_mem_len, retain);

        // (1) In-memory history is truncated past genesis/QuorumBegin.
        let in_mem: Vec<SignedLedgerUpdate> = arc.read().unwrap().history.clone();
        let in_mem_seqs: Vec<u64> = in_mem.iter().map(|u| u.sequence_number).collect();
        assert_eq!(in_mem_seqs, vec![7, 8, 9], "RAM keeps only the recent tail");
        assert!(
            !in_mem.iter().any(|u| u.message == [GENESIS_TAG]),
            "genesis LedgerOpen dropped from RAM"
        );
        assert!(
            !in_mem.iter().any(|u| u.message == [QUORUM_TAG]),
            "early QuorumBegin dropped from RAM"
        );

        // (2) The JSONL on disk still has the whole chain, oldest-first.
        let disk = handler
            .read_persisted_history(&ledger_id)
            .expect("JSONL exists");
        let disk_seqs: Vec<u64> = disk.iter().map(|u| u.sequence_number).collect();
        assert_eq!(
            disk_seqs,
            (0..CHAIN_LEN).collect::<Vec<_>>(),
            "disk holds the full chain in sequence order"
        );
        assert!(disk.iter().any(|u| u.message == [GENESIS_TAG]));
        assert!(disk.iter().any(|u| u.message == [QUORUM_TAG]));

        // (3) Heal diff over the DISK history against an EMPTY relay (post-wipe):
        // the missing set is the whole chain, INCLUDING genesis + QuorumBegin.
        let empty_relay: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
        let missing_from_disk = missing_updates(&empty_relay, &disk, 500);
        let missing_disk_seqs: Vec<u64> = missing_from_disk
            .iter()
            .map(|u| u.sequence_number)
            .collect();
        assert_eq!(
            missing_disk_seqs,
            (0..CHAIN_LEN).collect::<Vec<_>>(),
            "disk-sourced heal re-publishes the entire chain oldest-first"
        );
        assert!(
            missing_from_disk
                .iter()
                .any(|u| u.message == [GENESIS_TAG]),
            "disk-sourced heal INCLUDES genesis LedgerOpen (seq 0)"
        );
        assert!(
            missing_from_disk
                .iter()
                .any(|u| u.message == [QUORUM_TAG]),
            "disk-sourced heal INCLUDES early QuorumBegin (seq 4)"
        );

        // (4) Contrast — the pre-fix behavior. The same diff over the truncated
        // IN-MEMORY history can NEVER surface the old span: it isn't there.
        let missing_from_mem = missing_updates(&empty_relay, &in_mem, 500);
        assert!(
            !missing_from_mem
                .iter()
                .any(|u| u.message == [GENESIS_TAG]),
            "in-memory-sourced heal MISSES genesis — the bug this fix closes"
        );
        assert!(
            !missing_from_mem
                .iter()
                .any(|u| u.message == [QUORUM_TAG]),
            "in-memory-sourced heal MISSES QuorumBegin — the bug this fix closes"
        );
    }

    /// Durability: compaction MUST keep the full chain on the on-disk JSONL
    /// (append-only) while capping ONLY the in-memory `history` Vec. This is the
    /// exact data-loss bug being closed — before the fix, `compact_ledger`
    /// rewrote the JSONL down to the retained tail, deleting genesis
    /// `LedgerOpen` (seq 0) and early `QuorumBegin` from the durable log once a
    /// ledger passed the retain window. Reproduces the shape cheaply with a
    /// tiny `DEPOSITS_HISTORY_RETAIN` and asserts:
    ///   1. after compaction the in-memory history is capped to the retain tail
    ///      (genesis/QuorumBegin gone from RAM), but
    ///   2. the on-disk JSONL STILL contains seq 0 + the whole chain, and
    ///   3. a subsequent append does not drop/duplicate — disk keeps growing.
    #[test]
    fn compaction_retains_full_disk_history_while_capping_ram() {
        // Scope the env override so it can't leak into sibling tests.
        struct RetainGuard;
        impl Drop for RetainGuard {
            fn drop(&mut self) {
                TEST_RETAIN.set(None);
            }
        }
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        TEST_RETAIN.set(Some(3));
        let _guard = RetainGuard;
        assert_eq!(DepositsHandler::history_retain(), 3);

        let temp_dir = TempDir::new().unwrap();
        let wallet = create_mock_wallet(&temp_dir);
        let data_dir = temp_dir.path().to_path_buf();

        let op_pk = {
            let sk = SecretKey::from_slice(&[2u8; 32]).unwrap();
            let secp = bitcoin::secp256k1::Secp256k1::new();
            PublicKey::from_secret_key(&secp, &sk)
        };

        let (handler, _rx) =
            DepositsHandler::new(test_local_signer(), wallet, data_dir.clone(), false);
        let arc = handler.get_or_create_ledger(op_pk, "tb1qtest".to_string());
        let ledger_id = handler
            .ledgers
            .lock()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone();

        const CHAIN_LEN: u64 = 10;
        const GENESIS_TAG: u8 = 0x00; // seq 0 → LedgerOpen
        const QUORUM_TAG: u8 = 0x04; // seq 4 → QuorumBegin

        // First update, then first persist (full write of the small chain).
        arc.write()
            .unwrap()
            .history
            .push(mk_update(op_pk, 0, GENESIS_TAG));
        handler.persist_ledger_to_disk(&ledger_id).unwrap();
        // Append the rest one at a time as the live path does.
        for seq in 1..CHAIN_LEN {
            arc.write()
                .unwrap()
                .history
                .push(mk_update(op_pk, seq, seq as u8));
            handler.persist_ledger_to_disk(&ledger_id).unwrap();
        }

        // Compact — caps RAM, must NOT touch the on-disk chain.
        handler.compact_ledger(&ledger_id).unwrap();

        // (1) In-memory history capped to the retain tail; genesis/QuorumBegin gone from RAM.
        let in_mem_seqs: Vec<u64> = arc
            .read()
            .unwrap()
            .history
            .iter()
            .map(|u| u.sequence_number)
            .collect();
        assert_eq!(in_mem_seqs, vec![7, 8, 9], "RAM capped to retain=3 tail");

        // (2) The on-disk JSONL still holds the FULL chain, seq 0 present.
        let disk = handler
            .read_persisted_history(&ledger_id)
            .expect("JSONL exists");
        let disk_seqs: Vec<u64> = disk.iter().map(|u| u.sequence_number).collect();
        assert_eq!(
            disk_seqs,
            (0..CHAIN_LEN).collect::<Vec<_>>(),
            "on-disk chain survives compaction intact, seq 0..9"
        );
        assert!(
            disk.iter().any(|u| u.message == [GENESIS_TAG]),
            "genesis LedgerOpen (seq 0) STILL on disk after compaction"
        );
        assert!(
            disk.iter().any(|u| u.message == [QUORUM_TAG]),
            "early QuorumBegin (seq 4) STILL on disk after compaction"
        );

        // (2b) complete_history restores what compaction took from RAM, for the checks that
        // read the genesis or an old QuorumBegin (a rotating QuorumBegin's ladder).
        let tail = arc.read().unwrap().history.clone();
        let whole: Vec<u64> = handler
            .complete_history(&ledger_id, tail)
            .iter()
            .map(|u| u.sequence_number)
            .collect();
        assert_eq!(
            whole,
            (0..CHAIN_LEN).collect::<Vec<_>>(),
            "seq 0..9 again, in order"
        );

        // (3) A post-compaction append grows the disk chain without dropping or
        // duplicating: seq 10 lands, seq 0 stays, no dupes.
        arc.write()
            .unwrap()
            .history
            .push(mk_update(op_pk, CHAIN_LEN, CHAIN_LEN as u8));
        handler.persist_ledger_to_disk(&ledger_id).unwrap();
        let disk2 = handler.read_persisted_history(&ledger_id).unwrap();
        let disk2_seqs: Vec<u64> = disk2.iter().map(|u| u.sequence_number).collect();
        assert_eq!(
            disk2_seqs,
            (0..=CHAIN_LEN).collect::<Vec<_>>(),
            "append after compaction extends the full on-disk chain (seq 0..10, no dupes/gaps)"
        );
    }

    /// A retain=3 handler holding one persisted ledger of seqs 0..10; the
    /// guard restores the env when dropped.
    fn compaction_race_fixture(
        temp_dir: &TempDir,
    ) -> (DepositsHandler, Arc<RwLock<Ledger>>, String, PublicKey) {
        let wallet = create_mock_wallet(temp_dir);
        let op_pk = {
            let sk = SecretKey::from_slice(&[2u8; 32]).unwrap();
            PublicKey::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &sk)
        };
        let (handler, _rx) = DepositsHandler::new(
            test_local_signer(),
            wallet,
            temp_dir.path().to_path_buf(),
            false,
        );
        let arc = handler.get_or_create_ledger(op_pk, "tb1qtest".to_string());
        let ledger_id = handler
            .ledgers
            .lock()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone();
        for seq in 0..10u64 {
            arc.write()
                .unwrap()
                .history
                .push(mk_update(op_pk, seq, seq as u8));
            handler.persist_ledger_to_disk(&ledger_id).unwrap();
        }
        (handler, arc, ledger_id, op_pk)
    }

    /// Ledger C in miniature, as a replica holds it after following the
    /// fraud: LedgerOpen (reserves 20e9, collateral 30e9), QuorumBegin,
    /// DepositOpen, a 480e6 credit, the 40e9 credit at seq 4, then two more
    /// updates on top (tip 6). Real operations, operator-signed.
    fn replica_past_a_fault() -> (PublicKey, Vec<SignedLedgerUpdate>) {
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
        use deposits_core::messages::{LedgerOperation, QuorumMemberRef};
        use deposits_core::TlvEncode;
        use sha2::{Digest, Sha256};

        let secp = Secp256k1::new();
        let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[7u8; 32]).unwrap());
        let op = kp.public_key();
        let member = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[2u8; 32]).unwrap());
        let ledger_id = deposits_core::types::LedgerState::compute_ledger_id(&op, "tb1qres", 0);
        let credit = |n: u8, amount: u64| LedgerOperation::OnchainCredit {
            txid: [n; 32],
            vout: 0,
            deposit_id: [0xAB; 16],
            amount,
            funding_address: "tb1qfund".to_string(),
            commitment: None,
        };
        let ops = [
            LedgerOperation::LedgerOpen {
                operator_id: op,
                reserves_id: "tb1qres".to_string(),
                genesis_block: 0,
                reserves_amount: 20_000_000_000,
                collateral_amount: 30_000_000_000,
                protocol_version: None,
            },
            LedgerOperation::QuorumBegin {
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
                reserves_id: "tb1qres".to_string(),
                spending_txid: [0; 32],
                new_outpoint_txid: [1; 32],
                new_outpoint_vout: 0,
                amount: 20_000_000_000,
                quorum_expiry: 1_000_000,
                ledger_hash: [0; 32],
                quorum_members: vec![QuorumMemberRef::pubkey_only(member)],
                collateral_amount: 30_000_000_000,
                protocol_version: Some("cltv-offset-v2".to_string()),
                collateral_return: None,
                quorum_standbys: Vec::new(),
            },
            LedgerOperation::DepositOpen {
                deposit_id: [0xAB; 16],
                // A descriptor that parses: the scan judges with the dep-16
                // verifier, which reports an unparseable one (as it should).
                descriptor: format!("wsh(prove(pk({})))", bitcoin::PublicKey::new(member)),
                fees: None,
                transfer_fees: None,
                payment_hash: None,
                invoice: None,
                cosigner_guarantee_signature: None,
                receive_requires_sig: false,
                fee_change_after_blocks: None,
                fee_change_notice_blocks: None,
                fee_change_limit_bps: None,
                commitment: None,
            },
            credit(1, 480_000_000),
            credit(2, 40_000_000_000),
            credit(3, 1),
            credit(4, 1),
        ];
        let mut chain: Vec<SignedLedgerUpdate> = Vec::new();
        for (seq, o) in ops.iter().enumerate() {
            let mut u = mk_update(op, seq as u64, 0);
            u.message = o.tlv_encode();
            u.ledger_id = ledger_id;
            u.previous_hash = chain.last().map(|p| p.chain_hash()).unwrap_or([0u8; 32]);
            u.block_hash = [0x5b; 32]; // DEP-02: every update names a block
            u.content_hash = u.compute_hash();
            let digest = u.operator_digest();
            u.operator_signature = secp
                .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &kp)
                .serialize();
            chain.push(u);
        }
        (op, chain)
    }

    /// A dispute forks before the first non-conforming update the replica
    /// holds, not at its tip: found by scanning the history (what the JSONL
    /// loader applied without judging) and by what the actor flags on apply,
    /// whichever is lower.
    /// A restart keeps the flag: the tip of a replica that applied a rule break is past it, so
    /// only the flag stops a member cosigning on that chain.
    /// The reviewer's `review_two_notes_at_one_sequence` (2026-12-22): two updates noted at one
    /// sequence are two notes; the first dropped leaves the second, which is still judged.
    #[test]
    fn two_notes_at_one_sequence_are_both_kept() {
        let temp_dir = TempDir::new().unwrap();
        let handler = DepositsHandler::new(test_local_signer(), create_mock_wallet(&temp_dir), temp_dir.path().to_path_buf(), false).0;
        handler.note_fault("aa", 9, Some([1; 32]));
        handler.note_fault("aa", 9, Some([2; 32]));
        assert_eq!(handler.noted_faults("aa"), vec![(9, Some([1; 32])), (9, Some([2; 32]))]);
        handler.drop_fault("aa", 9, Some([1; 32]));
        assert_eq!(handler.noted_faults("aa"), vec![(9, Some([2; 32]))]);
        assert_eq!(handler.flagged_non_conforming("aa"), Some(9));
        // a copy kept with no line for it (the line not written) is a note after a restart
        drop(handler);
        let kept = temp_dir.path().join("ledgers").join("aa.faults");
        std::fs::create_dir_all(&kept).unwrap();
        std::fs::write(kept.join(format!("9-{}", hex::encode([3; 32]))), "").unwrap();
        let handler = DepositsHandler::new(test_local_signer(), create_mock_wallet(&temp_dir), temp_dir.path().to_path_buf(), false).0;
        assert_eq!(handler.noted_faults("aa"), vec![(9, Some([2; 32])), (9, Some([3; 32]))]);
        // one without a hash adds nothing beside them, and a hashed one replaces it
        handler.note_fault("aa", 9, None);
        handler.note_fault("aa", 4, None);
        handler.note_fault("aa", 4, Some([4; 32]));
        assert_eq!(handler.noted_faults("aa"), vec![(4, Some([4; 32])), (9, Some([2; 32])), (9, Some([3; 32]))]);
    }

    #[test]
    fn a_flagged_rule_break_survives_a_restart() {
        let temp_dir = TempDir::new().unwrap();
        let start = || {
            DepositsHandler::new(
                test_local_signer(),
                create_mock_wallet(&temp_dir),
                temp_dir.path().to_path_buf(),
                false,
            )
            .0
        };
        let handler = start();
        assert_eq!(handler.flagged_non_conforming("aa"), None);
        handler.note_non_conforming("aa", 9);
        handler.note_non_conforming("aa", 12);
        handler.note_non_conforming("bb_7_02ab", 3);
        drop(handler);
        let handler = start();
        assert_eq!(handler.flagged_non_conforming("aa"), Some(9));
        assert_eq!(handler.flagged_non_conforming("bb_7_02ab"), Some(3));
        handler.note_non_conforming("aa", 4);
        drop(handler);
        assert_eq!(start().flagged_non_conforming("aa"), Some(4));
        assert_eq!(start().flagged_non_conforming("cc"), None);
        // every note is kept, with its hash where known, and one dropped is gone after a restart
        let handler = start();
        handler.note_fault("aa", 7, Some([7; 32]));
        drop(handler);
        let handler = start();
        assert_eq!(
            handler.noted_faults("aa"),
            vec![(4, None), (7, Some([7; 32])), (9, None), (12, None)]
        );
        handler.drop_fault("aa", 4, None);
        drop(handler);
        assert_eq!(start().flagged_non_conforming("aa"), Some(7));
        // as a build that kept only the lowest wrote it
        std::fs::write(temp_dir.path().join("ledgers").join("dd.rulebreak"), "5").unwrap();
        assert_eq!(start().noted_faults("dd"), vec![(5, None)]);
    }

    #[test]
    fn the_first_non_conforming_update_bounds_the_dispute_base() {
        let temp_dir = TempDir::new().unwrap();
        let wallet = create_mock_wallet(&temp_dir);
        let (handler, _rx) = DepositsHandler::new(
            test_local_signer(),
            wallet,
            temp_dir.path().to_path_buf(),
            false,
        );
        let (op, chain) = replica_past_a_fault();
        let arc = handler.get_or_create_ledger(op, "tb1qres".to_string());
        let ledger_key = handler
            .ledgers
            .lock()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone();
        arc.write().unwrap().history = chain;

        assert_eq!(handler.first_non_conforming(&ledger_key), Some(4));
        // A later flag doesn't raise it; an earlier one lowers it.
        handler.note_non_conforming(&ledger_key, 6);
        assert_eq!(handler.first_non_conforming(&ledger_key), Some(4));
        // The replica's tip is 6; a removal extends 3.
        assert_eq!(
            crate::node::one_vault::conforming_base(6, handler.first_non_conforming(&ledger_key)),
            3
        );
        handler.note_non_conforming(&ledger_key, 2);
        assert_eq!(handler.first_non_conforming(&ledger_key), Some(2));
        // A ledger with nothing flagged or found keeps the caller's base.
        assert_eq!(handler.first_non_conforming("00"), None);
    }

    struct RetainEnv;
    impl RetainEnv {
        fn set(n: &str) -> Self {
            TEST_RETAIN.set(Some(n.parse().unwrap()));
            RetainEnv
        }
    }
    impl Drop for RetainEnv {
        fn drop(&mut self) {
            TEST_RETAIN.set(None);
        }
    }

    fn disk_seqs(handler: &DepositsHandler, ledger_id: &str) -> Vec<u64> {
        handler
            .read_persisted_history(ledger_id)
            .unwrap()
            .iter()
            .map(|u| u.sequence_number)
            .collect()
    }

    /// State rows are written by volume: none for the next appends after the
    /// first save, one once 10k update rows (or 64 MB of them) have gone by,
    /// and the count starts again from there.
    #[test]
    fn state_rows_are_written_by_volume_not_every_hundred_appends() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!DepositsHandler::state_row_due(9_999, 64 * 1024 * 1024 - 1));
        assert!(DepositsHandler::state_row_due(10_000, 0));
        assert!(DepositsHandler::state_row_due(1, 64 * 1024 * 1024));

        let temp_dir = TempDir::new().unwrap();
        let (handler, arc, ledger_id, op_pk) = compaction_race_fixture(&temp_dir);
        let path = temp_dir
            .path()
            .join("ledgers")
            .join(format!("{}.jsonl", ledger_id));
        let state_rows = || {
            std::fs::read_to_string(&path)
                .unwrap()
                .lines()
                .filter(|l| l.starts_with(r#"{"type":"State""#))
                .count()
        };
        for seq in 10..250u64 {
            arc.write()
                .unwrap()
                .history
                .push(mk_update(op_pk, seq, seq as u8));
            handler.persist_ledger_to_disk(&ledger_id).unwrap();
        }
        // The first save's row only; every-100 would have added two or three.
        assert_eq!(state_rows(), 1);
        let (rows, bytes) = handler.since_state_row.lock().unwrap()[&ledger_id];
        // seq 0..249, all appended after the first save of the empty ledger.
        assert_eq!(rows, 250);
        assert!(bytes > 0);

        handler
            .since_state_row
            .lock()
            .unwrap()
            .insert(ledger_id.clone(), (9_999, 0));
        for seq in 250..252u64 {
            arc.write()
                .unwrap()
                .history
                .push(mk_update(op_pk, seq, seq as u8));
            handler.persist_ledger_to_disk(&ledger_id).unwrap();
        }
        assert_eq!(state_rows(), 2);
        assert_eq!(handler.since_state_row.lock().unwrap()[&ledger_id].0, 1);
        assert_eq!(
            disk_seqs(&handler, &ledger_id),
            (0..252).collect::<Vec<_>>()
        );
    }

    /// Compaction runs between an apply and its persist (the replica paths
    /// push under the ledger lock, drop it, then persist; a reimport batch
    /// pushes many). The updates applied but not yet written must still reach
    /// the JSONL. ref3's C lost seqs 53330 and 60353 this way.
    #[test]
    fn compaction_between_apply_and_persist_loses_nothing() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _retain = RetainEnv::set("3");
        let temp_dir = TempDir::new().unwrap();
        let (handler, arc, ledger_id, op_pk) = compaction_race_fixture(&temp_dir);

        // A batch applied to memory (seqs 10..13), not yet persisted...
        for seq in 10..13u64 {
            arc.write()
                .unwrap()
                .history
                .push(mk_update(op_pk, seq, seq as u8));
        }
        // ...when the background compaction runs.
        handler.compact_ledger(&ledger_id).unwrap();
        // The apply path's persist, then the next update as usual.
        handler.persist_ledger_to_disk(&ledger_id).unwrap();
        arc.write().unwrap().history.push(mk_update(op_pk, 13, 13));
        handler.persist_ledger_to_disk(&ledger_id).unwrap();

        assert_eq!(disk_seqs(&handler, &ledger_id), (0..14).collect::<Vec<_>>());
    }

    /// Compaction runs while a persist is writing (it reads what to write,
    /// the compaction truncates RAM, then the persist records its cursor).
    /// ref2's replica of F logged exactly this at 2026-09-25 08:32:36:
    /// `compact_ledger: RAM 51001→50000`, then `persist_ledger_to_disk: 51001
    /// entries (+1)`, and lost the next 1,001 updates (121035-122035).
    #[test]
    fn compaction_during_a_persist_loses_nothing() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _retain = RetainEnv::set("3");
        let temp_dir = TempDir::new().unwrap();
        let (handler, arc, ledger_id, op_pk) = compaction_race_fixture(&temp_dir);
        handler.compact_ledger(&ledger_id).unwrap();

        arc.write().unwrap().history.push(mk_update(op_pk, 10, 10));
        let cursor = *handler
            .persisted_next_seq
            .lock()
            .unwrap()
            .get(&ledger_id)
            .unwrap();
        let append = handler
            .persist_append_snapshot(&ledger_id, &arc, cursor)
            .expect("seq 10 to write");
        let bytes = DepositsHandler::append_updates_to_disk(
            &ledger_id,
            append.state.as_ref(),
            &append.updates,
            &handler.data_dir,
        );
        handler.compact_ledger(&ledger_id).unwrap();
        handler.persist_append_commit(&ledger_id, &append, bytes);

        for seq in 11..16u64 {
            arc.write()
                .unwrap()
                .history
                .push(mk_update(op_pk, seq, seq as u8));
            handler.persist_ledger_to_disk(&ledger_id).unwrap();
        }
        assert_eq!(disk_seqs(&handler, &ledger_id), (0..16).collect::<Vec<_>>());
    }

    /// No trim of RAM drops an update the JSONL does not hold yet: the
    /// periodic cap of a replica's history (a bare `drain` before) and
    /// compaction both go through `cap_history`.
    #[test]
    fn trimming_ram_keeps_unwritten_updates() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _retain = RetainEnv::set("3");
        let temp_dir = TempDir::new().unwrap();
        let (handler, arc, ledger_id, op_pk) = compaction_race_fixture(&temp_dir);
        handler.compact_ledger(&ledger_id).unwrap();
        for seq in 10..16u64 {
            arc.write()
                .unwrap()
                .history
                .push(mk_update(op_pk, seq, seq as u8));
        }
        // Six unwritten on top of three written: only the written may go.
        assert_eq!(handler.cap_history(&ledger_id, &arc, 1), 6);
        handler.persist_ledger_to_disk(&ledger_id).unwrap();
        assert_eq!(handler.cap_history(&ledger_id, &arc, 1), 1);
        assert_eq!(disk_seqs(&handler, &ledger_id), (0..16).collect::<Vec<_>>());
    }

    /// A JSONL that skips sequences is found at load and the ledger marked
    /// damaged; writing the missing updates in rebuilds it from the whole file
    /// and clears the mark (the relay fetch and link check are in
    /// `node::ledger_repair`).
    #[test]
    fn a_jsonl_with_holes_is_found_at_load_and_repaired_in_place() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let temp_dir = TempDir::new().unwrap();
        let wallet = create_mock_wallet(&temp_dir);
        let data_dir = temp_dir.path().to_path_buf();
        let op_pk = {
            let sk = SecretKey::from_slice(&[2u8; 32]).unwrap();
            PublicKey::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &sk)
        };
        let all: Vec<SignedLedgerUpdate> =
            (0..12u64).map(|s| mk_update(op_pk, s, s as u8)).collect();
        let ledger_id = {
            let (handler, _rx) =
                DepositsHandler::new(test_local_signer(), wallet.clone(), data_dir.clone(), false);
            let arc = handler.get_or_create_ledger(op_pk, "tb1qtest".to_string());
            let ledger_id = handler
                .ledgers
                .lock()
                .unwrap()
                .keys()
                .next()
                .unwrap()
                .clone();
            assert!(handler.damaged_ledgers().is_empty());
            // Written with 4 and 7-8 missing, as the race left replicas.
            for u in &all {
                if ![4, 7, 8].contains(&u.sequence_number) {
                    arc.write().unwrap().history.push(u.clone());
                }
            }
            handler.persist_ledger_to_disk(&ledger_id).unwrap();
            ledger_id
        };

        let (handler, _rx) = DepositsHandler::new(test_local_signer(), wallet, data_dir, false);
        let damaged = handler.damaged_ledgers();
        assert_eq!(damaged.len(), 1);
        assert_eq!(damaged[0].0, ledger_id);
        assert_eq!(
            damaged[0]
                .1
                .iter()
                .map(|g| (g.first, g.last))
                .collect::<Vec<_>>(),
            vec![(4, 4), (7, 8)]
        );
        assert_eq!(describe_gaps(&damaged[0].1), "4, 7-8");
        assert!(handler.is_damaged(&ledger_id));

        // One run filled: still damaged, the other remains.
        let left = handler
            .repair_ledger_gaps(&ledger_id, &[all[4].clone()])
            .unwrap();
        assert_eq!(
            left.iter().map(|g| (g.first, g.last)).collect::<Vec<_>>(),
            vec![(7, 8)]
        );
        assert!(handler.is_damaged(&ledger_id));
        let left = handler
            .repair_ledger_gaps(&ledger_id, &[all[7].clone(), all[8].clone()])
            .unwrap();
        assert!(left.is_empty());
        assert!(!handler.is_damaged(&ledger_id));
        assert_eq!(disk_seqs(&handler, &ledger_id), (0..12).collect::<Vec<_>>());
        let arc = handler
            .ledgers
            .lock()
            .unwrap()
            .get(&ledger_id)
            .unwrap()
            .clone();
        assert_eq!(
            arc.read()
                .unwrap()
                .history
                .iter()
                .map(|u| u.sequence_number)
                .collect::<Vec<_>>(),
            (0..12).collect::<Vec<_>>(),
            "rebuilt from the whole file"
        );
        // Appends continue past the tip.
        arc.write().unwrap().history.push(mk_update(op_pk, 12, 12));
        handler.persist_ledger_to_disk(&ledger_id).unwrap();
        assert_eq!(disk_seqs(&handler, &ledger_id), (0..13).collect::<Vec<_>>());
    }

    /// Restart survival: a full (untruncated) JSONL on disk reloads into a
    /// handler that (a) exposes the FULL chain via `read_persisted_history`
    /// (genesis present) and (b) caps the in-memory `history` to the retain
    /// window. Confirms the durable-disk / capped-RAM invariant survives a
    /// daemon restart and no load path assumes a pre-truncated JSONL.
    #[test]
    fn restart_reloads_full_chain_from_disk_and_recaps_ram() {
        struct RetainGuard;
        impl Drop for RetainGuard {
            fn drop(&mut self) {
                TEST_RETAIN.set(None);
            }
        }
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        TEST_RETAIN.set(Some(3));
        let _guard = RetainGuard;

        let temp_dir = TempDir::new().unwrap();
        let wallet = create_mock_wallet(&temp_dir);
        let data_dir = temp_dir.path().to_path_buf();

        let op_pk = {
            let sk = SecretKey::from_slice(&[2u8; 32]).unwrap();
            let secp = bitcoin::secp256k1::Secp256k1::new();
            PublicKey::from_secret_key(&secp, &sk)
        };

        const CHAIN_LEN: u64 = 10;
        const GENESIS_TAG: u8 = 0x00;

        // Session 1: build + persist the full chain, compact, then drop.
        let ledger_id = {
            let (handler, _rx) =
                DepositsHandler::new(test_local_signer(), wallet.clone(), data_dir.clone(), false);
            let arc = handler.get_or_create_ledger(op_pk, "tb1qtest".to_string());
            let ledger_id = handler
                .ledgers
                .lock()
                .unwrap()
                .keys()
                .next()
                .unwrap()
                .clone();
            arc.write()
                .unwrap()
                .history
                .push(mk_update(op_pk, 0, GENESIS_TAG));
            handler.persist_ledger_to_disk(&ledger_id).unwrap();
            for seq in 1..CHAIN_LEN {
                arc.write()
                    .unwrap()
                    .history
                    .push(mk_update(op_pk, seq, seq as u8));
                handler.persist_ledger_to_disk(&ledger_id).unwrap();
            }
            handler.compact_ledger(&ledger_id).unwrap();
            ledger_id
        };

        // Session 2: restart — construct a fresh handler over the same data_dir.
        let (handler2, _rx2) =
            DepositsHandler::new(test_local_signer(), wallet, data_dir.clone(), false);

        // Disk still holds the whole chain including genesis.
        let disk = handler2.read_persisted_history(&ledger_id).unwrap();
        let disk_seqs: Vec<u64> = disk.iter().map(|u| u.sequence_number).collect();
        assert_eq!(
            disk_seqs,
            (0..CHAIN_LEN).collect::<Vec<_>>(),
            "restart preserves the full on-disk chain (genesis present)"
        );

        // In-memory history is re-capped to the retain window on load.
        let arc2 = handler2
            .ledgers
            .lock()
            .unwrap()
            .get(&ledger_id)
            .unwrap()
            .clone();
        let in_mem_seqs: Vec<u64> = arc2
            .read()
            .unwrap()
            .history
            .iter()
            .map(|u| u.sequence_number)
            .collect();
        assert_eq!(
            in_mem_seqs,
            vec![7, 8, 9],
            "restart re-applies the in-memory cap (retain=3 tail)"
        );

        // The append cursor starts past the loaded tip: everything loaded is
        // on disk, and the next append writes seq 10 on.
        assert_eq!(
            *handler2
                .persisted_next_seq
                .lock()
                .unwrap()
                .get(&ledger_id)
                .unwrap(),
            CHAIN_LEN,
            "append cursor starts past the loaded tip on restart"
        );
    }

    #[test]
    fn test_validation_context_impl() {
        let temp_dir = TempDir::new().unwrap();
        let wallet = create_mock_wallet(&temp_dir);
        let data_dir = temp_dir.path().to_path_buf();

        let (handler, _rx) = DepositsHandler::new(test_local_signer(), wallet, data_dir, false);

        // our_node_id should return our pubkey
        assert_eq!(handler.our_node_id(), test_pubkey());

        // get_ledger should return None for non-existent ledger
        let other_pk = {
            let sk = SecretKey::from_slice(&[2u8; 32]).unwrap();
            let secp = bitcoin::secp256k1::Secp256k1::new();
            PublicKey::from_secret_key(&secp, &sk)
        };
        assert!(handler.get_ledger(&other_pk, "nonexistent").is_none());

        // Create a ledger and verify we can retrieve it
        let reserves_id = "tb1qtest".to_string();
        handler.get_or_create_ledger(other_pk, reserves_id.clone());
        assert!(handler.get_ledger(&other_pk, &reserves_id).is_some());
    }

    #[test]
    fn test_event_queue() {
        let temp_dir = TempDir::new().unwrap();
        let wallet = create_mock_wallet(&temp_dir);
        let data_dir = temp_dir.path().to_path_buf();

        let (handler, _rx) = DepositsHandler::new(test_local_signer(), wallet, data_dir, false);

        // Initially empty
        assert!(handler.drain_events().is_empty());

        // Emit some events
        handler.emit_event(ProtocolEvent::LedgerSynced {
            operator: test_pubkey(),
            reserves_id: "test".to_string(),
            sequence: 1,
            hash: [0u8; 32],
        });

        // Drain should return the event
        let events = handler.drain_events();
        assert_eq!(events.len(), 1);

        // Queue should be empty after drain
        assert!(handler.drain_events().is_empty());
    }

    /// The consent piggyback reads only the head of the persisted log: the
    /// first `n` updates from genesis, in order, even with RAM truncated —
    /// and the whole chain when it is shorter than `n`.
    #[test]
    fn persisted_history_prefix_reads_genesis_span_only() {
        let temp_dir = TempDir::new().unwrap();
        let wallet = create_mock_wallet(&temp_dir);
        let data_dir = temp_dir.path().to_path_buf();
        let op_pk = {
            let sk = SecretKey::from_slice(&[2u8; 32]).unwrap();
            let secp = bitcoin::secp256k1::Secp256k1::new();
            PublicKey::from_secret_key(&secp, &sk)
        };
        let (handler, _rx) =
            DepositsHandler::new(test_local_signer(), wallet, data_dir.clone(), false);
        let arc = handler.get_or_create_ledger(op_pk, "tb1qtest".to_string());
        let ledger_id = handler
            .ledgers
            .lock()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone();
        for seq in 0..10u64 {
            let u = mk_update(op_pk, seq, seq as u8);
            arc.write().unwrap().history.push(u.clone());
            handler.insert_event(&u);
        }
        handler.persist_ledger_to_disk(&ledger_id).unwrap();
        DepositsHandler::truncate_history(&arc, 3);

        let seqs =
            |v: Vec<SignedLedgerUpdate>| v.iter().map(|u| u.sequence_number).collect::<Vec<_>>();
        let head = handler
            .read_persisted_history_prefix(&ledger_id, 4)
            .expect("JSONL exists");
        assert_eq!(seqs(head.clone()), vec![0, 1, 2, 3]);
        assert_eq!(
            head[0].message, [0x00],
            "starts at the genesis update"
        );
        let full = handler.read_persisted_history(&ledger_id).unwrap();
        assert_eq!(head, full[..4].to_vec(), "same updates as the full reader");
        assert_eq!(
            seqs(
                handler
                    .read_persisted_history_prefix(&ledger_id, 40)
                    .unwrap()
            ),
            (0..10).collect::<Vec<_>>(),
            "a chain shorter than n comes back whole"
        );
        assert!(handler
            .read_persisted_history_prefix("00".repeat(32).as_str(), 4)
            .is_none());
    }

    /// The joined-ledger and operator caches after a history trim. `compact_ledger` caps the
    /// in-memory history from the FRONT, so a ledger at its retain window that takes N appends
    /// and a compaction is back at the same LENGTH with N new updates in it. A cache keyed on
    /// the length (the old key, reproduced here as the negative control) answers from before
    /// the appends: it misses the QuorumJoin and the DisputeAcquire that arrived across the
    /// trim. Keyed on the tip (`ScanMark`), both caches see them.
    #[test]
    fn caches_keyed_on_the_tip_survive_a_trim_that_keeps_the_length() {
        use crate::node::ledger_queries::operator_of_cached;
        use crate::node::main_loop::{JoinedCache, ScanMark};
        use deposits_core::messages::LedgerOperation;
        use deposits_core::{TlvDecode, TlvEncode};

        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _retain = RetainEnv::set("10");
        let temp_dir = TempDir::new().unwrap();
        // Ten persisted updates, seqs 0..9: the retain window, full.
        let (handler, arc, ledger_id, op_pk) = compaction_race_fixture(&temp_dir);
        let us = PublicKey::from_secret_key(
            &bitcoin::secp256k1::Secp256k1::new(),
            &SecretKey::from_slice(&[0x33u8; 32]).unwrap(),
        );
        let joined_id = "e".repeat(64);
        let op_update = |seq: u64, op: LedgerOperation| {
            super::sealed(SignedLedgerUpdate {
                message: op.tlv_encode(),
                message_type: op.message_type(),
                ..mk_update(op_pk, seq, seq as u8)
            })
        };

        // The old joined cache: per ledger, the history length it scanned to.
        #[derive(Default)]
        struct ByLen {
            joined: Vec<String>,
            len: Option<usize>,
        }
        fn joins(h: &[SignedLedgerUpdate], out: &mut Vec<String>) {
            for u in h {
                if let Ok(LedgerOperation::QuorumJoin { ledger_id, .. }) =
                    LedgerOperation::tlv_decode(&u.message)
                {
                    if !out.contains(&ledger_id) {
                        out.push(ledger_id);
                    }
                }
            }
        }
        let by_len = |c: &mut ByLen, h: &[SignedLedgerUpdate]| -> Vec<String> {
            if c.len != Some(h.len()) {
                let from = c.len.unwrap_or(0).min(h.len());
                joins(&h[from..], &mut c.joined);
                c.len = Some(h.len());
            }
            c.joined.clone()
        };
        // The new one, as `get_joined_ledger_ids` drives it (one tracked ledger, ours).
        let by_tip = |c: &mut JoinedCache, h: &[SignedLedgerUpdate]| -> Vec<String> {
            if !c.fresh(1, [(ledger_id.clone(), ScanMark::tip(h))]) {
                let mut next = c.begin_rescan(1);
                next.scan(c, &ledger_id, h);
                *c = next;
            }
            c.joined.clone().unwrap()
        };
        // The old operator cache: (result, length scanned to), scanning past it.
        let op_by_len = |c: &mut Option<(bool, usize)>, h: &[SignedLedgerUpdate]| -> bool {
            let from = match *c {
                Some((r, n)) if r || n == h.len() => return r,
                Some((_, n)) => n.min(h.len()),
                None => 0,
            };
            let r = h[from..].iter().any(|u| {
                u.message_type == 55 && matches!(LedgerOperation::tlv_decode(&u.message),
                    Ok(LedgerOperation::DisputeAcquire { new_custodian, .. }) if deposits_core::acceptance::same_party(&new_custodian, &us))
            });
            *c = Some((r, h.len()));
            r
        };

        let (mut old_j, mut new_j) = (ByLen::default(), JoinedCache::default());
        let (mut old_o, mut new_o) = (None, None);
        {
            let l = arc.read().unwrap();
            assert_eq!(l.history.len(), 10);
            assert!(by_len(&mut old_j, &l.history).is_empty());
            assert!(by_tip(&mut new_j, &l.history).is_empty());
            assert!(!op_by_len(&mut old_o, &l.history));
            let e = operator_of_cached(new_o, &l, &us);
            assert!(!e.0);
            new_o = Some(e);
        }

        // Two appends — a QuorumJoin of ours, and an acquire moving custody to us — persisted,
        // then the compaction that trims the two oldest.
        arc.write().unwrap().history.push(op_update(
            10,
            LedgerOperation::QuorumJoin {
                operator_id: op_pk,
                ledger_id: joined_id.clone(),
                membership_expires: 0,
            },
        ));
        // `is_operator_of_ledger` prefilters on `message_type == 55`, and an acquire the ledger
        // writes carries `LEDGER_UPDATE` (0x8001), so its acquire branch never fires on a live
        // ledger (left as it is: making it fire would change which ledgers we act as operator of).
        // The test is that the CACHE answers what the uncached predicate does, so this update
        // carries the type the predicate reads.
        arc.write().unwrap().history.push(super::sealed(SignedLedgerUpdate {
            message_type: 55,
            ..op_update(
                11,
                LedgerOperation::DisputeAcquire {
                    new_custodian: us,
                    claim_txid: [7; 32],
                    new_reserves_address: "tb1qnew".into(),
                    confiscation_txid: None,
                },
            )
        }));
        handler.persist_ledger_to_disk(&ledger_id).unwrap();
        handler.compact_ledger(&ledger_id).unwrap();

        let l = arc.read().unwrap();
        let seqs: Vec<u64> = l.history.iter().map(|u| u.sequence_number).collect();
        assert_eq!(seqs, (2..12).collect::<Vec<_>>(), "trimmed from the front");
        assert_eq!(l.history.len(), 10, "and the length is where it was");

        // The truth, from a full scan.
        let mut truth = Vec::new();
        joins(&l.history, &mut truth);
        assert_eq!(truth, vec![joined_id.clone()]);

        // New keys: both caches see what arrived across the trim.
        assert_eq!(
            by_tip(&mut new_j, &l.history),
            truth,
            "joined cache keyed on the tip"
        );
        let e = operator_of_cached(new_o, &l, &us);
        assert!(e.0, "operator cache keyed on the tip sees the acquire");
        assert_eq!(e.1, ScanMark::tip(&l.history));
        // And then hit: the same tip answers from the cache.
        assert!(new_j.fresh(1, [(ledger_id.clone(), ScanMark::tip(&l.history))]));
        assert_eq!(operator_of_cached(Some(e), &l, &us), e);

        // Negative control: the length key serves the answers from before the trim.
        assert!(
            by_len(&mut old_j, &l.history).is_empty(),
            "the old joined cache misses the QuorumJoin (stale)"
        );
        assert!(
            !op_by_len(&mut old_o, &l.history),
            "the old operator cache misses the acquire (stale)"
        );
    }

    /// `ScanMark::resume`: past the mark when it is still there unchanged; from the start when
    /// it was trimmed away, rolled back, or replaced by another update at its sequence.
    #[test]
    fn a_scan_resumes_past_its_mark_only_while_the_mark_is_held() {
        use crate::node::main_loop::ScanMark;
        let pk = test_pubkey();
        let h: Vec<SignedLedgerUpdate> = (5..10).map(|s| mk_update(pk, s, s as u8)).collect();
        let at = |i: usize| ScanMark::tip(&h[..=i]);
        assert_eq!(ScanMark::resume(None, &h), 0);
        assert_eq!(ScanMark::resume(at(4), &h), 5, "at the tip: nothing new");
        assert_eq!(ScanMark::resume(at(1), &h), 2);
        // Trimmed past: everything held is newer.
        let trimmed = &h[3..];
        assert_eq!(ScanMark::resume(at(1), trimmed), 0);
        assert_eq!(ScanMark::resume(at(3), trimmed), 1);
        // Rolled back below the mark.
        assert_eq!(ScanMark::resume(at(4), &h[..3]), 0);
        // Replaced: same sequence, another update.
        let mut forked = h.clone();
        forked[2] = mk_update(pk, 7, 0xee);
        assert_eq!(ScanMark::resume(at(2), &forked), 0);
        assert_eq!(ScanMark::resume(at(1), &forked), 2);
        assert_eq!(ScanMark::resume(at(1), &[]), 0);
    }
}

/// The fsync cost per operator update (node::write_ahead), measured: `FSYNC_BENCH_LEDGER=<a .jsonl> FSYNC_BENCH_DIR=<dir
/// on the node's filesystem> cargo test -p deposits-node --lib fsync_cost -- --ignored --nocapture`.
/// Persists N appended updates (the operator path: one append per update) with and without
/// fsync, interleaved, and prints both.
#[cfg(test)]
mod fsync_bench {
    use super::DepositsHandler;
    use crate::node::write_ahead::write_pending;

    #[test]
    #[ignore]
    fn fsync_cost() {
        let src = std::path::PathBuf::from(
            std::env::var("FSYNC_BENCH_LEDGER").expect("FSYNC_BENCH_LEDGER"),
        );
        let base =
            std::path::PathBuf::from(std::env::var("FSYNC_BENCH_DIR").expect("FSYNC_BENCH_DIR"));
        let n: u64 = std::env::var("FSYNC_BENCH_N")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(300);
        let id = src.file_stem().unwrap().to_str().unwrap().to_string();
        let mut results = Vec::new();
        for (round, sync) in [false, true, false, true].into_iter().enumerate() {
            let dir = base.join(format!("run{round}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("ledgers")).unwrap();
            std::fs::copy(&src, dir.join("ledgers").join(format!("{id}.jsonl"))).unwrap();
            let wallet = std::sync::Arc::new(crate::wallet::Wallet::new_mock(dir.clone()));
            let signer: std::sync::Arc<dyn deposits_signer_api::Signer> =
                std::sync::Arc::new(deposits_signer_api::LocalSigner::new(
                    bitcoin::secp256k1::SecretKey::from_slice(&[1u8; 32]).unwrap(),
                ));
            let h = DepositsHandler::new(signer, wallet, dir.clone(), false).0;
            let arc = h
                .ledgers
                .lock()
                .unwrap()
                .get(&id)
                .cloned()
                .expect("ledger loads");
            let (hist_len, tip) = {
                let l = arc.read().unwrap();
                (l.history.len(), l.history.last().unwrap().clone())
            };
            let mut total = std::time::Duration::ZERO;
            for i in 1..=n {
                let mut u = tip.clone();
                u.sequence_number = tip.sequence_number + i;
                u.content_hash = [(i % 251) as u8; 32];
                arc.write().unwrap().history.push(u.clone());
                let t = std::time::Instant::now();
                write_pending(&dir, &id, &u, sync).unwrap();
                h.persist_ledger_durable(&id, sync).unwrap();
                total += t.elapsed();
                let _ = std::fs::remove_file(
                    dir.join("pending")
                        .join(format!("{}_{}.json", id, u.sequence_number)),
                );
            }
            let per = total / n as u32;
            eprintln!(
                "fsync={sync}: {n} updates on a {hist_len}-update ledger, {per:?} per write-ahead"
            );
            results.push((sync, per));
        }
        let avg = |s: bool| {
            let v: Vec<_> = results
                .iter()
                .filter(|r| r.0 == s)
                .map(|r| r.1.as_secs_f64())
                .collect();
            v.iter().sum::<f64>() / v.len() as f64
        };
        eprintln!(
            "write-ahead per update: no fsync {:.3} ms, fsync {:.3} ms ({:+.1}%)",
            avg(false) * 1e3,
            avg(true) * 1e3,
            (avg(true) / avg(false) - 1.0) * 100.0
        );
    }
}

#[cfg(test)]
#[path = "recorded_histories.rs"]
mod recorded_histories;

/// An update of a ledger that the replica found non-conforming as it applied it, with the
/// QuorumBegin that governs it (the contagion proofs name it, and its members are the quorum the
/// fault is a member's to dispute), and whether its quorum cosigned it, the operator's; `note` is
/// the hash of the note it is judged for, none where an older build noted the sequence alone.
#[derive(Clone, Debug)]
pub(crate) struct Fault {
    pub ledger_id: String,
    pub update: SignedLedgerUpdate,
    pub governing_qb: Option<u64>,
    pub cosigned: bool,
    pub note: Option<[u8; 32]>,
}

/// The faults noted on one ledger: an update each, by (sequence, content hash); no hash where an
/// older build noted the sequence alone.
pub(crate) type Notes = std::collections::BTreeSet<(u64, Option<[u8; 32]>)>;

impl Fault {
    /// `update` of `ledger_id` after `before`, the history up to it, judged for the note `note`.
    pub(crate) fn at(
        ledger_id: &str,
        before: &[SignedLedgerUpdate],
        update: &SignedLedgerUpdate,
        note: Option<[u8; 32]>,
    ) -> Self {
        // the operator then: the one before the update's, or the opener
        let operator = before.last().map_or(update.operator_id, |u| u.operator_id);
        Fault {
            ledger_id: ledger_id.to_string(),
            update: update.clone(),
            governing_qb: deposits_core::fraud::governing_quorum_begin_seq(before, update),
            // by x: a parity copy of the operator's update is the operator's (by 33 bytes a copy
            // kept in the update's place read as not cosigned, and was never disputed)
            cosigned: !update.cosignatures.is_empty()
                && deposits_core::acceptance::same_party(&update.operator_id, &operator),
            note,
        }
    }
}
