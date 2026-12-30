//! What a [`super::view::LedgerView`] keeps on disk of a ledger, so that the next start goes on from
//! there: in `<data>/chains`, for each ledger
//!
//! - `.log`: every update worth keeping, as read, one a line. All else can be made from it.
//! - `.at`: the newest `created_at` asked for so far.
//! - `.settled`: of each update the [`Reader`](deposits_core::chain::Reader) has let go of, in the
//!   chain's order, its chain hash and what a lock or a credit in it came to ([`Fact`]).
//! - `.state`: the state after the last of those, the updates that come after it, and those before
//!   it that stage or seat a quorum.
//!
//! The last two stand for a chain that was checked once. They are used only as a pair that fits (a
//! hash of `.settled` is in `.state`), written by a program that judges as this one does
//! ([`JUDGES`]); else the chain is judged again from `.log`.

use deposits_core::chain::KeptReader;
use deposits_core::messages::LedgerOperation;
use deposits_core::tlv::TlvDecode;
use deposits_core::SignedLedgerUpdate;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use bitcoin::hashes::{sha256, Hash as _, HashEngine as _};

type Hash = [u8; 32];

/// Which rules a kept chain was judged by. Raise it with any change to what a reader takes as the
/// ledger: `deposits_core::{chain, acceptance}`, the ledger's state and its conformance.
pub const JUDGES: &str = concat!(env!("CARGO_PKG_VERSION"), "/2");

/// A row of `.settled`: the chain hash, a letter, two values.
const ROW: usize = 97;

/// What a settled update says of a lock, or of a Lightning payment.
enum Fact {
    Nothing,
    /// (what was locked, to what: [`lock_key`]; the transfer)
    Locked(Hash, Hash),
    /// The transfer, and what its witness revealed.
    Completed(Hash, Option<Hash>),
    Failed(Hash),
    /// The payment hash.
    Credited(Hash),
}

/// Where a transfer that is no longer pending ended.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Ended {
    Completed(Option<Hash>),
    Failed,
}

/// A deposit and a completion script, as one key.
pub fn lock_key(source: &[u8; 16], script: &str) -> Hash {
    sha256::Hash::hash(&[source.as_slice(), script.as_bytes()].concat()).to_byte_array()
}

fn fact_of(u: &SignedLedgerUpdate) -> Fact {
    match LedgerOperation::tlv_decode(&u.message) {
        Ok(LedgerOperation::TransferLock {
            source_deposit_id,
            completion_script,
            transfer_id,
            ..
        }) => Fact::Locked(lock_key(&source_deposit_id, &completion_script), transfer_id),
        Ok(LedgerOperation::TransferComplete {
            transfer_id,
            script_witness,
            ..
        }) => {
            let first = script_witness.stack.first();
            Fact::Completed(transfer_id, first.and_then(|b| b.as_slice().try_into().ok()))
        }
        Ok(LedgerOperation::TransferFail { transfer_id, .. }) => Fact::Failed(transfer_id),
        Ok(LedgerOperation::InvoiceCredit { payment_hash, .. }) => Fact::Credited(payment_hash),
        _ => Fact::Nothing,
    }
}

/// What the settled part of a chain says: the newest of each.
#[derive(Default)]
pub struct Facts {
    locked: HashMap<Hash, Hash>,
    ended: HashMap<Hash, Ended>,
    credited: HashSet<Hash>,
    /// The updates that stage or seat a quorum, in the chain's order: what a wallet warns of in a
    /// quorum is read off all of them, however long ago (cl-deposits' wallet, which kept the newest
    /// updates alone, warned of seats agreed to long before: one-vault devnet, 2026-12-30).
    seats: Vec<SignedLedgerUpdate>,
}

fn seats_someone(u: &SignedLedgerUpdate) -> bool {
    use deposits_core::vault_spend::op_is;
    op_is(&u.message, 43) || op_is(&u.message, 12) // QuorumAddMember, QuorumBegin
}

impl Facts {
    /// Those of `updates`, in the chain's order.
    pub fn of<'a>(updates: impl IntoIterator<Item = &'a SignedLedgerUpdate>) -> Self {
        let mut facts = Self::default();
        updates.into_iter().for_each(|u| facts.note(fact_of(u)));
        facts
    }

    fn note(&mut self, fact: Fact) {
        match fact {
            Fact::Nothing => {}
            Fact::Locked(key, transfer) => {
                self.locked.insert(key, transfer);
            }
            Fact::Completed(transfer, revealed) => {
                self.ended.insert(transfer, Ended::Completed(revealed));
            }
            Fact::Failed(transfer) => {
                self.ended.insert(transfer, Ended::Failed);
            }
            Fact::Credited(payment) => {
                self.credited.insert(payment);
            }
        }
    }

    /// Those of the settled part that stage or seat a quorum.
    pub fn seats(&self) -> &[SignedLedgerUpdate] {
        &self.seats
    }
    pub fn ended(&self, transfer: &Hash) -> Option<Ended> {
        self.ended.get(transfer).copied()
    }
    pub fn lock(&self, key: &Hash) -> Option<Hash> {
        self.locked.get(key).copied()
    }
    pub fn credited(&self, payment: &Hash) -> bool {
        self.credited.contains(payment)
    }
}

fn row(u: &SignedLedgerUpdate) -> [u8; ROW] {
    let (letter, a, b) = match fact_of(u) {
        Fact::Nothing => (0, [0; 32], [0; 32]),
        Fact::Locked(key, transfer) => (b'l', key, transfer),
        Fact::Completed(transfer, Some(revealed)) => (b'c', transfer, revealed),
        Fact::Completed(transfer, None) => (b'C', transfer, [0; 32]),
        Fact::Failed(transfer) => (b'f', transfer, [0; 32]),
        Fact::Credited(payment) => (b'i', payment, [0; 32]),
    };
    let mut row = [0; ROW];
    row[..32].copy_from_slice(&u.chain_hash());
    row[32] = letter;
    row[33..65].copy_from_slice(&a);
    row[65..].copy_from_slice(&b);
    row
}

fn read_row(row: &[u8]) -> (Hash, Fact) {
    let at = |i: usize| -> Hash { row[i..i + 32].try_into().expect("32 bytes") };
    let fact = match row[32] {
        b'l' => Fact::Locked(at(33), at(65)),
        b'c' => Fact::Completed(at(33), Some(at(65))),
        b'C' => Fact::Completed(at(33), None),
        b'f' => Fact::Failed(at(33)),
        b'i' => Fact::Credited(at(33)),
        _ => Fact::Nothing,
    };
    (at(0), fact)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct State {
    judges: String,
    /// Rows of `.settled`, and their hash.
    settled: usize,
    sha256: String,
    /// How much of `.log` had been read.
    log: u64,
    /// [`Facts::seats`] of what is settled.
    seats: Vec<SignedLedgerUpdate>,
    reader: KeptReader,
}

/// The files of one ledger.
pub struct Files {
    stem: PathBuf,
    /// Of the rows of `.settled` so far.
    digest: sha256::HashEngine,
    rows: usize,
}

impl Files {
    pub fn new(data_dir: &Path, ledger_id: &str) -> Self {
        Files {
            stem: data_dir.join("chains").join(ledger_id),
            digest: sha256::Hash::engine(),
            rows: 0,
        }
    }

    /// Rows of `.settled`.
    pub fn rows(&self) -> usize {
        self.rows
    }

    /// (A ledger id has no dot in it.)
    pub fn path(&self, what: &str) -> PathBuf {
        self.stem.with_extension(what)
    }

    /// The state kept, the hashes of what is settled below it, what that says, and how much of the
    /// log it covers.
    pub fn load(&mut self) -> Result<(KeptReader, Vec<Hash>, Facts, u64), String> {
        let state = std::fs::read(self.path("state")).map_err(|e| e.to_string())?;
        let state: State = serde_json::from_slice(&state).map_err(|e| e.to_string())?;
        if state.judges != JUDGES {
            return Err(format!("judged by {}", state.judges));
        }
        let mut rows = vec![0; state.settled * ROW];
        std::fs::File::open(self.path("settled"))
            .and_then(|mut f| f.read_exact(&mut rows))
            .map_err(|e| e.to_string())?;
        let mut digest = sha256::Hash::engine();
        digest.input(&rows);
        if sha256::Hash::from_engine(digest.clone()).to_string() != state.sha256 {
            return Err("what is settled is not what the state was kept with".into());
        }
        let (mut hashes, mut facts) = (Vec::with_capacity(state.settled), Facts::default());
        for row in rows.chunks_exact(ROW) {
            let (hash, fact) = read_row(row);
            hashes.push(hash);
            facts.note(fact);
        }
        facts.seats = state.seats;
        (self.digest, self.rows) = (digest, state.settled);
        Ok((state.reader, hashes, facts, state.log))
    }

    /// Nothing is settled: the chain is judged anew.
    pub fn unsettle(&mut self) -> std::io::Result<()> {
        // the state first: without it the rest is not looked at
        match std::fs::remove_file(self.path("state")) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        (self.digest, self.rows) = (sha256::Hash::engine(), 0);
        Ok(())
    }

    /// `updates` are settled too, and `facts` has what they say.
    pub fn settle(&mut self, updates: &[SignedLedgerUpdate], facts: &mut Facts) -> std::io::Result<()> {
        let mut rows = Vec::with_capacity(updates.len() * ROW);
        for u in updates {
            rows.extend_from_slice(&row(u));
            facts.note(fact_of(u));
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.path("settled"))?;
        // Over whatever was written after the last state was kept, and not cut short: the state may
        // be one another program kept meanwhile, of the same chain further on.
        f.seek(SeekFrom::Start((self.rows * ROW) as u64))?;
        f.write_all(&rows)?;
        f.sync_data()?;
        self.digest.input(&rows);
        self.rows += updates.len();
        facts.seats.extend(updates.iter().filter(|u| seats_someone(u)).cloned());
        Ok(())
    }

    /// Keep what to go on from, `log` bytes of the log having been read; `facts`: of all that is settled.
    pub fn keep(&self, reader: KeptReader, log: u64, facts: &Facts) -> std::io::Result<()> {
        let state = State {
            judges: JUDGES.into(),
            settled: self.rows,
            sha256: sha256::Hash::from_engine(self.digest.clone()).to_string(),
            log,
            seats: facts.seats.clone(),
            reader,
        };
        crate::forward::write_durably(&self.path("state"), &serde_json::to_vec(&state)?)
    }
}
