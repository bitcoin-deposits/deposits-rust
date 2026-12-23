//! DEP-08 §Receive Authorization: the receive_witness nonces an operator has spent. A witness
//! is taken once: its nonce is kept, per ledger and deposit, until [`REORG_MARGIN`] blocks past
//! the witness's expiry. With a data dir the store is the file itself: read under an exclusive
//! lock before each check, the spend appended and synced before the operator acts on the request,
//! so another instance on the dir, or this one after a restart, refuses it too. cl-deposits keeps
//! the same in `receive-nonces.sexp` (`nd::spend-receive-nonce`).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub(crate) use deposits_core::dep16::RECEIVE_REORG_MARGIN as REORG_MARGIN;

/// (ledger id hex, deposit id hex, nonce) -> expiry.
type Spent = BTreeMap<(String, String, u64), u32>;

#[derive(serde::Serialize, serde::Deserialize)]
struct Entry {
    ledger: String,
    deposit: String,
    nonce: u64,
    expiry: u32,
}

pub(crate) struct ReceiveNonces {
    /// The store, one JSON entry a line; `None`: this instance's memory only.
    path: Option<PathBuf>,
    memory: Mutex<Spent>,
    /// Rewrite the file when more than this many of its entries are dead.
    compact_after: usize,
}

/// Rewrite the file when more than this many of its entries are dead.
const COMPACT_AFTER: usize = 256;

impl ReceiveNonces {
    pub(crate) const FILE: &'static str = "receive-nonces.jsonl";

    /// The nonces spent under `data_dir` (none kept but in memory when `None`). A file that does
    /// not read is an error, not a fresh start, which would take every witness again.
    pub(crate) fn open(data_dir: Option<&Path>) -> std::io::Result<Self> {
        let path = data_dir.map(|d| d.join(Self::FILE));
        if let Some(p) = &path {
            read_entries(p)?;
        }
        Ok(Self {
            path,
            memory: Mutex::new(Spent::new()),
            compact_after: COMPACT_AFTER,
        })
    }

    /// The same, rewriting the file at every spend: the pruning is then what a test judges.
    #[cfg(test)]
    pub(crate) fn compacting_always(mut self) -> Self {
        self.compact_after = 0;
        self
    }

    /// Spend `nonce` of a witness to `deposit` on `ledger`, kept until `expiry` + [`REORG_MARGIN`];
    /// `Err` when it was spent already, or could not be written (then it is not spent, and the
    /// request is not made).
    pub(crate) fn spend(
        &self,
        ledger: &str,
        deposit: &str,
        nonce: u64,
        expiry: u32,
        tip: u32,
    ) -> Result<(), String> {
        let key = (
            ledger.to_ascii_lowercase(),
            deposit.to_ascii_lowercase(),
            nonce,
        );
        let live = |e: u32| u64::from(e) + u64::from(REORG_MARGIN) >= u64::from(tip);
        let spent = || {
            Err(format!(
                "the receive_witness nonce {nonce} was used already"
            ))
        };
        let mut memory = self.memory.lock().unwrap();
        let Some(path) = &self.path else {
            if memory.contains_key(&key) {
                return spent();
            }
            memory.retain(|_, e| live(*e));
            memory.insert(key, expiry);
            return Ok(());
        };
        let kept = |e: std::io::Error| format!("the receive_witness nonce could not be kept: {e}");
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path.with_extension("lock"))
            .map_err(kept)?;
        lock.lock().map_err(kept)?;
        let all = read_entries(path).map_err(kept)?;
        let total = all.len();
        let alive: Spent = all.into_iter().filter(|(_, e)| live(*e)).collect();
        if alive.contains_key(&key) {
            return spent();
        }
        let entry = Entry {
            ledger: key.0.clone(),
            deposit: key.1.clone(),
            nonce,
            expiry,
        };
        if total - alive.len() > self.compact_after || self.compact_after == 0 {
            let mut keep = alive;
            keep.insert(key, expiry);
            rewrite(path, &keep).map_err(kept)?;
        } else {
            append(path, &entry).map_err(kept)?;
        }
        Ok(())
    }
}

/// The entries of `path`, one a line. A last line cut short is an append a crash interrupted
/// before it was synced, so before its request was acted on: it is dropped. Any other line that
/// does not read is an error.
fn read_entries(path: &Path) -> std::io::Result<Vec<((String, String, u64), u32)>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let torn = !text.is_empty() && !text.ends_with('\n');
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<Entry>(line) {
            Ok(e) => out.push(((e.ledger, e.deposit, e.nonce), e.expiry)),
            Err(_) if torn && i == lines.len() - 1 => {}
            Err(e) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{}: line {}: {e}", path.display(), i + 1),
                ))
            }
        }
    }
    Ok(out)
}

fn sync_dir(path: &Path) -> std::io::Result<()> {
    std::fs::File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()
}

fn append(path: &Path, e: &Entry) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    let mut line = serde_json::to_string(e)?;
    line.push('\n');
    f.write_all(line.as_bytes())?;
    f.sync_all()?;
    sync_dir(path)
}

fn rewrite(path: &Path, spent: &Spent) -> std::io::Result<()> {
    let tmp = path.with_extension("jsonl.tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        for ((l, d, n), e) in spent {
            let mut line = serde_json::to_string(&Entry {
                ledger: l.clone(),
                deposit: d.clone(),
                nonce: *n,
                expiry: *e,
            })?;
            line.push('\n');
            f.write_all(line.as_bytes())?;
        }
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    sync_dir(path)
}

/// Hold `data_dir` for this daemon, or fail: two daemon processes on one data dir would each act
/// on what the other wrote. The lock lives as long as the returned file.
pub(crate) fn lock_data_dir(data_dir: &Path) -> std::io::Result<std::fs::File> {
    std::fs::create_dir_all(data_dir)?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(data_dir.join("deposits-node.lock"))?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => Err(std::io::Error::other(format!(
            "another process holds the data dir {}: one daemon per data dir",
            data_dir.display()
        ))),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_nonce_file_cut_short_drops_its_last_line_only() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(ReceiveNonces::FILE);
        std::fs::write(&p, "{\"ledger\":\"aa\",\"deposit\":\"bb\",\"nonce\":1,\"expiry\":1010}\n{\"ledger\":\"aa\",\"dep").unwrap();
        assert_eq!(read_entries(&p).unwrap().len(), 1);
        std::fs::write(&p, "{\"ledger\":\"aa\",\"deposit\":\"bb\",\"nonce\":1,\"expiry\":1010}\ngarbage\n{\"ledger\":\"aa\",\"deposit\":\"bb\",\"nonce\":2,\"expiry\":1010}\n").unwrap();
        assert!(read_entries(&p).is_err());
        assert!(
            ReceiveNonces::open(Some(dir.path())).is_err(),
            "a node does not start on it"
        );
    }

    #[test]
    fn one_daemon_per_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let held = lock_data_dir(dir.path()).unwrap();
        assert!(lock_data_dir(dir.path()).is_err(), "a second is refused");
        drop(held);
        assert!(
            lock_data_dir(dir.path()).is_ok(),
            "and runs once the first has gone"
        );
    }

    #[test]
    fn two_instances_on_one_dir_take_a_nonce_once() {
        let dir = tempfile::tempdir().unwrap();
        let a = ReceiveNonces::open(Some(dir.path())).unwrap();
        let b = ReceiveNonces::open(Some(dir.path())).unwrap();
        a.spend("aa", "bb", 7, 1144, 1000).unwrap();
        assert!(
            b.spend("aa", "bb", 7, 1144, 1000).is_err(),
            "the other instance refuses it"
        );
        b.spend("aa", "bb", 8, 1144, 1000).unwrap();
        assert!(
            a.spend("aa", "bb", 8, 1144, 1000).is_err(),
            "and the first, what the other took"
        );
    }
}
