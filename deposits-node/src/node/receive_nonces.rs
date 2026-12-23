//! DEP-08 §Receive Authorization: the receive_witness nonces an operator has spent. A witness
//! is taken once: its nonce is kept, per ledger and deposit, until the witness's expiry, and
//! written to disk (synced, then renamed, then the directory synced) before the operator acts on
//! the request, so a restart refuses it too. cl-deposits keeps the same in
//! `receive-nonces.sexp` (`nd::spend-receive-nonce`).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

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
    path: Option<PathBuf>,
    spent: Mutex<Spent>,
}

impl ReceiveNonces {
    pub(crate) const FILE: &'static str = "receive-nonces.json";

    /// The nonces spent under `data_dir` (none kept when `None`). A file that does not read is an
    /// error, not a fresh start, which would take every witness again.
    pub(crate) fn open(data_dir: Option<&Path>) -> std::io::Result<Self> {
        let path = data_dir.map(|d| d.join(Self::FILE));
        let mut spent = Spent::new();
        if let Some(p) = &path {
            if p.exists() {
                let entries: Vec<Entry> = serde_json::from_str(&std::fs::read_to_string(p)?)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                for e in entries {
                    spent.insert((e.ledger, e.deposit, e.nonce), e.expiry);
                }
            }
        }
        Ok(Self {
            path,
            spent: Mutex::new(spent),
        })
    }

    /// Spend `nonce` of a witness to `deposit` on `ledger`, kept until `expiry`; `Err` when it was
    /// spent already, or could not be written (then it is not spent, and the request is not made).
    pub(crate) fn spend(
        &self,
        ledger: &str,
        deposit: &str,
        nonce: u64,
        expiry: u32,
        tip: u32,
    ) -> Result<(), String> {
        let mut spent = self.spent.lock().unwrap();
        let key = (
            ledger.to_ascii_lowercase(),
            deposit.to_ascii_lowercase(),
            nonce,
        );
        if spent.contains_key(&key) {
            return Err(format!(
                "the receive_witness nonce {nonce} was used already"
            ));
        }
        // one whose witness has expired cannot come back: receive_refusal refuses it first
        spent.retain(|_, e| *e >= tip);
        spent.insert(key.clone(), expiry);
        if let Some(path) = &self.path {
            if let Err(e) = write_synced(path, &spent) {
                spent.remove(&key);
                return Err(format!("the receive_witness nonce could not be kept: {e}"));
            }
        }
        Ok(())
    }
}

fn write_synced(path: &Path, spent: &Spent) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let entries: Vec<Entry> = spent
        .iter()
        .map(|((l, d, n), e)| Entry {
            ledger: l.clone(),
            deposit: d.clone(),
            nonce: *n,
            expiry: *e,
        })
        .collect();
    let tmp = path.with_extension("json.tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(serde_json::to_string(&entries)?.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    std::fs::File::open(dir)?.sync_all()
}
