// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! A partly cosigned draft holds its sequence until it commits (DEP-03 decision 57 (f), the
//! operator rule).
//!
//! A member that cosigned a draft at a sequence cosigns nothing else there but its re-stage
//! (`cosign_memory`, the member policy). If the operator dropped that draft and let the next
//! operation take the sequence, those members would refuse it, and the ledger would stall once
//! too few were left for its threshold. So when a cosign round ends with some cosignatures but too
//! few, the draft is HELD: written here, durably, and the next commit on the ledger re-stages it
//! at our tip and asks for it again before its own operation is staged. Nothing else is staged at
//! that sequence while it is held; it is released when an update at its sequence is recorded.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The draft a sequence is held for: its operation (as staged, commitments included; the re-stage
/// refills them at its height) and what its commit was asked with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeldDraft {
    pub sequence: u64,
    pub message_hex: String,
    /// The DEP-06 answer floor, x-only keys as hex.
    pub tier_floor: Option<(Vec<String>, usize)>,
    pub not_after: Option<u32>,
}

fn path(data_dir: &Path, ledger_id: &str) -> PathBuf {
    data_dir.join("held_drafts").join(format!("{ledger_id}.json"))
}

/// The draft held for `ledger_id`, if any. An unreadable file is an error, not "none": a held
/// sequence silently forgotten is the stall the rule is there to prevent.
pub fn held(data_dir: &Path, ledger_id: &str) -> Result<Option<HeldDraft>, String> {
    let p = path(data_dir, ledger_id);
    match std::fs::read(&p) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| format!("held draft {}: {e}", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("held draft {}: {e}", p.display())),
    }
}

/// Hold `draft`'s sequence, durably (fsynced file and directory) before the caller returns.
pub fn hold(data_dir: &Path, ledger_id: &str, draft: &HeldDraft) -> Result<(), String> {
    use std::io::Write;
    let p = path(data_dir, ledger_id);
    let dir = p.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let tmp = p.with_extension("json.tmp");
    let json = serde_json::to_vec(draft).map_err(|e| e.to_string())?;
    let mut f = std::fs::File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
    f.write_all(&json).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    f.sync_all().map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
    drop(f);
    std::fs::rename(&tmp, &p).map_err(|e| format!("rename {}: {e}", p.display()))?;
    crate::handler::sync_dir(&dir).map_err(|e| format!("fsync {}: {e}", dir.display()))
}

/// Release the sequence: an update is recorded at it.
pub fn release(data_dir: &Path, ledger_id: &str) -> Result<(), String> {
    let p = path(data_dir, ledger_id);
    match std::fs::remove_file(&p) {
        Ok(()) => crate::handler::sync_dir(p.parent().unwrap())
            .map_err(|e| format!("fsync {}: {e}", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("release {}: {e}", p.display())),
    }
}
