//! Shared ledger audit / solvency computation.
//!
//! Given a ledger's id and whatever a relay returned under its tag, this takes the ledger's own
//! verified chain (`deposits_core::standing`) and reports the headline audit figures: obligations
//! (Σ deposit balance) vs reserves, locked funds, collateral, an op-type tally, and a solvency
//! verdict. Anybody can publish under the tag: until the chain is verified to its end there is no
//! verdict, and the report says why.
//!
//! The balance arithmetic is NOT reimplemented here; it lives in `deposits-core`'s `LedgerState`,
//! so the CLI and the browser (via `deposits-audit-wasm`) produce identical numbers.

pub mod follow;

use deposits_core::messages::LedgerOperation;
use deposits_core::standing::standing;
use deposits_core::{LedgerState, SignedLedgerUpdate, TlvDecode};
use std::collections::BTreeMap;

/// Headline audit result for one ledger.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct AuditReport {
    /// The figures are of the ledger's own chain, and nothing read says that there is more of it.
    pub verified: bool,
    /// Why not, when they are not.
    pub unverified_because: Option<String>,
    /// Seated members that dispute the ledger (hex).
    pub disputers: Vec<String>,
    /// Number of live deposits after replay.
    pub deposits: usize,
    /// Total obligation backed by reserves: Σ deposit balance (msats).
    /// `locked` is a subset of this, not additive — see deposits-core.
    pub obligations_msats: u64,
    /// Funds earmarked for in-flight ops (a subset of obligations), msats.
    pub locked_msats: u64,
    /// Declared reserves backing obligations (msats).
    pub reserves_msats: u64,
    /// Declared quorum collateral (msats).
    pub collateral_msats: u64,
    /// `reserves_msats >= obligations_msats`; `None` unless `verified`. By the ledger's own books:
    /// nothing here looks at the Bitcoin chain. Locked is NOT added — doing so double-counts
    /// in-flight earmarks (the bug that wedged make_invoice).
    pub solvent: Option<bool>,
    /// Highest applied sequence number.
    pub sequence: u64,
    /// Count of each operation type in the replayed chain (e.g. how many
    /// InvoiceCredit vs InvoiceFulfill — surfaces credits-without-fulfills).
    pub op_counts: BTreeMap<String, u32>,
    /// Events under the ledger's tag that are not on its chain: undecodable, or someone else's.
    pub ignored: usize,
}

/// Variant name of an operation (e.g. "InvoiceLock"), used for the op tally.
fn op_name(op: &LedgerOperation) -> String {
    let dbg = format!("{:?}", op);
    dbg.split(|c| c == ' ' || c == '{' || c == '(')
        .next()
        .unwrap_or("Unknown")
        .to_string()
}

/// Per-deposit row for the "all deposits" view.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DepositRow {
    /// Deposit id (hex of the 16-byte id).
    pub deposit_id: String,
    /// Miniscript descriptor the deposit is held under.
    pub descriptor: String,
    /// Total obligation owed on this deposit (msats).
    pub balance_msats: u64,
    /// Portion earmarked for in-flight ops (subset of balance), msats.
    pub locked_msats: u64,
    /// Spendable now: balance − locked (msats).
    pub available_msats: u64,
}

/// Per-deposit rows of a replayed ledger, sorted by descending balance.
fn deposit_rows(state: &LedgerState) -> Vec<DepositRow> {
    let mut rows: Vec<DepositRow> = state
        .deposits
        .values()
        .map(|d| DepositRow {
            deposit_id: hex::encode(d.deposit_id),
            descriptor: d.descriptor.clone(),
            balance_msats: d.balance,
            locked_msats: d.locked_balance,
            available_msats: d.available_balance(),
        })
        .collect();
    rows.sort_by(|a, b| b.balance_msats.cmp(&a.balance_msats));
    rows
}

/// Audit the ledger `ledger_id` (hex) over `updates`, whatever was read under its tag.
pub fn audit_updates(ledger_id: &str, updates: &[SignedLedgerUpdate]) -> AuditReport {
    let read = match standing(updates, ledger_id) {
        Ok(read) => read,
        Err(why) => {
            return AuditReport {
                unverified_because: Some(why),
                ignored: updates.len(),
                ..Default::default()
            }
        }
    };
    let state = &read.ledger.state;
    let mut op_counts: BTreeMap<String, u32> = BTreeMap::new();
    for u in &read.ledger.history {
        if let Ok(op) = LedgerOperation::tlv_decode(&u.message) {
            *op_counts.entry(op_name(&op)).or_insert(0) += 1;
        }
    }
    let on_chain: std::collections::HashSet<[u8; 32]> =
        read.ledger.history.iter().map(|u| u.chain_hash()).collect();
    let obligations_msats = state.total_deposit_balance();
    let verified = read.open_end.is_none();
    AuditReport {
        verified,
        unverified_because: read.open_end,
        disputers: read.disputers.iter().map(|k| hex::encode(k.serialize())).collect(),
        deposits: state.deposits.len(),
        obligations_msats,
        locked_msats: state.total_locked_balance(),
        reserves_msats: state.reserves_amount,
        collateral_msats: state.total_collateral(),
        // Obligation = Σ balance only; locked is a subset, not additive.
        solvent: verified.then_some(state.reserves_amount >= obligations_msats),
        sequence: state.sequence,
        op_counts,
        ignored: updates.iter().filter(|u| !on_chain.contains(&u.chain_hash())).count(),
    }
}

/// The updates among base64-encoded TLV blobs, as a relay serves them, and how many are none.
fn decode(blobs: &[String]) -> (Vec<SignedLedgerUpdate>, usize) {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let updates: Vec<SignedLedgerUpdate> = blobs
        .iter()
        .filter_map(|b| STANDARD.decode(b).ok())
        .filter_map(|b| SignedLedgerUpdate::tlv_decode(&b).ok())
        .collect();
    let undecodable = blobs.len() - updates.len();
    (updates, undecodable)
}

/// [`audit_updates`] over base64-encoded TLV update blobs.
pub fn audit_base64(ledger_id: &str, blobs: &[String]) -> AuditReport {
    let (updates, undecodable) = decode(blobs);
    let mut rep = audit_updates(ledger_id, &updates);
    rep.ignored += undecodable;
    rep
}

/// The deposits on the ledger's own chain, over base64 TLV update blobs. `Err`: the chain is not
/// verified to its end, and why.
pub fn deposit_rows_base64(ledger_id: &str, blobs: &[String]) -> Result<Vec<DepositRow>, String> {
    let read = standing(&decode(blobs).0, ledger_id)?;
    match read.open_end {
        None => Ok(deposit_rows(&read.ledger.state)),
        Some(why) => Err(why),
    }
}
