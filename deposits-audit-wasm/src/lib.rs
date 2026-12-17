//! Browser wasm wrapper around `deposits-audit`.
//!
//! The explorer already fetches the base64-encoded TLV update blobs for a
//! ledger from the Nostr relay. It passes them here as a JSON array of strings;
//! we decode + replay through the canonical `LedgerState` and return the
//! `AuditReport` as JSON. Same code path as the `replay-ledger` CLI, so the
//! explorer's solvency numbers can never disagree with the command line.

use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console)]
    fn error(s: &str);
}

/// A panic reaches the page as `RuntimeError: unreachable`; the console says what it was.
#[wasm_bindgen(start)]
pub fn start() {
    std::panic::set_hook(Box::new(|why| error(&why.to_string())));
}

/// Audit the ledger `ledger_id` (hex) from its base64 TLV update blobs.
///
/// `updates_b64_json` is a JSON array of base64 strings (the `content` field of
/// each kind:9100 event). Returns the `AuditReport` serialized as JSON. On
/// malformed input returns a JSON object with an `error` field.
#[wasm_bindgen]
pub fn audit(ledger_id: &str, updates_b64_json: &str) -> String {
    let blobs: Vec<String> = match serde_json::from_str(updates_b64_json) {
        Ok(v) => v,
        Err(e) => {
            return format!("{{\"error\":\"bad input: {}\"}}", e.to_string().replace('"', "'"))
        }
    };
    let report = deposits_audit::audit_base64(ledger_id, &blobs);
    serde_json::to_string(&report).unwrap_or_else(|e| format!("{{\"error\":\"{}\"}}", e))
}

/// Per-deposit rows for the "all deposits" view (id, descriptor, balance,
/// locked, available), sorted by descending balance. Same input shape as
/// `audit`. Returns a JSON array, or `{"error": ...}` on malformed
/// input and when the ledger's chain is not verified to its end.
#[wasm_bindgen]
pub fn deposits(ledger_id: &str, updates_b64_json: &str) -> String {
    let blobs: Vec<String> = match serde_json::from_str(updates_b64_json) {
        Ok(v) => v,
        Err(e) => {
            return format!("{{\"error\":\"bad input: {}\"}}", e.to_string().replace('"', "'"))
        }
    };
    let rows = match deposits_audit::deposit_rows_base64(ledger_id, &blobs) {
        Ok(rows) => rows,
        Err(why) => return serde_json::json!({ "error": why }).to_string(),
    };
    serde_json::to_string(&rows).unwrap_or_else(|e| format!("{{\"error\":\"{}\"}}", e))
}

/// Version marker so the explorer can confirm the wasm module loaded.
#[wasm_bindgen]
pub fn audit_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}
