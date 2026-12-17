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

/// `deposits_audit::follow::Follow`: whether an invoice was paid, by the ledger's verified chain. What may
/// fail is answered as JSON with an `error`.
#[wasm_bindgen]
pub struct Follow(deposits_audit::follow::Follow);

#[wasm_bindgen]
impl Follow {
    #[wasm_bindgen(constructor)]
    pub fn new(ledger_id: &str) -> Follow {
        Follow(deposits_audit::follow::Follow::new(ledger_id))
    }

    /// A few at a time: each one's signatures are checked here.
    pub fn add(&mut self, updates_b64_json: &str) {
        if let Ok(blobs) = serde_json::from_str::<Vec<String>>(updates_b64_json) {
            self.0.add_base64(&blobs);
        }
    }

    /// `{"tip": seq}` of the verified chain.
    pub fn tip(&mut self) -> String {
        match self.0.tip() {
            Ok(tip) => serde_json::json!({ "tip": tip }).to_string(),
            Err(why) => serde_json::json!({ "error": why }).to_string(),
        }
    }

    /// `{"tip": seq, "paid": {"seq": seq, "by_quorum": bool} or null}`: the credit after the update `after` that paid the invoice.
    pub fn paid(&mut self, deposit_id: &str, payment_hash: &str, amount_msats: f64, after: f64) -> String {
        let invoice = deposits_audit::follow::Invoice {
            deposit_id,
            payment_hash,
            amount_msats: amount_msats as u64,
            after: after as u64,
        };
        let paid = self.0.paid(&invoice);
        match paid.and_then(|paid| Ok((paid, self.0.tip()?))) {
            Ok((paid, tip)) => {
                let paid = paid.map(|p| serde_json::json!({ "seq": p.seq, "by_quorum": p.by_quorum }));
                serde_json::json!({ "tip": tip, "paid": paid }).to_string()
            }
            Err(why) => serde_json::json!({ "error": why }).to_string(),
        }
    }
}

/// Version marker so the explorer can confirm the wasm module loaded.
#[wasm_bindgen]
pub fn audit_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}
