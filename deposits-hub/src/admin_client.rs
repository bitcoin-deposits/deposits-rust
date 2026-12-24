//! Hub-side admin RPC client.
//!
//! Sends gift-wrapped Kind 20101 admin requests to a registered
//! daemon, signed with the hub's own nostr secret. The daemon's
//! `check_admin_authorized` accepts the request iff its operator has
//! configured the hub's pubkey in `<data_dir>/admin.npub` — that's
//! the operator-side opt-in for letting the hub drive the daemon.
//!
//! Wraps [`deposits_nostr::NostrTransport::send_admin_request`] +
//! [`wait_for_response`], plus a tiny per-call connection lifecycle:
//! each admin RPC opens a fresh transport against the same relays
//! the hub uses, since the hub's own `HubTransport` uses a different
//! event-kind subscription (Kind 1059 gift wraps) and would collide
//! with the daemon-response Kind 20102 stream we need to await here.
//!
//! Future: pool the per-call transport so repeated calls amortize
//! the connect cost. For an interactive wizard with a few calls per
//! session, a fresh connect per call is fine.

use deposits_nostr::{NostrTransportBuilder, KIND_LEDGER_REQUEST as _};
use std::time::Duration;

/// Default response timeout. Mirrors `send_admin_daemon_request` in
/// the daemon's CLI — most admin handlers return in well under a
/// second; 60s is just a safety net against a daemon that's stuck.
pub const DEFAULT_TIMEOUT_MS: u64 = 60_000;

/// Errors surfacing from the hub-side admin client.
#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    #[error("no relays configured — hub needs at least one --relay")]
    NoRelays,
    #[error("invalid hub secret: {0}")]
    HubSecret(String),
    #[error("nostr transport: {0}")]
    Transport(String),
    #[error("daemon rejected request: {0}")]
    Rejected(String),
    #[error("daemon returned no result")]
    EmptyResult,
}

/// Send a single admin request to a registered daemon.
///
/// `daemon_operator_pubkey_hex` is the x-only operator pubkey from
/// the daemon's `NodeRecord` (the hub already knows it from the
/// daemon's Register message).
///
/// `ledger_id` may be any 64-hex value the action references, or the
/// recipient's own pubkey for non-ledger-scoped admin actions
/// (mirrors how `deposits-node admin` does it — the daemon's
/// dispatch keys on the `action` tag, not on `l`).
pub async fn send_admin_request(
    hub_secret_hex: &str,
    relays: &[String],
    daemon_operator_pubkey_hex: &str,
    ledger_id: &str,
    action: &str,
    params: serde_json::Value,
    timeout_ms: u64,
) -> Result<serde_json::Value, AdminError> {
    if relays.is_empty() {
        return Err(AdminError::NoRelays);
    }
    let secret = bitcoin::secp256k1::SecretKey::from_slice(
        &hex::decode(hub_secret_hex).map_err(|e| AdminError::HubSecret(format!("hex: {}", e)))?,
    )
    .map_err(|e| AdminError::HubSecret(format!("parse: {}", e)))?;

    let mut builder = NostrTransportBuilder::new(secret);
    for r in relays {
        builder = builder.relay(r);
    }
    let mut transport = builder
        .build()
        .await
        .map_err(|e| AdminError::Transport(format!("build: {}", e)))?;

    let req_id = transport
        .send_admin_request(daemon_operator_pubkey_hex, ledger_id, action, params)
        .await
        .map_err(|e| AdminError::Transport(format!("send: {}", e)))?;

    let resp = transport
        .wait_for_response(&req_id, timeout_ms)
        .await
        .map_err(|e| AdminError::Transport(format!("wait: {}", e)))?;

    if !resp.success {
        return Err(AdminError::Rejected(
            resp.error.unwrap_or_else(|| "unknown".to_string()),
        ));
    }
    resp.result.ok_or(AdminError::EmptyResult)
}

/// What an `advertise_retract` reply says, a line for each relay, and whether the advertisement is
/// shown gone: every relay took the deletion and was read to its end without it. Anything else,
/// also a reply that does not say, is not "retracted": a relay that refused, did not answer or
/// could not be read still serves the advertisement for all we know.
pub fn retraction_report(result: &serde_json::Value) -> (Vec<String>, bool) {
    let parsed;
    let result = match result.as_str().map(serde_json::from_str::<serde_json::Value>) {
        Some(Ok(v)) => {
            parsed = v;
            &parsed
        }
        _ => result,
    };
    let empty = Vec::new();
    let relays = result.get("relays").and_then(|v| v.as_array()).unwrap_or(&empty);
    let mut lines = Vec::new();
    for r in relays {
        let url = r.get("relay").and_then(|v| v.as_str()).unwrap_or("?");
        let taken = r.get("taken").and_then(|v| v.as_bool()).unwrap_or(false);
        let why = r.get("why").and_then(|v| v.as_str()).unwrap_or("no reason given");
        let did = match (taken, r.get("still_served").and_then(|v| v.as_bool())) {
            (true, Some(false)) => "took the deletion; the advertisement is gone".to_string(),
            (true, Some(true)) => "took the deletion and STILL SERVES the advertisement".to_string(),
            (true, None) => "took the deletion; could not be read afterwards: not shown gone".to_string(),
            (false, Some(true)) => format!("REFUSED the deletion ({why}); still serves the advertisement"),
            (false, Some(false)) => format!("did not take the deletion ({why}); serves no advertisement"),
            (false, None) => format!("did not take the deletion ({why}); could not be read"),
        };
        lines.push(format!("  {url}: {did}"));
    }
    if relays.is_empty() {
        lines.push("  no relay answered for".to_string());
    }
    // `advertised` absent (an older node): not shown gone
    let gone = !relays.is_empty() && result.get("advertised").and_then(|v| v.as_bool()) == Some(false);
    (lines, gone)
}

#[cfg(test)]
mod retraction_report_tests {
    use super::retraction_report;
    use serde_json::json;

    #[test]
    fn only_a_retraction_every_relay_shows_gone_is_retracted() {
        let took = json!({"relay": "ws://a", "taken": true, "still_served": false});
        let refused = json!({"relay": "ws://b", "taken": false, "why": "blocked", "still_served": true});
        let unread = json!({"relay": "ws://c", "taken": true, "still_served": null});
        let dead = json!({"relay": "ws://d", "taken": false, "why": "no answer", "still_served": null});
        let all = json!({"advertised": false, "relays": [took.clone()]});
        assert!(retraction_report(&all).1);
        // as the node sends it: a string of JSON
        assert!(retraction_report(&json!(all.to_string())).1);
        for (relays, advertised) in [
            (vec![took.clone(), refused.clone(), refused.clone()], true),
            (vec![refused.clone()], true),
            (vec![dead.clone(), dead.clone()], true),
            (vec![unread.clone()], true),
            (vec![], true),
            // a reply that contradicts itself or says nothing is not taken for "gone"
            (vec![], false),
        ] {
            let reply = json!({"advertised": advertised, "relays": relays});
            let (lines, gone) = retraction_report(&reply);
            println!("{reply}\n{}", lines.join("\n"));
            assert!(!gone, "{reply}");
        }
        assert!(!retraction_report(&json!({"relays": [took]})).1, "an older node's reply does not say");
        let (lines, _) = retraction_report(&json!({"advertised": true, "relays": [refused]}));
        assert!(lines[0].contains("REFUSED") && lines[0].contains("blocked"), "{lines:?}");
    }
}

// Re-export so callers don't have to depend on deposits-nostr directly
// just to reach the wire-kind constant in tests / diagnostics.
pub use deposits_nostr::KIND_LEDGER_REQUEST;
