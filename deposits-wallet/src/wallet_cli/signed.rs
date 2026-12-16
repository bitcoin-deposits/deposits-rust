//! Sending an operation the depositor signs.

use deposits_core::messages::LedgerOperation;
use deposits_core::signing_form;
use deposits_nostr::{LedgerResponse, NostrTransport};

pub use deposits_core::signing::{lock_witness, transfer_lock_params};

/// Sign `op` in the form `ledger_id` takes ([`deposits_core::signing::send_signed`]; the ledger's
/// advertisement says which, unless heard already) and send it as `action`; `params` builds the
/// request from the signed operation.
pub async fn send_signed(
    transport: &NostrTransport,
    ledger_id: &str,
    action: &str,
    op: LedgerOperation,
    secret_key: &bitcoin::secp256k1::SecretKey,
    timeout_ms: u64,
    params: impl Fn(&LedgerOperation) -> serde_json::Value,
) -> Result<LedgerResponse, Box<dyn std::error::Error>> {
    if !signing_form::is_known(ledger_id) {
        if let Err(e) = transport.fetch_ledger_advertisement(ledger_id).await {
            tracing::debug!("no advertisement of {ledger_id}: {e}");
        }
    }
    deposits_core::signing::send_signed(
        ledger_id,
        op,
        secret_key,
        |signed| {
            let params = params(&signed);
            async move {
                let id = transport
                    .send_ledger_request(ledger_id, action, params)
                    .await
                    .map_err(|e| format!("Send failed: {e}"))?;
                let response = transport
                    .wait_for_response(&id, timeout_ms)
                    .await
                    .map_err(|e| format!("Timeout waiting for operator response: {e}"))?;
                Ok(response)
            }
        },
        |r| if r.success { None } else { r.error.as_deref() },
    )
    .await
}
