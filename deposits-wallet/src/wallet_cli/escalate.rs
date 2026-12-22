//! DEP-12 escalation CLI: ask a quorum member to embed an
//! unprocessed request hash on their own ledger.
//!
//! When the operator ignores a wallet's signed request, the wallet
//! pays a quorum member to record `DeliveryEmbed { request_hash,
//! target_ledger_id, target_operator }` on the member's ledger. The
//! embed becomes part of the member's ledger history; once the
//! operator co-signs a subsequent member-ledger update, their
//! `member_ledger_hash` causally references the embed, proving the
//! operator has seen the request hash. From that point the
//! `service_response_blocks` clock runs.
//!
//! Usage:
//!     deposits-wallet escalate \
//!         --member-ledger <member_ledger_id_hex> [--member-ledger <another> ...] \
//!         --request <file holding the signed Kind 20101 request event, as JSON> \
//!         --target-ledger <operator_ledger_id_hex> \
//!         --target-operator <33-byte pubkey hex> \
//!         --relay <ws://...>
//!
//! The `--member-ledger` is one of the operator's quorum members'
//! ledger ids. DEP-12 §What a member embeds: a member embeds only the
//! signed request itself (sent along), once, and within its budgets;
//! one that has no room yet says from which block, and the next
//! `--member-ledger` is asked. The request hash is the SHA-256 of the
//! request's content.

use super::WalletRequests;
use super::{parse_config, NostrTransportBuilder};

pub async fn escalate(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut member_ledgers: Vec<String> = Vec::new();
    let mut request_file: Option<String> = None;
    let mut target_ledger: Option<String> = None;
    let mut target_operator: Option<String> = None;
    let mut config_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--member-ledger" if i + 1 < args.len() => {
                member_ledgers.push(args[i + 1].clone());
                i += 1;
            }
            "--request" if i + 1 < args.len() => {
                request_file = Some(args[i + 1].clone());
                i += 1;
            }
            "--target-ledger" if i + 1 < args.len() => {
                target_ledger = Some(args[i + 1].clone());
                i += 1;
            }
            "--target-operator" if i + 1 < args.len() => {
                target_operator = Some(args[i + 1].clone());
                i += 1;
            }
            s if s.starts_with("--") => {
                config_args.push(args[i].clone());
                if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                    config_args.push(args[i + 1].clone());
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    if member_ledgers.is_empty() {
        return Err("Missing --member-ledger <hex>: a quorum member's ledger id where the embed should land".into());
    }
    let request_file = request_file
        .ok_or("Missing --request <file>: the signed request event the operator left unanswered, as JSON")?;
    let request: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&request_file)?)?;
    let content = request
        .get("content")
        .and_then(|c| c.as_str())
        .ok_or("--request: not an event (no content)")?;
    let request_hash_hex = {
        use bitcoin::hashes::{sha256, Hash};
        hex::encode(sha256::Hash::hash(content.as_bytes()).to_byte_array())
    };
    let target_ledger = target_ledger
        .ok_or("Missing --target-ledger <hex>: the operator's ledger id where the request should have been processed")?;
    let target_operator = target_operator
        .ok_or("Missing --target-operator <hex>: the operator's 33-byte compressed pubkey")?;

    // Sanity-check hex inputs early so the wallet doesn't pay relay
    // round-trip for a malformed request.
    if hex::decode(&target_ledger)
        .map(|b| b.len() != 32)
        .unwrap_or(true)
    {
        return Err("--target-ledger must be 32 bytes (64 hex chars)".into());
    }
    if hex::decode(&target_operator)
        .map(|b| b.len() != 33)
        .unwrap_or(true)
    {
        return Err("--target-operator must be 33 bytes (66 hex chars, compressed pubkey)".into());
    }

    let config = parse_config(&config_args)?;
    let relay_url = config
        .relays
        .first()
        .ok_or("No relay configured. Use --relay <url>")?
        .clone();

    let secret = super::derive_secret_key(&config.seed, config.network)?;
    let transport = NostrTransportBuilder::new(secret)
        .relay(&relay_url)
        .build()
        .await?;

    let params = serde_json::json!({
        "request_hash": request_hash_hex,
        "target_ledger_id": target_ledger,
        "target_operator": target_operator,
        "request": request,
    });
    let mut said = Vec::new();
    for member_ledger in &member_ledgers {
        match ask_member(&transport, member_ledger, &params).await {
            Ok(()) => return Ok(()),
            Err(e) => {
                eprintln!("  {}...: {e}", &member_ledger[..16.min(member_ledger.len())]);
                // only a member out of room, not ours, or silent sends us to the next; another
                // refusal is the request's, and the next would say the same
                let next = ["EmbedBudget", "EmbedCeiling", "EmbedNotOurs", "No response"].iter().any(|w| e.contains(w));
                said.push(e);
                if !next {
                    break;
                }
            }
        }
    }
    Err(said.join("; ").into())
}

async fn ask_member(
    transport: &deposits_nostr::NostrTransport,
    member_ledger: &str,
    params: &serde_json::Value,
) -> Result<(), String> {
    println!(
        "Sending delivery_embed request to member {}...",
        &member_ledger[..16.min(member_ledger.len())]
    );
    let request_id = transport
        .request(member_ledger, "delivery_embed", params.clone())
        .await
        .map_err(|e| e.to_string())?;
    println!("  Request id: {}...", &request_id[..16]);
    println!("Waiting for member response...");

    match transport.wait_for_response(&request_id, 30_000).await {
        Ok(response) => {
            if response.success {
                let result = response.result.as_ref();
                let event_id = result
                    .and_then(|r| r.get("event_id").and_then(|v| v.as_str()))
                    .unwrap_or("(none)");
                let sequence = result
                    .and_then(|r| r.get("sequence").and_then(|v| v.as_u64()))
                    .unwrap_or(0);
                let tip_hash = result
                    .and_then(|r| r.get("tip_hash").and_then(|v| v.as_str()))
                    .unwrap_or("");
                println!();
                println!("Embed committed on member ledger:");
                println!("  Event id:  {}...", &event_id[..16.min(event_id.len())]);
                println!("  Sequence:  {}", sequence);
                if !tip_hash.is_empty() {
                    println!("  Tip hash:  {}...", &tip_hash[..16.min(tip_hash.len())]);
                }
                println!();
                println!("The operator's next co-signature on this member's ledger will causally");
                println!("reference the embed. From that point the service_response_blocks clock");
                println!("runs against the operator on the target ledger.");
                Ok(())
            } else {
                let error = response.error.as_deref().unwrap_or("(no error message)");
                Err(format!("Member rejected delivery_embed: {}", error))
            }
        }
        Err(e) => Err(format!("No response from member: {}", e)),
    }
}
