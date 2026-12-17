//! Swap advertisement commands: publish and discover bilateral peer-swap offers.
//!
//! `swap-advertise`: publish a SwapAdvertisement (Kind 39103) from an owned deposit,
//! signaling openness to swap funds out of one ledger in exchange for funds on
//! another. `swap-list`: discover open swap ads on the network.
//!
//! `swap-request` (the taker) and `swap-listen` (the maker) carry one out: the taker makes up the
//! preimage and locks to the maker first, the maker locks to the taker against that
//! ([`crate::forward`]), the taker claims, and what it reveals pays the maker.

use super::WalletRequests;
use crate::forward::{
    carry_routes, complete_request, now_unix, sign_lock, Chains, Forwarder, LedgerSide,
    LockOutcome, Opening, Route, RouteLock, RouteState, Views,
};
use deposits_core::types::{compute_deposit_id, PendingTransfer};
use deposits_nostr::{SwapAdvertisement, SwapRequest, SwapResponse};
use std::collections::HashMap;
use std::sync::Arc;

use super::{
    derive_secret_key, derive_secret_key_at_index, ledger_fee, parse_config, Bill, NostrTransportBuilder,
};

// ────────────────────────── HTLC execution helpers ──────────────────────────

/// Configure the transport's response filter to cover both swap legs.
/// Must be called BEFORE any send_ledger_request on either ledger — the
/// response subscription is set up lazily on the first call and is pinned
/// to the filter at that moment (see nostr::subscribe_to_response).
fn configure_swap_response_filter(
    transport: &deposits_nostr::NostrTransport,
    left_ledger: &str,
    right_ledger: &str,
) {
    transport.set_response_ledger_filter(vec![left_ledger.to_string(), right_ledger.to_string()]);
    // Clear the subscription flag so the next send re-subscribes with the
    // updated filter (first send set it to a single-ledger filter).
    transport.clear_response_subscription();
}

/// How long a swap's two locks are open, in blocks. The taker holds the preimage, so it locks
/// first and for longer: the maker's lock ends [`SWAP_LEFT_BLOCKS`] before the taker's does, which
/// is the time the maker has to claim with what the taker reveals at the last moment.
const SWAP_LEFT_BLOCKS: u32 = 144;
const SWAP_RIGHT_BLOCKS: u32 = 288;

/// What `ad` charges for a swap of `amount_msats`.
fn swap_fee(ad: &SwapAdvertisement, amount_msats: u64) -> u64 {
    let part = amount_msats as u128 * ad.fee_rate_bps as u128 / 10_000;
    ad.fee_fixed_msats
        .saturating_add(part.try_into().unwrap_or(u64::MAX))
}

/// The start of an id, to show. It may be anything a stranger sent.
fn short(id: &str) -> &str {
    id.get(..16).unwrap_or(id)
}

/// The ledgers of a swap, read and asked as the wallet reads and asks.
struct SwapLedgers {
    transport: std::sync::Arc<deposits_nostr::NostrTransport>,
    views: Views,
}

impl SwapLedgers {
    async fn ask(&self, ledger: &str, action: &str, req: serde_json::Value) -> Result<(), String> {
        let id = self.transport.request(ledger, action, req).await;
        let id = id.map_err(|e| e.to_string())?;
        let resp = self.transport.wait_for_response(&id, 15_000).await;
        let resp = resp.map_err(|e| format!("{action}: {e}"))?;
        if resp.success {
            Ok(())
        } else {
            Err(format!("{action}: {}", resp.error.unwrap_or_default()))
        }
    }
}

impl LedgerSide for SwapLedgers {
    async fn outcome(&self, ledger_id: &str, transfer_id: &[u8; 32]) -> LockOutcome {
        self.views.outcome(ledger_id, transfer_id).await
    }
    async fn own_lock(
        &self,
        ledger_id: &str,
        source: &[u8; 16],
        script: &str,
    ) -> Result<Option<[u8; 32]>, String> {
        self.views.own_lock(ledger_id, source, script).await
    }
    async fn send_lock(&self, ledger_id: &str, request: serde_json::Value) -> Result<(), String> {
        self.ask(ledger_id, "transfer_lock", request).await
    }
    async fn send_complete(
        &self,
        ledger_id: &str,
        transfer_id: &[u8; 32],
        opening: Opening,
    ) -> Result<(), String> {
        let request = complete_request(transfer_id, opening);
        self.ask(ledger_id, "transfer_complete", request).await
    }
}

impl Chains for SwapLedgers {
    async fn refresh(&self, ledger_id: &str) {
        self.views.refresh(&self.transport, ledger_id).await;
    }
    async fn pending_to(&self, ledger_id: &str, deposit: &[u8; 16]) -> Vec<PendingTransfer> {
        self.views.pending_to(ledger_id, deposit).await
    }
}

/// Read `ledger_id` until `found` finds what it looks for on its verified chain.
async fn watch_for<T>(
    transport: &deposits_nostr::NostrTransport,
    ledger_id: &str,
    timeout_sec: u64,
    found: impl Fn(&super::view::LedgerView) -> Option<T>,
) -> Result<T, Box<dyn std::error::Error>> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_sec);
    let mut view = super::ledger_view(transport, ledger_id).await;
    loop {
        if let Some(it) = found(&view) {
            return Ok(it);
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "not on {}... after {timeout_sec} s ({})",
                short(ledger_id),
                view.standing()
            )
            .into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        view.refresh(transport).await;
    }
}

/// Poll `ledger_id` until its verified chain holds a pending lock matching (hash, dest, amount),
/// returning its transfer_id. The caller reveals its preimage against this (or locks its own
/// funds on the strength of it), so nothing less than a lock on the chain counts
/// ([`super::view`]), and only one that pays the agreed deposit the agreed amount behind the
/// agreed hash and stays open until `min_timeout_height`.
pub async fn watch_for_lock(
    transport: &deposits_nostr::NostrTransport,
    ledger_id: &str,
    hash_hex: &str,
    dest_deposit_id: [u8; 16],
    expected_amount: u64,
    min_timeout_height: u32,
    timeout_sec: u64,
) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let agreed = super::locks::AgreedLock::hashlock(
        dest_deposit_id,
        hash_hex,
        expected_amount,
        min_timeout_height,
    );
    watch_for(transport, ledger_id, timeout_sec, |view| {
        view.pending_lock(|t| agreed.accepts(t))
    })
    .await
}

/// Poll `ledger_id` for the TransferComplete of `transfer_id` on its verified chain, and
/// return the preimage it revealed.
pub async fn watch_for_reveal(
    transport: &deposits_nostr::NostrTransport,
    ledger_id: &str,
    transfer_id: [u8; 32],
    timeout_sec: u64,
) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    watch_for(transport, ledger_id, timeout_sec, |view| {
        view.revealed(&transfer_id)
    })
    .await
}

/// Publish a SwapAdvertisement from one of this wallet's deposits.
///
/// Usage: deposits-wallet swap-advertise <alias> <available_sats>
///          [--desired <ledger_id>,<ledger_id>...]
///          [--fee-bps <n>] [--fee-fixed <msats>]
///          [--min-swap <sats>] [--max-swap <sats>]
///          [--expires-hours <h>] [--note <text>]
///          --relay <url>
pub async fn swap_advertise(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut alias: Option<String> = None;
    let mut available_sats: Option<u64> = None;
    let mut desired_ledgers: Vec<String> = Vec::new();
    let mut fee_rate_bps: u16 = 0;
    let mut fee_fixed_msats: u64 = 0;
    let mut min_swap_sats: u64 = 0;
    let mut max_swap_sats: u64 = 0;
    let mut expires_hours: u64 = 24;
    let mut note: Option<String> = None;
    let mut config_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--desired" if i + 1 < args.len() => {
                desired_ledgers = args[i + 1]
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                i += 1;
            }
            "--fee-bps" if i + 1 < args.len() => {
                fee_rate_bps = args[i + 1].parse()?;
                i += 1;
            }
            "--fee-fixed" if i + 1 < args.len() => {
                fee_fixed_msats = args[i + 1].parse()?;
                i += 1;
            }
            "--min-swap" if i + 1 < args.len() => {
                min_swap_sats = args[i + 1].parse()?;
                i += 1;
            }
            "--max-swap" if i + 1 < args.len() => {
                max_swap_sats = args[i + 1].parse()?;
                i += 1;
            }
            "--expires-hours" if i + 1 < args.len() => {
                expires_hours = args[i + 1].parse()?;
                i += 1;
            }
            "--note" if i + 1 < args.len() => {
                note = Some(args[i + 1].clone());
                i += 1;
            }
            s if s.starts_with("--") => {
                config_args.push(args[i].clone());
                if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                    config_args.push(args[i + 1].clone());
                    i += 1;
                }
            }
            _ => {
                if alias.is_none() {
                    alias = Some(args[i].clone());
                } else if available_sats.is_none() {
                    available_sats = Some(args[i].parse()?);
                }
            }
        }
        i += 1;
    }

    let alias = alias.ok_or(
        "Usage: deposits-wallet swap-advertise <alias> <available_sats> [options] --relay <url>",
    )?;
    let available_sats = available_sats.ok_or("Missing available_sats")?;
    let config = parse_config(&config_args)?;

    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    let deposits_file = config.data_dir.join("deposits.json");
    let data = std::fs::read_to_string(&deposits_file)
        .map_err(|_| "No deposits found. Use 'open' to create a deposit first.")?;
    let deposits: Vec<serde_json::Value> = serde_json::from_str(&data)?;

    let deposit = deposits
        .iter()
        .find(|d| d.get("alias").and_then(|v| v.as_str()) == Some(&alias))
        .ok_or_else(|| format!("No deposit found with alias '{}'", alias))?;

    let ledger_id = deposit
        .get("ledger_id")
        .and_then(|v| v.as_str())
        .ok_or("Invalid deposit record: missing ledger_id")?
        .to_string();

    let key_index = deposit
        .get("key_index")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let sk = derive_secret_key_at_index(&config.seed, config.network, key_index)?;
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let pk = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk).public_key();
    let descriptor = format!("pk({})", hex::encode(pk.serialize()));
    let deposit_id = compute_deposit_id(&descriptor);

    let nostr_key = config.nostr_key()?;
    let nostr_pk = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &nostr_key);
    // Nostr pubkeys are x-only (BIP-340, 32 bytes), not compressed secp256k1.
    // The p-tag and event.pubkey both use x-only form.
    let (xonly_pk, _parity) = nostr_pk.x_only_public_key();

    let network_str = match config.network {
        bitcoin::Network::Bitcoin => "bitcoin",
        bitcoin::Network::Testnet => "testnet",
        bitcoin::Network::Signet => "signet",
        bitcoin::Network::Regtest => "regtest",
        _ => "unknown",
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let expires_at = if expires_hours == 0 {
        0
    } else {
        now + expires_hours * 3600
    };

    let ad = SwapAdvertisement {
        maker_pubkey: hex::encode(xonly_pk.serialize()),
        network: network_str.to_string(),
        source_ledger: ledger_id.clone(),
        source_deposit_id: hex::encode(deposit_id),
        available_msats: available_sats.saturating_mul(1000),
        desired_ledgers: desired_ledgers.clone(),
        fee_fixed_msats,
        fee_rate_bps,
        min_swap_msats: min_swap_sats.saturating_mul(1000),
        max_swap_msats: max_swap_sats.saturating_mul(1000),
        relay_url: Some(config.relays[0].clone()),
        expires_at,
        note,
        event_id: String::new(),
        timestamp: 0,
    };

    let transport = NostrTransportBuilder::new(nostr_key)
        .relay(&config.relays[0])
        .build()
        .await?;

    println!("Publishing swap advertisement...");
    println!("  From:     {} on {}...", alias, &ledger_id[..16]);
    println!("  Offering: {} sats", available_sats);
    if desired_ledgers.is_empty() {
        println!("  Desired:  (no preference)");
    } else {
        println!("  Desired:  {} ledger(s)", desired_ledgers.len());
        for lid in &desired_ledgers {
            println!("            {}...", &lid[..16.min(lid.len())]);
        }
    }
    if fee_fixed_msats > 0 || fee_rate_bps > 0 {
        println!(
            "  Fee:      {} msats + {} bps",
            fee_fixed_msats, fee_rate_bps
        );
    }
    if expires_at > 0 {
        println!("  Expires:  in {} hour(s)", expires_hours);
    }

    let event_id = transport.publish_swap_advertisement(&ad).await?;
    println!();
    println!("Published.");
    println!("  Event ID: {}", event_id);

    Ok(())
}

/// Discover open swap advertisements on the network.
///
/// Usage: deposits-wallet swap-list [--source <ledger_id>] [--desired <ledger_id>]
///                                  [--json] --relay <url>
pub async fn swap_list(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut filter_source: Option<String> = None;
    let mut filter_desired: Option<String> = None;
    let mut json_output = false;
    let mut config_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--source" if i + 1 < args.len() => {
                filter_source = Some(args[i + 1].clone());
                i += 1;
            }
            "--desired" if i + 1 < args.len() => {
                filter_desired = Some(args[i + 1].clone());
                i += 1;
            }
            "--json" => json_output = true,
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

    let config = parse_config(&config_args)?;
    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    let nostr_key = config.nostr_key()?;
    let transport = NostrTransportBuilder::new(nostr_key)
        .relay(&config.relays[0])
        .build()
        .await?;

    let network_str = match config.network {
        bitcoin::Network::Bitcoin => "bitcoin",
        bitcoin::Network::Testnet => "testnet",
        bitcoin::Network::Signet => "signet",
        bitcoin::Network::Regtest => "regtest",
        _ => "unknown",
    };

    let mut ads = transport.fetch_swap_advertisements(network_str).await?;

    // Apply prefix filters (match on any hex prefix, case-insensitive).
    if let Some(src) = &filter_source {
        let s = src.to_lowercase();
        ads.retain(|a| a.source_ledger.to_lowercase().starts_with(&s));
    }
    if let Some(dst) = &filter_desired {
        let s = dst.to_lowercase();
        ads.retain(|a| {
            a.desired_ledgers.is_empty()
                || a.desired_ledgers
                    .iter()
                    .any(|l| l.to_lowercase().starts_with(&s))
        });
    }

    if json_output {
        for ad in &ads {
            println!("{}", serde_json::to_string(ad)?);
        }
        return Ok(());
    }

    if ads.is_empty() {
        println!("No open swap advertisements found.");
        return Ok(());
    }

    println!("Open Swap Advertisements ({})", ads.len());
    println!("============================");
    for (i, ad) in ads.iter().enumerate() {
        let avail_sats = ad.available_msats / 1000;
        println!();
        println!(
            "{}. {} sats on {}...",
            i + 1,
            avail_sats,
            &ad.source_ledger[..16.min(ad.source_ledger.len())]
        );
        println!(
            "   Maker:   {}...",
            &ad.maker_pubkey[..16.min(ad.maker_pubkey.len())]
        );
        println!(
            "   Deposit: {}",
            &ad.source_deposit_id[..16.min(ad.source_deposit_id.len())]
        );
        if ad.desired_ledgers.is_empty() {
            println!("   Wants:   any ledger");
        } else {
            let short: Vec<String> = ad
                .desired_ledgers
                .iter()
                .map(|l| format!("{}...", &l[..8.min(l.len())]))
                .collect();
            println!("   Wants:   {}", short.join(", "));
        }
        if ad.fee_fixed_msats > 0 || ad.fee_rate_bps > 0 {
            println!(
                "   Fee:     {} msats + {} bps",
                ad.fee_fixed_msats, ad.fee_rate_bps
            );
        } else {
            println!("   Fee:     (free)");
        }
        if ad.min_swap_msats > 0 || ad.max_swap_msats > 0 {
            let min_sats = ad.min_swap_msats / 1000;
            let max_str = if ad.max_swap_msats > 0 {
                format!("{} sats", ad.max_swap_msats / 1000)
            } else {
                "no cap".to_string()
            };
            println!("   Limits:  min {} sats, max {}", min_sats, max_str);
        }
        if ad.expires_at > 0 {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let remaining_hours = ad.expires_at.saturating_sub(now) / 3600;
            println!("   Expires: in ~{} hour(s)", remaining_hours);
        }
        if let Some(note) = &ad.note {
            println!("   Note:    {}", note);
        }
    }

    Ok(())
}

/// Taker-side: request a swap against a published advertisement.
///
/// Usage: deposits-wallet swap-request <ad_id_prefix> <amount_sats>
///          --from <taker_source_alias>
///          --receive-on <taker_dest_alias>
///          [--timeout-ms <ms>]
///          --relay <url>
///
/// Sends an ephemeral Kind 20103 swap_request to the ad's author, then waits
/// for a Kind 20104 response, locks to the maker, and claims once the maker has locked.
pub async fn swap_request(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use bitcoin::hashes::{sha256, Hash};
    use bitcoin::secp256k1::rand::rngs::OsRng;
    use bitcoin::secp256k1::rand::RngCore;

    let (lock_opts, args) = super::locks::LockOptions::take(args)?;
    let args = &args[..];
    let mut ad_prefix: Option<String> = None;
    let mut amount_sats: Option<u64> = None;
    let mut from_alias: Option<String> = None;
    let mut receive_alias: Option<String> = None;
    let mut timeout_ms: u64 = 30_000;
    let mut config_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from" if i + 1 < args.len() => {
                from_alias = Some(args[i + 1].clone());
                i += 1;
            }
            "--receive-on" if i + 1 < args.len() => {
                receive_alias = Some(args[i + 1].clone());
                i += 1;
            }
            "--timeout-ms" if i + 1 < args.len() => {
                timeout_ms = args[i + 1].parse()?;
                i += 1;
            }
            s if s.starts_with("--") => {
                config_args.push(args[i].clone());
                if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                    config_args.push(args[i + 1].clone());
                    i += 1;
                }
            }
            _ => {
                if ad_prefix.is_none() {
                    ad_prefix = Some(args[i].clone());
                } else if amount_sats.is_none() {
                    amount_sats = Some(args[i].parse()?);
                }
            }
        }
        i += 1;
    }

    let ad_prefix = ad_prefix.ok_or(
        "Usage: deposits-wallet swap-request <ad_id_prefix> <amount_sats> --from <alias> --receive-on <alias> --relay <url>"
    )?;
    let amount_sats = amount_sats.ok_or("Missing amount_sats")?;
    let from_alias = from_alias.ok_or("Missing --from <alias> (taker's source deposit)")?;
    let receive_alias =
        receive_alias.ok_or("Missing --receive-on <alias> (taker's deposit on maker's ledger)")?;
    let config = parse_config(&config_args)?;

    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    let deposits_file = config.data_dir.join("deposits.json");
    let data = std::fs::read_to_string(&deposits_file)
        .map_err(|_| "No deposits found. Use 'open' to create deposits first.")?;
    let deposits: Vec<serde_json::Value> = serde_json::from_str(&data)?;

    let from_dep = deposits
        .iter()
        .find(|d| d.get("alias").and_then(|v| v.as_str()) == Some(&from_alias))
        .ok_or_else(|| format!("No deposit '{}' (use --from)", from_alias))?;
    let recv_dep = deposits
        .iter()
        .find(|d| d.get("alias").and_then(|v| v.as_str()) == Some(&receive_alias))
        .ok_or_else(|| format!("No deposit '{}' (use --receive-on)", receive_alias))?;

    let from_ledger = from_dep["ledger_id"]
        .as_str()
        .ok_or("Invalid 'from' deposit")?
        .to_string();
    let recv_ledger = recv_dep["ledger_id"]
        .as_str()
        .ok_or("Invalid 'receive-on' deposit")?
        .to_string();

    // Connect to relay and fetch swap ads.
    let nostr_key = config.nostr_key()?;
    let transport = NostrTransportBuilder::new(nostr_key)
        .relay(&config.relays[0])
        .build()
        .await?;

    let network_str = match config.network {
        bitcoin::Network::Bitcoin => "bitcoin",
        bitcoin::Network::Testnet => "testnet",
        bitcoin::Network::Signet => "signet",
        bitcoin::Network::Regtest => "regtest",
        _ => "unknown",
    };

    let ads = transport.fetch_swap_advertisements(network_str).await?;
    let ad_prefix_lower = ad_prefix.to_lowercase();
    let ad = ads
        .iter()
        .find(|a| {
            a.event_id.to_lowercase().starts_with(&ad_prefix_lower)
                || a.source_deposit_id
                    .to_lowercase()
                    .starts_with(&ad_prefix_lower)
        })
        .ok_or_else(|| format!("No swap ad matching '{}'", ad_prefix))?;

    // Sanity: our receive deposit must be on the ad's source ledger (that's
    // where we'll receive from the maker).
    if recv_ledger != ad.source_ledger {
        return Err(format!(
            "--receive-on '{}' is on ledger {}..., but the ad's source ledger is {}...",
            receive_alias,
            &recv_ledger[..16],
            &ad.source_ledger[..16]
        )
        .into());
    }

    // Limits check.
    let amount_msats = amount_sats.saturating_mul(1000);
    if ad.min_swap_msats > 0 && amount_msats < ad.min_swap_msats {
        return Err(format!(
            "Amount below ad minimum: {} < {} msats",
            amount_msats, ad.min_swap_msats
        )
        .into());
    }
    if ad.max_swap_msats > 0 && amount_msats > ad.max_swap_msats {
        return Err(format!(
            "Amount above ad maximum: {} > {} msats",
            amount_msats, ad.max_swap_msats
        )
        .into());
    }
    if amount_msats > ad.available_msats {
        return Err(format!(
            "Amount exceeds ad availability: {} > {} msats",
            amount_msats, ad.available_msats
        )
        .into());
    }

    // Taker's source deposit_id (the right leg).
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let from_key_index = from_dep
        .get("key_index")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let from_sk = derive_secret_key_at_index(&config.seed, config.network, from_key_index)?;
    let from_pk = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &from_sk).public_key();
    let from_descriptor = format!("pk({})", hex::encode(from_pk.serialize()));
    let from_deposit_id = compute_deposit_id(&from_descriptor);

    // Taker's dest deposit_id on the ad's source ledger (left leg receiver).
    let recv_key_index = recv_dep
        .get("key_index")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let recv_sk = derive_secret_key_at_index(&config.seed, config.network, recv_key_index)?;
    let recv_pk = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &recv_sk).public_key();
    let recv_descriptor = format!("pk({})", hex::encode(recv_pk.serialize()));
    let recv_deposit_id = compute_deposit_id(&recv_descriptor);

    // Generate preimage + hash (taker keeps preimage).
    let mut preimage = [0u8; 32];
    OsRng.fill_bytes(&mut preimage);
    let made = std::time::SystemTime::now();
    let hash = sha256::Hash::hash(&preimage);

    let req = SwapRequest {
        swap_ad_event_id: ad.event_id.clone(),
        amount_msats,
        hash_hex: hex::encode(hash.as_byte_array()),
        taker_source_ledger: from_ledger.clone(),
        taker_source_deposit_id: hex::encode(from_deposit_id),
        taker_dest_deposit_id: hex::encode(recv_deposit_id),
        relay_url: config.relays[0].clone(),
        event_id: String::new(),
        taker_pubkey: String::new(),
        timestamp: 0,
    };

    println!("Swap Request");
    println!("============");
    println!(
        "  Ad:       {} ({} sats available)",
        &ad.event_id[..16],
        ad.available_msats / 1000
    );
    println!("  Maker:    {}...", &ad.maker_pubkey[..16]);
    println!(
        "  Swap:     {} sats on {}... → {} sats on {}...",
        amount_sats,
        &from_ledger[..12],
        amount_sats,
        &ad.source_ledger[..12]
    );
    println!("  Preimage: (generated, kept locally)");
    println!(
        "  Hash:     {}...",
        &hex::encode(hash.as_byte_array())[..16]
    );
    println!();

    // Create the broadcast receiver BEFORE subscribing — receivers only see
    // events sent after their creation, so any response arriving before we
    // call notifications() would be lost.
    let mut rx = transport.create_notification_receiver();
    // Subscribe BEFORE publishing — ephemeral kinds are only delivered while
    // the subscription is live.
    transport.subscribe_swap_responses().await?;

    let req_event_id = transport
        .publish_swap_request(&ad.maker_pubkey, &req)
        .await?;
    println!("Published request: {}", &req_event_id[..16]);
    println!("Waiting for maker response (timeout {}ms)...", timeout_ms);

    let resp = transport
        .wait_for_swap_response(&mut rx, &ad.maker_pubkey, &req_event_id, timeout_ms)
        .await?;

    println!();
    if !resp.accepted {
        println!("REJECTED");
        println!("  Reason: {}", resp.reason.as_deref().unwrap_or("(none)"));
        return Ok(());
    }

    let maker_dest_id: [u8; 16] = resp
        .maker_dest_deposit_id
        .as_deref()
        .and_then(|id| hex::decode(id).ok()?.try_into().ok())
        .ok_or("maker_dest_deposit_id must be 32 hex chars")?;
    if resp.fee_msats > swap_fee(&ad, amount_msats) {
        return Err(format!(
            "the maker asks {} msats where its ad says {}; nothing was locked",
            resp.fee_msats,
            swap_fee(&ad, amount_msats)
        )
        .into());
    }
    // Configure the response filter so subsequent transfer_lock /
    // transfer_complete calls (on both legs) are deliverable.
    configure_swap_response_filter(&transport, &ad.source_ledger, &from_ledger);
    // The maker's ledger must be one we can read before anything is locked: its lock counts only
    // as that ledger's verified chain shows it.
    super::ledger_view(&transport, &ad.source_ledger)
        .await
        .require("the maker's lock")?;
    let left_block = super::clock(&transport, &ad.source_ledger, &recv_deposit_id).await?.tip;
    let right_view = super::ledger_view(&transport, &from_ledger).await;
    right_view.require("the lock")?;
    let clock = super::clock(&transport, &from_ledger, &from_deposit_id).await?;
    let tip = clock.tip.max(left_block);
    let right_amount = amount_msats.saturating_add(resp.fee_msats);
    let operator_fee = super::payments::transfer_fee(&right_view, &from_deposit_id, right_amount);
    let right_timeout = tip.saturating_add(resp.timeout_right_blocks);

    println!("ACCEPTED");
    let asked = [("the maker", resp.fee_msats), ("the ledger", operator_fee)];
    let bill = super::Bill { payment: amount_msats, arrives: amount_msats, asked: &asked };
    super::locks::LockTerms {
        amount_msats: right_amount,
        operator_fee_msats: operator_fee,
        bill: &bill,
        tip,
        timeout: right_timeout,
    }
    .agree(&lock_opts)?;
    println!();

    // ── 1/3: we lock first. We hold the preimage, so the maker cannot claim before we reveal. ──
    println!(
        "[1/3] locking {} msats on our source ledger ({}...)",
        right_amount,
        &from_ledger[..12]
    );
    let from_key = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &from_sk);
    let script = format!("sha256({})", hex::encode(hash.as_byte_array()));
    let lock = sign_lock(
        &from_key,
        from_deposit_id,
        maker_dest_id,
        right_amount,
        operator_fee,
        script.clone(),
        right_timeout,
        (tip, clock.op_expiry.min(tip + crate::forward::LEG2_LANDS_WITHIN)),
        Some(&bill),
    )?;
    super::sent::Sent::keep(
        &from_ledger,
        &lock.op,
        format!("{right_amount} msats to swap for {amount_msats} on {}", ad.source_ledger),
        false,
    )?;
    let sent = transport.request(&from_ledger, "transfer_lock", lock.request);
    let answer = match sent.await {
        Ok(id) => transport.wait_for_response(&id, 10_000).await,
        Err(e) => Err(e),
    };
    match answer {
        Ok(r) if r.success => {}
        // It may be on the ledger all the same; if it is not, the maker will not lock.
        Ok(r) => println!("      refused: {}", r.error.unwrap_or_default()),
        Err(e) => println!("      not confirmed: {e}"),
    }

    // ── 2/3: wait for the maker's lock on the ad's source ledger ──
    println!(
        "[2/3] waiting for maker to lock on source ledger ({}...)",
        &ad.source_ledger[..12]
    );
    let agreed = super::locks::AgreedLock::forwarded(
        recv_deposit_id,
        script,
        amount_msats,
        tip,
        right_timeout,
    );
    let left_transfer_id = watch_for(&transport, &ad.source_ledger, 180, |view| {
        view.pending_lock(|t| agreed.accepts(t))
    })
    .await
    .map_err(|e| {
        format!(
            "the maker has not locked: {e}. Nothing was revealed, so it cannot claim; our lock \
             goes back at block {right_timeout}"
        )
    })?;
    println!("      locked: {}...", &hex::encode(left_transfer_id)[..16]);

    // ── 3/3: reveal preimage on source ledger, claiming maker's lock ──
    println!(
        "[3/3] revealing preimage on source ledger ({}...)",
        &ad.source_ledger[..12]
    );
    let left = super::ledger_view(&transport, &ad.source_ledger).await;
    super::may_reveal(&transport, &left, &left_transfer_id, Some(made)).await?;
    super::payments::claim(
        &transport,
        &ad.source_ledger,
        &left_transfer_id,
        Opening::Preimage(preimage),
    )
    .await?;

    println!();
    println!(
        "Swap complete: sent {} sats on {}..., received {} sats on {}....",
        right_amount / 1000,
        &from_ledger[..12],
        amount_msats / 1000,
        &ad.source_ledger[..12]
    );
    println!("(maker will claim right leg using the revealed preimage)");

    Ok(())
}

/// Maker-side: listen for incoming swap requests against our published ads
/// and auto-respond based on ad limits.
///
/// Usage: deposits-wallet swap-listen [--once] --relay <url>
pub async fn swap_listen(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut once = false;
    let mut config_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--once" => once = true,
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

    let config = parse_config(&config_args)?;
    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    let deposits_file = config.data_dir.join("deposits.json");
    let data = std::fs::read_to_string(&deposits_file).map_err(|_| "No deposits found.")?;
    let deposits: Vec<serde_json::Value> = serde_json::from_str(&data)?;

    let nostr_key = config.nostr_key()?;
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let nostr_pk = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &nostr_key);
    // Nostr identifies authors by x-only pubkey (BIP-340) — required for p-tag match.
    let (xonly_pk, _parity) = nostr_pk.x_only_public_key();
    let our_pubkey_hex = hex::encode(xonly_pk.serialize());

    let transport = std::sync::Arc::new(
        NostrTransportBuilder::new(nostr_key)
            .relay(&config.relays[0])
            .build()
            .await?,
    );

    let network_str = match config.network {
        bitcoin::Network::Bitcoin => "bitcoin",
        bitcoin::Network::Testnet => "testnet",
        bitcoin::Network::Signet => "signet",
        bitcoin::Network::Regtest => "regtest",
        _ => "unknown",
    };

    let all_ads = transport.fetch_swap_advertisements(network_str).await?;
    let our_ads: Vec<SwapAdvertisement> = all_ads
        .into_iter()
        .filter(|a| a.maker_pubkey == our_pubkey_hex)
        .collect();

    // Our deposits, with their keys: the ledgers we can swap on.
    let mut keys = HashMap::new();
    for d in &deposits {
        let Some(ledger) = d.get("ledger_id").and_then(|v| v.as_str()) else {
            continue;
        };
        let index = d.get("key_index").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let sk = derive_secret_key_at_index(&config.seed, config.network, index)?;
        let key = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk);
        let id = compute_deposit_id(&format!("pk({})", key.public_key()));
        keys.insert((ledger.to_string(), id), key);
    }
    let mut ledger_ids: Vec<String> = keys.keys().map(|(l, _)| l.clone()).collect();
    ledger_ids.sort();
    ledger_ids.dedup();
    transport.set_response_ledger_filter(ledger_ids.clone());

    let forwarder = Arc::new(Forwarder::open(
        config.data_dir.join("swap-state.json"),
        SWAP_LEFT_BLOCKS,
        keys.clone(),
    )?);
    let resumed = forwarder.live().len();
    if our_ads.is_empty() && resumed == 0 {
        return Err("No swap advertisements published from this wallet. Publish one first with swap-advertise.".into());
    }
    if resumed > 0 {
        println!("swap-listen: going on with {resumed} swap(s)");
    }
    let maker = Maker {
        ads: our_ads,
        deposits: keys.into_keys().collect(),
        forwarder: forwarder.clone(),
        ledgers: Arc::new(SwapLedgers {
            views: Views::read(&transport, &ledger_ids, &config.data_dir).await,
            transport: transport.clone(),
        }),
    };
    let ours: HashMap<String, [u8; 16]> =
        maker.deposits.iter().map(|(ledger, id)| (ledger.clone(), *id)).collect();
    let for_tip = transport.clone();
    let carrying = tokio::spawn(carry_routes(
        forwarder.clone(),
        maker.ledgers.clone(),
        move |ledgers| {
            let transport = for_tip.clone();
            let ours = ours.clone();
            async move {
                let mut tip = None;
                for id in &ledgers {
                    let Some(deposit) = ours.get(id) else { continue };
                    let clock = super::clock(&transport, id, deposit).await;
                    tip = tip.max(clock.ok().map(|c| c.tip));
                }
                tip
            }
        },
    ));

    let mut rx = transport.create_notification_receiver();
    transport.subscribe_swap_requests(&our_pubkey_hex).await?;

    println!(
        "swap-listen: {} of our ad(s) visible, listening for requests as {}...",
        maker.ads.len(),
        &our_pubkey_hex[..16]
    );

    // For --once: short bounded wait. Otherwise: long wait, loop forever.
    let wait_ms: u64 = if once { 30_000 } else { 300_000 };
    loop {
        let maybe_req = transport
            .next_swap_request(&mut rx, wait_ms)
            .await
            .unwrap_or(None);
        if let Some(req) = maybe_req {
            maker.handle(&req).await;
            if once {
                break;
            }
        } else if once {
            println!("(no request within {}s)", wait_ms / 1000);
            break;
        }
    }
    // --once: a swap taken on is carried to its end.
    while !forwarder.live().is_empty() {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    carrying.abort();

    Ok(())
}

struct Maker {
    ads: Vec<SwapAdvertisement>,
    /// Our deposits: ledger and id.
    deposits: Vec<(String, [u8; 16])>,
    forwarder: Arc<Forwarder>,
    ledgers: Arc<SwapLedgers>,
}

impl Maker {
    async fn handle(&self, req: &SwapRequest) {
        println!();
        println!(
            "[request {}] from {}...",
            short(&req.event_id),
            short(&req.taker_pubkey)
        );
        println!("  ad:     {}...", short(&req.swap_ad_event_id));
        println!("  amount: {} msats", req.amount_msats);
        println!(
            "  taker source ledger: {}...",
            short(&req.taker_source_ledger)
        );
        let mut resp = SwapResponse {
            request_event_id: req.event_id.clone(),
            accepted: false,
            reason: None,
            maker_dest_deposit_id: None,
            timeout_left_blocks: 0,
            timeout_right_blocks: 0,
            fee_msats: 0,
            event_id: String::new(),
            timestamp: 0,
        };
        match self.take(req).await {
            Ok(route) => {
                println!(
                    "  → ACCEPT (fee {} msats, left +{SWAP_LEFT_BLOCKS} / right \
                     +{SWAP_RIGHT_BLOCKS}); waiting for the taker's lock",
                    route.fee_msats
                );
                resp.accepted = true;
                resp.maker_dest_deposit_id = Some(hex::encode(route.ours_in));
                resp.timeout_left_blocks = SWAP_LEFT_BLOCKS;
                resp.timeout_right_blocks = SWAP_RIGHT_BLOCKS;
                resp.fee_msats = route.fee_msats;
            }
            Err(why) => {
                println!("  → REJECT: {why}");
                resp.reason = Some(why);
            }
        }
        let transport = &self.ledgers.transport;
        if let Err(e) = transport
            .publish_swap_response(&req.taker_pubkey, &resp)
            .await
        {
            println!("  answer failed to publish: {e}");
        }
    }

    /// Take the swap on: from here it is carried as a route ([`crate::forward`]), in which the
    /// taker pays us `amount + fee` on its ledger before we pay it `amount` on ours.
    async fn take(&self, req: &SwapRequest) -> Result<Route, String> {
        let ad = self
            .ads
            .iter()
            .find(|a| a.event_id == req.swap_ad_event_id)
            .ok_or("no matching ad (stale or replaced?)")?;
        if ad.expires_at != 0 && ad.expires_at < now_unix() {
            return Err("the ad has expired".into());
        }
        if req.amount_msats == 0 || req.amount_msats < ad.min_swap_msats {
            return Err("amount below ad minimum".into());
        }
        if ad.max_swap_msats > 0 && req.amount_msats > ad.max_swap_msats {
            return Err("amount above ad maximum".into());
        }
        let id = |hex: &str| -> Option<[u8; 16]> { hex::decode(hex).ok()?.try_into().ok() };
        let ours_out = id(&ad.source_deposit_id).ok_or("malformed ad")?;
        if !self
            .deposits
            .contains(&(ad.source_ledger.clone(), ours_out))
        {
            return Err("the ad's deposit is not in this wallet".into());
        }
        let dest_deposit = id(&req.taker_dest_deposit_id).ok_or("malformed deposit id")?;
        let hash = hex::decode(&req.hash_hex).ok();
        let hash = hash
            .and_then(|h| h.try_into().ok())
            .ok_or("malformed hash")?;
        if req.taker_source_ledger == ad.source_ledger {
            return Err("both sides of the swap are on one ledger".into());
        }
        // Our deposit on the taker's ledger, where we are paid. Not the one the taker pays from
        // (a swap with ourselves).
        let taker_source = id(&req.taker_source_deposit_id);
        let (_, ours_in) = self
            .deposits
            .iter()
            .find(|(l, d)| *l == req.taker_source_ledger && Some(*d) != taker_source)
            .ok_or("no deposit on taker's source ledger to receive on")?;

        // Out of the ad: what it offers less what earlier swaps took. One only asked for takes
        // nothing: asking is free, and anyone could use the ad up.
        let taken: u64 = {
            let routes = self.forwarder.routes.lock().unwrap();
            let same = |r: &&Route| {
                (&r.dest, r.ours_out) == (&ad.source_ledger, ours_out)
                    && r.created_at >= ad.timestamp
                    && !matches!(r.state, RouteState::Requested | RouteState::Failed(_))
            };
            let taken = routes.values().filter(same).map(|r| r.forward_msats());
            taken.fold(0, u64::saturating_add)
        };
        if req.amount_msats.saturating_add(taken) > ad.available_msats {
            return Err("amount exceeds ad availability".into());
        }
        let views = &self.ledgers.views;
        self.ledgers.refresh(&ad.source_ledger).await;
        let (fixed, bps) = views
            .transfer_fees(&ad.source_ledger, &ours_out)
            .await
            .ok_or("the ad's ledger cannot be read")?;
        let part = (req.amount_msats as u128 * bps as u128 / 10_000) as u64;
        let leg2_fee_msats = fixed.saturating_add(part);
        let available = views.available(&ad.source_ledger, &ours_out).await;
        if req.amount_msats.saturating_add(leg2_fee_msats) > available.unwrap_or(0) {
            return Err("insufficient balance".into());
        }
        let fee_msats = swap_fee(ad, req.amount_msats);
        self.forwarder
            .register(Route {
                source: req.taker_source_ledger.clone(),
                dest: ad.source_ledger.clone(),
                ours_in: *ours_in,
                ours_out,
                dest_deposit,
                amount_msats: req
                    .amount_msats
                    .checked_add(fee_msats)
                    .ok_or("amount out of range")?,
                fee_msats,
                leg2_fee_msats,
                lock: RouteLock::Htlc { hash },
                created_at: now_unix(),
                state: RouteState::Requested,
            })
            .await
    }
}
