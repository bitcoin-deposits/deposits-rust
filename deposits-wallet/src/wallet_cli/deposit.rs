use super::WalletRequests;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use chrono::Utc;

use super::{
    deposit_record_identity, derive_secret_key, derive_secret_key_at_index, load_deposit_key_index,
    parse_config, save_deposit_key_index, NostrTransportBuilder,
};

/// Tag a deposit's `deposits.json` entry with a sync failure so
/// `show_balance` can flag it as "(query failed)" instead of
/// confidently printing the cached `amount_sats`. Cleared the next
/// time `sync_deposits` succeeds for this deposit. Carries an
/// ISO-8601 timestamp + a short reason for the user.
fn mark_sync_error(deposit: &mut serde_json::Value, reason: &str) {
    if let Some(obj) = deposit.as_object_mut() {
        obj.insert(
            "sync_error".to_string(),
            serde_json::json!({
                "at":     Utc::now().to_rfc3339(),
                "reason": reason,
            }),
        );
    }
}

/// Open a new deposit account on a ledger. Only creates the empty
/// account — use `offer <alias> <sats>` afterward to request an
/// on-chain funding address, or fund by lightning / incoming transfer.
pub async fn open_new_deposit(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut ledger_id: Option<String> = None;
    let mut alias: Option<String> = None;
    let mut cli_fee_bps: Option<u64> = None;
    let mut cli_fee_fixed: Option<u64> = None;
    let mut cli_fee_period: Option<u64> = None;
    let mut lightning_address: Option<String> = None;
    let mut config_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--alias" if i + 1 < args.len() => {
                alias = Some(args[i + 1].clone());
                i += 1;
            }
            "--lightning-address" | "--ln-address" if i + 1 < args.len() => {
                lightning_address = Some(args[i + 1].clone());
                i += 1;
            }
            "--fee-bps" if i + 1 < args.len() => {
                cli_fee_bps = Some(args[i + 1].parse().unwrap_or(0));
                i += 1;
            }
            "--fee-fixed-sats" | "--fee-fixed" if i + 1 < args.len() => {
                cli_fee_fixed = Some(args[i + 1].parse().unwrap_or(0));
                i += 1;
            }
            "--fee-period-blocks" | "--fee-period" if i + 1 < args.len() => {
                cli_fee_period = Some(args[i + 1].parse().unwrap_or(2016));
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
                if ledger_id.is_none() {
                    ledger_id = Some(args[i].clone());
                }
                // Extra positional args are ignored — sats used to live
                // here; it belongs on `offer <alias> <sats>` now.
            }
        }
        i += 1;
    }

    let ledger_id = ledger_id
        .ok_or("Usage: deposits-wallet open <ledger_id> [--alias <name>] --relay <url>")?;
    let config = parse_config(&config_args)?;

    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    // Check if alias is already taken
    if let Some(ref a) = alias {
        let deposits_file = config.data_dir.join("deposits.json");
        if deposits_file.exists() {
            let data = std::fs::read_to_string(&deposits_file)?;
            let deposits: Vec<serde_json::Value> = serde_json::from_str(&data).unwrap_or_default();
            if deposits
                .iter()
                .any(|d| d.get("alias").and_then(|v| v.as_str()) == Some(a))
            {
                return Err(format!(
                    "Alias '{}' is already in use. Use 'list' to see existing deposits.",
                    a
                )
                .into());
            }
        }
    }

    // Get next available key index for this deposit
    let key_index = load_deposit_key_index(&config.data_dir);
    let secret_key = derive_secret_key_at_index(&config.seed, config.network, key_index)?;
    let secp = Secp256k1::new();
    let our_pubkey = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &secret_key);

    // Also derive the nostr identity key at index 0 for signing requests
    let nostr_key = config.nostr_key()?;

    let transport = NostrTransportBuilder::new(nostr_key)
        .relay(&config.relays[0])
        .build()
        .await?;

    // Resolve prefix to full ledger ID and fetch advertisement for fees
    let network_str = match config.network {
        bitcoin::Network::Bitcoin => "bitcoin",
        bitcoin::Network::Testnet => "testnet",
        bitcoin::Network::Signet => "signet",
        bitcoin::Network::Regtest => "regtest",
        _ => "unknown",
    };

    let (ledger_id, advertisement) = if ledger_id.len() < 64 {
        let ads = transport.fetch_ledger_advertisements(network_str).await?;
        let ad = ads
            .into_iter()
            .find(|a| a.ledger_id.starts_with(&ledger_id))
            .ok_or_else(|| format!("No ledger found matching: {}", ledger_id))?;
        let lid = ad.ledger_id.clone();
        (lid, Some(ad))
    } else {
        // Fetch the advertisement for the full ledger ID
        let ad = super::operator_ad(&transport, &ledger_id).await?;
        (ledger_id, ad)
    };

    println!("Opening deposit account...");
    println!("  Ledger: {}...", &ledger_id[..16.min(ledger_id.len())]);
    if let Some(ref a) = alias {
        println!("  Alias: {}", a);
    }

    // Quorum freshness check — refuse to open on an operator whose
    // quorum has already lapsed. Both inputs come from messages the
    // wallet already trusts (Kind 9100 ledger updates and Kind 39101
    // price oracle), so we don't lean on the operator's own
    // self-reported `current_block` in the advertisement.
    let chain_tip = transport
        .fetch_price_and_tip()
        .await
        .ok()
        .flatten()
        .map(|(_, h)| h)
        .unwrap_or(0);
    // Off the ledger's verified chain: a `QuorumBegin` read off a relay is anyone's.
    let view = super::ledger_view(&transport, &ledger_id).await;
    let quorum_expiry = view.require("open a deposit on it")?.state.quorum_expiry;
    if let (Some(expiry), tip) = (quorum_expiry, chain_tip) {
        if tip > 0 {
            if tip >= expiry {
                let stale_for = tip - expiry;
                return Err(format!(
                    "Refusing to open deposit: operator's quorum has expired.\n\
                     \x20  current block: {}\n\
                     \x20  quorum expired at block: {} ({} block(s) ago, ~{:.1} day(s))\n\
                     A new QuorumBegin must land before this operator can cosign \
                     new deposits. Pick a different operator from `discover`.",
                    tip,
                    expiry,
                    stale_for,
                    stale_for as f64 / 144.0,
                )
                .into());
            }
            let blocks_remaining = expiry - tip;
            if blocks_remaining < 144 {
                eprintln!(
                    "  ⚠ quorum expires in {} block(s) (~{:.1} hour(s)). \
                     Operator must rotate soon — if they don't, your deposit will \
                     be hard to recover via the normal cosign path.",
                    blocks_remaining,
                    blocks_remaining as f64 * 10.0 / 60.0,
                );
            }
        }
    } else if quorum_expiry.is_none() {
        // No QuorumBegin on the ledger — operator hasn't activated a
        // quorum yet. Refuse: there's no cosign path at all.
        return Err(format!(
            "Refusing to open deposit: ledger {}... has no QuorumBegin on record. \
             The operator hasn't activated a quorum yet — try again once they've \
             published one, or pick a different operator from `discover`.",
            &ledger_id[..16.min(ledger_id.len())],
        )
        .into());
    }

    // Get fee structure: CLI flags override, then advertisement, then defaults
    let (fee_fixed, fee_bps, fee_frequency) = if cli_fee_bps.is_some() || cli_fee_fixed.is_some() {
        let bps = cli_fee_bps.unwrap_or(0);
        let period = cli_fee_period.unwrap_or(2016);
        let fixed_sats = cli_fee_fixed.unwrap_or(0);
        let annualized_msats = fixed_sats * 1000 * (52560 / period);
        println!(
            "  Fees: {} bps/year + {} msats/year fixed (CLI override)",
            bps, annualized_msats
        );
        (annualized_msats, bps, period)
    } else if let Some(ref ad) = advertisement {
        let period = if ad.fee_period_blocks > 0 {
            ad.fee_period_blocks
        } else {
            2016
        };
        let fee_struct = ad.to_fee_structure();
        println!(
            "  Fees: {} bps/year + {} sats/year fixed (period: {} blocks)",
            ad.annual_fee_bps, fee_struct.annualized_msats, period
        );
        (
            fee_struct.annualized_msats,
            fee_struct.annualized_bps as u64,
            period as u64,
        )
    } else {
        println!("  Fees: (using defaults - no advertisement found)");
        (0, 0, 2016)
    };
    println!();

    // Send deposit_open request to create the deposit account. Identity
    // is the deposit's miniscript descriptor; deposit_id is its hash.
    // The wallet currently always builds pk(...) — multi-key descriptors
    // would replace this single line.
    let descriptor = format!("pk({})", hex::encode(our_pubkey.serialize()));
    let deposit_id = deposits_core::types::compute_deposit_id(&descriptor);
    let open_params = serde_json::json!({
        "descriptor": descriptor,
        "fee_fixed": fee_fixed,
        "fee_bps": fee_bps,
        "fee_frequency": fee_frequency,
    });

    println!("Sending deposit_open request to operator...");

    // One retry after a successful verification round — without this the
    // loop would spin forever on a persistent rejection.
    let mut attempted_verify = false;
    loop {
        let open_request_id = transport
            .request_ext(
                &ledger_id,
                "deposit_open",
                open_params.clone(),
                config.subkey_credential(),
            )
            .await?;

        println!("  Request ID: {}...", &open_request_id[..16]);

        // Forgery shield: accept any response — success OR error — so
        // long as it was signed by the operator (or its delegate) we
        // sent the request to. Anyone else on the relay can publish a
        // bogus 20102 keyed on our request_id; nostr-sdk verifies the
        // event signature on receive, so `responder_pubkey` is the
        // trustworthy identity to gate on.
        //
        // Wallets that came up against an older daemon used to see
        // "Timeout waiting for valid response" here even when the
        // operator returned a perfectly informative error, because
        // the previous filter only allow-listed a handful of
        // known-shape errors. Now we surface every legitimate operator
        // error to the user; only forged responses get silently dropped.
        let expected_responder = advertisement
            .as_ref()
            .and_then(|ad| ad.expected_responder());
        let response = match transport
            .wait_for_valid_response(&open_request_id, 30000, |response| {
                match (expected_responder, response.responder_pubkey) {
                    (Some(expected), Some(seen)) => seen == expected,
                    // No ad fetched (legacy / discovery race) — fall back to
                    // accepting any response. Pre-existing behaviour for
                    // this code path; the filter at least shields the
                    // common ad-known case.
                    (None, _) => true,
                    // Pre-Phase-4 LedgerResponse without responder_pubkey;
                    // shouldn't happen against a current daemon but keep
                    // the path open until we drop the field's `Option`.
                    (Some(_), None) => true,
                }
            })
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return Err(format!("Timeout waiting for deposit_open response: {}", e).into());
            }
        };

        if response.success {
            println!("  Deposit account created!");
            break;
        }
        let err_str = response.error.as_deref().unwrap_or("");
        if err_str.contains("already exists") || err_str.contains("Deposit already") {
            println!("  Deposit account already exists, continuing...");
            break;
        }

        // Access control path — inspect the structured error code.
        let code = response
            .result
            .as_ref()
            .and_then(|r| r.get("code"))
            .and_then(|v| v.as_str())
            .unwrap_or("");

        if code == "attestation_required" && !attempted_verify {
            let verifier_pubkey = response
                .result
                .as_ref()
                .and_then(|r| r.get("verifier_pubkey"))
                .and_then(|v| v.as_str())
                .ok_or("Operator requires attestation but did not advertise a verifier_pubkey")?;
            let allowed_domains: Vec<String> = response
                .result
                .as_ref()
                .and_then(|r| r.get("allowed_domains"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|s| s.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();

            run_verification_flow(
                &transport,
                verifier_pubkey,
                &allowed_domains,
                lightning_address.as_deref(),
            )
            .await?;
            attempted_verify = true;
            println!("  Retrying deposit_open...");
            continue;
        }

        if code == "not_authorized" || code == "denied" {
            return Err(format!("Operator rejected deposit (code={}): {}", code, err_str).into());
        }

        return Err(format!("deposit_open failed: {}", err_str).into());
    }

    // Save the deposit account to local storage. No funding address
    // or amount yet — those come from `offer <alias> <sats>`, which
    // calls make_offer against the operator and writes the returned
    // address + min/max back into this record. Alternatively the
    // account can be funded by incoming lightning or transfer.
    let deposits_file = config.data_dir.join("deposits.json");
    let mut deposits: Vec<serde_json::Value> = if deposits_file.exists() {
        let data = std::fs::read_to_string(&deposits_file)?;
        serde_json::from_str(&data).unwrap_or_default()
    } else {
        Vec::new()
    };

    let final_alias = alias
        .clone()
        .unwrap_or_else(|| format!("deposit-{}", deposits.len() + 1));

    deposits.push(serde_json::json!({
        "alias": final_alias,
        "ledger_id": ledger_id,
        "deposit_id": hex::encode(deposit_id),
        "descriptor": descriptor,
        "key_index": key_index,
        "status": "open",
        "created_at": Utc::now().to_rfc3339(),
    }));
    std::fs::write(&deposits_file, serde_json::to_string_pretty(&deposits)?)?;

    save_deposit_key_index(&config.data_dir, key_index + 1)?;

    println!();
    println!("Deposit account '{}' created.", final_alias);
    println!();
    println!("Next: request an on-chain funding address with");
    println!("    deposits-wallet offer {} <sats>", final_alias);
    println!("or fund by incoming lightning invoice / transfer.");
    Ok(())
}

fn prompt_stdin(prompt: &str) -> Result<String, Box<dyn std::error::Error>> {
    use std::io::Write;
    print!("{}", prompt);
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

/// Drive the lightning-verify service round-trip so the operator will
/// accept a retried `deposit_open`. Mirrors the web wallet's interactive
/// flow (index.html `showVerificationFlow`) but over stdin instead of a
/// modal.
async fn run_verification_flow(
    transport: &deposits_nostr::NostrTransport,
    verifier_pubkey: &str,
    allowed_domains: &[String],
    cli_lightning_address: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::time::Duration;

    println!();
    println!("Operator requires a lightning-verify attestation.");
    println!(
        "  verifier:  {}...",
        &verifier_pubkey[..16.min(verifier_pubkey.len())]
    );
    if !allowed_domains.is_empty() {
        println!("  domains:   {}", allowed_domains.join(", "));
    }

    // Lightning address: flag > stdin prompt.
    let address = match cli_lightning_address {
        Some(a) => a.to_string(),
        None => {
            let hint = allowed_domains
                .first()
                .map(String::as_str)
                .unwrap_or("domain.com");
            prompt_stdin(&format!(
                "Enter your lightning address (e.g. alice@{}): ",
                hint
            ))?
        }
    };
    if !address.contains('@') {
        return Err(format!("'{}' doesn't look like a lightning address", address).into());
    }

    // ── Round 1: request verification for address ──
    println!("Requesting verification for {}...", address);
    let req_id = transport
        .send_verify_request(
            verifier_pubkey,
            serde_json::json!({ "lightning_address": address }),
        )
        .await?;
    let resp = transport.wait_for_verify_response(&req_id, 30_000).await?;

    match resp.get("status").and_then(|v| v.as_str()) {
        Some("already_verified") => {
            println!("Already verified.");
            return Ok(());
        }
        Some("verified") => {
            println!("Verified via NIP-05.");
            if let Some(id) = resp.get("attestation_event_id").and_then(|v| v.as_str()) {
                println!("  attestation: {}...", &id[..16.min(id.len())]);
            }
            return Ok(());
        }
        _ => {}
    }

    let invoice = resp
        .get("invoice")
        .and_then(|v| v.as_str())
        .ok_or("Verifier returned neither `verified` status nor an invoice")?;
    let session_id = resp
        .get("session_id")
        .and_then(|v| v.as_str())
        .ok_or("Verifier did not return a session_id")?
        .to_string();
    let amount_sats = resp
        .get("amount_sats")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    println!();
    println!("Pay {} sats to verify your address:", amount_sats);
    println!();
    println!("  {}", invoice);
    println!();
    println!("Waiting for payment (polling every 3s, up to 3 minutes)...");

    // ── Round 2: poll until challenge_sent ──
    let mut attempts = 0u32;
    loop {
        if attempts >= 60 {
            return Err("Payment not detected after 3 minutes — try again".into());
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        attempts += 1;

        let cr = transport
            .send_verify_request(
                verifier_pubkey,
                serde_json::json!({
                    "action": "challenge",
                    "session_id": &session_id,
                }),
            )
            .await?;
        let cresp = transport.wait_for_verify_response(&cr, 10_000).await?;
        match cresp.get("status").and_then(|v| v.as_str()) {
            Some("challenge_sent") => {
                println!();
                if let Some(msg) = cresp.get("message").and_then(|v| v.as_str()) {
                    println!("{}", msg);
                }
                break;
            }
            Some("payment_pending") => {
                // stay quiet between polls; single dot to show progress
                use std::io::Write;
                print!(".");
                std::io::stdout().flush().ok();
            }
            other => {
                let msg = cresp
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or_else(|| other.unwrap_or("unknown"));
                return Err(format!("Challenge failed: {}", msg).into());
            }
        }
    }

    // ── Round 3: submit amounts ──
    let amounts_str =
        prompt_stdin("Enter the amounts you received (comma-separated, e.g. 123,456,789): ")?;
    let amounts: Vec<u64> = amounts_str
        .split(',')
        .filter_map(|s| s.trim().parse::<u64>().ok())
        .collect();
    if amounts.is_empty() {
        return Err("No amounts parsed".into());
    }

    println!("Submitting amounts...");
    let vr = transport
        .send_verify_request(
            verifier_pubkey,
            serde_json::json!({
                "action": "verify",
                "session_id": &session_id,
                "amounts": amounts,
            }),
        )
        .await?;
    let vresp = transport.wait_for_verify_response(&vr, 30_000).await?;

    match vresp.get("status").and_then(|v| v.as_str()) {
        Some("verified") => {
            println!("Verified.");
            if let Some(id) = vresp.get("attestation_event_id").and_then(|v| v.as_str()) {
                println!("  attestation: {}...", &id[..16.min(id.len())]);
            }
            Ok(())
        }
        _ => {
            let msg = vresp
                .get("message")
                .or_else(|| vresp.get("error"))
                .and_then(|v| v.as_str())
                .unwrap_or("Verification failed");
            Err(msg.into())
        }
    }
}

/// The least an offer we ask for is to credit, in sats.
const MIN_OFFER_SATS: u64 = 1000;

/// Add funds to an existing deposit
pub async fn add_offer(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut alias: Option<String> = None;
    let mut amount_sats: Option<u64> = None;
    let mut config_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        if args[i].starts_with("--") {
            config_args.push(args[i].clone());
            if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                config_args.push(args[i + 1].clone());
                i += 1;
            }
        } else if alias.is_none() {
            alias = Some(args[i].clone());
        } else if amount_sats.is_none() {
            amount_sats = Some(args[i].parse()?);
        }
        i += 1;
    }

    let alias = alias.ok_or("Usage: deposits-wallet offer <alias> <amount_sats> --relay <url>")?;
    let amount_sats = amount_sats.ok_or("Missing amount")?;
    let config = parse_config(&config_args)?;

    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    // Look up deposit by alias
    let deposits_file = config.data_dir.join("deposits.json");
    if !deposits_file.exists() {
        return Err("No deposits found. Use 'open' to create a new deposit first.".into());
    }

    let data = std::fs::read_to_string(&deposits_file)?;
    let deposits: Vec<serde_json::Value> = serde_json::from_str(&data)?;

    let deposit = deposits
        .iter()
        .find(|d| d.get("alias").and_then(|v| v.as_str()) == Some(&alias))
        .ok_or_else(|| {
            format!(
                "No deposit found with alias '{}'. Use 'list' to see your deposits.",
                alias
            )
        })?;

    let ledger_id = deposit
        .get("ledger_id")
        .and_then(|v| v.as_str())
        .ok_or("Invalid deposit record: missing ledger_id")?;

    println!("Adding funds to deposit...");
    println!("  Alias: {}", alias);
    println!("  Ledger: {}...", &ledger_id[..16.min(ledger_id.len())]);
    println!("  Amount: {} sats", amount_sats);
    println!();

    // Get the key_index for this deposit (defaults to 0 for legacy deposits)
    let key_index = deposit
        .get("key_index")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;

    let secret_key = derive_secret_key_at_index(&config.seed, config.network, key_index)?;
    let secp = Secp256k1::new();
    let our_pubkey = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &secret_key);

    // Source descriptor of truth: deposits.json. New records carry it
    // directly; older records only have `deposit_pubkey`, in which case
    // we synthesize the pk(...) descriptor on the fly.
    let descriptor = if let Some(d) = deposit.get("descriptor").and_then(|v| v.as_str()) {
        d.to_string()
    } else if let Some(pk) = deposit.get("deposit_pubkey").and_then(|v| v.as_str()) {
        format!("pk({})", pk)
    } else {
        format!("pk({})", hex::encode(our_pubkey.serialize()))
    };

    // Use nostr identity key (index 0) for transport signing
    let nostr_key = config.nostr_key()?;

    let transport = NostrTransportBuilder::new(nostr_key)
        .relay(&config.relays[0])
        .build()
        .await?;

    // Fetch advertisement for fee structure
    let advertisement = super::operator_ad(&transport, ledger_id).await?;
    let (fee_fixed, fee_bps, fee_frequency) = if let Some(ref ad) = advertisement {
        let period = if ad.fee_period_blocks > 0 {
            ad.fee_period_blocks
        } else {
            2016
        };
        let fee_struct = ad.to_fee_structure();
        (
            fee_struct.annualized_msats,
            fee_struct.annualized_bps as u64,
            period as u64,
        )
    } else {
        (0, 0, 2016)
    };

    // Send make_offer request for existing deposit
    let request_params = serde_json::json!({
        "descriptor": descriptor,
        "max_sats": amount_sats,
        "min_sats": MIN_OFFER_SATS,
        "blocks_valid": 144_u64,
        "fee_fixed": fee_fixed,
        "fee_bps": fee_bps,
        "fee_frequency": fee_frequency,
    });

    println!("Sending offer request to operator...");

    let request_id = transport
        .request(ledger_id, "make_offer", request_params)
        .await?;

    println!("  Request ID: {}...", &request_id[..16]);
    println!();

    // Poll for response
    println!("Waiting for operator response...");

    // Wait for response using real-time subscription
    match transport.wait_for_response(&request_id, 60000).await {
        Ok(response) => {
            if response.success {
                // The node sends the offer as an object or as its JSON text.
                let parsed = match response.result.as_ref() {
                    Some(serde_json::Value::String(text)) => serde_json::from_str(text).ok(),
                    other => other.cloned(),
                };
                // DEP-10: the operator signs the offer and a member of the quorum cosigns it, and
                // the two signatures are what an uncredited payment is proven with. The answer
                // alone is the word of whoever holds the operator's messaging key; an address in
                // it is shown only once both verify.
                let view = super::ledger_view(&transport, ledger_id).await;
                let vouched = super::offer_vouched(
                    &view,
                    parsed.as_ref(),
                    &deposits_core::types::compute_deposit_id(&descriptor),
                    MIN_OFFER_SATS,
                    amount_sats,
                )?;
                println!("Offer accepted!");
                if !vouched {
                    println!();
                    println!("WARNING: this ledger has no quorum, so no member cosigned this offer.");
                    println!("         Its operator signed it, and nobody else answers for it.");
                }
                let result = parsed.as_ref();
                let funding_address = result
                    .and_then(|r| r.get("funding_address").and_then(|v| v.as_str()))
                    .map(|s| s.to_string());
                let offer_id = result
                    .and_then(|r| r.get("offer_id").and_then(|v| v.as_str()))
                    .map(|s| s.to_string());

                if let Some(ref address) = funding_address {
                    println!();
                    println!("Send {} sats to:", amount_sats);
                    println!("  {}", address);
                    println!();
                    // DEP-10 §Depth; an operator from before it says nothing.
                    match result
                        .and_then(|r| r.get("credit_confirmations"))
                        .and_then(|v| v.as_u64())
                    {
                        Some(n) => println!(
                            "Your deposit is credited, with nothing more to do, once the payment \
                             has {n} confirmation{}.",
                            if n == 1 { "" } else { "s" }
                        ),
                        None => println!(
                            "After funding, the deposit will be automatically completed."
                        ),
                    }
                }
                if let Some(ref id) = offer_id {
                    println!("Offer ID: {}", id);
                }

                // Persist offer details back into the deposit record so
                // downstream commands (regtest-faucet, list) can see them.
                let mut deposits: Vec<serde_json::Value> =
                    serde_json::from_str(&std::fs::read_to_string(&deposits_file)?)?;
                for d in deposits.iter_mut() {
                    if d.get("alias").and_then(|v| v.as_str()) == Some(&alias) {
                        if let Some(obj) = d.as_object_mut() {
                            if let Some(addr) = &funding_address {
                                obj.insert(
                                    "funding_address".to_string(),
                                    serde_json::Value::String(addr.clone()),
                                );
                            }
                            if let Some(id) = &offer_id {
                                obj.insert(
                                    "offer_id".to_string(),
                                    serde_json::Value::String(id.clone()),
                                );
                            }
                            // Whole, signatures included: the evidence if it is never credited.
                            if let Some(offer) = &parsed {
                                obj.insert("offer".to_string(), offer.clone());
                            }
                            obj.insert(
                                "min_sats".to_string(),
                                serde_json::Value::Number(MIN_OFFER_SATS.into()),
                            );
                            obj.insert(
                                "max_sats".to_string(),
                                serde_json::Value::Number(amount_sats.into()),
                            );
                        }
                        break;
                    }
                }
                std::fs::write(&deposits_file, serde_json::to_string_pretty(&deposits)?)?;

                Ok(())
            } else {
                let error = response.error.as_deref().unwrap_or("Unknown error");
                Err(format!("Offer request failed: {}", error).into())
            }
        }
        Err(e) => Err(format!("Timeout waiting for operator response: {}", e).into()),
    }
}

/// List all deposits with aliases
pub async fn list_deposits(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let config = parse_config(args)?;

    let deposits_file = config.data_dir.join("deposits.json");
    if !deposits_file.exists() {
        println!("No deposits found.");
        println!();
        println!("To open a deposit:");
        println!("  deposits-wallet discover --relay <url>");
        println!("  deposits-wallet open <ledger_id> <amount_sats> --alias <name> --relay <url>");
        return Ok(());
    }

    let data = std::fs::read_to_string(&deposits_file)?;
    let deposits: Vec<serde_json::Value> = serde_json::from_str(&data)?;

    if deposits.is_empty() {
        println!("No deposits found.");
        return Ok(());
    }

    println!("Your Deposits");
    println!("=============");
    println!();

    for deposit in &deposits {
        let alias = deposit
            .get("alias")
            .and_then(|v| v.as_str())
            .unwrap_or("(none)");
        let ledger_id = deposit
            .get("ledger_id")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let amount = deposit
            .get("amount_sats")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let status = deposit
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let created_at = deposit
            .get("created_at")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let (descriptor, deposit_id_hex) =
            deposit_record_identity(deposit).unwrap_or(("unknown".into(), "unknown".into()));

        println!("  {} ", alias);
        println!("    Deposit ID:  {}", deposit_id_hex);
        println!("    Descriptor:  {}", descriptor);
        println!(
            "    Ledger:      {}...",
            &ledger_id[..16.min(ledger_id.len())]
        );
        println!("    Amount:      {} sats", amount);
        println!("    Status:      {}", status);
        if !created_at.is_empty() {
            println!("    Created:     {}", created_at);
        }
        println!();
    }

    println!("Commands:");
    println!("  offer <alias> <sats>      Add funds to a deposit");
    println!("  withdraw <alias> <sats>   Withdraw from a deposit");
    println!("  history <alias>           View transaction history");

    Ok(())
}

/// Show balances across all deposits
pub async fn show_balance(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let config = parse_config(args)?;

    // Auto-sync if relay is provided
    if !config.relays.is_empty() {
        if let Err(e) = sync_deposits(args).await {
            // Don't fail on sync error, just log it
            eprintln!("Note: sync failed: {}", e);
        }
    }

    let deposits_file = config.data_dir.join("deposits.json");
    if !deposits_file.exists() {
        println!("No deposits found.");
        println!();
        println!("To open a deposit:");
        println!("  deposits-wallet discover --relay <url>");
        println!("  deposits-wallet open <ledger_id> <amount_sats> --alias <name> --relay <url>");
        return Ok(());
    }

    let data = std::fs::read_to_string(&deposits_file)?;
    let deposits: Vec<serde_json::Value> = serde_json::from_str(&data)?;

    if deposits.is_empty() {
        println!("No deposits found.");
        return Ok(());
    }

    println!("Deposit Balances");
    println!("================");
    println!();

    let mut total_sats = 0u64;

    let mut total_locked = 0u64;

    let mut any_stale = false;
    for deposit in &deposits {
        let alias = deposit
            .get("alias")
            .and_then(|v| v.as_str())
            .unwrap_or("(none)");
        let id_hex = deposit_record_identity(deposit)
            .map(|(_, id)| id)
            .unwrap_or_else(|| "unknown".into());
        let amount = deposit
            .get("amount_sats")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let locked = deposit
            .get("locked_sats")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let status = deposit
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");

        // sync_error is set by sync_deposits when balance_query times
        // out or returns an error. Don't print the cached amount as
        // authoritative: a freshly-credited deposit will sit at the
        // last-seen value (often 0) until the next successful sync.
        let sync_error_reason = deposit
            .get("sync_error")
            .and_then(|v| v.get("reason"))
            .and_then(|v| v.as_str());

        let status_symbol = match (status, sync_error_reason) {
            (_, Some(_)) => "?",
            ("completed" | "funded", _) => "+",
            ("pending", _) => "~",
            _ => "?",
        };

        let id_short = &id_hex[..8.min(id_hex.len())];
        let unverified = match deposit.get("unverified").and_then(|v| v.as_bool()) {
            Some(true) => "  UNVERIFIED (the ledger's chain could not be checked)",
            _ => "",
        };
        if let Some(reason) = sync_error_reason {
            any_stale = true;
            println!(
                "  {} {} {:>10}        ({})  ⚠ balance unavailable ({})",
                status_symbol, alias, "?", id_short, reason
            );
        } else if locked > 0 {
            println!(
                "  {} {} {:>10} sats  ({})  [{} pending]{}",
                status_symbol, alias, amount, id_short, locked, unverified
            );
        } else {
            println!(
                "  {} {} {:>10} sats  ({}){}",
                status_symbol, alias, amount, id_short, unverified
            );
        }

        // Only count toward the total when the on-disk number reflects
        // the operator's view (no sync_error AND status confirmed).
        if sync_error_reason.is_none() && (status == "funded" || status == "completed") {
            total_sats += amount;
            total_locked += locked;
        }
    }

    println!();
    if total_locked > 0 {
        println!(
            "  Total:  {} sats ({} BTC)  [{} pending]",
            total_sats,
            total_sats as f64 / 100_000_000.0,
            total_locked
        );
    } else {
        println!(
            "  Total:  {} sats ({} BTC)",
            total_sats,
            total_sats as f64 / 100_000_000.0
        );
    }
    println!();
    println!(
        "  + = funded/completed, ~ = pending, ? = sync failed / unknown, \
         [N pending] = locked for withdrawal"
    );
    if any_stale {
        println!();
        println!(
            "  ⚠ One or more balances are unavailable — the operator's \
             balance_query didn't respond.\n\
             \x20   Run `deposits-wallet sync` again in a few seconds; if \
             the operator's busy the response often\n\
             \x20   lands on the next attempt."
        );
    }

    Ok(())
}

/// Sync deposit statuses from the daemon
pub async fn sync_deposits(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let config = parse_config(args)?;

    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    let deposits_file = config.data_dir.join("deposits.json");
    if !deposits_file.exists() {
        println!("No deposits to sync.");
        return Ok(());
    }

    let data = std::fs::read_to_string(&deposits_file)?;
    let mut deposits: Vec<serde_json::Value> = serde_json::from_str(&data)?;

    if deposits.is_empty() {
        println!("No deposits to sync.");
        return Ok(());
    }

    // Generate our secret key for signing requests
    let secret_key = SecretKey::from_slice(&config.seed)?;

    // Connect to all relays so we can see responses from any operator's primary relay
    let transport = NostrTransportBuilder::new(secret_key)
        .relays(config.relays.iter().cloned())
        .build()
        .await?;

    // Set response filter for relay-side #l tag filtering (reduces fan-out)
    {
        let ledger_ids: Vec<String> = deposits
            .iter()
            .filter_map(|d| {
                d.get("ledger_id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();
        if !ledger_ids.is_empty() {
            transport.set_response_ledger_filter(ledger_ids);
        }
    }

    // Subscribe to responses before sending requests
    if let Err(e) = transport.subscribe_to_response("").await {
        eprintln!("Warning: failed to subscribe to responses: {}", e);
    }

    // Brief delay to let subscription propagate
    tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;

    println!("Syncing deposit statuses...");

    let mut updated = false;
    let mut unanswered = 0usize;

    for deposit in &mut deposits {
        let alias = deposit
            .get("alias")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let offer_id = deposit
            .get("offer_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let ledger_id = deposit
            .get("ledger_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let identity = deposit_record_identity(deposit);
        let deposit_id_hex = identity.as_ref().map(|(_, id)| id.clone());
        let current_status = deposit
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();

        // If we have a deposit_id, use balance_query (works for all funded deposits).
        // More reliable than offer_status since the daemon may have cleaned up offers.
        if let (Some(ledger_id), Some(ref deposit_id_hex)) =
            (ledger_id.as_ref(), deposit_id_hex.as_ref())
        {
            if !deposit_id_hex.is_empty() {
                let params = serde_json::json!({
                    "deposit_id": deposit_id_hex,
                });

                let request_id = transport
                    .request(ledger_id, "balance_query", params)
                    .await?;
                eprintln!("  {} sent balance_query ({}...)", alias, &request_id[..16]);

                // Use wait_for_response — relay-side subscription with the
                // operator-pubkey-gated filter — instead of the older
                // fetch_response poll loop. Lower latency in the happy
                // path; real timeouts are now ~15s rather than 8s of
                // best-effort poll.
                match transport.wait_for_response(&request_id, 15_000).await {
                    Ok(response) => {
                        if response.success {
                            if let Some(result) = &response.result {
                                let balance_msats = result
                                    .get("balance_msats")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0);
                                let locked_msats = result
                                    .get("locked_msats")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0);
                                let available_sats =
                                    (balance_msats.saturating_sub(locked_msats)) / 1000;
                                let locked_sats = locked_msats / 1000;

                                let current_amount = deposit
                                    .get("amount_sats")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0);
                                let current_locked = deposit
                                    .get("locked_sats")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0);

                                if available_sats != current_amount || locked_sats != current_locked
                                {
                                    if locked_sats > 0 {
                                        println!(
                                            "  {} balance: {} sats ({} pending)",
                                            alias, available_sats, locked_sats
                                        );
                                    } else {
                                        println!("  {} balance: {} sats", alias, available_sats);
                                    }
                                    deposit["amount_sats"] = serde_json::json!(available_sats);
                                    deposit["balance_msats"] =
                                        serde_json::json!(balance_msats as i64);
                                    deposit["locked_sats"] = serde_json::json!(locked_sats);
                                    updated = true;
                                }

                                // Promote status to "funded" if daemon reports a balance
                                if balance_msats > 0 && current_status == "pending" {
                                    deposit["status"] = serde_json::json!("funded");
                                    updated = true;
                                }

                                // Whoever answered for a ledger whose chain we could not
                                // verify is only whoever an advertisement names.
                                let unverified = super::is_unverified(&transport, ledger_id);
                                if unverified
                                    != deposit
                                        .get("unverified")
                                        .and_then(|v| v.as_bool())
                                        .unwrap_or(false)
                                {
                                    deposit["unverified"] = serde_json::json!(unverified);
                                    updated = true;
                                }

                                // A successful query clears any prior
                                // sync error marker so `show_balance`
                                // stops flagging this deposit.
                                if deposit.get("sync_error").is_some() {
                                    if let Some(obj) = deposit.as_object_mut() {
                                        obj.remove("sync_error");
                                    }
                                    updated = true;
                                }
                            }
                        } else {
                            eprintln!(
                                "  {} query failed: {}",
                                alias,
                                response.error.as_deref().unwrap_or("(no detail)")
                            );
                            mark_sync_error(deposit, "operator returned error");
                            updated = true;
                        }
                    }
                    Err(e) => {
                        eprintln!("  {} balance query did not complete: {}", alias, e);
                        // Leave the cached `amount_sats` alone — but
                        // record the failure so `show_balance` flags
                        // this deposit as stale instead of confidently
                        // printing "0 sats" for what could be a freshly-
                        // credited balance the operator just hasn't
                        // answered for yet.
                        mark_sync_error(deposit, "no response within 15s");
                        updated = true;
                    }
                }
            }
            continue;
        }

        if let (Some(ref offer_id), Some(ledger_id)) = (offer_id.as_ref(), ledger_id.as_ref()) {
            // Query daemon for offer status. Include deposit_id so the
            // daemon can check the ledger directly if the offer record
            // has already been cleaned up.
            let params = if let Some(ref id_hex) = deposit_id_hex {
                serde_json::json!({
                    "offer_id": offer_id,
                    "deposit_id": id_hex,
                })
            } else {
                serde_json::json!({
                    "offer_id": offer_id,
                })
            };

            let mut answered = false;
            let request_id = transport.request(ledger_id, "offer_status", params).await?;

            // Wait for response (with timeout)
            let start = std::time::Instant::now();
            let timeout = std::time::Duration::from_secs(10);

            while start.elapsed() < timeout {
                tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
                match transport.fetch_response(&request_id).await {
                    Ok(Some(response)) => {
                        if response.success {
                            answered = true;
                            if let Some(result) = &response.result {
                                // Get status from response
                                if let Some(status_obj) = result.get("status") {
                                    let status_str =
                                        status_obj.get("status").and_then(|v| v.as_str());
                                    let amount =
                                        status_obj.get("amount_sats").and_then(|v| v.as_u64());

                                    if let Some(status_str) = status_str {
                                        if status_str != current_status.as_str() {
                                            println!(
                                                "  {} {} -> {}",
                                                alias, current_status, status_str
                                            );

                                            // Update status
                                            deposit["status"] = serde_json::json!(status_str);

                                            // Update amount if completed
                                            if let Some(amt) = amount {
                                                deposit["amount_sats"] = serde_json::json!(amt);
                                            }

                                            updated = true;
                                        }
                                    }
                                }
                            }
                        }
                        break;
                    }
                    Ok(None) => {
                        // No response yet, keep polling
                    }
                    Err(_) => {
                        break;
                    }
                }
            }
            unanswered += usize::from(!answered);
        }
    }

    if updated {
        // Save updated deposits
        let data = serde_json::to_string_pretty(&deposits)?;
        std::fs::write(&deposits_file, data)?;
        println!("Deposits updated.");
    } else if unanswered == 0 {
        println!("All deposits up to date.");
    }
    if unanswered > 0 {
        println!("{unanswered} offer(s) got no answer: what is shown of them is as it was.");
    }

    Ok(())
}

/// `deposits-wallet lnurl [<alias>] [--domain <d>]`
///
/// Print the LNURL / lightning address for each tracked deposit:
/// `<deposit_id>@<bech32(ledger_id)>.<domain>`. The 32-byte ledger_id is
/// bech32-data-encoded (no HRP, no checksum) into a single DNS label — the exact
/// subdomain `deposits-lnurl` decodes back to the ledger. The deposit_id is the
/// LNURL-pay username (`/.well-known/lnurlp/<deposit_id>`).
///
/// Domain resolves: `--domain` flag > `DEPOSITS_LNURL_DOMAIN` env >
/// `ledger.bitcoindeposits.net`. Unlike the docker `wallet-cli.sh` wrapper —
/// which re-derived the id as `sha256("pk(<pubkey>)")` and so was wrong for any
/// non-`pk` descriptor — this uses the stored deposit_id/descriptor via
/// `deposit_record_identity`, so it's correct for every deposit shape.
pub async fn lnurl_addresses(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let config = parse_config(args)?;

    // Optional `--domain <d>` and `--alias <name>` filter. Both value-taking, so
    // they don't collide with other flags' values (e.g. `--data-dir <path>`, the
    // bug a bare positional alias would hit). parse_config ignores them.
    let mut domain: Option<String> = None;
    let mut alias_filter: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--domain" if i + 1 < args.len() => {
                domain = Some(args[i + 1].clone());
                i += 1;
            }
            "--alias" if i + 1 < args.len() => {
                alias_filter = Some(args[i + 1].clone());
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    let domain = domain
        .or_else(|| std::env::var("DEPOSITS_LNURL_DOMAIN").ok())
        .unwrap_or_else(|| "ledger.bitcoindeposits.net".to_string());

    let deposits_file = config.data_dir.join("deposits.json");
    if !deposits_file.exists() {
        println!("No deposits. Open one first with `deposits-wallet open ...`.");
        return Ok(());
    }
    let data = std::fs::read_to_string(&deposits_file)?;
    let deposits: Vec<serde_json::Value> = serde_json::from_str(&data)?;
    if deposits.is_empty() {
        println!("No deposits.");
        return Ok(());
    }

    println!("Lightning addresses (domain: {})", domain);
    println!();

    let mut shown = 0usize;
    for d in &deposits {
        let alias = d.get("alias").and_then(|v| v.as_str()).unwrap_or("(none)");
        if let Some(ref want) = alias_filter {
            if alias != want {
                continue;
            }
        }
        let Some(ledger_id) = d.get("ledger_id").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some((_descriptor, deposit_id_hex)) = crate::wallet_cli::deposit_record_identity(d)
        else {
            continue;
        };
        let ledger_bytes = match hex::decode(ledger_id) {
            Ok(b) if b.len() == 32 => b,
            _ => {
                eprintln!("  {}: ledger_id is not 32-byte hex — skipping", alias);
                continue;
            }
        };
        let sub = bytes_to_bech32_data(&ledger_bytes);
        println!("  {}", alias);
        println!("    {}@{}.{}", deposit_id_hex, sub, domain);
        shown += 1;
    }

    if shown == 0 {
        match alias_filter {
            Some(want) => println!("  (no deposit with alias '{}')", want),
            None => println!("  (no deposits with a ledger_id)"),
        }
    }
    Ok(())
}

/// Encode bytes as bech32 *data* characters — no HRP, no checksum — byte-for-byte
/// matching `deposits-lnurl`'s `bytes_to_bech32_data`, so the subdomain we print
/// is exactly the one the gateway resolves back to this ledger. 32 bytes → 52
/// chars (fits a single DNS label).
fn bytes_to_bech32_data(bytes: &[u8]) -> String {
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut result = Vec::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            result.push(CHARSET[((acc >> bits) & 0x1f) as usize]);
        }
    }
    if bits > 0 {
        result.push(CHARSET[((acc << (5 - bits)) & 0x1f) as usize]);
    }
    String::from_utf8(result).unwrap()
}

#[cfg(test)]
mod lnurl_tests {
    use super::bytes_to_bech32_data;

    #[test]
    fn bech32_data_matches_known_lengths_and_charset() {
        // 32 bytes → 52 bech32-data chars (one DNS label), charset only.
        let id = [0xABu8; 32];
        let s = bytes_to_bech32_data(&id);
        assert_eq!(s.len(), 52);
        assert!(s
            .chars()
            .all(|c| "qpzry9x8gf2tvdw0s3jn54khce6mua7l".contains(c)));
        // All-zero ledger → all 'q' (the 0 symbol).
        assert_eq!(bytes_to_bech32_data(&[0u8; 32]), "q".repeat(52));
    }
}
