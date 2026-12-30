use super::WalletRequests;
use bitcoin::secp256k1::Secp256k1;

use super::deposit::{add_offer, open_new_deposit};
use super::{
    deposit_record_identity, derive_secret_key, derive_secret_key_at_index, parse_config,
    NostrTransportBuilder,
};

/// Withdraw from a deposit
pub async fn withdraw(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let (again, args) = super::sent::take_again(args);
    let args = &args[..];
    use bitcoin::secp256k1::rand::rngs::OsRng;
    use bitcoin::secp256k1::rand::RngCore;

    let mut alias: Option<String> = None;
    let mut amount_sats: Option<u64> = None;
    let mut destination: Option<String> = None;
    let mut fee_sats: u64 = 500; // Default fee
    let mut config_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--to" if i + 1 < args.len() => {
                destination = Some(args[i + 1].clone());
                i += 1;
            }
            "--fee" if i + 1 < args.len() => {
                fee_sats = args[i + 1].parse()?;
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
                } else if amount_sats.is_none() {
                    amount_sats = Some(args[i].parse()?);
                }
            }
        }
        i += 1;
    }

    let alias = alias.ok_or(
        "Usage: deposits-wallet withdraw <alias> <amount_sats> --to <address> --relay <url>",
    )?;
    let amount_sats = amount_sats.ok_or("Missing amount")?;
    let destination = destination.ok_or("Missing destination. Use --to <address>")?;
    let config = parse_config(&config_args)?;

    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    // Look up deposit by alias
    let deposits_file = config.data_dir.join("deposits.json");
    if !deposits_file.exists() {
        return Err("No deposits found. Use 'open' to create a deposit first.".into());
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

    // Get the key_index for this deposit (defaults to 0 for legacy deposits)
    let key_index = deposit
        .get("key_index")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;

    let secret_key = derive_secret_key_at_index(&config.seed, config.network, key_index)?;
    let secp = Secp256k1::new();
    let keypair = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &secret_key);

    // Use nostr identity key (index 0) for transport signing
    let nostr_key = config.nostr_key()?;

    // Source the descriptor of truth from the deposit record. The
    // `deposit_id` is its hash; the witness is whatever satisfies
    // the descriptor over the dep-17 operation preimage.
    let (descriptor, deposit_id_hex) = deposit_record_identity(deposit)
        .ok_or("Deposit record missing descriptor / deposit_pubkey — re-open this deposit")?;
    let deposit_id_bytes =
        hex::decode(&deposit_id_hex).map_err(|e| format!("Bad stored deposit_id: {}", e))?;
    let mut deposit_id = [0u8; 16];
    deposit_id.copy_from_slice(&deposit_id_bytes);

    let transport = NostrTransportBuilder::new(nostr_key)
        .relay(&config.relays[0])
        .build()
        .await?;
    let what = format!("withdrawal of {amount_sats} sats to {destination}");
    let pays = format!("{what} from {deposit_id_hex}");
    let turn = super::sent::Turn::take().await?;
    let earlier = match again {
        true => None,
        false => super::sent::earlier(&transport, &config, ledger_id, &pays, "withdraw", None).await?,
    };
    let sent = if let Some(super::sent::Earlier { sent, .. }) = earlier {
        println!("The same withdrawal is under way ({what}): sending that request again. --again makes another.");
        sent
    } else {
        // Phase 5d: pick withdrawal_id directly (random); pick op_nonce / op_expiry for
        // the dep-17 preimage; sign through sign_op. The withdrawal_id is part of the
        // dep-17 args, so the wallet's choice flows into the signature — the operator
        // uses what the wallet picks without re-deriving.
        let mut rng = OsRng;
        let mut withdrawal_id = [0u8; 32];
        rng.fill_bytes(&mut withdrawal_id);
        let paying = super::sent::Paying::Withdrawal(amount_sats * 1000, &destination);
        let op_nonce = super::sent::fresh_nonce(
            &transport, config.network, ledger_id, &deposit_id, &secret_key, paying, again,
        )
        .await?;
        let op_expiry = super::clock(&transport, ledger_id, &deposit_id)
            .await?
            .op_expiry;

        let proto = deposits_core::messages::LedgerOperation::OnchainLock {
            deposit_id,
            amount: amount_sats * 1000, // operator stores msats; preimage binds the msats value
            fee_sats,
            destination_address: destination.clone(),
            withdrawal_id,
            nonce: op_nonce,
            expiry: op_expiry,
            witness: deposits_core::types::DescriptorWitness::new(),
            commitment: None,
        };
        let signed = deposits_core::signing::sign_op(proto, &keypair.secret_key())
            .ok_or("OnchainLock failed to sign — translation returned None")?;
        let witness = match &signed {
            deposits_core::messages::LedgerOperation::OnchainLock { witness, .. } => witness.clone(),
            _ => unreachable!("sign_op preserved the variant"),
        };

        println!("Withdrawal Request");
        println!("==================");
        println!("  Alias: {}", alias);
        println!("  Ledger: {}...", &ledger_id[..16.min(ledger_id.len())]);
        println!("  Amount: {} sats", amount_sats);
        println!("  Fee: {} sats", fee_sats);
        println!("  To: {}", destination);
        println!();

        let request_params = serde_json::json!({
            "descriptor": descriptor,
            "address": destination,
            "amount_sats": amount_sats,
            "fee_sats": fee_sats,
            "withdrawal_id": hex::encode(withdrawal_id),
            "nonce": op_nonce,
            "expiry": op_expiry,
            "witness": witness,
        });
        super::sent::Sent::keep_request(
            ledger_id, &signed, what, &pays, "withdraw", request_params, None,
        )?
    };
    drop(turn);

    println!("Sending signed withdrawal request...");

    // Wait for response using real-time subscription
    println!("Waiting for operator response...");

    match sent.send(&transport, 60_000).await {
        Ok(response) => {
            if response.success {
                println!("Withdrawal accepted!");
                if let Some(result) = &response.result {
                    if let Some(withdrawal_id) =
                        result.get("withdrawal_id").and_then(|v| v.as_str())
                    {
                        println!("  Withdrawal ID: {}", withdrawal_id);
                    }
                    if let Some(message) = result.get("message").and_then(|v| v.as_str()) {
                        println!("  {}", message);
                    }
                }
                Ok(())
            } else {
                let error = response.error.as_deref().unwrap_or("Unknown error");
                Err(withdrawal_refused(error, &alias, amount_sats, &destination).into())
            }
        }
        Err(e) => Err(format!("{e}. {}", super::sent::AGAIN).into()),
    }
}

/// What to tell the user of a refused withdrawal. cl-deposits has no `withdraw`: money leaves such a
/// ledger by `exit`.
fn withdrawal_refused(error: &str, alias: &str, sats: u64, to: &str) -> String {
    if error.contains("unknown action") {
        return format!(
            "This ledger's operator does not do withdrawals; nothing was taken. Use \
             `deposits-wallet exit {alias} {sats} --to {to}`: the money leaves with the ledger's next rotation."
        );
    }
    format!("Withdrawal failed: {error}")
}

/// Lock funds for a conditional transfer (HTLC-style)
///
/// Creates a TransferLock with a hash-lock completion script.
/// The recipient can complete the transfer by revealing the preimage.
pub async fn transfer_lock(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use bitcoin::secp256k1::rand::rngs::OsRng;
    use bitcoin::secp256k1::rand::RngCore;

    let (lock_opts, args) = super::locks::LockOptions::take(args)?;
    let args = &args[..];
    let mut alias: Option<String> = None;
    let mut amount_sats: Option<u64> = None;
    let mut dest_deposit_id: Option<String> = None;
    let mut hash_hex: Option<String> = None;
    let mut timeout_height: Option<u32> = None;
    // If --fee isn't supplied, compute from TransferFeeSchedule::default()
    // (fixed_msats=2, rate_bps=20) against the transfer amount below.
    let mut fee_msats_override: Option<u64> = None;
    let mut config_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--to" if i + 1 < args.len() => {
                dest_deposit_id = Some(args[i + 1].clone());
                i += 1;
            }
            "--hash" if i + 1 < args.len() => {
                hash_hex = Some(args[i + 1].clone());
                i += 1;
            }
            "--timeout" if i + 1 < args.len() => {
                timeout_height = Some(args[i + 1].parse()?);
                i += 1;
            }
            "--fee" if i + 1 < args.len() => {
                fee_msats_override = Some(args[i + 1].parse()?);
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
                } else if amount_sats.is_none() {
                    amount_sats = Some(args[i].parse()?);
                }
            }
        }
        i += 1;
    }

    let alias = alias.ok_or(
        "Usage: deposits-wallet transfer <alias> <amount_sats> --to <dest_id> --hash <sha256> --timeout <block> [--fee <msats>] --relay <url>"
    )?;
    let amount_sats = amount_sats.ok_or("Missing amount")?;
    let dest_deposit_id_hex =
        dest_deposit_id.ok_or("Missing destination. Use --to <deposit_id>")?;
    let hash_hex = hash_hex.ok_or("Missing hash lock. Use --hash <sha256_hex>")?;
    let timeout_height = timeout_height.ok_or("Missing timeout. Use --timeout <block_height>")?;
    let config = parse_config(&config_args)?;

    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    // Parse destination deposit_id
    let dest_bytes = hex::decode(&dest_deposit_id_hex)?;
    if dest_bytes.len() != 16 {
        return Err("Destination deposit_id must be 32 hex chars (16 bytes)".into());
    }
    let mut dest_id = [0u8; 16];
    dest_id.copy_from_slice(&dest_bytes);

    // Parse hash lock
    let hash_bytes = hex::decode(&hash_hex)?;
    if hash_bytes.len() != 32 {
        return Err("Hash must be 64 hex chars (32 bytes)".into());
    }
    let completion_script = format!("sha256({})", hash_hex);

    // Look up deposit by alias
    let deposits_file = config.data_dir.join("deposits.json");
    if !deposits_file.exists() {
        return Err("No deposits found. Use 'open' to create a deposit first.".into());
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

    let key_index = deposit
        .get("key_index")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;

    let secret_key = derive_secret_key_at_index(&config.seed, config.network, key_index)?;
    let secp = Secp256k1::new();
    let keypair = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &secret_key);
    let our_pubkey = keypair.public_key();

    let nostr_key = config.nostr_key()?;

    // Compute source deposit_id
    let descriptor = format!("pk({})", hex::encode(our_pubkey.serialize()));
    let source_id = deposits_core::types::compute_deposit_id(&descriptor);

    // Generate transfer_nonce (32-byte channel identifier) and transfer_id
    // (32-byte application-layer identifier). Both are wallet-picked random.
    let mut rng = OsRng;
    let mut transfer_nonce = [0u8; 32];
    rng.fill_bytes(&mut transfer_nonce);
    let mut transfer_id = [0u8; 32];
    rng.fill_bytes(&mut transfer_id);

    // Convert to msats for signing and request
    let amount_msats = amount_sats * 1000;

    // Resolve fee: use --fee if supplied, otherwise compute from the default
    // TransferFeeSchedule (fixed_msats=2, rate_bps=20 per core.rs).
    let fee_msats = match fee_msats_override {
        Some(f) => f,
        None => {
            let default = deposits_core::types::TransferFeeSchedule::default();
            default
                .fixed_msats
                .saturating_add(amount_msats.saturating_mul(default.rate_bps as u64) / 10_000)
        }
    };

    // Build a proto TransferLock op (empty witness) and sign over the dep-17
    // operation preimage via `sign_op`. The operator binds the same preimage
    // when it stages the op, so the witness here authorizes the exact
    // operation that will land in the ledger.
    let transport = NostrTransportBuilder::new(nostr_key)
        .relay(&config.relays[0])
        .build()
        .await?;

    // Set response filter for relay-side #l tag filtering (reduces fan-out)
    transport.set_response_ledger_filter(vec![ledger_id.to_string()]);

    // Signed once: one preimage opens every lock behind its hash.
    let turn = super::sent::Turn::take().await?;
    let sent = if let Some(super::sent::Earlier { sent, .. }) =
        super::sent::earlier(&transport, &config, ledger_id, &hash_hex, "transfer_lock", None).await?
    {
        sent.locks(&dest_id, amount_msats)?;
        println!("A lock behind this hash was signed before and is not settled: sending the same request again.");
        sent
    } else {
        let op_nonce = super::sent::fresh_nonce(
            &transport, config.network, ledger_id, &source_id, &secret_key, super::sent::Paying::Hash(&hash_hex), false,
        )
        .await?;
        let super::clock::Clock { tip, op_expiry } = super::clock(&transport, ledger_id, &source_id).await?;
        if timeout_height.saturating_sub(tip) > lock_opts.max_blocks {
            return Err(format!(
                "nothing was locked: the funds could be held for {} blocks and the most we allow is {} \
                 (--max-lock-blocks to allow more)",
                timeout_height.saturating_sub(tip),
                lock_opts.max_blocks
            )
            .into());
        }
        let proto = deposits_core::messages::LedgerOperation::TransferLock {
            transfer_nonce,
            source_deposit_id: source_id,
            destination_deposit_id: dest_id,
            amount: amount_msats,
            fee: fee_msats,
            completion_script: completion_script.clone(),
            timeout_height,
            transfer_id,
            nonce: op_nonce,
            expiry: op_expiry,
            witness: deposits_core::types::DescriptorWitness::new(),
            commitment: None,
        };
        let signed = deposits_core::signing::sign_op(proto, &secret_key)
            .ok_or("sign_op failed: unsignable variant")?;
        let signature_bytes = match &signed {
            deposits_core::messages::LedgerOperation::TransferLock { witness, .. } => {
                witness.stack[0].clone()
            }
            _ => unreachable!("sign_op preserves variant"),
        };

        println!("Transfer Lock Request");
        println!("=====================");
        println!(
            "  Source:      {} ({})",
            alias,
            hex::encode(&source_id[..4])
        );
        println!("  Destination: {}", dest_deposit_id_hex);
        println!(
            "  Amount:      {} sats ({} msats)",
            amount_sats, amount_msats
        );
        println!("  Fee:         {} msats", fee_msats);
        println!(
            "  Hash Lock:   {}...{}",
            &hash_hex[..8],
            &hash_hex[hash_hex.len() - 8..]
        );
        println!("  Timeout:     block {}", timeout_height);
        println!("  Transfer ID: {}", hex::encode(transfer_id));
        println!();

        let request_params = serde_json::json!({
            "transfer_nonce": hex::encode(transfer_nonce),
            "source_deposit_id": hex::encode(source_id),
            "destination_deposit_id": hex::encode(dest_id),
            "amount": amount_msats,
            "fee": fee_msats,
            "completion_script": completion_script,
            "timeout_height": timeout_height,
            "transfer_id": hex::encode(transfer_id),
            "op_nonce": op_nonce,
            "op_expiry": op_expiry,
            "signature": hex::encode(&signature_bytes),
        });
        let what = format!("transfer {amount_msats} msats, id {}", hex::encode(transfer_id));
        super::sent::Sent::keep_request(
            ledger_id, &signed, what, &hash_hex, "transfer_lock", request_params, None,
        )?
    };
    drop(turn);

    println!("Sending transfer lock request...");

    // Wait for response using real-time subscription (much faster than polling)
    match sent.send(&transport, 10_000).await {
        Ok(response) => {
            if response.success {
                println!("  Locked: {}", sent.what);
                Ok(())
            } else {
                let error = response.error.as_deref().unwrap_or("Unknown error");
                Err(format!("Transfer lock failed: {}", error).into())
            }
        }
        Err(e) => Err(format!("{e}. {}", super::sent::AGAIN).into()),
    }
}

/// Complete a transfer by revealing the lock material.
/// `--preimage <hex>` for HTLC (sha256 lock) or `--scalar <hex>` for PTLC
/// (pointlock); supply exactly one.
pub async fn transfer_complete(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut transfer_id_hex: Option<String> = None;
    let mut preimage_hex: Option<String> = None;
    let mut scalar_hex: Option<String> = None;
    let mut ledger_id: Option<String> = None;
    let mut config_args = Vec::new();

    let mut unchecked = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--preimage" if i + 1 < args.len() => {
                preimage_hex = Some(args[i + 1].clone());
                i += 1;
            }
            "--scalar" if i + 1 < args.len() => {
                scalar_hex = Some(args[i + 1].clone());
                i += 1;
            }
            "--unchecked" => unchecked = true,
            "--ledger" if i + 1 < args.len() => {
                ledger_id = Some(args[i + 1].clone());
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
                if transfer_id_hex.is_none() {
                    transfer_id_hex = Some(args[i].clone());
                }
            }
        }
        i += 1;
    }

    let transfer_id_hex = transfer_id_hex.ok_or(
        "Usage: deposits-wallet transfer_complete <transfer_id> (--preimage <hex> | --scalar <hex>) --ledger <id> --relay <url>"
    )?;
    if preimage_hex.is_some() && scalar_hex.is_some() {
        return Err(
            "Supply --preimage (HTLC) OR --scalar (PTLC), not both — the lock obligation determines which is needed.".into(),
        );
    }
    let ledger_id = ledger_id.ok_or("Missing ledger. Use --ledger <ledger_id>")?;
    let config = parse_config(&config_args)?;

    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    // Parse transfer_id
    let transfer_bytes = hex::decode(&transfer_id_hex)?;
    if transfer_bytes.len() != 32 {
        return Err("Transfer ID must be 64 hex chars (32 bytes)".into());
    }
    let mut transfer_id = [0u8; 32];
    transfer_id.copy_from_slice(&transfer_bytes);

    // Parse + validate whichever lock material was supplied.
    let request_params = if let Some(ref preimage_hex) = preimage_hex {
        let preimage_bytes = hex::decode(preimage_hex)?;
        if preimage_bytes.len() != 32 {
            return Err("Preimage must be 64 hex chars (32 bytes)".into());
        }
        println!("Transfer Complete Request (HTLC)");
        println!("================================");
        println!("  Transfer ID: {}...", &transfer_id_hex[..16]);
        println!("  Preimage:    {}...", &preimage_hex[..16]);
        println!();
        serde_json::json!({
            "transfer_id": transfer_id_hex,
            "preimage": preimage_hex,
        })
    } else if let Some(ref scalar_hex) = scalar_hex {
        let scalar_bytes = hex::decode(scalar_hex)?;
        if scalar_bytes.len() != 32 {
            return Err("Scalar must be 64 hex chars (32 bytes)".into());
        }
        // Reject obviously invalid scalars (zero, or ≥ secp curve order). A
        // malformed scalar from the user would be rejected later by the
        // operator's calculus check anyway, but failing here costs no
        // round-trip and produces a clearer error.
        bitcoin::secp256k1::SecretKey::from_slice(&scalar_bytes).map_err(|e| {
            format!(
                "Scalar is not a valid secp256k1 scalar (must be in [1, n-1]): {}",
                e
            )
        })?;
        println!("Transfer Complete Request (PTLC)");
        println!("================================");
        println!("  Transfer ID: {}...", &transfer_id_hex[..16]);
        println!("  Scalar:      {}...", &scalar_hex[..16]);
        println!();
        serde_json::json!({
            "transfer_id": transfer_id_hex,
            "scalar": scalar_hex,
        })
    } else {
        return Err(
            "Missing lock material. Use --preimage <hex> (HTLC) or --scalar <hex> (PTLC).".into(),
        );
    };

    // Connect to relay
    let nostr_key = config.nostr_key()?;
    let transport = NostrTransportBuilder::new(nostr_key)
        .relay(&config.relays[0])
        .build()
        .await?;

    // Set response filter for relay-side #l tag filtering (reduces fan-out)
    transport.set_response_ledger_filter(vec![ledger_id.clone()]);

    super::may_reveal_by_hand(&transport, &ledger_id, &transfer_id, unchecked).await?;
    println!("Sending transfer complete request...");

    let request_id = transport
        .request(&ledger_id, "transfer_complete", request_params)
        .await?;

    println!("  Request ID: {}...", &request_id[..16]);
    println!();

    // Wait for response using real-time subscription (much faster than polling)
    match transport.wait_for_response(&request_id, 10000).await {
        Ok(response) => {
            if response.success {
                println!("Transfer completed!");
                Ok(())
            } else {
                let error = response.error.as_deref().unwrap_or("Unknown error");
                Err(format!("Transfer complete failed: {}", error).into())
            }
        }
        Err(e) => Err(format!("Timeout waiting for operator response: {}", e).into()),
    }
}

/// Complete `transfer_id`, pending to us on `ledger_id`, and ask again until its chain shows it: an
/// answer may be lost, and what the request reveals is out.
pub(super) async fn claim(
    transport: &deposits_nostr::NostrTransport,
    ledger_id: &str,
    transfer_id: &[u8; 32],
    opening: crate::forward::Opening,
) -> Result<(), Box<dyn std::error::Error>> {
    let request = crate::forward::complete_request(transfer_id, opening);
    let mut view = super::ledger_view(transport, ledger_id).await;
    for _ in 0..10 {
        let sent = transport.request(ledger_id, "transfer_complete", request.clone());
        let answer = match sent.await {
            Ok(id) => transport.wait_for_response(&id, 15_000).await,
            Err(e) => Err(e),
        };
        match answer {
            Ok(r) if r.success => {}
            Ok(r) => println!("  the operator refuses it: {}", r.error.unwrap_or_default()),
            Err(e) => println!("  no answer from the operator: {e}"),
        }
        for _ in 0..5 {
            view.refresh(transport).await;
            if view.revealed(transfer_id).is_some() {
                return Ok(());
            }
            tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
        }
        if let Some(why) = &view.unanswered {
            println!(
                "  the ledger cannot be read ({why}): whether the claim is on it is not known"
            );
        }
    }
    let (kind, opening) = match opening {
        crate::forward::Opening::Preimage(p) => ("preimage", p),
        crate::forward::Opening::Scalar(s) => ("scalar", s),
    };
    Err(format!(
        "the claim was sent and is not seen on the ledger. It may have gone through: do not pay \
         again. Look at the ledger, and if the lock is still there claim again before it ends: \
         deposits-wallet transfer_complete {} --{kind} {} --ledger {ledger_id}",
        hex::encode(transfer_id),
        hex::encode(opening)
    )
    .into())
}

/// What the ledger `view` verified charges `deposit` to send `amount`, or the protocol's default.
pub(super) fn transfer_fee(view: &super::view::LedgerView, deposit: &[u8; 16], amount: u64) -> u64 {
    let deposit = view.verified().and_then(|l| l.state.deposits.get(deposit));
    let fees = deposit.map(|d| d.transfer_fees.clone());
    fees.unwrap_or_default().calculate_fee(amount)
}

/// Route a transfer across ledgers via a courier (DEP-13)
///
/// Usage: deposits-wallet route <from-alias> <to-alias> <amount_sats> --relay <url> [--relay <url>...]
use super::locks::LEG2_MIN_BLOCKS_LEFT;

pub async fn route_transfer(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let (again, args) = super::sent::take_again(args);
    let args = &args[..];
    use bitcoin::secp256k1::rand::rngs::OsRng;
    use bitcoin::secp256k1::rand::RngCore;
    use deposits_core::types::compute_deposit_id;

    let (lock_opts, args) = super::locks::LockOptions::take(args)?;
    let args = &args[..];
    let mut from_alias: Option<String> = None;
    let mut to_alias: Option<String> = None;
    let mut amount_sats: Option<u64> = None;
    let mut config_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            s if s.starts_with("--") => {
                config_args.push(args[i].clone());
                if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                    config_args.push(args[i + 1].clone());
                    i += 1;
                }
            }
            _ => {
                if from_alias.is_none() {
                    from_alias = Some(args[i].clone());
                } else if to_alias.is_none() {
                    to_alias = Some(args[i].clone());
                } else if amount_sats.is_none() {
                    amount_sats = Some(args[i].parse()?);
                }
            }
        }
        i += 1;
    }

    let from_alias = from_alias
        .ok_or("Usage: deposits-wallet route <from> <to> <amount_sats> --relay <url> [--again]")?;
    let to_alias = to_alias.ok_or("Missing destination alias")?;
    let amount_sats = amount_sats.ok_or("Missing amount")?;

    // A courier's leg can be locked to a point, but the ledgers' operators do not all take the scalar that
    // opens it: the Rust operator refuses the claim, and by then the courier has read the secret off the
    // relay and takes our money with it (run 2026-12-17). Not before a whole route has been run that way
    // with operators of both kinds.
    if config_args.iter().any(|s| s == "--ptlc") {
        return Err("nothing sent: routes locked to a point (--ptlc) are switched off. An operator that does \
                    not take the scalar would let the courier keep the money. Without --ptlc the route is \
                    locked to a hash."
            .into());
    }
    let config = parse_config(&config_args)?;

    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    // Load deposits
    let deposits_file = config.data_dir.join("deposits.json");
    if !deposits_file.exists() {
        return Err("No deposits found. Use 'open' to create deposits first.".into());
    }
    let data = std::fs::read_to_string(&deposits_file)?;
    let deposits: Vec<serde_json::Value> = serde_json::from_str(&data)?;

    let from_dep = deposits
        .iter()
        .find(|d| d.get("alias").and_then(|v| v.as_str()) == Some(&from_alias))
        .ok_or_else(|| format!("No deposit '{}'. Use 'list' to see deposits.", from_alias))?;
    let to_dep = deposits
        .iter()
        .find(|d| d.get("alias").and_then(|v| v.as_str()) == Some(&to_alias))
        .ok_or_else(|| format!("No deposit '{}'. Use 'list' to see deposits.", to_alias))?;

    let from_ledger = from_dep["ledger_id"]
        .as_str()
        .ok_or("Missing ledger_id on source")?;
    let to_ledger = to_dep["ledger_id"]
        .as_str()
        .ok_or("Missing ledger_id on dest")?;

    if from_ledger == to_ledger {
        return Err("Source and destination are on the same ledger. Use 'transfer' for same-ledger transfers.".into());
    }

    let from_key_index = from_dep
        .get("key_index")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let to_key_index = to_dep
        .get("key_index")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;

    let secp = bitcoin::secp256k1::Secp256k1::new();
    let from_secret = derive_secret_key_at_index(&config.seed, config.network, from_key_index)?;
    let from_keypair = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &from_secret);
    let from_pubkey = from_keypair.public_key();
    let from_descriptor = format!("pk({})", hex::encode(from_pubkey.serialize()));
    let from_deposit_id = compute_deposit_id(&from_descriptor);

    let to_secret = derive_secret_key_at_index(&config.seed, config.network, to_key_index)?;
    let to_pubkey = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &to_secret).public_key();
    let to_descriptor = format!("pk({})", hex::encode(to_pubkey.serialize()));
    let to_deposit_id = compute_deposit_id(&to_descriptor);
    let to_deposit_id_hex = hex::encode(to_deposit_id);

    let amount_msats = amount_sats * 1000;

    // Connect to relays
    let nostr_key = config.nostr_key()?;
    let mut transport = NostrTransportBuilder::new(nostr_key);
    for r in &config.relays {
        transport = transport.relay(r);
    }
    let transport = transport.build().await?;

    let network_str = match config.network {
        bitcoin::Network::Bitcoin => "bitcoin",
        bitcoin::Network::Testnet => "testnet",
        bitcoin::Network::Signet => "signet",
        bitcoin::Network::Regtest => "regtest",
        _ => "unknown",
    };

    // Also the relays the two ledgers' own operators name, so that requests reach them.
    for ledger in [from_ledger, to_ledger] {
        let ad = super::operator_ad(&transport, ledger).await?;
        if let Some(relay) = ad.and_then(|ad| ad.relay_url).filter(|r| !config.relays.contains(r)) {
            let _ = transport.add_relay(&relay).await;
        }
    }

    let pays = format!("route of {amount_sats} sats, {from_alias} to {to_alias}");
    let turn = super::sent::Turn::take().await?;
    let wait = std::time::Duration::from_secs(90);
    if !again && super::sent::go_on(&transport, &pays, wait).await? {
        println!("Routed transfer complete!");
        return Ok(());
    }

    // Step 1: Find a courier that bridges both ledgers
    println!("Finding courier...");
    let agent_ads = transport.fetch_agent_advertisements(network_str).await?;
    // The cheapest, as they advertise. The courier's answer says what it really takes.
    let advertised_fee = |ad: &deposits_nostr::AgentAdvertisement| -> Option<u64> {
        let entry = |id: &str| ad.ledgers.iter().find(|l| l.ledger_id == id);
        let (src, dst) = (entry(from_ledger)?, entry(to_ledger)?);
        let part = |bps: u64| (amount_msats as u128 * bps as u128 / 10_000) as u64;
        Some(
            src.fee_in_fixed_msats
                .saturating_add(part(src.fee_in_rate_bps))
                .saturating_add(dst.fee_out_fixed_msats)
                .saturating_add(part(dst.fee_out_rate_bps)),
        )
    };
    let courier = agent_ads
        .iter()
        .filter(|ad| advertised_fee(ad).is_some())
        .min_by_key(|ad| advertised_fee(ad))
        .ok_or_else(|| {
            format!(
                "No courier bridges {} and {}. Run 'discover' to check available couriers.",
                &from_ledger[..8],
                &to_ledger[..8]
            )
        })?;
    println!("  Courier: {}...", &courier.agent_pubkey[..16]);
    println!();

    // Step 2: make up a secret, and ask the courier for a route locked to its hash on both ledgers.
    println!("Requesting route...");
    let mut rng = OsRng;
    let mut preimage = [0u8; 32];
    rng.fill_bytes(&mut preimage);
    let made = std::time::SystemTime::now();
    let hash_hex = {
        use bitcoin::hashes::{sha256, Hash};
        hex::encode(sha256::Hash::hash(&preimage).to_byte_array())
    };
    let route_req = serde_json::json!({
        "source_ledger": from_ledger,
        "dest_ledger": to_ledger,
        "dest_deposit_id": to_deposit_id_hex,
        "amount_msats": amount_msats,
        "lock_type": "htlc",
        "hash": hash_hex,
    });

    let req_id = transport
        .request_agent(
            &courier.agent_pubkey,
            &"0".repeat(64),
            "request_route",
            route_req,
        )
        .await?;
    let route_resp = transport.wait_for_response(&req_id, 15000).await?;
    if !route_resp.success {
        return Err(format!(
            "Courier rejected route: {}",
            route_resp.error.unwrap_or_default()
        )
        .into());
    }

    let result = route_resp
        .result
        .ok_or("Missing result in route response")?;
    let courier_deposit_id_hex = result["courier_deposit_id"]
        .as_str()
        .ok_or("Missing courier_deposit_id in response")?;
    let courier_deposit_id = hex::decode(courier_deposit_id_hex)?;
    if courier_deposit_id.len() != 16 {
        return Err("Invalid courier_deposit_id length".into());
    }
    let mut dest_id = [0u8; 16];
    dest_id.copy_from_slice(&courier_deposit_id);

    println!("  Courier deposit: {}", courier_deposit_id_hex);
    let forward = match result["forward_amount_msats"].as_u64() {
        Some(f) if f <= amount_msats => f,
        Some(f) => return Err(format!("the courier offers {f} msats of {amount_msats}").into()),
        None => amount_msats.saturating_sub(advertised_fee(courier).unwrap_or(0)),
    };
    let route_fee = amount_msats - forward;
    println!("  Route fee: {route_fee} msats; '{to_alias}' receives {forward} msats");
    println!();

    // Step 3: Lock transfer to courier
    println!("Locking transfer to courier...");

    transport.set_response_ledger_filter(vec![from_ledger.to_string(), to_ledger.to_string()]);
    let clock = super::clock(&transport, from_ledger, &from_deposit_id).await?;
    let block_height = clock.tip;
    let timeout = block_height + 288;

    // Only a lock pending on the destination ledger's verified chain is revealed against: one that
    // cannot be read is found out before anything is locked.
    let to_view = super::ledger_view(&transport, to_ledger).await;
    to_view.require("reveal against a lock on it")?;
    // The source operator's word for the height would let a lock about to lapse pass for leg 2.
    let seen = |v: &super::view::LedgerView| v.last().map_or(0, |u| u.block_height);
    let dest_height = match super::operator_ad(&transport, to_ledger).await {
        Ok(Some(ad)) => super::fresh_block(&ad, super::unix_now()),
        _ => 0,
    };
    let locked_at = block_height.max(dest_height).max(seen(&to_view));

    let from_view = super::ledger_view(&transport, from_ledger).await;
    let operator_fee = transfer_fee(&from_view, &from_deposit_id, amount_msats);
    let asked = [("the courier", route_fee), ("the ledger", operator_fee)];
    let bill = super::Bill { payment: amount_msats, arrives: forward, asked: &asked };
    super::locks::LockTerms {
        amount_msats,
        operator_fee_msats: operator_fee,
        bill: &bill,
        tip: block_height,
        timeout,
    }
    .agree(&lock_opts)?;

    let completion_script = format!("sha256({hash_hex})");
    let mut transfer_nonce = [0u8; 32];
    rng.fill_bytes(&mut transfer_nonce);
    let mut transfer_id = [0u8; 32];
    rng.fill_bytes(&mut transfer_id);

    // From the payment itself, as every lock of ours; and the operator says how far its chain goes, or
    // nothing is signed (`current_view`).
    let op_nonce = super::sent::fresh_nonce(
        &transport, config.network, from_ledger, &from_deposit_id, &from_secret,
        super::sent::Paying::Hash(&hash_hex), false,
    )
    .await?;
    // It lands soon or not at all: the courier will not wait for it.
    let op_expiry = clock.op_expiry.min(block_height + crate::forward::LEG2_LANDS_WITHIN);
    let proto = deposits_core::messages::LedgerOperation::TransferLock {
        transfer_nonce,
        source_deposit_id: from_deposit_id,
        destination_deposit_id: dest_id,
        amount: amount_msats,
        fee: operator_fee,
        completion_script: completion_script.clone(),
        timeout_height: timeout,
        transfer_id,
        nonce: op_nonce,
        expiry: op_expiry,
        witness: deposits_core::types::DescriptorWitness::new(),
        commitment: None,
    };
    let signed = bill.sign(proto, &from_secret)?;
    let signature_bytes = match &signed {
        deposits_core::messages::LedgerOperation::TransferLock { witness, .. } => {
            witness.stack[0].clone()
        }
        _ => unreachable!("sign_op preserves variant"),
    };

    let lock_params = serde_json::json!({
        "transfer_nonce": hex::encode(transfer_nonce),
        "source_deposit_id": hex::encode(from_deposit_id),
        "destination_deposit_id": courier_deposit_id_hex,
        "amount": amount_msats,
        "fee": operator_fee,
        "completion_script": completion_script,
        "timeout_height": timeout,
        "transfer_id": hex::encode(transfer_id),
        "op_nonce": op_nonce,
        "op_expiry": op_expiry,
        "signature": hex::encode(&signature_bytes),
    });

    // What was agreed, all of it: the recipient, the amount the courier's fees leave, the very script,
    // and a timeout that leaves the completion time to land. A courier that locks 1 msat, or a lock about
    // to lapse, would otherwise take our lock with what we reveal.
    let plan = super::sent::Plan {
        ledger: to_ledger.to_string(),
        lock: super::locks::AgreedLock::forwarded(to_deposit_id, completion_script, forward, locked_at, timeout),
        preimage,
        made,
    };
    let what = format!("{pays}, by courier");
    let sent = super::sent::Sent::keep_request(
        from_ledger, &signed, what, &pays, "transfer_lock", lock_params, Some(plan),
    )?;
    drop(turn);
    super::sent::finish(&transport, sent, wait).await?;

    println!();
    println!("Routed transfer complete!");
    println!(
        "  {} sats sent from {} to {} via courier",
        amount_sats, from_alias, to_alias
    );
    println!("  Fee: {} msats ({} sats)", route_fee, route_fee / 1000);
    Ok(())
}

/// Spread funds across multiple operators by opening deposits
///
/// Usage: deposits-wallet spread <amount_sats> [--count N] --relay <url> [--relay <url>...]
pub async fn spread_deposits(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut amount_sats: Option<u64> = None;
    let mut count: usize = 0; // 0 = all discovered operators
    let mut config_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--count" if i + 1 < args.len() => {
                count = args[i + 1].parse()?;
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
                if amount_sats.is_none() {
                    amount_sats = Some(args[i].parse()?);
                }
            }
        }
        i += 1;
    }

    let total_sats = amount_sats
        .ok_or("Usage: deposits-wallet spread <amount_sats> [--count N] --relay <url>")?;
    let config = parse_config(&config_args)?;

    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    let network_str = match config.network {
        bitcoin::Network::Bitcoin => "bitcoin",
        bitcoin::Network::Testnet => "testnet",
        bitcoin::Network::Signet => "signet",
        bitcoin::Network::Regtest => "regtest",
        _ => "unknown",
    };

    // Discover operators
    println!("Discovering operators...");
    let nostr_key = config.nostr_key()?;
    let mut transport = NostrTransportBuilder::new(nostr_key);
    for r in &config.relays {
        transport = transport.relay(r);
    }
    let transport = transport.build().await?;

    let ads = transport.fetch_ledger_advertisements(network_str).await?;
    if ads.is_empty() {
        return Err("No operators found. Check relay connectivity.".into());
    }

    // One ledger per operator, as the ledgers' own chains and operators name them.
    let mut seen = std::collections::HashSet::new();
    let mut targets = Vec::new();
    for ad in &ads {
        if count > 0 && targets.len() == count {
            break;
        }
        if !seen.insert(ad.ledger_id.clone()) {
            continue;
        }
        if let Some(ad) = super::operator_ad(&transport, &ad.ledger_id).await? {
            if seen.insert(ad.operator_pubkey.clone()) {
                targets.push(ad);
            }
        }
    }
    if targets.is_empty() {
        return Err("None of the ledgers advertised could be verified.".into());
    }

    let n = targets.len();
    let per_deposit = total_sats / n as u64;
    let remainder = total_sats % n as u64;

    println!("  Found {} operators", n);
    println!(
        "  Spreading {} sats across {} deposits ({} sats each)",
        total_sats, n, per_deposit
    );
    println!();

    // Load existing deposits to avoid duplicates and generate aliases
    let deposits_file = config.data_dir.join("deposits.json");
    let existing: Vec<serde_json::Value> = if deposits_file.exists() {
        serde_json::from_str(&std::fs::read_to_string(&deposits_file)?)?
    } else {
        Vec::new()
    };

    let existing_ledgers: std::collections::HashSet<String> = existing
        .iter()
        .filter_map(|d| {
            d.get("ledger_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .collect();

    let mut opened = 0;
    let mut skipped = 0;

    for (idx, ad) in targets.iter().enumerate() {
        let name = ad.operator_name.as_deref().unwrap_or("unknown");
        let ledger_id = &ad.ledger_id;

        if existing_ledgers.contains(ledger_id) {
            println!(
                "  {} ({}...): already have deposit, skipping",
                name,
                &ledger_id[..8]
            );
            skipped += 1;
            continue;
        }

        let deposit_amount = if idx == 0 {
            per_deposit + remainder
        } else {
            per_deposit
        };
        let alias = format!("{}-{}", name.to_lowercase(), &ledger_id[..4]);

        println!(
            "  {} ({}...): opening {} sats as '{}'...",
            name,
            &ledger_id[..8],
            deposit_amount,
            alias
        );

        // Shared config args — operator's relay first (where they
        // listen for requests), then user's relays as fallback.
        let mut shared_args: Vec<String> = Vec::new();
        if let Some(ref relay_url) = ad.relay_url {
            shared_args.push("--relay".to_string());
            shared_args.push(relay_url.clone());
        }
        for r in &config.relays {
            if ad.relay_url.as_deref() != Some(r.as_str()) {
                shared_args.push("--relay".to_string());
                shared_args.push(r.clone());
            }
        }
        shared_args.push("--seed".to_string());
        shared_args.push(hex::encode(config.seed));
        shared_args.push("--network".to_string());
        shared_args.push(network_str.to_string());
        shared_args.push("--data-dir".to_string());
        shared_args.push(config.data_dir.to_string_lossy().to_string());

        // Step 1: create the empty deposit account.
        let mut open_args: Vec<String> =
            vec![ledger_id.clone(), "--alias".to_string(), alias.clone()];
        open_args.extend_from_slice(&shared_args);

        if let Err(e) = open_new_deposit(&open_args).await {
            eprintln!("    Failed to open: {}", e);
            continue;
        }

        // Step 2: request an on-chain funding address via make_offer.
        // Failures here leave the account created but unfunded —
        // recoverable with a manual `offer` command.
        let mut offer_args: Vec<String> = vec![alias, deposit_amount.to_string()];
        offer_args.extend_from_slice(&shared_args);

        if let Err(e) = add_offer(&offer_args).await {
            eprintln!("    Opened, but offer failed: {}", e);
            continue;
        }
        opened += 1;
    }

    println!();
    println!(
        "Spread complete: {} opened, {} skipped (existing)",
        opened, skipped
    );
    if opened > 0 {
        println!();
        println!("Fund the deposits with on-chain transactions or 'offer' commands.");
        println!("Use 'list' to see deposit addresses and 'sync' to update balances.");
    }
    Ok(())
}

/// Create a Lightning invoice for a deposit
/// The operator's LDK sidecar creates the invoice, payment credits the deposit
pub async fn make_invoice(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut alias: Option<String> = None;
    let mut amount_sats: Option<u64> = None;
    let mut description: Option<String> = None;
    let mut config_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--description" | "-d" if i + 1 < args.len() => {
                description = Some(args[i + 1].clone());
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
                } else if amount_sats.is_none() {
                    amount_sats = Some(args[i].parse()?);
                }
            }
        }
        i += 1;
    }

    let alias =
        alias.ok_or("Usage: deposits-wallet make_invoice <alias> <amount_sats> --relay <url>")?;
    let amount_sats = amount_sats.ok_or("Missing amount")?;
    let config = parse_config(&config_args)?;

    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    // Look up deposit by alias
    let deposits_file = config.data_dir.join("deposits.json");
    if !deposits_file.exists() {
        return Err("No deposits found. Use 'open' to create a deposit first.".into());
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

    let (descriptor, _deposit_id_hex) = deposit_record_identity(deposit)
        .ok_or("Deposit record missing descriptor / deposit_pubkey — re-open this deposit")?;

    // Use nostr identity key for transport
    let nostr_key = config.nostr_key()?;

    let transport = NostrTransportBuilder::new(nostr_key)
        .relay(&config.relays[0])
        .build()
        .await?;

    let request_params = serde_json::json!({
        "descriptor": descriptor,
        "amount_sats": amount_sats,
        "description": description.unwrap_or_else(|| format!("Deposit to {}", alias)),
    });

    let deposit_id = deposits_core::types::compute_deposit_id(&descriptor);
    super::quorum_still_sits(&transport, ledger_id, &deposit_id, super::view::Paying::Invoice).await?;
    println!("Requesting Lightning invoice...");
    println!("  Alias: {}", alias);
    println!("  Amount: {} sats", amount_sats);

    let request_id = transport
        .request(ledger_id, "make_invoice", request_params)
        .await?;

    // Wait for response using real-time subscription
    match transport.wait_for_response(&request_id, 60000).await {
        Ok(response) => {
            if response.success {
                if let Some(result) = &response.result {
                    if let Some(invoice) = result.get("invoice").and_then(|v| v.as_str()) {
                        println!();
                        println!("{}", invoice);
                        return Ok(());
                    }
                }
                Err("Response missing invoice".into())
            } else {
                let error = response.error.as_deref().unwrap_or("Unknown error");
                Err(format!("Invoice request failed: {}", error).into())
            }
        }
        Err(e) => Err(format!("Timeout waiting for operator response: {}", e).into()),
    }
}

/// Pay a Lightning invoice from a deposit
/// The operator's LDK sidecar pays the invoice, debiting the deposit
pub async fn pay_invoice(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut alias: Option<String> = None;
    let mut invoice: Option<String> = None;
    let mut config_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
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
                } else if invoice.is_none() {
                    invoice = Some(args[i].clone());
                }
            }
        }
        i += 1;
    }

    let alias = alias.ok_or("Usage: deposits-wallet pay_invoice <alias> <bolt11> --relay <url>")?;
    let invoice = invoice.ok_or("Missing bolt11 invoice")?;
    let config = parse_config(&config_args)?;

    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    // Look up deposit by alias
    let deposits_file = config.data_dir.join("deposits.json");
    if !deposits_file.exists() {
        return Err("No deposits found. Use 'open' to create a deposit first.".into());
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

    // Get key for signing
    let key_index = deposit
        .get("key_index")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;

    let secret_key = derive_secret_key_at_index(&config.seed, config.network, key_index)?;
    let secp = Secp256k1::new();
    let keypair = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &secret_key);

    // Use nostr identity key for transport
    let nostr_key = config.nostr_key()?;

    // Parse the bolt11 invoice to extract payment_hash and amount
    use lightning_invoice::Bolt11Invoice;
    use std::str::FromStr;

    let parsed_invoice = Bolt11Invoice::from_str(&invoice)
        .map_err(|e| format!("Invalid bolt11 invoice: {:?}", e))?;

    let payment_hash = parsed_invoice.payment_hash();
    let mut payment_hash_bytes = [0u8; 32];
    payment_hash_bytes.copy_from_slice(payment_hash.as_ref());

    let amount_msats = parsed_invoice
        .amount_milli_satoshis()
        .ok_or("Invoice has no amount")?;

    // Source descriptor of truth from the deposit record.
    let (descriptor, deposit_id_hex) = deposit_record_identity(deposit)
        .ok_or("Deposit record missing descriptor / deposit_pubkey — re-open this deposit")?;
    let deposit_id_bytes =
        hex::decode(&deposit_id_hex).map_err(|e| format!("Bad stored deposit_id: {}", e))?;
    let mut deposit_id = [0u8; 16];
    deposit_id.copy_from_slice(&deposit_id_bytes);

    // Sign the dep-17 operation preimage. The wallet picks `nonce`
    // (timestamp-derived; any unique-within-window value works under the
    // seen_nonces replay rule) and `expiry` (chain-tip + margin; sender
    // currently picks a far-future placeholder since the wallet doesn't yet
    // plumb chain-tip access — TODO: thread chain-tip and pick `tip + 144`
    // once the wallet wraps a sync source).
    //
    // The witness ends up being whatever satisfies the descriptor — for pk(...)
    // it's a single 64-byte ECDSA compact signature over the dep-17 sighash
    // (matching what Dep16Authorizer's EcdsaVerifier checks against).
    let transport = NostrTransportBuilder::new(nostr_key)
        .relay(&config.relays[0])
        .build()
        .await?;

    // Signed once: a second lock for the same hash would be a second payment.
    let hash_hex = hex::encode(payment_hash_bytes);
    let turn = super::sent::Turn::take().await?;
    let earlier = super::sent::earlier(
        &transport, &config, ledger_id, &hash_hex, "pay_invoice", Some(&deposit_id),
    )
    .await?;
    let instead = earlier.as_ref().and_then(|e| e.replaces(ledger_id, &deposit_id));
    let again = |sent: super::sent::Sent| {
        println!("This invoice was sent before and is not settled: sending the same request again.");
        sent
    };
    let sent = if let Some(e) = earlier.as_ref().filter(|_| instead.is_none()) {
        again(e.sent.clone())
    } else {
        // Fee budget on TOP of the invoice amount: the LN routing reserve plus the
        // operator's service margin. The operator caps its routing at this and
        // keeps the spread (fee − actual_routing); a payment that can't route under
        // it fails and we're refunded. We sign it into the dep-17 preimage so the
        // operator can't inflate it.
        //
        // Pre-flight: ask the operator to quote a real routing estimate (DEP-10
        // §Pay). Fund `total_fee_msats` + a 20% safety buffer (the graph estimate is
        // optimistic vs live liquidity). Fall back to a flat 1% (min 1 sat) if the
        // quote round-trip fails so a pay never blocks on an unanswered quote.
        let quoted_total: Option<u64> = {
            let qp = serde_json::json!({ "invoice": invoice });
            match transport.request(ledger_id, "quote_invoice", qp).await {
                Ok(rid) => match transport.wait_for_response(&rid, 30_000).await {
                    Ok(resp) if resp.success => resp
                        .result
                        .as_ref()
                        .and_then(|r| r.get("total_fee_msats"))
                        .and_then(|v| v.as_u64()),
                    _ => None,
                },
                Err(_) => None,
            }
        };
        let fee_msats = match quoted_total {
            Some(total) => {
                let buffered = total.saturating_add(total / 5);
                println!(
                    "  Quote: ~{} msats routing+margin (+20% buffer = {})",
                    total, buffered
                );
                buffered.max(1000)
            }
            None => {
                let h = (amount_msats / 100).max(1000);
                println!("  Quote unavailable — using {} msat heuristic budget", h);
                h
            }
        };

        // Sent before for no less: the same again. For less: this one in its place.
        let had = earlier.as_ref().and_then(|e| e.asked("pay_invoice", "fee_msats")?.as_u64());
        if let Some(e) = earlier.as_ref().filter(|_| had.is_some_and(|had| had >= fee_msats)) {
            again(e.sent.clone())
        } else {
            let clock = super::clock(&transport, ledger_id, &deposit_id).await?;
            let (op_nonce, op_expiry) = match &instead {
                Some(i) => {
                    println!("  This takes the place of the request sent before: the ledger takes one of the two.");
                    (i.nonce, i.expiry)
                }
                None => {
                    let paying = super::sent::Paying::Hash(&hash_hex);
                    let nonce = super::sent::fresh_nonce(
                        &transport, config.network, ledger_id, &deposit_id, &keypair.secret_key(), paying, false,
                    )
                    .await?;
                    (nonce, clock.op_expiry)
                }
            };
            let proto = deposits_core::messages::LedgerOperation::InvoiceLock {
                deposit_id,
                amount: amount_msats,
                payment_id: payment_hash_bytes,
                sequence_number: 0, // operator picks; not bound by dep-17 preimage
                nonce: op_nonce,
                expiry: op_expiry,
                // Not bound by the dep-17 preimage and set by the operator on the real
                // op; this local copy only computes the witness sighash.
                timeout_height: None,
                fee: Some(fee_msats),
                witness: deposits_core::types::DescriptorWitness::new(),
                commitment: None,
            };
            let asked = [("the operator's Lightning route", fee_msats)];
            let bill = super::Bill { payment: amount_msats, arrives: amount_msats, asked: &asked };
            let signed = bill.sign(proto, &keypair.secret_key())?;
            let witness = match &signed {
                deposits_core::messages::LedgerOperation::InvoiceLock { witness, .. } => witness.clone(),
                _ => unreachable!("sign_op preserved the variant"),
            };

            let request_params = serde_json::json!({
                "descriptor": descriptor,
                "invoice": invoice,
                "payment_hash": hex::encode(payment_hash_bytes),
                "amount_msats": amount_msats,
                "fee_msats": fee_msats,
                "nonce": op_nonce,
                "expiry": op_expiry,
                "witness": witness,
            });

            let what = format!("invoice of {amount_msats} msats, payment hash {hash_hex}");
            super::sent::Sent::keep_request(
                ledger_id, &signed, what, &hash_hex, "pay_invoice", request_params, None,
            )?
        }
    };
    drop(turn);
    println!("Paying Lightning invoice...");
    println!("  Alias: {}", alias);
    println!("  Invoice: {}...", &invoice[..40.min(invoice.len())]);
    println!("  Amount: {} msats", amount_msats);
    if let Some(fee) = (sent.request.as_ref()).and_then(|(_, p)| p["fee_msats"].as_u64()) {
        println!("  Fee budget: {fee} msats (routing + operator margin)");
        println!("  Max total: {} msats", amount_msats.saturating_add(fee));
    }

    // The daemon's pay_invoice handler holds the response until LDK
    // resolves the payment (~seconds for typical hops, capped at 60s
    // operator-side). The Kind 20102 success body carries the preimage,
    // which is the on-network proof of payment. 90s timeout here gives
    // the operator's 60s plus relay/round-trip slack.
    match sent.send(&transport, 90_000).await {
        Ok(response) => {
            if response.success {
                println!();
                println!("Payment confirmed!");
                if let Some(result) = &response.result {
                    if let Some(preimage) = result.get("preimage").and_then(|v| v.as_str()) {
                        // All-zero preimage = self-pay shortcut (operator
                        // settled internally without a Lightning hop).
                        // Treat it as "no proof" rather than a real preimage.
                        if preimage.chars().all(|c| c == '0') {
                            println!(
                                "  preimage: (operator settled internally; \
                                 no Lightning preimage)"
                            );
                        } else {
                            println!("  preimage:     {}", preimage);
                        }
                    }
                }
                println!("  payment_hash: {}", hex::encode(payment_hash_bytes));
                Ok(())
            } else {
                let error = response.error.as_deref().unwrap_or("Unknown error");
                // "still reconciling — do not retry" is a pending success (the
                // recipient is credited; the operator settles the source-side
                // fulfill async), not a failure. Label it accordingly.
                if error.contains("reconcil") || error.contains("do not retry") {
                    println!("  payment sent — settling on the operator; run `deposits-wallet sync` shortly to confirm.");
                    Ok(())
                } else {
                    Err(format!("The operator did not pay it: {error}. {}", super::sent::AGAIN).into())
                }
            }
        }
        Err(e) => Err(format!("The payment is not confirmed ({e}). {}", super::sent::AGAIN).into()),
    }
}

/// Show transaction history for a deposit
pub async fn show_history(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::tlv::TlvDecode;

    let mut alias: Option<String> = None;
    let mut config_args: Vec<String> = Vec::new();

    // Forward flag values to parse_config: when we see "--foo" we
    // also forward the next token if it doesn't itself start with
    // "--". This is the same shape `wallet_cli/deposit.rs::open_new_deposit`
    // uses; the simpler "skip non-flag tokens after the alias" loop
    // dropped flag values silently and `--data-dir <path>` got eaten.
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.starts_with("--") {
            config_args.push(a.clone());
            if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                config_args.push(args[i + 1].clone());
                i += 1;
            }
        } else if alias.is_none() {
            alias = Some(a.clone());
        }
        i += 1;
    }

    let alias = alias.ok_or("Usage: deposits-wallet history <alias> --relay <url>")?;
    let config = parse_config(&config_args)?;
    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    // Look up deposit by alias
    let deposits_file = config.data_dir.join("deposits.json");
    if !deposits_file.exists() {
        return Err("No deposits found. Use 'open' to create a deposit first.".into());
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
        .ok_or("Invalid deposit record: missing ledger_id")?
        .to_string();

    let (_, deposit_id_hex) = deposit_record_identity(deposit)
        .ok_or("Deposit record missing descriptor / deposit_pubkey — re-open this deposit")?;
    let deposit_id_bytes =
        hex::decode(&deposit_id_hex).map_err(|e| format!("Bad stored deposit_id: {}", e))?;
    let mut my_deposit_id = [0u8; 16];
    my_deposit_id.copy_from_slice(&deposit_id_bytes);

    println!("Transaction History: {}", alias);
    println!("====================");
    println!("  ledger:      {}", ledger_id);
    println!("  deposit_id:  {}", deposit_id_hex);
    println!();

    // Connect, learn the operator's signing pubkey from the ad, then
    // pull only the Kind 9100 updates tagged for this deposit (#i) on
    // this ledger (#d) AND signed by the operator. Keeps the relay
    // round-trip + client-side decode work proportional to the size
    // of the deposit's history, not the size of the ledger.
    let nostr_key = config.nostr_key()?;
    let transport = NostrTransportBuilder::new(nostr_key)
        .relay(&config.relays[0])
        .build()
        .await?;

    // History is the ledger's verified chain, and nothing else: a relay returns whatever anyone
    // published under the ledger's tag, whatever author filter it was asked to apply.
    let view = super::whole_ledger_view(&transport, &ledger_id).await;
    view.require("show a history of it")?;
    println!("Ledger {}...: {}", &ledger_id[..16], view.standing());
    let updates: Vec<deposits_core::SignedLedgerUpdate> = view
        .updates_where(|op| {
            op.affected_deposit_ids()
                .iter()
                .any(|d| hex::encode(d) == deposit_id_hex)
        })?
        .into_iter()
        .map(|(u, _)| u)
        .collect();

    if updates.is_empty() {
        println!("(no operations recorded for this deposit yet)");
        return Ok(());
    }

    println!("{:>5}  {:<18} {:>14}  detail", "seq", "op", "amount");
    println!("{}", "-".repeat(70));

    let mut net_msat: i128 = 0;
    for update in &updates {
        let op = match LedgerOperation::tlv_decode(&update.message) {
            Ok(op) => op,
            Err(_) => {
                // Malformed body — show the seq + raw type so the user
                // knows there's a gap rather than silently dropping it.
                println!(
                    "{:>5}  {:<18} {:>14}  (TLV decode failed)",
                    update.sequence_number,
                    format!("type=0x{:04X}", update.message_type),
                    "?"
                );
                continue;
            }
        };
        let row = describe_op(&op, &my_deposit_id);
        let amount_str = match row.delta_msat {
            Some(0) => "—".to_string(),
            Some(d) => format_signed_msat_as_sats(d),
            None => "—".to_string(),
        };
        if let Some(d) = row.delta_msat {
            net_msat = net_msat.saturating_add(d as i128);
        }
        println!(
            "{:>5}  {:<18} {:>14}  {}",
            update.sequence_number, row.label, amount_str, row.detail
        );
    }

    println!();
    let net_sats = (net_msat / 1000) as i64;
    println!(
        "  Net (sum of credits − debits, fees included): {:+} sats",
        net_sats
    );
    println!(
        "  Note: this is a transcript of ledger ops, not a current balance — \
         use `deposits-wallet balance` for that."
    );

    Ok(())
}

/// One row of `history` output. `delta_msat` is signed (positive
/// = credit to this deposit, negative = debit). `None` means the op
/// affects the deposit but doesn't move money (e.g. `DepositOpen`,
/// `FeeChange`, `DepositKeyRotate`).
struct HistoryRow {
    label: String,
    delta_msat: Option<i64>,
    detail: String,
}

/// Map a `LedgerOperation` to a single history row from this deposit's
/// perspective. Fee semantics:
///   - InvoiceLock / OnchainLock / TransferLock outbound: `-amount`
///     (the operator deducts the lock from the deposit immediately;
///     fees are debited at fulfill time).
///   - InvoiceFulfill / OnchainFulfill: 0 (the lock already debited;
///     fulfill is a status transition).
///   - InvoiceFail / OnchainFail / TransferFail (refund): `+amount`
///     (the lock is released back to the deposit).
///   - InvoiceCredit / OnchainCredit / TransferLock inbound: `+amount`.
///   - FeeCollect: `-amount`.
fn describe_op(op: &deposits_core::messages::LedgerOperation, me: &[u8; 16]) -> HistoryRow {
    use deposits_core::messages::LedgerOperation as L;

    fn row(label: &str, delta: Option<i64>, detail: String) -> HistoryRow {
        HistoryRow {
            label: label.to_string(),
            delta_msat: delta,
            detail,
        }
    }

    match op {
        L::DepositOpen { .. } => row("DepositOpen", None, "account opened".to_string()),
        L::DepositClose { .. } => row("DepositClose", None, "account closed".to_string()),
        L::QuorumUpgrade {
            new_protocol_version,
        } => row(
            "QuorumUpgrade",
            None,
            format!("consensus ruleset → {}", new_protocol_version),
        ),
        L::FeeChange { .. } => row("FeeChange", None, "fee schedule updated".to_string()),
        L::DepositKeyRotate { .. } => row(
            "DepositKeyRotate",
            None,
            "depositor key rotated".to_string(),
        ),
        L::ExitRequest { amount, .. } => row(
            "ExitRequest",
            None,
            format!(
                "exit of {} msat requested (locked until the next rotation)",
                amount
            ),
        ),
        L::ExitCancel { .. } => row("ExitCancel", None, "exit request cancelled".to_string()),
        L::DormancyNotice {
            rotation_height, ..
        } => row(
            "DormancyNotice",
            None,
            format!("dormancy bucket settles at block {}", rotation_height),
        ),
        L::MigrationCredit { .. } => row(
            "MigrationCredit",
            None,
            "dormancy migration credited".to_string(),
        ),
        L::ObligationRecord { .. } => row(
            "ObligationRecord",
            None,
            "dangling migration recorded".to_string(),
        ),
        L::DormancyAccept { accepted_total, .. } => row(
            "DormancyAccept",
            None,
            format!("migration of up to {} msat accepted", accepted_total),
        ),

        L::OnchainLock {
            amount,
            destination_address,
            ..
        } => row(
            "OnchainLock",
            Some(-(*amount as i64)),
            format!("→ {} (locked for withdrawal)", short(destination_address)),
        ),
        L::OnchainFulfill { txid, .. } => row(
            "OnchainFulfill",
            Some(0),
            format!("txid {}", short(&hex::encode(txid))),
        ),
        L::OnchainFail { .. } => row(
            "OnchainFail",
            // `amount` field absent on OnchainFail in the current schema;
            // surfaced as 0 since the corresponding lock's debit was
            // already reflected and the wallet doesn't track refunds
            // separately yet.
            Some(0),
            "withdrawal failed".to_string(),
        ),
        L::OnchainCredit { amount, txid, .. } => row(
            "OnchainCredit",
            Some(*amount as i64),
            format!("from txid {}", short(&hex::encode(txid))),
        ),

        L::InvoiceLock {
            amount, payment_id, ..
        } => row(
            "InvoiceLock",
            Some(-(*amount as i64)),
            format!("payment_hash {}", short(&hex::encode(payment_id))),
        ),
        L::InvoiceFulfill {
            payment_id,
            preimage,
            ..
        } => {
            let detail = if *preimage == [0u8; 32] {
                format!(
                    "payment_hash {} (settled internally; no preimage)",
                    short(&hex::encode(payment_id))
                )
            } else {
                format!(
                    "payment_hash {}, preimage {}",
                    short(&hex::encode(payment_id)),
                    short(&hex::encode(preimage))
                )
            };
            row("InvoiceFulfill", Some(0), detail)
        }
        L::InvoiceFail { payment_id, .. } => row(
            "InvoiceFail",
            Some(0),
            format!("payment_hash {} (failed)", short(&hex::encode(payment_id))),
        ),
        L::InvoiceCredit {
            amount,
            payment_hash,
            ..
        } => row(
            "InvoiceCredit",
            Some(*amount as i64),
            format!(
                "payment_hash {} ({} msats)",
                short(&hex::encode(payment_hash)),
                amount
            ),
        ),

        L::TransferLock {
            amount,
            fee,
            source_deposit_id,
            destination_deposit_id,
            transfer_id,
            ..
        } => {
            let id_short = short(&hex::encode(transfer_id));
            if source_deposit_id == me {
                let total = (*amount as i64).saturating_add(*fee as i64);
                row(
                    "TransferLock (out)",
                    Some(-total),
                    format!(
                        "→ {} (transfer_id {}, fee {} msats)",
                        short(&hex::encode(destination_deposit_id)),
                        id_short,
                        fee
                    ),
                )
            } else if destination_deposit_id == me {
                row(
                    "TransferLock (in)",
                    // Inbound lock isn't yet creditable — the destination
                    // sees the credit on TransferComplete. Show as 0 so
                    // we don't double-count.
                    Some(0),
                    format!(
                        "← {} (transfer_id {}, pending complete)",
                        short(&hex::encode(source_deposit_id)),
                        id_short
                    ),
                )
            } else {
                // Operator broadcast tagged us via `#i` but neither
                // side matches — shouldn't normally happen, log raw.
                row(
                    "TransferLock",
                    Some(0),
                    format!("transfer_id {} (no side matched)", id_short),
                )
            }
        }
        L::TransferComplete { transfer_id, .. } => row(
            "TransferComplete",
            // Settlement of an inbound lock = credit. We don't have the
            // amount here; the relay can correlate via transfer_id.
            // Conservative: show as 0; the user sees the matching
            // TransferLock inbound row above.
            Some(0),
            format!("transfer_id {}", short(&hex::encode(transfer_id))),
        ),
        L::TransferFail { transfer_id, .. } => row(
            "TransferFail",
            Some(0),
            format!(
                "transfer_id {} (refunded to source)",
                short(&hex::encode(transfer_id))
            ),
        ),

        L::FeeCollect { amount, .. } => row(
            "FeeCollect",
            Some(-(*amount as i64)),
            format!("operator fee ({} msats)", amount),
        ),

        // Ledger-wide ops that the relay tagged with our #i for some
        // reason (rotation membership change, dispute, etc.). Shouldn't
        // normally appear here, but if they do we surface them so the
        // user has the full chain visible.
        L::LedgerOpen { .. } => row("LedgerOpen", None, "(ledger event)".to_string()),
        L::QuorumAddMember { .. }
        | L::QuorumRemoveMember { .. }
        | L::QuorumJoin { .. }
        | L::QuorumBegin { .. } => row(
            "QuorumChange",
            None,
            "(quorum membership change)".to_string(),
        ),
        L::DisputeEnter { .. }
        | L::DisputeArmed { .. }
        | L::DisputeAcquire { .. }
        | L::DisputeYield { .. } => row("Dispute", None, "(dispute lifecycle)".to_string()),
        L::DeliveryEmbed { .. } => row("DeliveryEmbed", None, "(delivery proof)".to_string()),
        L::QuorumChallenge { .. } => row("QuorumChallenge", None, "(spend challenge)".to_string()),
        L::QuorumRemoval { .. } => row("QuorumRemoval", None, "(removal)".to_string()),
        L::OperatorSeat { .. } => row("OperatorSeat", None, "(drawn operator seated)".to_string()),
        L::LedgerClose => row("LedgerClose", None, "ledger closed".to_string()),
        L::Batch(ops) => row("Batch", None, format!("{} inner ops", ops.len())),
    }
}

fn short(s: &str) -> String {
    if s.len() <= 12 {
        s.to_string()
    } else {
        format!("{}…", &s[..12])
    }
}

fn format_signed_msat_as_sats(msat: i64) -> String {
    let sign = if msat >= 0 { "+" } else { "-" };
    let abs_sats = (msat.unsigned_abs() / 1000) as f64;
    format!("{}{:.0} sats", sign, abs_sats)
}

/// Happy-path intra-ledger transfer: synthesize preimage, lock, and immediately complete.
///
/// Usage: deposits-wallet send <src_alias> <amount_sats> --to <dst> --relay <url>
///
/// `<dst>` accepts: local alias, 32-char hex deposit_id, or hex prefix.
/// Timeout is derived from the operator's advertised chain tip (no extra round-trip).
pub async fn send(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use bitcoin::hashes::{sha256, Hash};
    use bitcoin::secp256k1::rand::rngs::OsRng;
    use bitcoin::secp256k1::rand::RngCore;
    use deposits_core::types::compute_deposit_id;

    // --again [N]: the Nth payment of the same amount to the same deposit after the first (1 if not said).
    let mut again: u32 = 0;
    let mut args = args.to_vec();
    if let Some(at) = args.iter().position(|a| a == "--again") {
        let n = args.get(at + 1).and_then(|n| n.parse::<u32>().ok());
        again = n.unwrap_or(1).max(1);
        args.drain(at..at + 1 + usize::from(n.is_some()));
    }
    let (lock_opts, args) = super::locks::LockOptions::take(&args)?;
    let mut src_alias: Option<String> = None;
    let mut amount_sats: Option<u64> = None;
    let mut dst_arg: Option<String> = None;
    let mut timeout_blocks: u32 = 144;
    let mut config_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--to" if i + 1 < args.len() => {
                dst_arg = Some(args[i + 1].clone());
                i += 1;
            }
            "--timeout-blocks" if i + 1 < args.len() => {
                timeout_blocks = args[i + 1].parse()?;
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
                if src_alias.is_none() {
                    src_alias = Some(args[i].clone());
                } else if amount_sats.is_none() {
                    amount_sats = Some(args[i].parse()?);
                }
            }
        }
        i += 1;
    }

    let src_alias = src_alias
        .ok_or("Usage: deposits-wallet send <src_alias> <amount_sats> --to <dst> --relay <url>")?;
    let amount_sats = amount_sats.ok_or("Missing amount")?;
    let dst_arg = dst_arg.ok_or("Missing destination. Use --to <alias|deposit_id>")?;
    let config = parse_config(&config_args)?;

    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    let deposits_file = config.data_dir.join("deposits.json");
    if !deposits_file.exists() {
        return Err("No deposits found. Use 'open' to create a deposit first.".into());
    }
    let data = std::fs::read_to_string(&deposits_file)?;
    let deposits: Vec<serde_json::Value> = serde_json::from_str(&data)?;

    let src = deposits
        .iter()
        .find(|d| d.get("alias").and_then(|v| v.as_str()) == Some(&src_alias))
        .ok_or_else(|| format!("No deposit found with alias '{}'", src_alias))?;

    let ledger_id = src
        .get("ledger_id")
        .and_then(|v| v.as_str())
        .ok_or("Invalid deposit record: missing ledger_id")?
        .to_string();

    // Resolve destination: alias, full hex (32 chars), or hex prefix.
    let dest_id: [u8; 16] = {
        if let Some(dest_dep) = deposits
            .iter()
            .find(|d| d.get("alias").and_then(|v| v.as_str()) == Some(&dst_arg))
        {
            // Local alias — compute deposit_id from descriptor.
            let key_index = dest_dep
                .get("key_index")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            let sk = derive_secret_key_at_index(&config.seed, config.network, key_index)?;
            let secp = Secp256k1::new();
            let pk = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk).public_key();
            let descriptor = format!("pk({})", hex::encode(pk.serialize()));
            compute_deposit_id(&descriptor)
        } else {
            // Treat as hex. Accept 32 chars (full) or shorter prefix to match a stored deposit_id.
            let lower = dst_arg.to_lowercase();
            let bytes = hex::decode(&lower)
                .map_err(|_| format!("Destination '{}' is not a known alias or hex", dst_arg))?;
            if bytes.len() == 16 {
                let mut id = [0u8; 16];
                id.copy_from_slice(&bytes);
                id
            } else {
                return Err(format!(
                    "Destination deposit_id must be exactly 32 hex chars (got {})",
                    lower.len()
                )
                .into());
            }
        }
    };

    let nostr_key = config.nostr_key()?;
    let transport = NostrTransportBuilder::new(nostr_key)
        .relay(&config.relays[0])
        .build()
        .await?;
    transport.set_response_ledger_filter(vec![ledger_id.clone()]);

    // Source keypair.
    let src_key_index = src.get("key_index").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let src_sk = derive_secret_key_at_index(&config.seed, config.network, src_key_index)?;
    let secp = Secp256k1::new();
    let src_kp = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &src_sk);
    let src_pk = src_kp.public_key();
    let src_descriptor = format!("pk({})", hex::encode(src_pk.serialize()));
    let source_id = compute_deposit_id(&src_descriptor);

    let amount_msats = amount_sats * 1000;

    // The secret comes from the payment itself, so the same command run again is the same payment: it
    // finds the request it signed, sends it again, and goes on to the end (DEP-04 §Trying again). The
    // payment's number is the user's (--again N), not the list's, so it is the same with the list lost; and
    // a payment that was paid, whose secret is out, is never locked again.
    let ledger_bytes: [u8; 32] =
        (hex::decode(&ledger_id).ok().and_then(|b| b.try_into().ok())).ok_or("not a ledger id")?;
    let preimage = super::sent::secret_for(&src_sk, config.network, &ledger_bytes, &dest_id, amount_msats, again);
    let hash = sha256::Hash::hash(&preimage);
    let hash_hex = hex::encode(hash.as_byte_array());
    let completion_script = format!("sha256({})", hash_hex);

    // Auto-fee from default schedule.
    let fee_msats = {
        let default = deposits_core::types::TransferFeeSchedule::default();
        default
            .fixed_msats
            .saturating_add(amount_msats.saturating_mul(default.rate_bps as u64) / 10_000)
    };

    let turn = super::sent::Turn::take().await?;
    // Without the list, a lock of ours on the ledger that is this very payment is gone on with: its secret
    // is the wallet's to make again. Every term is checked first, and that it is not about to lapse.
    let kept = super::sent::Sent::all().iter().any(|s| s.pays.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(&hash_hex)));
    if !kept {
        let id = hex::encode(source_id);
        let view = super::sent::current_view(&transport, &ledger_id, std::slice::from_ref(&id)).await?;
        let own = super::sent::own_lock(&view, &src_sk, config.network, &ledger_id, &source_id, &dest_id, amount_msats, fee_msats, &hash_hex);
        if let Some((transfer_id, timeout)) = own {
            // How near the timeout is, by the chain: the ledger's newest update can be far behind it.
            let Some((told, by)) = super::told_tip(&transport, &ledger_id, &source_id).await else {
                return Err(format!(
                    "nothing sent: the ledger holds our lock for this payment until block {timeout}, and how near \
                     that is cannot be told: neither an explorer (--esplora) nor its operator says the height"
                )
                .into());
            };
            let tip = told.max(view.height());
            if timeout <= tip.saturating_add(by.margin()) {
                return Err(format!(
                    "nothing sent: the ledger holds our lock for this payment until block {timeout}, too near (block \
                     {tip}, by {}) to reveal its secret, which goes only more than {} blocks before the timeout by that \
                     height; it comes back after it.{}",
                    by.name(),
                    by.margin(),
                    if by == super::Told::Explorer { "" } else { " Name an explorer (--esplora) for a better height." }
                )
                .into());
            }
            drop(turn);
            println!("The ledger holds our lock for this payment (until block {timeout}): going on to the reveal.");
            return reveal(&transport, &ledger_id, transfer_id, preimage, amount_sats, None).await;
        }
    }
    let earlier = super::sent::earlier(&transport, &config, &ledger_id, &hash_hex, "transfer_lock", None).await;
    let earlier = earlier.map_err(|e| match e.to_string() {
        why if why.contains("paid already") => {
            format!("{why}. The same command pays it once: --again {} sends {amount_sats} sats to it once more", again + 1)
        }
        why => why,
    })?;
    let (sent, taken) = if let Some(super::sent::Earlier { sent, taken }) = earlier {
        sent.locks(&dest_id, amount_msats)?;
        println!("This payment was signed before and is not settled: going on with the same request.");
        (sent, taken)
    } else {
        // The operator says how far its chain goes, or nothing is signed (`current_view`).
        let op_nonce = super::sent::fresh_nonce(
            &transport, config.network, &ledger_id, &source_id, &src_sk, super::sent::Paying::Hash(&hash_hex), false,
        )
        .await?;
        let super::clock::Clock { tip, op_expiry } =
            super::clock(&transport, &ledger_id, &source_id).await?;
        let timeout_height = tip.saturating_add(timeout_blocks);
        let asked = [("the ledger", fee_msats)];
        let bill = super::Bill { payment: amount_msats, arrives: amount_msats, asked: &asked };
        let terms = super::locks::LockTerms {
            amount_msats,
            operator_fee_msats: fee_msats,
            bill: &bill,
            tip,
            timeout: timeout_height,
        };
        terms.check(lock_opts.max_blocks)?;

        // transfer_nonce (channel identifier) and transfer_id (application identifier) are
        // wallet-picked; a try again keeps them, with the rest of the request.
        let mut transfer_nonce = [0u8; 32];
        OsRng.fill_bytes(&mut transfer_nonce);
        let mut transfer_id = [0u8; 32];
        OsRng.fill_bytes(&mut transfer_id);
        let proto = deposits_core::messages::LedgerOperation::TransferLock {
            transfer_nonce,
            source_deposit_id: source_id,
            destination_deposit_id: dest_id,
            amount: amount_msats,
            fee: fee_msats,
            completion_script: completion_script.clone(),
            timeout_height,
            transfer_id,
            nonce: op_nonce,
            expiry: op_expiry,
            witness: deposits_core::types::DescriptorWitness::new(),
            commitment: None,
        };
        let signed = deposits_core::signing::sign_op(proto, &src_sk)
            .ok_or("sign_op failed: unsignable variant")?;
        let signature_bytes = match &signed {
            deposits_core::messages::LedgerOperation::TransferLock { witness, .. } => {
                witness.stack[0].clone()
            }
            _ => unreachable!("sign_op preserves variant"),
        };

        println!("Send");
        println!("====");
        println!(
            "  From:     {} ({})",
            src_alias,
            hex::encode(&source_id[..4])
        );
        println!("  To:       {}", hex::encode(dest_id));
        println!("  Amount:   {} sats", amount_sats);
        println!("  Fee:      {} msats", fee_msats);
        println!("  Tip:      block {tip}");
        println!(
            "  Timeout:  block {} (+{} blocks)",
            timeout_height, timeout_blocks
        );
        println!("  Transfer: {}", hex::encode(transfer_id));
        println!();

        let lock_params = serde_json::json!({
            "transfer_nonce": hex::encode(transfer_nonce),
            "source_deposit_id": hex::encode(source_id),
            "destination_deposit_id": hex::encode(dest_id),
            "amount": amount_msats,
            "fee": fee_msats,
            "completion_script": completion_script,
            "timeout_height": timeout_height,
            "transfer_id": hex::encode(transfer_id),
            "op_nonce": op_nonce,
            "op_expiry": op_expiry,
            "signature": hex::encode(&signature_bytes),
        });
        let what = format!("{amount_sats} sats to {}, hash {hash_hex}", hex::encode(dest_id));
        let sent = super::sent::Sent::keep_request(
            &ledger_id, &signed, what, &hash_hex, "transfer_lock", lock_params, None,
        )?
        .ours()?;
        (sent, false)
    };
    drop(turn);
    let transfer_id = sent.locks(&dest_id, amount_msats)?;
    let held_until = sent.held_until.unwrap_or(0);

    // ─── Phase 1: lock ───
    if taken {
        println!("[1/2] The ledger holds the lock already");
    } else {
        println!("[1/2] Locking funds...");
        let lock_resp = sent.send(&transport, 10_000).await.map_err(|e| {
            format!(
                "NOT PAID: {e}. Nothing completes this payment without us. {amount_sats} sats may be held \
                 until block {held_until}; `deposits-wallet sent` tells. {}",
                super::sent::AGAIN
            )
        })?;
        if !lock_resp.success {
            let err = lock_resp.error.as_deref().unwrap_or("unknown");
            return Err(format!("transfer_lock rejected: {}", err).into());
        }
        println!("      locked");
    }

    // ─── Phase 2: reveal preimage ───
    reveal(&transport, &ledger_id, transfer_id, preimage, amount_sats, Some(sent)).await
}

/// `send`'s second half: the secret of our lock `transfer_id`, which `sent` keeps if it was kept.
async fn reveal(
    transport: &deposits_nostr::NostrTransport,
    ledger_id: &str,
    transfer_id: [u8; 32],
    preimage: [u8; 32],
    amount_sats: u64,
    sent: Option<super::sent::Sent>,
) -> Result<(), Box<dyn std::error::Error>> {
    use super::WalletRequests;
    let complete_params = serde_json::json!({
        "transfer_id": hex::encode(transfer_id),
        "preimage": hex::encode(preimage),
    });

    println!("[2/2] Revealing preimage...");
    let sent = sent.map(|s| s.told_now()).transpose()?;
    let complete_req_id = transport
        .request(&ledger_id, "transfer_complete", complete_params)
        .await?;
    let complete_resp = transport
        .wait_for_response(&complete_req_id, 10_000)
        .await
        .map_err(|e| {
            format!(
                "Timeout waiting for complete response: {e}. {} The same command again goes on with this \
                 payment, and pays it once.",
                super::sent::ASK
            )
        })?;
    drop(sent);
    if !complete_resp.success {
        let err = complete_resp.error.as_deref().unwrap_or("unknown");
        return Err(format!("transfer_complete rejected: {}", err).into());
    }
    println!("      completed");
    println!();
    println!("Sent {} sats.", amount_sats);

    Ok(())
}

/// Receive over Lightning via an HTLC bridge (DEP-10 §Receive).
///
/// The wallet picks the preimage; the bridge can never claim the upstream
/// payment without the wallet first being credited on-ledger. Flow:
///   1. generate r, H = sha256(r)
///   2. issue_hold_invoice to the bridge → BOLT-11 (printed for the payer)
///   3. wait for the bridge's TransferLock paying our deposit, gated on H
///   4. transfer_complete revealing r → deposit credited
///
/// Usage: deposits-wallet bridge-receive <alias> <amount_sats>
///          --bridge <bridge_pubkey_hex> --relay <url> [--timeout-secs N]
pub async fn bridge_receive(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use bitcoin::secp256k1::rand::{rngs::OsRng, RngCore};
    use deposits_core::types::compute_deposit_id;

    let mut alias: Option<String> = None;
    let mut amount_sats: Option<u64> = None;
    let mut bridge_pk: Option<String> = None;
    let mut timeout_secs: u64 = 180;
    let mut config_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bridge" if i + 1 < args.len() => {
                bridge_pk = Some(args[i + 1].clone());
                i += 1;
            }
            "--timeout-secs" if i + 1 < args.len() => {
                timeout_secs = args[i + 1].parse()?;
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
                } else if amount_sats.is_none() {
                    amount_sats = Some(args[i].parse()?);
                }
            }
        }
        i += 1;
    }

    let alias = alias.ok_or(
        "Usage: deposits-wallet bridge-receive <alias> <amount_sats> --bridge <pubkey> --relay <url>",
    )?;
    let amount_sats = amount_sats.ok_or("Missing amount")?;
    let bridge_pk = bridge_pk.ok_or("Missing --bridge <bridge_pubkey_hex>")?;
    let config = parse_config(&config_args)?;
    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    // Load the receiving deposit.
    let deposits_file = config.data_dir.join("deposits.json");
    let data = std::fs::read_to_string(&deposits_file)?;
    let deposits: Vec<serde_json::Value> = serde_json::from_str(&data)?;
    let dep = deposits
        .iter()
        .find(|d| d.get("alias").and_then(|v| v.as_str()) == Some(&alias))
        .ok_or_else(|| format!("No deposit '{}'", alias))?;
    let ledger_id = dep["ledger_id"]
        .as_str()
        .ok_or("Missing ledger_id")?
        .to_string();
    let key_index = dep.get("key_index").and_then(|v| v.as_u64()).unwrap_or(0) as u32;

    let secp = bitcoin::secp256k1::Secp256k1::new();
    let secret = derive_secret_key_at_index(&config.seed, config.network, key_index)?;
    let pubkey = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &secret).public_key();
    let descriptor = format!("pk({})", hex::encode(pubkey.serialize()));
    let deposit_id = compute_deposit_id(&descriptor);
    let deposit_id_hex = hex::encode(deposit_id);

    let amount_msats = amount_sats * 1000;

    // 1. Preimage — only we ever know r.
    let mut rng = OsRng;
    let mut preimage = [0u8; 32];
    rng.fill_bytes(&mut preimage);
    let made = std::time::SystemTime::now();
    let hash: [u8; 32] = {
        use bitcoin::hashes::{sha256, Hash, HashEngine};
        let mut engine = sha256::Hash::engine();
        engine.input(&preimage);
        sha256::Hash::from_engine(engine).to_byte_array()
    };
    let hash_hex = hex::encode(hash);

    // Connect.
    let nostr_key = config.nostr_key()?;
    let mut transport = NostrTransportBuilder::new(nostr_key);
    for r in &config.relays {
        transport = transport.relay(r);
    }
    let transport = transport.build().await?;
    transport.set_response_ledger_filter(vec![ledger_id.clone()]);

    // 2. issue_hold_invoice (DEP-04 §Bridge request envelopes).
    println!(
        "Requesting hold invoice from bridge {}…",
        &bridge_pk[..16.min(bridge_pk.len())]
    );
    let req = serde_json::json!({
        "ledger_id": ledger_id,
        "deposit_id": deposit_id_hex,
        "amount_msats": amount_msats,
        "lock_type": "htlc",
        "payment_hash": hash_hex,
    });
    let req_id = transport
        .request_agent(&bridge_pk, &ledger_id, "issue_hold_invoice", req)
        .await?;
    let resp = transport.wait_for_response(&req_id, 20000).await?;
    if !resp.success {
        return Err(format!("Bridge refused: {}", resp.error.unwrap_or_default()).into());
    }
    let result = resp.result.ok_or("Missing result")?;
    let bolt11 = result["bolt11"]
        .as_str()
        .ok_or("Missing bolt11")?
        .to_string();
    let service_fee = result["service_fee_msats"].as_u64().unwrap_or(0);
    let transfer_fee = result["transfer_fee_msats"].as_u64().unwrap_or(0);

    // Sanity: the invoice must ask for exactly X + fees the bridge declared.
    let parsed: lightning_invoice::Bolt11Invoice = bolt11
        .parse()
        .map_err(|e| format!("Bridge returned an unparseable BOLT-11: {:?}", e))?;
    let inv_msats = parsed
        .amount_milli_satoshis()
        .ok_or("Amountless invoice from bridge")?;
    let expected = amount_msats + service_fee + transfer_fee;
    if inv_msats != expected {
        return Err(format!(
            "Bridge invoice amount {} != expected {} (X {} + service {} + transfer {})",
            inv_msats, expected, amount_msats, service_fee, transfer_fee
        )
        .into());
    }
    // The invoice must commit to OUR hash — otherwise our reveal won't settle it.
    if hex::encode(parsed.payment_hash()) != hash_hex {
        return Err("Bridge invoice payment_hash does not match ours".into());
    }

    println!();
    println!("BOLT11: {}", bolt11);
    println!();
    println!(
        "  receive {} sats (payer sends {} msats; bridge service fee {} + transfer fee {})",
        amount_sats, inv_msats, service_fee, transfer_fee
    );
    println!("Waiting for the payer, then for the bridge's on-ledger lock…");

    // 3. Wait for the bridge's TransferLock paying us, gated on H.
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(timeout_secs);
    let mut lock_tid: Option<[u8; 32]> = None;
    // Only a lock pending on the ledger's verified chain: revealing r lets the bridge settle
    // upstream, whether or not anything was locked for us.
    let mut view = super::ledger_view(&transport, &ledger_id).await;
    view.require("reveal a preimage against a lock on it")?;
    view.watch(&transport, super::view::Watch::To(deposit_id)).await;
    // The lock must outlast the reveal.
    let agreed = super::locks::AgreedLock::hashlock(deposit_id, &hash_hex, amount_msats, 0);
    while tokio::time::Instant::now() < deadline {
        lock_tid = view.pending_lock(|t| agreed.accepts(t));
        if lock_tid.is_some() {
            break;
        }
        tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
        eprint!(".");
        view.refresh(&transport).await;
    }
    eprintln!();
    let lock_tid = lock_tid.ok_or("Bridge lock did not appear before timeout — preimage NOT revealed; payer will be refunded when the HTLC expires")?;
    super::may_reveal(&transport, &view, &lock_tid, Some(made)).await?;
    println!(
        "  Bridge locked! transfer_id {}…",
        hex::encode(&lock_tid[..8])
    );

    // 4. Reveal r — this credits us AND (only then) lets the bridge settle upstream.
    let opening = crate::forward::Opening::Preimage(preimage);
    claim(&transport, &ledger_id, &lock_tid, opening).await?;

    println!();
    println!(
        "Bridge receive complete: +{} sats on '{}'",
        amount_sats, alias
    );
    Ok(())
}

/// Pay a BOLT-11 invoice via an HTLC bridge (DEP-10 §Pay).
///
/// The wallet locks invoice_amount + service_fee to the bridge's deposit,
/// gated on the INVOICE's payment_hash — the bridge can only claim the lock
/// by revealing the preimage, which it only learns by actually paying the
/// invoice. If the bridge never pays, the lock times out and refunds.
///
///   1. quote_invoice to the bridge → bridge_deposit_id + service_fee
///   2. TransferLock (invoice + fee) to the bridge, sha256(payment_hash)
///   3. wait for the bridge's TransferComplete — its witness IS the
///      preimage, i.e. cryptographic proof of payment
pub async fn bridge_pay(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use bitcoin::secp256k1::rand::{rngs::OsRng, RngCore};
    use deposits_core::types::compute_deposit_id;

    let (lock_opts, args) = super::locks::LockOptions::take(args)?;
    let args = &args[..];
    let mut alias: Option<String> = None;
    let mut bolt11_arg: Option<String> = None;
    let mut bridge_pk: Option<String> = None;
    let mut timeout_secs: u64 = 120;
    let mut config_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bridge" if i + 1 < args.len() => {
                bridge_pk = Some(args[i + 1].clone());
                i += 1;
            }
            "--timeout-secs" if i + 1 < args.len() => {
                timeout_secs = args[i + 1].parse()?;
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
                } else if bolt11_arg.is_none() {
                    bolt11_arg = Some(args[i].clone());
                }
            }
        }
        i += 1;
    }

    let alias = alias.ok_or(
        "Usage: deposits-wallet bridge-pay <alias> <bolt11> --bridge <pubkey> --relay <url>",
    )?;
    let bolt11 = bolt11_arg.ok_or("Missing BOLT-11 invoice")?;
    let bridge_pk = bridge_pk.ok_or("Missing --bridge <bridge_pubkey_hex>")?;
    let config = parse_config(&config_args)?;
    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }

    // The invoice fixes the hash and the amount; the bridge can't change either.
    let invoice: lightning_invoice::Bolt11Invoice = bolt11
        .parse()
        .map_err(|e| format!("Invalid BOLT-11: {:?}", e))?;
    let payment_hash: [u8; 32] = *invoice.payment_hash().as_ref();
    let hash_hex = hex::encode(payment_hash);
    let invoice_msats = invoice
        .amount_milli_satoshis()
        .ok_or("Amountless invoices not supported")?;

    // Load the paying deposit.
    let deposits_file = config.data_dir.join("deposits.json");
    let data = std::fs::read_to_string(&deposits_file)?;
    let deposits: Vec<serde_json::Value> = serde_json::from_str(&data)?;
    let dep = deposits
        .iter()
        .find(|d| d.get("alias").and_then(|v| v.as_str()) == Some(&alias))
        .ok_or_else(|| format!("No deposit '{}'", alias))?;
    let ledger_id = dep["ledger_id"]
        .as_str()
        .ok_or("Missing ledger_id")?
        .to_string();
    let key_index = dep.get("key_index").and_then(|v| v.as_u64()).unwrap_or(0) as u32;

    let secp = bitcoin::secp256k1::Secp256k1::new();
    let src_sk = derive_secret_key_at_index(&config.seed, config.network, key_index)?;
    let src_pk = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &src_sk).public_key();
    let src_descriptor = format!("pk({})", hex::encode(src_pk.serialize()));
    let source_id = compute_deposit_id(&src_descriptor);

    // Connect.
    let nostr_key = config.nostr_key()?;
    let mut transport = NostrTransportBuilder::new(nostr_key);
    for r in &config.relays {
        transport = transport.relay(r);
    }
    let transport = transport.build().await?;
    transport.set_response_ledger_filter(vec![ledger_id.clone()]);

    // Signed once: one preimage opens every lock behind its hash, so a second one is a second payment.
    let turn = super::sent::Turn::take().await?;
    let earlier = super::sent::earlier(
        &transport, &config, &ledger_id, &hash_hex, "transfer_lock", Some(&source_id),
    )
    .await?;
    let instead = earlier.as_ref().and_then(|e| e.replaces(&ledger_id, &source_id));
    let again = |sent: super::sent::Sent| {
        println!("A lock for this invoice was signed before and is not settled: going on with that one.");
        sent
    };
    let sent = if let Some(e) = earlier.as_ref().filter(|_| instead.is_none()) {
        again(e.sent.clone())
    } else {
        // 1. quote_invoice (DEP-04 §Bridge request envelopes).
        println!(
            "Quoting invoice with bridge {}…",
            &bridge_pk[..16.min(bridge_pk.len())]
        );
        let req = serde_json::json!({
            "ledger_id": ledger_id,
            "bolt11": bolt11,
        });
        let req_id = transport
            .request_agent(&bridge_pk, &ledger_id, "quote_invoice", req)
            .await?;
        let resp = transport.wait_for_response(&req_id, 20000).await?;
        if !resp.success {
            return Err(format!("Bridge refused: {}", resp.error.unwrap_or_default()).into());
        }
        let result = resp.result.ok_or("Missing result")?;
        let bridge_deposit_hex = result["bridge_deposit_id"]
            .as_str()
            .ok_or("Missing bridge_deposit_id")?
            .to_string();
        let service_fee = result["service_fee_msats"].as_u64().unwrap_or(0);
        let min_lock_window = result["min_lock_window_blocks"].as_u64().unwrap_or(18);
        let min_lock_window = u32::try_from(min_lock_window).unwrap_or(u32::MAX);

        let dest_id: [u8; 16] = {
            let bytes = hex::decode(&bridge_deposit_hex)?;
            bytes
                .try_into()
                .map_err(|_| "bridge_deposit_id must be 16 bytes (32 hex chars)")?
        };

        let amount_msats = invoice_msats.saturating_add(service_fee);

        // Operator transfer fee (separate from the bridge's service fee).
        let view = super::ledger_view(&transport, &ledger_id).await;
        let fee_msats = transfer_fee(&view, &source_id, amount_msats);
        let asked = [("the bridge", service_fee), ("the ledger", fee_msats)];
        let bill = super::Bill { payment: invoice_msats, arrives: invoice_msats, asked: &asked };

        // Sent before to the same bridge, for no less: the same again. Else this one in its place.
        let had = earlier.as_ref().and_then(|e| {
            let to = e.asked("transfer_lock", "destination_deposit_id")?.as_str()?;
            let msats = e.asked("transfer_lock", "amount")?.as_u64()?;
            (to == bridge_deposit_hex && msats >= amount_msats).then(|| e.sent.clone())
        });
        if let Some(sent) = had {
            again(sent)
        } else {
            // Timeout: the bridge refuses locks closing sooner than its minimum
            // window past the LN tip; pad a little so propagation can't undercut it.
            let clock = super::clock(&transport, &ledger_id, &source_id).await?;
            let timeout_height = (clock.tip.saturating_add(min_lock_window)).saturating_add(12);
            super::locks::LockTerms {
                amount_msats,
                operator_fee_msats: fee_msats,
                bill: &bill,
                tip: clock.tip,
                timeout: timeout_height,
            }
            .agree(&lock_opts)?;

            // 2. TransferLock gated on the invoice's payment_hash.
            let completion_script = format!("sha256({})", hash_hex);
            let mut transfer_nonce = [0u8; 32];
            OsRng.fill_bytes(&mut transfer_nonce);
            let mut transfer_id = [0u8; 32];
            OsRng.fill_bytes(&mut transfer_id);
            let transfer_id = instead.as_ref().and_then(|i| i.transfer_id).unwrap_or(transfer_id);

            let (op_nonce, op_expiry) = match &instead {
                Some(i) => {
                    println!("  This takes the place of the request sent before: the ledger takes one of the two.");
                    (i.nonce, i.expiry)
                }
                None => {
                    let paying = super::sent::Paying::Hash(&hash_hex);
                    let nonce = super::sent::fresh_nonce(
                        &transport, config.network, &ledger_id, &source_id, &src_sk, paying, false,
                    );
                    // It lands soon or not at all: held back, it would leave the bridge less of its window.
                    (nonce.await?, clock.op_expiry.min(clock.tip + crate::forward::LEG2_LANDS_WITHIN))
                }
            };
            let proto = deposits_core::messages::LedgerOperation::TransferLock {
                transfer_nonce,
                source_deposit_id: source_id,
                destination_deposit_id: dest_id,
                amount: amount_msats,
                fee: fee_msats,
                completion_script: completion_script.clone(),
                timeout_height,
                transfer_id,
                nonce: op_nonce,
                expiry: op_expiry,
                witness: deposits_core::types::DescriptorWitness::new(),
                commitment: None,
            };
            let signed = bill.sign(proto, &src_sk)?;
            let signature_bytes = match &signed {
                deposits_core::messages::LedgerOperation::TransferLock { witness, .. } => {
                    witness.stack[0].clone()
                }
                _ => unreachable!("sign_op preserves variant"),
            };

            let lock_params = serde_json::json!({
                "transfer_nonce": hex::encode(transfer_nonce),
                "source_deposit_id": hex::encode(source_id),
                "destination_deposit_id": bridge_deposit_hex,
                "amount": amount_msats,
                "fee": fee_msats,
                "completion_script": completion_script,
                "timeout_height": timeout_height,
                "transfer_id": hex::encode(transfer_id),
                "op_nonce": op_nonce,
                "op_expiry": op_expiry,
                "signature": hex::encode(&signature_bytes),
            });
            let what = format!("invoice of {invoice_msats} msats by bridge, payment hash {hash_hex}");
            super::sent::Sent::keep_request(
                &ledger_id, &signed, what, &hash_hex, "transfer_lock", lock_params, None,
            )?
        }
    };
    drop(turn);

    let mut view = super::ledger_view(&transport, &sent.ledger).await;
    if !sent.taken(&view) {
        println!("Locking the money to the bridge...");
        match sent.send(&transport, 10_000).await {
            Ok(r) if r.success => {}
            Ok(r) => {
                let why = r.error.unwrap_or_default();
                return Err(format!("transfer_lock rejected: {why}. {}", super::sent::AGAIN).into());
            }
            Err(e) => return Err(format!("{e}. {}", super::sent::AGAIN).into()),
        }
    }
    let transfer_id: [u8; 32] = (sent.request.as_ref())
        .and_then(|(_, p)| hex::decode(p["transfer_id"].as_str()?).ok()?.try_into().ok())
        .ok_or("the kept request names no transfer")?;
    println!("  locked. transfer_id {}…", hex::encode(&transfer_id[..8]));
    println!("Waiting for the bridge to pay and claim (reveals the preimage)…");

    // 3. The bridge's claim IS the proof of payment: TransferComplete's
    //    witness stack[0] must hash to the invoice's payment_hash.
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(timeout_secs);
    let mut proof: Option<[u8; 32]> = None;
    view.watch(&transport, super::view::Watch::Settling(transfer_id)).await;
    while tokio::time::Instant::now() < deadline {
        proof = view.revealed(&transfer_id);
        if proof.is_some() {
            break;
        }
        tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
        eprint!(".");
        view.refresh(&transport).await;
    }
    eprintln!();
    let proof = proof.ok_or_else(|| {
        format!(
            "The bridge has not claimed the money yet. It may still pay the invoice: do not pay it some \
             other way. If it does not, the money comes back after block {}. {}",
            sent.held_until.unwrap_or(0),
            super::sent::AGAIN
        )
    })?;

    // Verify the proof against the invoice's hash.
    let check: [u8; 32] = {
        use bitcoin::hashes::{sha256, Hash, HashEngine};
        let mut engine = sha256::Hash::engine();
        engine.input(&proof);
        sha256::Hash::from_engine(engine).to_byte_array()
    };
    if check != payment_hash {
        return Err(format!(
            "Bridge claim witness does not hash to the invoice payment_hash \
             (got {}, want {}) — ledger accepted an invalid completion?!",
            hex::encode(check),
            hash_hex
        )
        .into());
    }

    println!();
    println!("Bridge pay complete: invoice paid via '{}'", alias);
    println!("  proof of payment (preimage): {}", hex::encode(proof));
    Ok(())
}

/// DEP-20 §3: `exit <alias> <amount_sats> --to <address> [--expires <height>]` requests an
/// on-chain exit at the next rotation; `exit <alias> --cancel <request_id>` withdraws one.
pub async fn exit(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let (again, args) = super::sent::take_again(args);
    let args = &args[..];
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    use deposits_core::tlv::TlvEncode;

    let mut alias: Option<String> = None;
    let mut amount_sats: Option<u64> = None;
    let mut destination: Option<String> = None;
    let mut expires: Option<u32> = None;
    let mut cancel: Option<String> = None;
    let mut config_args = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--to" if i + 1 < args.len() => {
                destination = Some(args[i + 1].clone());
                i += 1;
            }
            "--expires" if i + 1 < args.len() => {
                expires = Some(args[i + 1].parse()?);
                i += 1;
            }
            "--cancel" if i + 1 < args.len() => {
                cancel = Some(args[i + 1].clone());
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
                } else if amount_sats.is_none() {
                    amount_sats = Some(args[i].parse()?);
                }
            }
        }
        i += 1;
    }
    let usage = "Usage: deposits-wallet exit <alias> <amount_sats> --to <address> [--expires <height>] | exit <alias> --cancel <request_id>";
    let alias = alias.ok_or(usage)?;
    let config = parse_config(&config_args)?;
    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }
    let deposits_file = config.data_dir.join("deposits.json");
    let deposits: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(&deposits_file)?)?;
    let deposit = deposits
        .iter()
        .find(|d| d.get("alias").and_then(|v| v.as_str()) == Some(&alias))
        .ok_or_else(|| format!("No deposit found with alias '{}'", alias))?;
    let ledger_id = deposit
        .get("ledger_id")
        .and_then(|v| v.as_str())
        .ok_or("Invalid deposit record: missing ledger_id")?;
    let key_index = deposit
        .get("key_index")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let secret_key = derive_secret_key_at_index(&config.seed, config.network, key_index)?;
    let secp = Secp256k1::new();
    let pubkey = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &secret_key).public_key();
    let deposit_id = deposits_core::types::compute_deposit_id(&format!(
        "pk({})",
        hex::encode(pubkey.serialize())
    ));

    let transport = NostrTransportBuilder::new(config.nostr_key()?)
        .relay(&config.relays[0])
        .build()
        .await?;
    transport.set_response_ledger_filter(vec![ledger_id.to_string()]);
    // Every request is paid: one that got no answer is asked again as it was, not signed anew.
    let what = format!("exit of {} sats", amount_sats.unwrap_or(0));
    let to = destination.as_deref().unwrap_or("");
    let pays = format!("{what} to {to} from {}", hex::encode(deposit_id));
    let turn = super::sent::Turn::take().await?;
    let earlier = match again || cancel.is_some() {
        true => None,
        false => super::sent::earlier(&transport, &config, ledger_id, &pays, "exit_request", None).await?,
    };
    // One the ledger has taken is open or paid: `fresh_nonce` sees which.
    let earlier = earlier.filter(|e| !e.taken);
    let (action, answer) = if let Some(super::sent::Earlier { sent, .. }) = earlier {
        drop(turn);
        println!("The same exit is under way: sending that request again. --again makes another.");
        ("exit_request", sent.send(&transport, 10_000).await)
    } else {
        let mut nonce = deposits_core::signing::fresh_op_nonce();
        let expiry = super::clock(&transport, ledger_id, &deposit_id)
            .await?
            .op_expiry;
        let witness = deposits_core::types::DescriptorWitness::new();
        let (action, proto) = if let Some(id_hex) = &cancel {
            let bytes = hex::decode(id_hex)?;
            let exit_request_id: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "request id must be 64 hex chars")?;
            (
                "exit_cancel",
                deposits_core::messages::LedgerOperation::ExitCancel {
                    deposit_id,
                    exit_request_id,
                    nonce,
                    expiry,
                    witness,
                },
            )
        } else {
            let amount_sats = amount_sats.ok_or(usage)?;
            let address = destination.clone().ok_or(usage)?;
            let spk = address
                .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()?
                .require_network(config.network)?
                .script_pubkey();
            let paying = super::sent::Paying::Exit(amount_sats * 1000, spk.as_bytes());
            nonce = super::sent::fresh_nonce(
                &transport, config.network, ledger_id, &deposit_id, &secret_key, paying, again,
            )
            .await?;
            (
                "exit_request",
                deposits_core::messages::LedgerOperation::ExitRequest {
                    skipped: Vec::new(),
                    deposit_id,
                    amount: amount_sats * 1000,
                    exit_address: spk.to_bytes(),
                    expires_at_height: expires,
                    nonce,
                    expiry,
                    witness,
                },
            )
        };
        let signed = deposits_core::signing::sign_op(proto, &secret_key)
            .ok_or("sign_op failed: unsignable variant")?;
        let params = serde_json::json!({ "operation": BASE64.encode(signed.tlv_encode()) });
        let answer = if cancel.is_some() {
            let id = transport.request(ledger_id, action, params).await?;
            (transport.wait_for_response(&id, 10_000).await).map_err(|e| e.to_string())
        } else {
            let sent = super::sent::Sent::keep_request(
                ledger_id, &signed, what, &pays, action, params, None,
            )?;
            drop(turn);
            sent.send(&transport, 10_000).await
        };
        (action, answer)
    };
    match answer {
        Ok(r) if r.success => {
            println!(
                "{} accepted: {}",
                action,
                r.result.map(|v| v.to_string()).unwrap_or_default()
            );
            Ok(())
        }
        Ok(r) => Err(format!(
            "{} failed: {}",
            action,
            r.error.as_deref().unwrap_or("unknown")
        )
        .into()),
        Err(e) => Err(format!("{e}. {}", super::sent::AGAIN).into()),
    }
}
