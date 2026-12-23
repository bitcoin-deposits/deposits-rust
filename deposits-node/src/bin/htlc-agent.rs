//! The courier (DEP-13): carries a transfer from a deposit on one ledger to a deposit on another.
//!
//! It holds a deposit on each ledger it serves. The sender asks for a route and locks to the
//! courier on the source ledger (leg 1); the courier locks the forward amount to the receiver on
//! the destination ledger (leg 2), behind the same hash or a point it can open leg 1 with; the
//! receiver's reveal on leg 2 is what claims leg 1.
//!
//! What it risks is its own money on leg 2, so it decides nothing on an event or an answer a
//! relay carries. It acts on each ledger's verified chain ([`Ledgers`]): leg 2 is locked only
//! against a leg 1 pending there, and a leg is completed or failed when the chain says so. Every
//! step that cannot be taken back is on disk first, so it can be stopped at any moment and go on
//! from there, and leg 1 is claimed until the chain shows it completed or refunded.
//!
//! Usage:
//!   htlc-agent \
//!     --relay ws://localhost:7801 \
//!     --ledgers-relay ws://localhost:17779 \
//!     --node sim:~/.deposits-wallet \
//!     --margin-fixed 100 --margin-bps 10

use bitcoin::secp256k1::rand::rngs::OsRng;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use deposits_node::agent::{
    derive_secret_key, expand_tilde, fetch_advertisements, load_deposits, load_or_generate_seed,
    AgentDeposit, AgentRequest, AgentTransport, Ledgers, NodeConfig,
};
use deposits_node::nostr::{TAG_LEDGER_ID, TAG_SEQUENCE};
use deposits_wallet::forward::{carry_routes, now_unix, Forwarder, Route, RouteLock, RouteState};
use nostr_sdk::prelude::*;
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

const KIND_AGENT_ADVERTISE: u16 = 39102;

// ─── Data Types ─────────────────────────────────────────────────────────────

/// Per-ledger directional fees advertised to wallets.
/// Total route cost from A to B = fee_in(A, amount) + fee_out(B, amount).
#[derive(Clone, serde::Serialize)]
struct LedgerFees {
    /// Fee for the agent to receive on this ledger (agent margin)
    fee_in_fixed_msats: u64,
    fee_in_rate_bps: u64,
    /// Fee for the agent to send from this ledger (operator transfer fee + agent margin)
    fee_out_fixed_msats: u64,
    fee_out_rate_bps: u64,
}

struct SharedState {
    deposits: Vec<AgentDeposit>,
    forwarder: Arc<Forwarder>,
    started_at: Instant,
    margin_fixed_msats: u64,
    margin_rate_bps: u64,
    ledger_fees: HashMap<String, LedgerFees>,
}

impl SharedState {
    fn deposit_on(&self, ledger_id: &str) -> Option<&AgentDeposit> {
        self.deposits.iter().find(|d| d.ledger_id == ledger_id)
    }
}

struct Config {
    relay: String,
    ledgers_relay: String,
    network: bitcoin::Network,
    nodes: Vec<NodeConfig>,
    /// Agent's own margin, applied to each side of a route
    margin_fixed_msats: u64,
    margin_rate_bps: u64,
    timeout_margin_blocks: u32,
    bitcoin_cli: String,
    api_port: u16,
}

fn deposits_shown(deposits: &[AgentDeposit]) -> Vec<serde_json::Value> {
    let shown = |d: &AgentDeposit| {
        serde_json::json!({
            "alias": d.alias, "ledger_id": d.ledger_id, "deposit_id": d.deposit_id_hex,
            "balance_msats": d.balance_msats,
        })
    };
    deposits.iter().map(shown).collect()
}

/// Current chain tip via the configured `bitcoin-cli` (None if unavailable).
async fn chain_tip_height(bitcoin_cli: &str) -> Option<u32> {
    let out = tokio::process::Command::new("sh")
        .args(["-c", &format!("{bitcoin_cli} getblockcount")])
        .output()
        .await
        .ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

// ─── The route request ──────────────────────────────────────────────────────

/// What the verified chains say of our side of a route.
struct Standing {
    /// What we may still lock on the destination ledger.
    available_msats: u64,
    /// What its operator charges us to send.
    fee_fixed_msats: u64,
    fee_rate_bps: u16,
}

/// Take up a route request: register the route, on disk, and say where to lock.
async fn take_route(
    state: &SharedState,
    params: &serde_json::Value,
    standing: Standing,
) -> Result<serde_json::Value, String> {
    let text = |name: &str| params[name].as_str().ok_or(format!("missing {name}"));
    let (source, dest) = (text("source_ledger")?, text("dest_ledger")?);
    let dest_deposit: [u8; 16] = hex::decode(text("dest_deposit_id")?)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("dest_deposit_id must be 32 hex chars")?;
    let amount_msats = params["amount_msats"]
        .as_u64()
        .filter(|a| *a > 0)
        .ok_or("missing or zero amount_msats")?;
    if source == dest {
        return Err("source_ledger and dest_ledger are the same".into());
    }
    let ours = state
        .deposit_on(source)
        .ok_or("agent has no deposit on source_ledger")?;
    let ours_out = state
        .deposit_on(dest)
        .ok_or("agent has no deposit on dest_ledger")?;
    let fees = |id: &str| state.ledger_fees.get(id).ok_or("no fees set for a ledger");
    let (fee_in, fee_out) = (fees(source)?, fees(dest)?);
    let fee = |fixed: u64, bps: u64| {
        let part = amount_msats as u128 * bps as u128 / 10_000;
        fixed.saturating_add(part.try_into().unwrap_or(u64::MAX))
    };
    let fee_msats = fee(fee_in.fee_in_fixed_msats, fee_in.fee_in_rate_bps)
        .saturating_add(fee(fee_out.fee_out_fixed_msats, fee_out.fee_out_rate_bps));
    if amount_msats <= fee_msats {
        return Err("amount too small to cover fees".into());
    }
    let forward = amount_msats - fee_msats;
    let leg2_fee_msats = standing.fee_fixed_msats.saturating_add(
        (forward as u128 * standing.fee_rate_bps as u128 / 10_000)
            .try_into()
            .unwrap_or(u64::MAX),
    );
    if leg2_fee_msats > fee_msats {
        return Err("the destination ledger's transfer fee exceeds this route's".into());
    }
    if forward.saturating_add(leg2_fee_msats) > standing.available_msats {
        return Err("insufficient courier liquidity on the destination ledger".into());
    }

    let lock = match params["lock_type"].as_str().unwrap_or("htlc") {
        "htlc" => RouteLock::Htlc {
            hash: hex::decode(text("hash")?)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or("hash must be 64 hex chars")?,
        },
        "ptlc" => {
            let p: PublicKey = text("point_p")?
                .parse()
                .map_err(|e| format!("point_p is not a compressed point: {e}"))?;
            RouteLock::Ptlc {
                point_p: p.to_string(),
                t: SecretKey::new(&mut OsRng).secret_bytes(),
            }
        }
        other => {
            return Err(format!(
                "unknown lock_type {other:?} (expected \"htlc\" or \"ptlc\")"
            ))
        }
    };
    // The lock may be an earlier one's, if this was asked for before.
    let Route { lock, .. } = state
        .forwarder
        .register(Route {
            source: source.into(),
            dest: dest.into(),
            ours_in: ours.deposit_id,
            ours_out: ours_out.deposit_id,
            dest_deposit,
            amount_msats,
            fee_msats,
            leg2_fee_msats,
            lock,
            created_at: now_unix(),
            state: RouteState::Requested,
        })
        .await?;
    eprintln!(
        "  Route registered: {}... to {}..., {amount_msats} msats, fee={fee_msats}, \
         forward={forward}",
        &source[..8],
        &dest[..8]
    );

    let mut result = serde_json::json!({
        "courier_deposit_id": ours.deposit_id_hex,
        "fee_msats": fee_msats,
        "forward_amount_msats": forward,
    });
    match lock {
        RouteLock::Htlc { hash } => {
            result["lock_type"] = "htlc".into();
            result["hash"] = hex::encode(hash).into();
        }
        RouteLock::Ptlc { point_p, t } => {
            let t = SecretKey::from_slice(&t).map_err(|e| e.to_string())?;
            result["lock_type"] = "ptlc".into();
            result["point_p"] = point_p.into();
            result["blinding_point"] = t.public_key(&Secp256k1::new()).to_string().into();
        }
    }
    Ok(result)
}

/// The answer to `request_route`.
async fn answer_route(
    state: &SharedState,
    ledgers: &Ledgers,
    params: &serde_json::Value,
) -> serde_json::Value {
    let answer = async {
        let dest = params["dest_ledger"].as_str().unwrap_or("");
        let source = params["source_ledger"].as_str().unwrap_or("");
        let ours = state
            .deposit_on(dest)
            .ok_or("agent has no deposit on dest_ledger")?;
        if params["lock_type"] == "ptlc" {
            // An operator that does not release a point lock would keep leg 1 from us.
            for id in [source, dest] {
                if !ledgers.advertises(id, "pointlock").await {
                    return Err(format!(
                        "the operator of ledger {}... does not advertise `pointlock`",
                        id.get(..16).unwrap_or(id)
                    ));
                }
            }
        }
        let (fee_fixed_msats, fee_rate_bps) = ledgers
            .views
            .transfer_fees(dest, &ours.deposit_id)
            .await
            .ok_or("the destination ledger's chain cannot be read")?;
        let standing = Standing {
            available_msats: ledgers
                .views
                .available(dest, &ours.deposit_id)
                .await
                .unwrap_or(0),
            fee_fixed_msats,
            fee_rate_bps,
        };
        take_route(state, params, standing).await
    };
    match answer.await {
        Ok(result) => serde_json::json!({ "success": true, "result": result }),
        Err(e) => serde_json::json!({ "success": false, "error": e }),
    }
}

// ─── Agent Advertisement ────────────────────────────────────────────────────

async fn publish_agent_advertisement(
    keys: &Keys,
    ledgers_relay: &str,
    deposits: &[AgentDeposit],
    ledger_fees: &HashMap<String, LedgerFees>,
    network: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::builder().signer(keys.clone()).build();
    client
        .pool().add_relay(ledgers_relay, deposits_nostr::relay_options())
        .await
        .map_err(|e| format!("Failed to add relay: {}", e))?;
    client.connect_with_timeout(Duration::from_secs(10)).await;

    // Build per-ledger deposit info with directional fees
    let ledger_entries: Vec<serde_json::Value> = deposits
        .iter()
        .map(|d| {
            let fees = ledger_fees.get(&d.ledger_id);
            serde_json::json!({
                "ledger_id": d.ledger_id,
                "deposit_id": d.deposit_id_hex,
                "balance_msats": d.balance_msats,
                "fee_in_fixed_msats": fees.map(|f| f.fee_in_fixed_msats).unwrap_or(0),
                "fee_in_rate_bps": fees.map(|f| f.fee_in_rate_bps).unwrap_or(0),
                "fee_out_fixed_msats": fees.map(|f| f.fee_out_fixed_msats).unwrap_or(0),
                "fee_out_rate_bps": fees.map(|f| f.fee_out_rate_bps).unwrap_or(0),
            })
        })
        .collect();

    let agent_pubkey = keys.public_key().to_hex();

    // The courier binary supports both htlc_routing and ptlc_routing as
    // courier-side capabilities. Per-hop operator capability for `pointlock`
    // is the wallet's responsibility to verify against Kind 39100 ads
    // (DEP-04 §"Capabilities"). A `services` list in content lets newer
    // wallets discover the full set in one read; the legacy `service` field
    // remains for back-compat with wallets that only look for the string.
    let content = serde_json::json!({
        "courier_pubkey": agent_pubkey,
        "agent_pubkey": agent_pubkey, // what a wallet from before DEP-13 named it looks for
        "service": "htlc_routing",
        "services": ["htlc_routing", "ptlc_routing"],
        "ledgers": ledger_entries,
        "network": network,
    });

    // Query existing ad timestamp so we can set a strictly newer one
    let existing_ts = {
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_AGENT_ADVERTISE))
            .custom_tag(TAG_LEDGER_ID, [&agent_pubkey])
            .limit(1);
        let events = client
            .fetch_events(vec![filter], Some(std::time::Duration::from_secs(5)))
            .await
            .ok();
        events
            .and_then(|evs| evs.iter().next().map(|e| e.created_at.as_u64()))
            .unwrap_or(0)
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let ts = std::cmp::max(now, existing_ts + 1);

    // NIP-33: use #d tag as the stable identifier (agent pubkey)
    let event = EventBuilder::new(Kind::Custom(KIND_AGENT_ADVERTISE), content.to_string())
        .custom_created_at(Timestamp::from(ts))
        .tag(Tag::custom(
            TagKind::SingleLetter(TAG_LEDGER_ID),
            [&agent_pubkey],
        ))
        .tag(Tag::custom(TagKind::custom("service"), ["htlc_routing"]))
        .tag(Tag::custom(TagKind::custom("service"), ["ptlc_routing"]))
        .tag(Tag::custom(TagKind::SingleLetter(TAG_SEQUENCE), [network]));

    let signed = event
        .sign_with_keys(keys)
        .map_err(|e| format!("Failed to sign advertisement: {}", e))?;
    eprintln!(
        "  Ad: kind={} ts={} (old={}) ledgers={}",
        KIND_AGENT_ADVERTISE,
        ts,
        existing_ts,
        deposits.len()
    );
    let output = client
        .send_event(signed)
        .await
        .map_err(|e| format!("Failed to publish advertisement: {}", e))?;
    if !output.failed.is_empty() {
        eprintln!("  Ad publish failures: {:?}", output.failed);
    }

    // Allow time for the relay to process the event before disconnecting
    tokio::time::sleep(Duration::from_secs(2)).await;
    let _ = client.disconnect().await;
    Ok(())
}

// ─── CLI Parsing ────────────────────────────────────────────────────────────

fn parse_args(args: &[String]) -> Result<Config, Box<dyn std::error::Error>> {
    let mut config = Config {
        relay: "ws://localhost:7801".to_string(),
        ledgers_relay: std::env::var("RELAY_LEDGERS")
            .unwrap_or_else(|_| "ws://localhost:17779".to_string()),
        network: bitcoin::Network::Regtest,
        nodes: Vec::new(),
        margin_fixed_msats: 100,
        margin_rate_bps: 10,
        timeout_margin_blocks: 144,
        bitcoin_cli: "docker exec bitcoind bitcoin-cli -regtest -rpcuser=user -rpcpassword=pass"
            .to_string(),
        api_port: 3200,
    };

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--relay" => {
                i += 1;
                config.relay = args[i].clone();
            }
            "--ledgers-relay" | "--slow-relay" => {
                i += 1;
                config.ledgers_relay = args[i].clone();
            }
            "--network" => {
                i += 1;
                config.network = match args[i].as_str() {
                    "regtest" => bitcoin::Network::Regtest,
                    "testnet" | "testnet3" => bitcoin::Network::Testnet,
                    "bitcoin" | "mainnet" => bitcoin::Network::Bitcoin,
                    "signet" => bitcoin::Network::Signet,
                    _ => return Err(format!("Unknown network: {}", args[i]).into()),
                };
            }
            "--node" => {
                i += 1;
                let parts: Vec<&str> = args[i].splitn(2, ':').collect();
                if parts.len() != 2 {
                    return Err(format!("--node must be name:data_dir, got: {}", args[i]).into());
                }
                let data_dir = expand_tilde(parts[1]);
                let seed = load_or_generate_seed(&data_dir)?;
                config.nodes.push(NodeConfig {
                    name: parts[0].to_string(),
                    seed,
                    data_dir,
                });
            }
            "--fee-fixed" | "--margin-fixed" => {
                i += 1;
                config.margin_fixed_msats = args[i].parse()?;
            }
            "--fee-bps" | "--margin-bps" => {
                i += 1;
                config.margin_rate_bps = args[i].parse()?;
            }
            "--timeout-margin" => {
                i += 1;
                config.timeout_margin_blocks = args[i].parse()?;
            }
            "--bitcoin-cli" => {
                i += 1;
                config.bitcoin_cli = args[i].clone();
            }
            "--api-port" => {
                i += 1;
                config.api_port = args[i].parse()?;
            }
            "--help" | "-h" => {
                eprintln!("Usage: htlc-agent [OPTIONS]");
                eprintln!();
                eprintln!("Options:");
                eprintln!(
                    "  --relay <url>              Primary relay (default: ws://localhost:7801)"
                );
                eprintln!("  --ledgers-relay <url>      Durable relay for advertisements (default: $RELAY_LEDGERS or ws://localhost:17779)");
                eprintln!("  --network <net>            Network (default: regtest)");
                eprintln!("  --node <name:data_dir>     Node identity and data directory");
                eprintln!(
                    "  --margin-fixed <msats>     Agent margin per route in msats (default: 100)"
                );
                eprintln!(
                    "  --margin-bps <bps>         Agent margin per route in bps (default: 10)"
                );
                eprintln!("  --timeout-margin <blocks>  Safety margin for outbound timeout (default: 144)");
                eprintln!("  --bitcoin-cli <cmd>        bitcoin-cli command");
                eprintln!("  --api-port <port>          HTTP API port (default: 3200)");
                std::process::exit(0);
            }
            other => return Err(format!("Unknown option: {}", other).into()),
        }
        i += 1;
    }

    if config.nodes.is_empty() {
        return Err("At least one --node is required".into());
    }

    Ok(config)
}

// ─── HTTP API Server ─────────────────────────────────────────────────────────

async fn run_api_server(port: u16, state: Arc<SharedState>) {
    let listener = match tokio::net::TcpListener::bind(format!("127.0.0.1:{}", port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("API server failed to bind to port {}: {}", port, e);
            return;
        }
    };
    eprintln!("API server listening on http://127.0.0.1:{}", port);

    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(_) => continue,
        };
        let state = state.clone();
        tokio::spawn(async move {
            // Read request — may arrive in multiple chunks for POST bodies
            let mut buf = vec![0u8; 16384];
            let mut total = 0;
            loop {
                match tokio::io::AsyncReadExt::read(&mut stream, &mut buf[total..]).await {
                    Ok(0) => break,
                    Ok(n) => {
                        total += n;
                        // Check if we have the full request (headers + body)
                        let s = std::str::from_utf8(&buf[..total]).unwrap_or("");
                        if let Some(hdr_end) = s.find("\r\n\r\n") {
                            // Extract Content-Length if present
                            let headers = &s[..hdr_end];
                            let content_len = headers
                                .lines()
                                .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                                .and_then(|l| l.split(':').nth(1)?.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            let body_start = hdr_end + 4;
                            if total >= body_start + content_len {
                                break;
                            }
                        }
                        if total >= buf.len() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if total == 0 {
                return;
            }
            let request = String::from_utf8_lossy(&buf[..total]);
            let method = request.split_whitespace().next().unwrap_or("GET");
            let path = request.split_whitespace().nth(1).unwrap_or("/");

            // CORS preflight
            if method == "OPTIONS" {
                let resp = "HTTP/1.1 204 No Content\r\n\
                    Access-Control-Allow-Origin: *\r\n\
                    Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
                    Access-Control-Allow-Headers: Content-Type\r\n\
                    Content-Length: 0\r\n\
                    Connection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
                return;
            }

            let (status, body) = match (method, path) {
                (_, "/status") => {
                    let (mut active, mut completed, mut failed) = (0, 0, 0);
                    for r in state.forwarder.routes.lock().unwrap().values() {
                        match r.state {
                            RouteState::Requested => {}
                            RouteState::Done => completed += 1,
                            RouteState::Failed(_) => failed += 1,
                            _ => active += 1,
                        }
                    }
                    let uptime = state.started_at.elapsed().as_secs();
                    let json = serde_json::json!({
                        "uptime_secs": uptime,
                        "deposits": state.deposits.len(),
                        "routes_active": active,
                        "routes_completed": completed,
                        "routes_failed": failed,
                        "margin_fixed_msats": state.margin_fixed_msats,
                        "margin_rate_bps": state.margin_rate_bps,
                        "ledger_fees": state.ledger_fees,
                    });
                    ("200 OK", serde_json::to_string_pretty(&json).unwrap())
                }
                (_, "/deposits") => {
                    let json =
                        serde_json::to_string_pretty(&deposits_shown(&state.deposits)).unwrap();
                    ("200 OK", json)
                }
                (_, "/routes") => {
                    let snapshots: Vec<serde_json::Value> = state
                        .forwarder
                        .routes
                        .lock()
                        .unwrap()
                        .values()
                        .map(Route::shown)
                        .collect();
                    let json = serde_json::to_string_pretty(&snapshots).unwrap();
                    ("200 OK", json)
                }
                _ => {
                    let json = serde_json::json!({
                        "endpoints": ["/status", "/deposits", "/routes"]
                    });
                    (
                        "404 Not Found",
                        serde_json::to_string_pretty(&json).unwrap(),
                    )
                }
            };

            let response = format!(
                "HTTP/1.1 {}\r\n\
                 Content-Type: application/json\r\n\
                 Access-Control-Allow-Origin: *\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{}",
                status,
                body.len(),
                body,
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
    }
}

// ─── CLI Client ──────────────────────────────────────────────────────────────

async fn cli_command(cmd: &str, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    let endpoint = match cmd {
        "status" => "/status",
        "deposits" => "/deposits",
        "routes" => "/routes",
        _ => {
            eprintln!("Unknown command: {}", cmd);
            eprintln!("Commands: status, deposits, routes");
            std::process::exit(1);
        }
    };

    let stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", port))
        .await
        .map_err(|_| format!("Cannot connect to agent on port {} — is it running?", port))?;

    let (mut reader, mut writer) = stream.into_split();
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        endpoint
    );
    writer.write_all(request.as_bytes()).await?;
    writer.shutdown().await?;

    let mut response = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut response).await?;
    let response = String::from_utf8_lossy(&response);

    // Strip HTTP headers
    if let Some(body_start) = response.find("\r\n\r\n") {
        let body = &response[body_start + 4..];

        match cmd {
            "status" => print_status(body),
            "deposits" => print_deposits(body),
            "routes" => print_routes(body),
            _ => println!("{}", body),
        }
    } else {
        eprintln!("Invalid response from agent");
    }
    Ok(())
}

fn print_status(body: &str) {
    let v: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            println!("{}", body);
            return;
        }
    };
    let uptime = v["uptime_secs"].as_u64().unwrap_or(0);
    let h = uptime / 3600;
    let m = (uptime % 3600) / 60;
    let s = uptime % 60;

    println!("HTLC Agent Status");
    println!("  Uptime:     {}h {}m {}s", h, m, s);
    println!("  Deposits:   {}", v["deposits"]);
    println!(
        "  Margin:     {} msats + {} bps",
        v["margin_fixed_msats"], v["margin_rate_bps"]
    );
    println!();
    println!("Routes:");
    println!("  Active:     {}", v["routes_active"]);
    println!("  Completed:  {}", v["routes_completed"]);
    println!("  Failed:     {}", v["routes_failed"]);

    if let Some(fees) = v["ledger_fees"].as_object() {
        println!();
        println!("Ledger fees:");
        for (lid, f) in fees {
            let short = &lid[..16.min(lid.len())];
            println!(
                "  {}...  in: {} + {}bps  out: {} + {}bps",
                short,
                f["fee_in_fixed_msats"],
                f["fee_in_rate_bps"],
                f["fee_out_fixed_msats"],
                f["fee_out_rate_bps"]
            );
        }
    }
}

fn print_deposits(body: &str) {
    let deposits: Vec<serde_json::Value> = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            println!("{}", body);
            return;
        }
    };
    if deposits.is_empty() {
        println!("No deposits.");
        return;
    }
    println!("Deposits ({}):", deposits.len());
    for d in &deposits {
        let alias = d["alias"].as_str().unwrap_or("?");
        let lid = d["ledger_id"].as_str().unwrap_or("?");
        let did = d["deposit_id"].as_str().unwrap_or("?");
        let bal = d["balance_msats"].as_i64().unwrap_or(0);
        println!(
            "  {:16}  ledger {}...  deposit {}...  {} msats",
            alias,
            &lid[..16.min(lid.len())],
            &did[..16.min(did.len())],
            bal
        );
    }
}

fn print_routes(body: &str) {
    let routes: Vec<serde_json::Value> = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            println!("{}", body);
            return;
        }
    };
    if routes.is_empty() {
        println!("No active routes.");
        return;
    }
    println!("Routes ({}):", routes.len());
    for r in &routes {
        let kind = r["kind"].as_str().unwrap_or("?");
        let status = &r["status"];
        let status_str = if status.is_string() {
            status.as_str().unwrap().to_string()
        } else if let Some(obj) = status.as_object() {
            obj.keys()
                .next()
                .map(|k| format!("Failed: {}", obj[k]))
                .unwrap_or("?".into())
        } else {
            "?".into()
        };
        let amount = r["amount_msats"].as_u64().unwrap_or(0);
        let age = r["age_secs"].as_u64().unwrap_or(0);
        let inbound = r["inbound_ledger"].as_str().unwrap_or("?");
        let outbound = r["outbound_ledger"].as_str().unwrap_or("-");

        println!(
            "  {} | {} msats | {} → {} | {} | {}s",
            kind, amount, inbound, outbound, status_str, age
        );
    }
}

// ─── Main ───────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    run(&args).await
}

/// The courier, as its command line starts it.
pub(crate) async fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    // CLI subcommands: htlc-agent status|deposits|routes [--api-port PORT]
    if args.len() >= 2 && !args[1].starts_with('-') {
        let cmd = &args[1];
        let mut port: u16 = 3200;
        let mut i = 2;
        while i < args.len() {
            if args[i] == "--api-port" && i + 1 < args.len() {
                port = args[i + 1].parse().unwrap_or(3200);
                i += 2;
            } else {
                i += 1;
            }
        }
        return cli_command(cmd, port).await;
    }

    let config = parse_args(args)?;

    eprintln!("=== HTLC Agent ===");
    eprintln!("Relay:         {}", config.relay);
    eprintln!("Ledgers relay: {}", config.ledgers_relay);
    eprintln!(
        "Agent margin:  {} msats + {} bps",
        config.margin_fixed_msats, config.margin_rate_bps
    );
    eprintln!("Timeout margin: {} blocks", config.timeout_margin_blocks);
    eprintln!();

    // Load deposits from all nodes
    let mut deposits: Vec<AgentDeposit> = Vec::new();
    for node in &config.nodes {
        let node_deposits = load_deposits(node, config.network)?;
        deposits.extend(node_deposits);
    }

    if deposits.is_empty() {
        return Err("No deposits found. Create deposits first using the wallet.".into());
    }

    let ledger_ids: Vec<String> = deposits
        .iter()
        .map(|d| d.ledger_id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    eprintln!(
        "Deposits: {} across {} ledgers",
        deposits.len(),
        ledger_ids.len()
    );
    for d in &deposits {
        eprintln!(
            "  {} — ledger {}... deposit {}...",
            d.alias,
            &d.ledger_id[..16],
            &d.deposit_id_hex[..16]
        );
    }
    eprintln!();

    // Discover relay routing and operator fees from advertisements
    eprintln!("Fetching operator advertisements...");
    let ledger_ad_map = fetch_advertisements(&config.ledgers_relay).await?;
    let mut relay_urls: Vec<String> = vec![config.relay.clone()];
    for info in ledger_ad_map.values() {
        if !relay_urls.contains(&info.relay_url) {
            relay_urls.push(info.relay_url.clone());
        }
    }
    eprintln!("Connected to {} relays", relay_urls.len());

    // Transport, the state no one else is on, and the ledgers as their verified chains say
    let state_file = config.nodes[0].data_dir.join("courier-state.json");
    let keys = deposits
        .iter()
        .map(|d| ((d.ledger_id.clone(), d.deposit_id), d.keypair))
        .collect();
    let margin = config.timeout_margin_blocks;
    let forwarder = Arc::new(Forwarder::open(state_file.clone(), margin, keys)?);
    let nostr_key = derive_secret_key(&config.nodes[0].seed, config.network)?;
    let (agent, mut request_rx) =
        AgentTransport::new(nostr_key, &relay_urls, &ledger_ids, &["request_route"]).await?;
    let agent_keys = agent.keys.clone();
    let ledgers =
        Arc::new(Ledgers::read(agent, &relay_urls, &ledger_ids, &config.nodes[0].data_dir).await?);

    // What each ledger charges us to send: its chain's word, else the protocol's default.
    let default_fee = deposits_core::types::TransferFeeSchedule::default();
    for d in &mut deposits {
        (d.operator_fee_fixed_msats, d.operator_fee_rate_bps) = ledgers
            .views
            .transfer_fees(&d.ledger_id, &d.deposit_id)
            .await
            .unwrap_or((default_fee.fixed_msats, default_fee.rate_bps));
        if let Some(available) = ledgers.views.available(&d.ledger_id, &d.deposit_id).await {
            d.balance_msats = available as i64;
        }
    }

    // Compute per-ledger directional fees:
    //   fee_in  = agent margin (receiving costs the agent nothing, this is pure margin)
    //   fee_out = operator transfer fee + agent margin (agent pays operator to send)
    let mut ledger_fees: HashMap<String, LedgerFees> = HashMap::new();
    for d in &deposits {
        ledger_fees
            .entry(d.ledger_id.clone())
            .or_insert_with(|| LedgerFees {
                fee_in_fixed_msats: config.margin_fixed_msats,
                fee_in_rate_bps: config.margin_rate_bps,
                fee_out_fixed_msats: d.operator_fee_fixed_msats + config.margin_fixed_msats,
                fee_out_rate_bps: (d.operator_fee_rate_bps as u64) + config.margin_rate_bps,
            });
    }

    for d in &deposits {
        let fees = ledger_fees.get(&d.ledger_id).unwrap();
        eprintln!(
            "  {} fees: in={}/{}bps out={}/{}bps (operator={}/{}bps)",
            d.alias,
            fees.fee_in_fixed_msats,
            fees.fee_in_rate_bps,
            fees.fee_out_fixed_msats,
            fees.fee_out_rate_bps,
            d.operator_fee_fixed_msats,
            d.operator_fee_rate_bps
        );
    }

    let open = forwarder.live().len();
    if open > 0 {
        eprintln!("Resuming {open} route(s) from {}", state_file.display());
    }
    let shared = Arc::new(SharedState {
        deposits: deposits.clone(),
        forwarder: forwarder.clone(),
        started_at: Instant::now(),
        margin_fixed_msats: config.margin_fixed_msats,
        margin_rate_bps: config.margin_rate_bps,
        ledger_fees: ledger_fees.clone(),
    });
    tokio::spawn(run_api_server(config.api_port, shared.clone()));
    let bitcoin_cli = config.bitcoin_cli.clone();
    tokio::spawn(carry_routes(forwarder, ledgers.clone(), move |_| {
        let cli = bitcoin_cli.clone();
        async move { chain_tip_height(&cli).await }
    }));

    // Publish agent advertisement
    let network_str = match config.network {
        bitcoin::Network::Bitcoin => "bitcoin",
        bitcoin::Network::Testnet => "testnet",
        bitcoin::Network::Signet => "signet",
        bitcoin::Network::Regtest => "regtest",
        _ => "unknown",
    };
    match publish_agent_advertisement(
        &agent_keys,
        &config.ledgers_relay,
        &deposits,
        &ledger_fees,
        network_str,
    )
    .await
    {
        Ok(()) => eprintln!("Published agent advertisement to {}", config.ledgers_relay),
        Err(e) => eprintln!("Warning: failed to publish advertisement: {}", e),
    }

    // Re-advertise periodically (every 30 minutes)
    let ad_keys = agent_keys.clone();
    let ad_relay = config.ledgers_relay.clone();
    let ad_deposits = deposits.clone();
    let ad_fees = ledger_fees.clone();
    let ad_network = network_str.to_string();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1800)).await;
            let _ = publish_agent_advertisement(
                &ad_keys,
                &ad_relay,
                &ad_deposits,
                &ad_fees,
                &ad_network,
            )
            .await;
        }
    });

    eprintln!("Listening for route requests...\n");
    while let Some(AgentRequest {
        event_id,
        ledger_id,
        params,
        ..
    }) = request_rx.recv().await
    {
        eprintln!("[ROUTE-REQ] from event {}...", &event_id[..16]);
        let (state, ledgers) = (shared.clone(), ledgers.clone());
        tokio::spawn(async move {
            let answer = answer_route(&state, &ledgers, &params).await;
            let sent = ledgers.agent.send_response(&event_id, &ledger_id, answer);
            if let Err(e) = sent.await {
                eprintln!("  Failed to send route response: {e}");
            }
        });
    }
    eprintln!("Request channel closed, shutting down");
    Ok(())
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::{sha256, Hash};
    use deposits_wallet::forward::{read_state, Routes};

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn state() -> (SharedState, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let sk = SecretKey::from_slice(&[0x11; 32]).unwrap();
        let deposit = |ledger: &str| AgentDeposit {
            alias: "a".into(),
            ledger_id: ledger.into(),
            deposit_id: [0xc0; 16],
            deposit_id_hex: hex::encode([0xc0; 16]),
            keypair: sk.keypair(&Secp256k1::new()),
            balance_msats: 0,
            operator_fee_fixed_msats: 2,
            operator_fee_rate_bps: 20,
        };
        let fees = LedgerFees {
            fee_in_fixed_msats: 100,
            fee_in_rate_bps: 10,
            fee_out_fixed_msats: 102,
            fee_out_rate_bps: 30,
        };
        let path = dir.path().join("courier-state.json");
        let state = SharedState {
            deposits: vec![deposit(A), deposit(B)],
            forwarder: Arc::new(Forwarder::open(path, 144, HashMap::new()).unwrap()),
            started_at: Instant::now(),
            margin_fixed_msats: 100,
            margin_rate_bps: 10,
            ledger_fees: [(A.to_string(), fees.clone()), (B.to_string(), fees)].into(),
        };
        (state, dir)
    }

    fn hash() -> String {
        hex::encode(sha256::Hash::hash(&[7u8; 32]).to_byte_array())
    }

    fn params(to: u8, amount: u64) -> serde_json::Value {
        serde_json::json!({
            "source_ledger": A, "dest_ledger": B, "dest_deposit_id": hex::encode([to; 16]),
            "amount_msats": amount, "hash": hash(),
        })
    }

    async fn ask(
        state: &SharedState,
        params: &serde_json::Value,
        available_msats: u64,
    ) -> Result<serde_json::Value, String> {
        let standing = Standing {
            available_msats,
            fee_fixed_msats: 2,
            fee_rate_bps: 20,
        };
        take_route(state, params, standing).await
    }

    #[tokio::test]
    async fn a_route_is_taken_once_and_not_redirected() {
        let (state, dir) = state();
        let r = ask(&state, &params(5, 1_000_000), u64::MAX).await.unwrap();
        // in 100 + 10 bps, out 102 + 30 bps
        assert_eq!(r["fee_msats"], 4202);
        assert_eq!(r["forward_amount_msats"], 995_798);
        assert_eq!(
            ask(&state, &params(5, 1_000_000), u64::MAX).await.unwrap(),
            r
        );
        assert!(
            ask(&state, &params(6, 1_000_000), u64::MAX).await.is_err(),
            "to another"
        );
        assert!(
            ask(&state, &params(5, 2_000_000), u64::MAX).await.is_err(),
            "another amount"
        );
        // On disk before the sender is told to lock.
        let kept: Routes = read_state(&dir.path().join("courier-state.json"))
            .unwrap()
            .unwrap();
        let kept = kept.values().next().unwrap();
        assert_eq!(
            (kept.dest_deposit, kept.forward_msats()),
            ([5; 16], 995_798)
        );
        // A finished one is not run again: its preimage is public.
        for r in state.forwarder.routes.lock().unwrap().values_mut() {
            r.state = RouteState::Done;
        }
        assert!(ask(&state, &params(5, 1_000_000), u64::MAX).await.is_err());
    }

    #[tokio::test]
    async fn a_route_we_cannot_pay_is_refused() {
        let (state, _dir) = state();
        // 995,798 forwarded and 1,993 for the operator.
        assert!(ask(&state, &params(5, 1_000_000), 997_790).await.is_err());
        assert!(ask(&state, &params(5, 1_000_000), 997_791).await.is_ok());
        assert!(
            ask(&state, &params(5, 202), u64::MAX).await.is_err(),
            "all fees"
        );
        assert!(ask(&state, &params(5, u64::MAX), u64::MAX).await.is_err());
        let mut same = params(5, 1_000_000);
        same["dest_ledger"] = A.into();
        assert!(ask(&state, &same, u64::MAX).await.is_err());
        // Unrecorded, it is not offered.
        let (state, dir) = self::state();
        drop(dir);
        assert!(ask(&state, &params(5, 1_000_000), u64::MAX).await.is_err());
        assert!(state.forwarder.routes.lock().unwrap().is_empty());
    }
}
