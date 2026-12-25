pub mod attest;
pub mod batch;
pub mod clock;
pub mod deposit;
pub mod discover;
pub mod escalate;
pub mod kept;
pub mod keys;
pub mod ledger;
pub mod locks;
pub mod payments;
pub mod proof;
pub mod regtest;
pub mod restore;
pub mod sent;
pub mod swap;
pub mod view;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{schnorr, Message, PublicKey, Secp256k1, SecretKey};
use deposits_core::messages::LedgerOperation;
use deposits_core::tlv::TlvDecode;
use deposits_nostr::NostrTransportBuilder;
use std::path::PathBuf;

// ANSI color codes for --color-by-pk (used by ledger module)
pub const COLORS: &[&str] = &[
    "\x1b[31m",
    "\x1b[32m",
    "\x1b[33m",
    "\x1b[34m",
    "\x1b[35m",
    "\x1b[36m",
    "\x1b[91m",
    "\x1b[92m",
    "\x1b[93m",
    "\x1b[94m",
    "\x1b[95m",
    "\x1b[96m",
    "\x1b[38;5;208m",
    "\x1b[38;5;205m",
    "\x1b[38;5;118m",
    "\x1b[38;5;39m",
];
pub const RESET: &str = "\x1b[0m";

#[derive(Debug, Clone)]
pub struct WalletConfig {
    pub seed: [u8; 32],
    pub network: bitcoin::Network,
    pub data_dir: PathBuf,
    pub relays: Vec<String>,
    /// Explicit Nostr identity override (from `--nsec-file`). When set,
    /// this key is used for ALL wallet-side Nostr signing (deposit_open,
    /// swaps, verify flow, etc.) instead of the BIP32-derived key. Using
    /// the same identity for both deposit_open and verify is required so
    /// the attestation issued by the verifier matches the sender the
    /// operator sees.
    pub nostr_nsec: Option<SecretKey>,
    /// DEP-04 subkey delegation: the account pubkey we're acting on
    /// behalf of, in 64-char xonly hex. When set, outgoing Kind 20101
    /// requests carry `["v", <account>]` + `["va", <attestation>]`
    /// tags so the operator's `resolve_attested_sender` collapses us
    /// back to the account for ACL purposes.
    pub subkey_account: Option<String>,
    /// DEP-04 attestation signature (64-byte Schnorr hex) that matches
    /// `subkey_account`. Both must be present for the tags to be added.
    pub subkey_attestation: Option<String>,
}

impl WalletConfig {
    /// Return the Nostr secret key this wallet should sign with. If
    /// `--nsec` was supplied, use that; otherwise derive from the seed
    /// at BIP32 index 0 (the default nostr identity slot).
    pub fn nostr_key(&self) -> Result<SecretKey, Box<dyn std::error::Error>> {
        if let Some(sk) = self.nostr_nsec {
            return Ok(sk);
        }
        derive_secret_key(&self.seed, self.network)
    }

    /// If both `--subkey-of` and `--attestation-sig` were supplied,
    /// return (account_xonly_hex, attestation_sig_hex). Otherwise None.
    pub fn subkey_credential(&self) -> Option<(&str, &str)> {
        match (&self.subkey_account, &self.subkey_attestation) {
            (Some(a), Some(s)) => Some((a.as_str(), s.as_str())),
            _ => None,
        }
    }
}

pub fn print_usage(program: &str) {
    eprintln!("Deposits Wallet - Nostr-based custody wallet");
    eprintln!();
    eprintln!("Usage: {} <command> [options]", program);
    eprintln!();
    eprintln!("Discovery:");
    eprintln!("  discover                         Find available ledgers on the network");
    eprintln!("  info <ledger_id>                 Get details about a specific ledger");
    eprintln!();
    eprintln!("Deposits:");
    eprintln!("  open <ledger_id>                 Create a deposit account (no funding yet)");
    eprintln!("  restore <file | -> --data-dir D  A wallet back from its phrase (a file, or - to type it), its backup or the web wallet's state");
    eprintln!("  list                             List all your deposits with aliases");
    eprintln!("  lnurl [alias] [--domain D]       Print each deposit's lightning address");
    eprintln!("  balance                          Show balances across all deposits");
    eprintln!("  sync                             Sync deposit statuses from daemon");
    eprintln!();
    eprintln!("Funding (pick one; combine freely):");
    eprintln!("  offer <alias> <sats>             Request an on-chain funding address");
    eprintln!("  prove-payment <alias> <txid>     Prove a payment to an offer that was never credited");
    eprintln!("  make_invoice <alias> <sats>      Get a BOLT11 invoice to fund via Lightning");
    eprintln!("  spread <total> [--count N]       Open + offer across N discovered operators");
    eprintln!();
    eprintln!("Outgoing payments:");
    eprintln!("  pay_invoice <alias> <bolt11>     Pay a BOLT11 from a deposit");
    eprintln!("  send <alias> <amt> --to <dst>    Happy-path intra-ledger transfer");
    eprintln!("  transfer <alias> <amt>           Lock funds for conditional transfer (HTLC)");
    eprintln!("  transfer_complete <id>           Complete a locked transfer (--preimage hex | --scalar hex)");
    eprintln!("  withdraw <alias> <amt> --to <dst> On-chain withdrawal");
    eprintln!("  route <from> <to> <amt>          Send across ledgers via a courier");
    eprintln!();
    eprintln!("Swaps:");
    eprintln!("  swap-advertise <alias> <sats>    Publish an open swap offer");
    eprintln!("  swap-list                        Discover open swap advertisements");
    eprintln!("  swap-request / swap-listen       Initiate / serve swap requests");
    eprintln!();
    eprintln!("History & inspection:");
    eprintln!("  history <alias>                  Show transaction history");
    eprintln!("  ledger list                      List all ledgers on the relay");
    eprintln!("  ledger show <id>                 Show all updates for a ledger");
    eprintln!("  ledger validate <id>             Validate ledger hash chain");
    eprintln!("  ledger custody <id>              Trace rotations / disputes / acquisitions");
    eprintln!();
    eprintln!("Identity:");
    eprintln!("  attest / revoke / subkeys        Manage subkey delegation (DEP-04)");
    eprintln!();
    eprintln!("Regtest helpers (network=regtest only):");
    eprintln!("  regtest-faucet <alias|addr> [sats]  Send faucet sats + mine a block");
    eprintln!();
    eprintln!("Options:");
    eprintln!("  --relay <url>       Nostr relay URL. Pass multiple for fallback.");
    eprintln!("                      Default: wss://relay.bitcoindeposits.net");
    eprintln!("  --custody-only      Read only the updates that decide who operates a ledger, and take its");
    eprintln!("                      payments as they are signed. Quick on a long ledger, where the whole");
    eprintln!("                      chain (the default) can take many minutes and gigabytes of memory.");
    eprintln!("                      NOT SAFE TO PAY WITH: an operator can show a payment that is not there.");
    eprintln!(
        "  --network <net>     Network: bitcoin, testnet, signet, regtest (default: bitcoin)"
    );
    eprintln!("  --data-dir <path>   Data directory (default: ~/.deposits-wallet)");
    eprintln!(
        "  --esplora <url>     Esplora server to take the block height from (or WALLET_ESPLORA)"
    );
    eprintln!("  --max-fee <sats>    The most to pay a courier, a bridge, a swap's maker or for a");
    eprintln!("                      Lightning route (default: 5% of the payment, at least 10)");
    eprintln!("  --again             Make another route, swap, withdrawal or exit like one that is under");
    eprintln!("                      way; without it the same command goes on with that one");
    eprintln!("  --seed <hex>        Wallet seed (32 bytes hex). One seed for each network: what a");
    eprintln!("                      deposit signs does not say which ledger it is for, so a key used");
    eprintln!("                      on two lets a payment on one be taken on the other");
    eprintln!("  --alias <name>      Local alias for the deposit (for open command)");
    eprintln!("  --nsec-file <path>  Override Nostr identity. The file must contain an");
    eprintln!("                      nsec1… bech32 or 64-char hex secret key. Use this to");
    eprintln!("                      sign as your own npub instead of the seed-derived key");
    eprintln!("                      — required when an operator gates deposits behind a");
    eprintln!("                      lightning-verify attestation tied to your identity.");
    eprintln!();
    eprintln!("Environment (defaults when the matching flag isn't passed):");
    eprintln!("  WALLET_SEED          64-char hex seed");
    eprintln!("  WALLET_NETWORK       bitcoin / testnet / signet / regtest");
    eprintln!("  WALLET_DATA_DIR      Directory for seed + deposits.json");
    eprintln!("  WALLET_RELAY         Single relay URL (use --relay for multiple)");
    eprintln!("  BITCOIN_RPC_{{HOST,PORT,USER,PASS,WALLET}}  regtest-faucet RPC target");
    eprintln!();
    eprintln!("Examples:");
    eprintln!(
        "  {} discover                                        # bitcoin via the default relay",
        program
    );
    eprintln!(
        "  {} discover --network regtest --relay ws://localhost:17779",
        program
    );
    eprintln!("  {} open abc123... --alias savings", program);
    eprintln!(
        "  {} offer savings 50000          # on-chain: returns funding address",
        program
    );
    eprintln!(
        "  {} make_invoice savings 50000   # lightning: returns BOLT11",
        program
    );
    eprintln!(
        "  {} regtest-faucet savings       # fund locally (regtest only)",
        program
    );
}

pub fn parse_config(args: &[String]) -> Result<WalletConfig, Box<dyn std::error::Error>> {
    // Env var fallbacks — used when the corresponding CLI flag isn't
    // supplied. Explicit flags always win.
    //   WALLET_SEED      — 64-char hex seed
    //   WALLET_NETWORK   — bitcoin / testnet / signet / regtest
    //   WALLET_DATA_DIR  — absolute path
    //   WALLET_RELAY     — a single relay URL; pass --relay multiple times
    //                      for more.
    let mut seed: Option<[u8; 32]> = if let Ok(hex) = std::env::var("WALLET_SEED") {
        let b = hex::decode(hex.trim())?;
        if b.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&b);
            Some(arr)
        } else {
            None
        }
    } else {
        None
    };
    let mut network = match std::env::var("WALLET_NETWORK").as_deref() {
        Ok("bitcoin") | Ok("mainnet") | Ok("") | Err(_) => bitcoin::Network::Bitcoin,
        Ok("testnet") => bitcoin::Network::Testnet,
        Ok("signet") => bitcoin::Network::Signet,
        Ok("regtest") => bitcoin::Network::Regtest,
        Ok(other) => return Err(format!("Unknown WALLET_NETWORK: {}", other).into()),
    };
    let mut data_dir: Option<PathBuf> = std::env::var("WALLET_DATA_DIR").ok().map(PathBuf::from);
    // No `--relay` and no `WALLET_RELAY` → fall back to the public
    // deposits relay so a fresh checkout can `discover` against the
    // live network without extra flags. Any explicit `--relay` (or
    // `WALLET_RELAY`) wins.
    let mut relays = match std::env::var("WALLET_RELAY") {
        Ok(url) if !url.is_empty() => vec![url],
        _ => vec!["wss://relay.bitcoindeposits.net".to_string()],
    };
    let mut explicit_relay = false;
    let mut esplora = std::env::var("WALLET_ESPLORA").ok();
    let mut max_fee = None;
    let mut nostr_nsec: Option<SecretKey> = None;
    let mut subkey_account: Option<String> = None;
    let mut subkey_attestation: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--max-fee" if i + 1 < args.len() => {
                max_fee = Some(args[i + 1].parse().map_err(|_| "--max-fee takes a number of sats")?);
                i += 1;
            }
            "--seed" if i + 1 < args.len() => {
                let seed_hex = &args[i + 1];
                let seed_bytes = hex::decode(seed_hex)?;
                if seed_bytes.len() != 32 {
                    return Err("Seed must be 32 bytes".into());
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&seed_bytes);
                seed = Some(arr);
                i += 1;
            }
            "--nsec-file" if i + 1 < args.len() => {
                nostr_nsec = Some(load_nsec_file(&args[i + 1])?);
                i += 1;
            }
            "--whole-chain" => {
                let _ = WHOLE_CHAIN.set(true);
            }
            "--custody-only" => {
                let _ = WHOLE_CHAIN.set(false);
            }
            "--subkey-of" if i + 1 < args.len() => {
                subkey_account = Some(parse_xonly_arg(&args[i + 1])?);
                i += 1;
            }
            "--attestation-sig" if i + 1 < args.len() => {
                let s = args[i + 1].trim();
                if s.len() != 128 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err("--attestation-sig must be 64-byte Schnorr hex (128 chars)".into());
                }
                subkey_attestation = Some(s.to_lowercase());
                i += 1;
            }
            "--network" if i + 1 < args.len() => {
                network = match args[i + 1].as_str() {
                    "bitcoin" | "mainnet" => bitcoin::Network::Bitcoin,
                    "testnet" => bitcoin::Network::Testnet,
                    "signet" => bitcoin::Network::Signet,
                    "regtest" => bitcoin::Network::Regtest,
                    _ => return Err(format!("Unknown network: {}", args[i + 1]).into()),
                };
                i += 1;
            }
            "--esplora" if i + 1 < args.len() => {
                esplora = Some(args[i + 1].clone());
                i += 1;
            }
            "--data-dir" if i + 1 < args.len() => {
                data_dir = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--relay" if i + 1 < args.len() => {
                if !explicit_relay {
                    // First explicit --relay drops the default. Subsequent
                    // --relay flags on the same command line accumulate.
                    relays.clear();
                    explicit_relay = true;
                }
                relays.push(args[i + 1].clone());
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    // Default data directory
    let data_dir = data_dir.unwrap_or_else(|| {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".deposits-wallet")
    });

    // Create data dir if needed
    std::fs::create_dir_all(&data_dir)?;

    // Load or generate seed
    let seed = if let Some(s) = seed {
        s
    } else {
        let seed_file = data_dir.join("seed.hex");
        if seed_file.exists() {
            let seed_hex = std::fs::read_to_string(&seed_file)?;
            let seed_bytes = hex::decode(seed_hex.trim())?;
            if seed_bytes.len() != 32 {
                return Err("Invalid seed file".into());
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&seed_bytes);
            arr
        } else {
            // Generate new seed
            use bitcoin::secp256k1::rand::rngs::OsRng;
            use bitcoin::secp256k1::rand::RngCore;
            let mut rng = OsRng;
            let mut arr = [0u8; 32];
            rng.fill_bytes(&mut arr);
            write_private(&seed_file, &hex::encode(arr))?;
            save_deposit_key_index(&data_dir, keys::first_of(network))?;
            eprintln!("Generated new wallet seed: {}", seed_file.display());
            arr
        }
    };

    // A DEP-04 subkey delegation is (account, attestation) — either both
    // supplied or neither. Half a credential has no meaning.
    if subkey_account.is_some() != subkey_attestation.is_some() {
        return Err("--subkey-of and --attestation-sig must be supplied together".into());
    }

    let _ = DATA_DIR.set(data_dir.clone());
    *MAX_FEE.lock().unwrap() = max_fee;
    if let Some(url) = esplora.filter(|u| !u.is_empty()) {
        let _ = ESPLORA.set(url);
    }
    Ok(WalletConfig {
        seed,
        network,
        data_dir,
        relays,
        nostr_nsec,
        subkey_account,
        subkey_attestation,
    })
}

/// Parse an npub1... or xonly hex pubkey into xonly hex.
fn parse_xonly_arg(s: &str) -> Result<String, Box<dyn std::error::Error>> {
    let s = s.trim();
    if s.starts_with("npub1") {
        let pk = nostr_sdk::PublicKey::parse(s).map_err(|e| format!("invalid npub: {}", e))?;
        return Ok(pk.to_hex());
    }
    if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(s.to_lowercase());
    }
    if s.len() == 66 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(s[2..].to_lowercase());
    }
    Err(format!("expected npub1... or 64-char hex, got {:?}", s).into())
}

/// Load a Nostr secret key from a file. The file contents (trimmed of
/// whitespace) must be either `nsec1...` bech32 or 64-char hex.
///
/// Files-only — we deliberately don't accept the key inline on the
/// command line. argv is visible in `ps`, shell history, process
/// snapshots, and various logging layers; rotating a leaked nsec is
/// painful (every attestation signed against it becomes orphaned). A
/// 0600-permissioned file on disk is the more defensible default.
fn load_nsec_file(path: &str) -> Result<SecretKey, Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("could not read --nsec-file {}: {}", path, e))?;
    let s = raw.trim();
    if s.is_empty() {
        return Err(format!("--nsec-file {} is empty", path).into());
    }
    if s.starts_with("nsec1") {
        let sk = nostr_sdk::SecretKey::parse(s)
            .map_err(|e| format!("invalid nsec bech32 in {}: {}", path, e))?;
        let bytes = sk.as_secret_bytes();
        return SecretKey::from_slice(bytes)
            .map_err(|e| format!("nsec bytes invalid for secp256k1 ({}): {}", path, e).into());
    }
    let bytes = hex::decode(s).map_err(|e| {
        format!(
            "--nsec-file {} is neither nsec1… nor valid hex: {}",
            path, e
        )
    })?;
    if bytes.len() != 32 {
        return Err(format!(
            "--nsec-file {} hex key must be 32 bytes (64 chars), got {}",
            path,
            bytes.len()
        )
        .into());
    }
    SecretKey::from_slice(&bytes).map_err(|e| format!("--nsec-file {}: {}", path, e).into())
}

pub fn derive_secret_key(
    seed: &[u8; 32],
    network: bitcoin::Network,
) -> Result<SecretKey, Box<dyn std::error::Error>> {
    derive_secret_key_at_index(seed, network, 0)
}

/// Resolve a deposit record's descriptor and deposit_id (hex) from the
/// shape stored in `deposits.json`. New records carry `descriptor` and
/// `deposit_id` directly; older records have `deposit_pubkey` only, in
/// which case we synthesize `pk(<pubkey>)` and recompute the id. The
/// returned descriptor is the source of identity — always pass it
/// through to the daemon, never re-derive from the pubkey.
pub fn deposit_record_identity(deposit: &serde_json::Value) -> Option<(String, String)> {
    let descriptor = match deposit.get("descriptor").and_then(|v| v.as_str()) {
        Some(d) => d.to_string(),
        None => {
            let pk = deposit
                .get("deposit_pubkey")
                .or_else(|| deposit.get("pubkey"))
                .and_then(|v| v.as_str())?;
            format!("pk({})", pk)
        }
    };
    let deposit_id_hex = match deposit.get("deposit_id").and_then(|v| v.as_str()) {
        Some(id) => id.to_string(),
        None => hex::encode(deposits_core::types::compute_deposit_id(&descriptor)),
    };
    Some((descriptor, deposit_id_hex))
}

/// Derive a secret key at a specific index for per-deposit key isolation
pub fn derive_secret_key_at_index(
    seed: &[u8; 32],
    network: bitcoin::Network,
    index: u32,
) -> Result<SecretKey, Box<dyn std::error::Error>> {
    use bitcoin::bip32::{DerivationPath, Xpriv};
    use std::str::FromStr;

    let xpriv = Xpriv::new_master(network, seed)?;
    let secp = Secp256k1::new();

    // Use BIP-84 path for wallet keys with varying index
    // m/84'/0'/0'/0/{index} - each deposit gets a unique key
    let path = DerivationPath::from_str(&format!("m/84'/0'/0'/0/{}", index))?;
    let derived = xpriv.derive_priv(&secp, &path)?;

    Ok(derived.private_key)
}

/// Write a file only its owner can read.
fn write_private(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut file, 0o600);
    file.open(path)?.write_all(text.as_bytes())
}

/// The next deposit's key number as this directory kept it, `None` if it has none. One that cannot be
/// read is no 0: key 0 has been used.
pub fn load_deposit_key_index(data_dir: &std::path::PathBuf) -> Result<Option<u32>, String> {
    let index_file = data_dir.join("deposit_key_index.txt");
    if !index_file.exists() {
        return Ok(None);
    }
    let kept = std::fs::read_to_string(&index_file).map_err(|e| format!("{}: {e}", index_file.display()))?;
    let next = kept.trim().parse();
    next.map(Some).map_err(|_| format!("{}: not a number", index_file.display()))
}

/// Save the deposit key index to disk
pub fn save_deposit_key_index(
    data_dir: &std::path::PathBuf,
    index: u32,
) -> Result<(), std::io::Error> {
    let index_file = data_dir.join("deposit_key_index.txt");
    std::fs::write(&index_file, index.to_string())
}

/// Where the wallet keeps what it has read of each ledger's chain (`parse_config` sets it).
pub static DATA_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
/// See [`explorer_tip`].
static ESPLORA: std::sync::OnceLock<String> = std::sync::OnceLock::new();
/// `--max-fee`, in sats. See [`Bill`].
static MAX_FEE: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);

/// What a payment through others costs, to be held against what the user allowed. A courier, a bridge, a
/// swap's maker and an operator's estimate of a Lightning route each name their own fee, and some are
/// found by an advertisement anyone can publish.
pub struct Bill<'a> {
    /// What the user said to pay, and what of it reaches whom it is for, in msats.
    pub payment: u64,
    pub arrives: u64,
    /// Who asks what, for the user to read.
    pub asked: &'a [(&'a str, u64)],
}

impl Bill<'_> {
    /// Whether `leaves`, all that is taken from our deposit, is within bounds: past what arrives it may
    /// be 5% of the payment (or 10 sats, for a small one), or `max_sats` in all.
    pub fn within(&self, leaves: u64, max_sats: Option<u64>) -> Result<(), String> {
        let cost = leaves.saturating_sub(self.arrives);
        let most = match max_sats {
            Some(sats) => sats.saturating_mul(1000),
            None => (self.payment / 20).max(10_000),
        };
        if cost <= most {
            return Ok(());
        }
        let sats = |msats: u64| msats.div_ceil(1000);
        let asked: Vec<_> = (self.asked.iter()).map(|(who, fee)| format!("{} for {who}", sats(*fee))).collect();
        // A price nobody would want is not one to be told how to pay.
        let then = if cost <= self.payment / 4 {
            format!("--max-fee {} allows it.", sats(cost))
        } else {
            let dear = (self.asked.iter()).max_by_key(|(_, fee)| *fee).map_or("what is asked", |(who, _)| who);
            format!("That is far too much: {dear} asks for more than anybody should pay. Try another.")
        };
        Err(format!(
            "nothing sent: to pay {} sats would cost {} sats ({}), and the most allowed is {}. {then}",
            self.payment / 1000,
            sats(cost),
            asked.join(", "),
            most / 1000,
        ))
    }

    /// [`Bill::within`], by the `--max-fee` this run was given.
    pub fn allowed(&self, leaves: u64) -> Result<(), String> {
        self.within(leaves, *MAX_FEE.lock().unwrap())
    }

    /// Sign `op` if what it takes from our deposit is allowed. What is signed is what counts: a quote is
    /// only words.
    pub fn sign(
        &self,
        op: deposits_core::messages::LedgerOperation,
        key: &SecretKey,
    ) -> Result<deposits_core::messages::LedgerOperation, String> {
        use deposits_core::messages::LedgerOperation as Op;
        let leaves = match &op {
            Op::TransferLock { amount, fee, .. } => amount.saturating_add(*fee),
            Op::InvoiceLock { amount, fee, .. } => amount.saturating_add(fee.unwrap_or(0)),
            _ => return Err("no payment through others".into()),
        };
        self.allowed(leaves)?;
        deposits_core::signing::sign_op(op, key).ok_or_else(|| "sign_op failed: unsignable variant".into())
    }
}

tokio::task_local! {
    static CUSTODY_ONLY: ();
}
/// `f`, whose wallet reads as `--custody-only` does (tests of that reading: the flag is the process's).
#[doc(hidden)]
pub async fn custody_only<F: std::future::Future>(f: F) -> F::Output {
    CUSTODY_ONLY.scope((), f).await
}

/// Whether every update of a ledger is checked from its start: unless `--custody-only` (or
/// `WALLET_WHOLE_CHAIN=0`) asked to read only the ones that decide whose it is. That reading is proposed
/// (DEP-04 "Reading a long ledger"), and shows a lock its operator alone made up (review 2026-12-24).
static WHOLE_CHAIN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
fn whole_chain() -> bool {
    if CUSTODY_ONLY.try_with(|_| ()).is_ok() {
        return false;
    }
    *WHOLE_CHAIN.get_or_init(|| std::env::var("WALLET_WHOLE_CHAIN").map_or(true, |v| v != "0"))
}

/// Whether `ledger_id` was read over `transport` and could not be verified: what an operator
/// said of it is then kept and shown as unverified.
pub fn is_unverified(transport: &deposits_nostr::NostrTransport, ledger_id: &str) -> bool {
    matches!(transport.responders(ledger_id), Some((_, false)))
}

/// The height `WALLET_ESPLORA` or `--esplora` (an Esplora server's base URL) gives, if one is set.
pub async fn explorer_tip() -> Option<u32> {
    let base = ESPLORA.get()?;
    let url = format!("{}/blocks/tip/height", base.trim_end_matches('/'));
    let ask = async {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()?;
        (client.get(&url).send().await?.error_for_status()?.text()).await
    };
    let tip = match ask.await {
        Ok(text) => text.trim().parse().ok(),
        Err(_) => None,
    };
    if tip.is_none() {
        eprintln!("WARNING: {url} gives no block height; going by the ledger instead.");
    }
    tip
}

/// Read `ledger_id` and tell what to sign for it now ([`clock::Clock`]). `deposit_id` is ours, for
/// the question to an operator that advertises nothing (a custodian that won its ledger may not).
pub async fn clock(
    transport: &deposits_nostr::NostrTransport,
    ledger_id: &str,
    deposit_id: &[u8; 16],
) -> Result<clock::Clock, Box<dyn std::error::Error>> {
    let view = ledger_view(transport, ledger_id).await;
    let ledger = view.require("sign anything for it")?;
    let tip = match explorer_tip().await {
        Some(tip) => tip,
        None => operator_tip(transport, ledger_id, deposit_id).await,
    };
    Ok(clock::Clock::new(
        view.height(),
        tip,
        ledger.state.quorum_expiry,
        ledger.state.max_op_expiry_blocks,
    )?)
}

/// Ask for no address or invoice to pay into a ledger whose quorum's term is over: what is paid there is
/// not credited before a new quorum sits ([`clock::quorum_ended`]); nor, behind its switch, into a flagged
/// quorum ([`view::LedgerView::flagged_refusal`]). The height it went by, when it sits.
pub async fn quorum_still_sits(
    transport: &deposits_nostr::NostrTransport,
    ledger_id: &str,
    deposit_id: &[u8; 16],
    what: view::Paying,
) -> Result<u32, String> {
    let view = ledger_view(transport, ledger_id).await;
    let ledger = view.require("pay into it").map_err(|e| e.to_string())?;
    if let Some(why) = view.flagged_refusal(what, view::refuse_flagged_quorum()) {
        return Err(why);
    }
    let end = ledger.state.quorum_expiry;
    let told = match explorer_tip().await {
        Some(tip) => tip,
        None => operator_tip(transport, ledger_id, deposit_id).await,
    };
    let height = view.height().max(told);
    match clock::quorum_ended(end, height) {
        Some(why) => Err(format!("nothing to pay is asked for: {why}")),
        None => Ok(height),
    }
}

/// Whether to reveal our secret for the lock `id` that `view` shows pending ([`clock::may_reveal`]).
/// `made`: when we made the secret, `None` if it is not from this run. By the calendar: a monotonic
/// clock stands still while a laptop sleeps, and the chain does not.
pub async fn may_reveal(
    transport: &deposits_nostr::NostrTransport,
    view: &view::LedgerView,
    id: &[u8; 32],
    made: Option<std::time::SystemTime>,
) -> Result<(), String> {
    let lock = view.lock(id).ok_or(
        "the secret is NOT revealed: the ledger's verified chain shows no such lock pending",
    )?;
    let ad = operator_ad(transport, &view.ledger_id).await.ok().flatten();
    clock::may_reveal(
        lock.timeout_height,
        view.height(),
        ad.map_or(0, |ad| fresh_block(&ad, unix_now())),
        explorer_tip().await,
        made.and_then(|m| m.elapsed().ok()),
    )
}

/// The same for a secret the user hands us. Completing a payment of our own only pays it, and needs no
/// asking; `unchecked` is the user's word to go ahead.
pub async fn may_reveal_by_hand(
    transport: &deposits_nostr::NostrTransport,
    ledger_id: &str,
    id: &[u8; 32],
    unchecked: bool,
) -> Result<(), String> {
    let id_hex = hex::encode(id);
    if unchecked || sent::Sent::all().iter().any(|s| s.what.contains(&id_hex)) {
        return Ok(());
    }
    let view = ledger_view(transport, ledger_id).await;
    (may_reveal(transport, &view, id, None).await)
        .map_err(|why| format!("{why} --unchecked reveals it all the same."))
}

/// Who said the height a wallet goes by, for how near a lock's timeout is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Told {
    /// an explorer or node the user named
    Explorer,
    /// the operator, in its signed answer to a question of our own
    Answer,
    /// the operator's advertisement, up to [`AD_FRESH_SECS`] old
    Advertisement,
}

impl Told {
    /// The blocks a lock must still have past the height, to give its secret: an advertisement's height is up
    /// to [`AD_FRESH_SECS`] old, and the blocks mined since come on top.
    pub fn margin(self) -> u32 {
        match self {
            Told::Advertisement => ADVERTISED_MARGIN,
            _ => locks::LEG2_MIN_BLOCKS_LEFT,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Told::Explorer => "the explorer's",
            Told::Answer => "the operator's answer to our question",
            Told::Advertisement => "the operator's advertisement, up to 20 minutes old",
        }
    }
}

/// The blocks a lock must have left past a height that only an advertisement told.
pub const ADVERTISED_MARGIN: u32 = 12;

/// The chain's height, and who said it: an explorer, else the ledger's operator ([`operator_told`]). `None`
/// if nobody does. Not the ledger's own newest update, which can be far behind the chain.
pub async fn told_tip(transport: &deposits_nostr::NostrTransport, ledger_id: &str, deposit_id: &[u8; 16]) -> Option<(u32, Told)> {
    match explorer_tip().await {
        Some(tip) => Some((tip, Told::Explorer)),
        None => operator_told(transport, ledger_id, deposit_id).await,
    }
}

/// [`operator_told`]'s height, 0 if it says none.
async fn operator_tip(transport: &deposits_nostr::NostrTransport, ledger_id: &str, deposit_id: &[u8; 16]) -> u32 {
    operator_told(transport, ledger_id, deposit_id).await.map_or(0, |(h, _)| h)
}

/// The block the operator tells: in its signed answer to a balance query of our own (a random `ask` makes it
/// a request no earlier answer fits), else in an advertisement made within [`AD_FRESH_SECS`]. An
/// advertisement went first, of any age: a relay that served an old one, really signed, told an old block
/// (review, 2026-12-22).
async fn operator_told(
    transport: &deposits_nostr::NostrTransport,
    ledger_id: &str,
    deposit_id: &[u8; 16],
) -> Option<(u32, Told)> {
    use bitcoin::secp256k1::rand::{rngs::OsRng, RngCore};
    let mut ask = [0u8; 16];
    OsRng.fill_bytes(&mut ask);
    let params = serde_json::json!({ "deposit_id": hex::encode(deposit_id), "ask": hex::encode(ask) });
    if let Ok(id) = transport.request(ledger_id, "balance_query", params).await {
        let told = (transport.wait_for_response(&id, 10_000).await.ok())
            .and_then(|r| r.result?.get("block_height")?.as_u64())
            .and_then(|h| u32::try_from(h).ok());
        if let Some(h) = told.filter(|h| *h > 0) {
            return Some((h, Told::Answer));
        }
    }
    match operator_ad(transport, ledger_id).await {
        Ok(Some(ad)) => Some(fresh_block(&ad, unix_now())).filter(|h| *h > 0).map(|h| (h, Told::Advertisement)),
        _ => None,
    }
}

/// How long after it was made, by our clock, an advertisement's `current_block` counts.
pub const AD_FRESH_SECS: u64 = 1200;

/// The block `ad` says, if it was made within [`AD_FRESH_SECS`] of `now` (unix seconds), either way; else 0.
pub fn fresh_block(ad: &deposits_nostr::LedgerAdvertisement, now: u64) -> u32 {
    if now.abs_diff(ad.timestamp) <= AD_FRESH_SECS {
        ad.current_block
    } else {
        0
    }
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The ledger whose id starts with `prefix`. Anybody can open a ledger whose id starts with the few
/// digits a user typed, and advertise it: with more than one, the user has to say which.
pub fn the_one_ledger(
    ids: impl IntoIterator<Item = String>,
    prefix: &str,
) -> Result<Option<String>, String> {
    let prefix = prefix.to_lowercase();
    let found: std::collections::BTreeSet<String> =
        ids.into_iter().filter(|id| id.starts_with(&prefix)).collect();
    if found.len() > 1 {
        let all: Vec<String> = found.into_iter().take(20).collect();
        return Err(format!(
            "More than one ledger's id starts with {prefix}. Give the whole of the one you mean:\n  {}",
            all.join("\n  ")
        ));
    }
    Ok(found.into_iter().next())
}

#[test]
fn a_prefix_two_ledgers_share_names_neither() {
    let ids = || ["ab01", "ab02", "cd01", "ab01"].map(String::from);
    assert!(the_one_ledger(ids(), "ab").is_err());
    assert_eq!(the_one_ledger(ids(), "AB01"), Ok(Some("ab01".to_string())));
    assert_eq!(the_one_ledger(ids(), "ef"), Ok(None));
}

/// The ledger's advertisement: the newest its operator (as the verified chain names it) signed.
/// Anyone can publish one under a ledger's tag, with any fees, capabilities, delegate and block height,
/// so for an unverified ledger there is none, and the caller was warned.
pub async fn operator_ad(
    transport: &deposits_nostr::NostrTransport,
    ledger_id: &str,
) -> Result<Option<deposits_nostr::LedgerAdvertisement>, deposits_nostr::Error> {
    if transport.responders(ledger_id).is_none() {
        ledger_view(transport, ledger_id).await;
    }
    match transport.responders(ledger_id) {
        Some((keys, true)) if !keys.is_empty() => Ok(transport
            .fetch_ledger_advertisement_by(ledger_id, keys[0])
            .await?
            .filter(|ad| ad.operator_pubkey.get(2..) == Some(keys[0].to_hex().as_str()))),
        _ => Ok(None),
    }
}

/// The ledger whose id begins with `prefix`, among those advertised. [`the_one_ledger`]
pub async fn ledger_named(
    transport: &deposits_nostr::NostrTransport,
    network: &str,
    prefix: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    if prefix.len() >= 64 {
        return Ok(prefix.into());
    }
    let ads = transport.fetch_ledger_advertisements(network).await?;
    Ok(the_one_ledger(ads.into_iter().map(|ad| ad.ledger_id), prefix)?
        .ok_or_else(|| format!("No ledger found matching: {prefix}"))?)
}

/// Read `ledger_id` ([`view::LedgerView`]) and say on stderr when it could not be verified.
pub async fn ledger_view(
    transport: &deposits_nostr::NostrTransport,
    ledger_id: &str,
) -> view::LedgerView {
    // On the heap: a reading is a large future, and a command's stack (2 MB on a test's thread) is not
    // (a stack overflow in the courier test, 2026-12-22).
    if whole_chain() {
        return Box::pin(whole_ledger_view(transport, ledger_id)).await;
    }
    said(Box::pin(view::LedgerView::read_custody(transport, ledger_id)).await)
}

/// [`ledger_view`] off every update from the ledger's start, kept in the data directory for the next
/// time. On a ledger with hundreds of thousands of them the first reading takes many minutes.
pub async fn whole_ledger_view(
    transport: &deposits_nostr::NostrTransport,
    ledger_id: &str,
) -> view::LedgerView {
    said(Box::pin(view::LedgerView::read(transport, ledger_id, DATA_DIR.get().map(|p| p.as_path()))).await)
}

fn said(v: view::LedgerView) -> view::LedgerView {
    let ledger_id = &v.ledger_id;
    for why in v.seat_warnings() {
        eprintln!("WARNING: ledger {}... {why}", &ledger_id[..16.min(ledger_id.len())]);
    }
    if v.verified().is_none() {
        eprintln!(
            "WARNING: ledger {}... {}",
            &ledger_id[..16.min(ledger_id.len())],
            v.standing()
        );
        eprintln!(
            "         What follows about it is unverified: it is whatever the relays, and \
             whoever the newest advertisement names, say."
        );
    }
    v
}

/// The requests that change nothing and release nothing: an unverified ledger may still be
/// asked these, and the answer shown as unverified.
const QUESTIONS: &[&str] = &["balance_query", "offer_status", "quote_invoice"];

/// How the wallet asks. Before the first request about a ledger it reads the ledger's chain
/// ([`ledger_view`]), which tells the transport who may answer: a response from anyone else is
/// dropped. A request that moves value is not sent about a ledger whose chain could not be
/// verified. A request to an agent (a courier, a bridge) is answered by that agent's key alone.
#[allow(async_fn_in_trait)]
pub trait WalletRequests {
    async fn request(
        &self,
        ledger_id: &str,
        action: &str,
        params: serde_json::Value,
    ) -> Result<String, deposits_nostr::Error>;
    async fn request_ext(
        &self,
        ledger_id: &str,
        action: &str,
        params: serde_json::Value,
        subkey_credential: Option<(&str, &str)>,
    ) -> Result<String, deposits_nostr::Error>;
    async fn request_agent(
        &self,
        agent_pubkey: &str,
        ledger_id: &str,
        action: &str,
        params: serde_json::Value,
    ) -> Result<String, deposits_nostr::Error>;
}

impl WalletRequests for deposits_nostr::NostrTransport {
    async fn request(
        &self,
        ledger_id: &str,
        action: &str,
        params: serde_json::Value,
    ) -> Result<String, deposits_nostr::Error> {
        self.request_ext(ledger_id, action, params, None).await
    }

    async fn request_ext(
        &self,
        ledger_id: &str,
        action: &str,
        params: serde_json::Value,
        subkey_credential: Option<(&str, &str)>,
    ) -> Result<String, deposits_nostr::Error> {
        if self.responders(ledger_id).is_none() {
            ledger_view(self, ledger_id).await;
        }
        if is_unverified(self, ledger_id) && !QUESTIONS.contains(&action) {
            return Err(deposits_nostr::Error::Nostr(format!(
                "refusing to send {action}: ledger {}... is UNVERIFIED. Nothing the relays \
                 returned for it is proven to be its chain.",
                &ledger_id[..16.min(ledger_id.len())]
            )));
        }
        self.send_ledger_request_ext(ledger_id, action, params, subkey_credential)
            .await
    }

    async fn request_agent(
        &self,
        agent_pubkey: &str,
        ledger_id: &str,
        action: &str,
        params: serde_json::Value,
    ) -> Result<String, deposits_nostr::Error> {
        let x_only = &agent_pubkey[agent_pubkey.len().saturating_sub(64)..];
        let key = nostr_sdk::PublicKey::from_hex(x_only)
            .map_err(|e| deposits_nostr::Error::Nostr(format!("agent key {agent_pubkey}: {e}")))?;
        self.expect_responders(x_only, vec![key], true);
        self.send_agent_request_on_ledger(agent_pubkey, ledger_id, action, params)
            .await
    }
}

/// Judge a `make_offer` answer before its funding address is shown (DEP-10). The offer must be the
/// ledger's operator's, by that operator's own signature on it (the key the ledger's verified chain
/// ends with; its messaging delegate cannot make one), for this deposit, crediting the range asked
/// for (`min_sats` to `max_sats`), and still open by the chain's own clock. `Ok(true)`: a seated
/// member's cosignature over the same offer verifies too. `Ok(false)`: the ledger has no quorum, so
/// there is nobody to cosign; the caller says so. `Err`: the address must not be shown.
pub fn offer_vouched(
    view: &view::LedgerView,
    offer: Option<&serde_json::Value>,
    deposit_id: &[u8; 16],
    min_sats: u64,
    max_sats: u64,
    tip: u32,
) -> Result<bool, Box<dyn std::error::Error>> {
    use deposits_core::signature_utils as sigs;
    let ledger = view.require("take a funding address for it")?;
    let operator = ledger.state.parent_pubkey;
    let offer = offer.ok_or("the operator's answer carries no offer")?;
    let text = |k: &str| offer.get(k).and_then(|v| v.as_str()).unwrap_or_default();
    let number = |k: &str| offer.get(k).and_then(|v| v.as_u64());
    let key = |k: &str| {
        hex::decode(text(k))
            .ok()
            .and_then(|b| PublicKey::from_slice(&b).ok())
    };
    fn fixed<const N: usize>(text: &str) -> Option<[u8; N]> {
        hex::decode(text).ok().and_then(|b| b.try_into().ok())
    }
    let refuse = |why: &str| -> Box<dyn std::error::Error> {
        format!("the offer is not vouched for ({why}): NOT showing its funding address").into()
    };
    if key("operator_id") != Some(operator) {
        return Err(refuse("it does not name this ledger's operator"));
    }
    if offer.get("deposit_id").is_some() && fixed(text("deposit_id")) != Some(*deposit_id) {
        return Err(refuse("it is for another deposit"));
    }
    let (Some(offer_id), Some(least), Some(most), Some(Ok(deadline))) = (
        fixed::<32>(text("offer_id")),
        number("min_sats"),
        number("max_sats"),
        number("deadline_block").map(u32::try_from),
    ) else {
        return Err(refuse("its terms are missing"));
    };
    let address = text("funding_address");
    if !(1..=255).contains(&address.len()) {
        return Err(refuse("it names no funding address"));
    }
    let digest = sigs::offer_digest(
        &view.ledger_id,
        &offer_id,
        deposit_id,
        address,
        deadline,
        least,
        most,
    );
    let signature = fixed::<64>(text("operator_signature"))
        .filter(|sig| sigs::schnorr_verifies(&operator, &digest, sig))
        .ok_or_else(|| refuse("its operator's signature is missing or does not verify"))?;
    if least > min_sats || most < max_sats {
        return Err(refuse(&format!(
            "its operator signed for {least} to {most} sats, not the {min_sats} to {max_sats} asked for"
        )));
    }
    let now = ledger.history.last().map_or(0, |u| u.block_height);
    if deadline <= now {
        return Err(refuse(&format!("it ended at block {deadline}")));
    }
    // DEP-10 §Offers (`offer_term.json`): at the height the wallet goes by, the chain's newest block or
    // `tip`, whichever is higher. A dispute that has not ended in an acquire is out of the custody
    // reading: the operator and its members refuse for it, the wallet cannot.
    let height = now.max(tip);
    if let Some(why) = deposits_core::offer_term::offer_term_refusal_of(&ledger.state, height, false) {
        return Err(refuse(&why.sentence(ledger.state.quorum_expiry, height)));
    }
    if ledger.state.quorum_members.is_empty() {
        return Ok(false);
    }
    let cosigner = key("cosigner_pubkey").ok_or_else(|| refuse("it carries no cosignature"))?;
    if !view.is_member(&cosigner) {
        return Err(refuse("its cosigner is not in the ledger's quorum"));
    }
    let (Some(member_hash), Some(cosignature)) = (
        fixed::<32>(text("cosigner_ledger_hash")),
        fixed::<64>(text("cosign_signature")),
    ) else {
        return Err(refuse("its cosignature is malformed"));
    };
    let digest = sigs::signed_offer_cosign_digest(&digest, &operator, &signature, &member_hash);
    if !sigs::schnorr_verifies(&cosigner, &digest, &cosignature) {
        return Err(refuse("its cosignature does not verify"));
    }
    Ok(true)
}

/// Whether the chain of `view`'s ledger seats `cosigner_pubkey` in its quorum now. A
/// `QuorumAddMember` read off a relay proves nothing: anyone can sign one.
pub fn verify_quorum_membership(view: &view::LedgerView, cosigner_pubkey: &PublicKey) -> bool {
    view.is_member(cosigner_pubkey)
}

#[cfg(test)]
mod fee_tests {
    use super::Bill;

    /// The table cl's wallet is held to as well.
    #[test]
    fn no_one_names_a_fee_the_user_did_not_allow() {
        let table = include_str!("../../../deposits-node/tests/vectors/fee_limit.json");
        let table: serde_json::Value = serde_json::from_str(table).unwrap();
        let cases = table["cases"].as_array().unwrap();
        assert!(cases.len() > 15);
        for case in cases {
            let n = |k: &str| case[k].as_u64();
            let bill = Bill {
                payment: n("payment_msats").unwrap(),
                arrives: n("arrives_msats").unwrap(),
                asked: &[("the bridge", 1), ("the ledger", 1_001)],
            };
            let said = bill.within(n("leaves_msats").unwrap(), n("max_fee_sats"));
            assert_eq!(said.is_ok(), case["allowed"].as_bool().unwrap(), "{case}");
            if let Err(why) = said {
                let (cost, most) = (n("cost_sats").unwrap(), n("most_sats").unwrap());
                let pays = n("payment_msats").unwrap() / 1000;
                let then = match case["dear"].as_bool() {
                    None => format!("--max-fee {cost} allows it."),
                    Some(_) => "That is far too much: the ledger asks for more than anybody should pay. Try another.".into(),
                };
                let says = format!("nothing sent: to pay {pays} sats would cost {cost} sats (1 for the bridge, 2 for the ledger), and the most allowed is {most}. {then}");
                assert_eq!(why, says);
            }
        }
        let bill = Bill { payment: u64::MAX, arrives: 0, asked: &[] };
        assert!(bill.within(u64::MAX, None).is_err() && bill.within(u64::MAX, Some(u64::MAX)).is_ok());
    }

    /// What is signed decides, whatever was quoted.
    #[test]
    fn nothing_dearer_is_signed() {
        use deposits_core::messages::LedgerOperation as Op;
        let key = super::SecretKey::from_slice(&[7; 32]).unwrap();
        let lock = |amount, fee| Op::TransferLock {
            transfer_nonce: [0; 32], source_deposit_id: [0; 16], destination_deposit_id: [1; 16], amount, fee,
            completion_script: format!("sha256({})", "ab".repeat(32)), timeout_height: 9, transfer_id: [0; 32], nonce: 1,
            expiry: 9, witness: deposits_core::types::DescriptorWitness::new(), commitment: None,
        };
        let bill = Bill { payment: 1_000_000, arrives: 1_000_000, asked: &[] };
        assert!(bill.sign(lock(1_040_000, 10_000), &key).is_ok());
        assert!(bill.sign(lock(1_040_000, 10_001), &key).is_err());
    }
}
