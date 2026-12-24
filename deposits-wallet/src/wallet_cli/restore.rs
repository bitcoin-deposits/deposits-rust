//! A wallet back from its phrase, its downloaded backup or the web wallet's stored state.
//!
//! What it had is on the ledgers: the deposits its keys opened, and what they paid. So the data
//! directory is made from the seed alone, and a deposit goes in only where a ledger's verified chain
//! opened it with our key. The relays only say where to look: one may name a deposit of ours on a
//! ledger that never opened it, and one that was not asked names nothing at all.
//!
//! The phrase is read from a file or the terminal, never from the command line, where other users of
//! the machine and the shell's history see it.

use super::keys::{first_of, MOST_SKIPPED};
use super::{derive_secret_key_at_index, NostrTransportBuilder};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::Network;
use std::collections::BTreeSet;
use std::path::Path;

/// What the file held: the seed, the network it names, and key numbers it says were used.
#[derive(Debug, PartialEq)]
pub struct Restored {
    pub seed: [u8; 32],
    pub network: Option<Network>,
    pub hints: Vec<u32>,
}

/// The web wallet's seed for a recovery phrase: the first 32 bytes of its BIP-39 seed, without a
/// passphrase. `None`: not 12 or 24 words of the list, or a checksum that does not hold.
pub fn seed_of_phrase(phrase: &str) -> Option<[u8; 32]> {
    let words: Vec<String> = phrase.split_whitespace().map(|w| w.to_lowercase()).collect();
    if words.len() != 12 && words.len() != 24 {
        return None;
    }
    let m = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &words.join(" ")).ok()?;
    m.to_seed_normalized("")[..32].try_into().ok()
}

fn network_named(name: &str) -> Option<Network> {
    match name {
        "mainnet" | "bitcoin" => Some(Network::Bitcoin),
        other => other.parse().ok(),
    }
}

fn hex_seed(text: &str) -> Option<[u8; 32]> {
    hex::decode(text.trim()).ok()?.try_into().ok()
}

/// Read what `text` is: a phrase, a 64-digit hex seed, the web wallet's backup
/// (`deposits-wallet-backup-v1`) or its stored state.
pub fn read(text: &str) -> Result<Restored, String> {
    let text = text.trim();
    if text.starts_with('{') {
        let v: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("not a backup: {e}"))?;
        let network = v["network"].as_str().and_then(network_named);
        let seed = if v["format"] == "deposits-wallet-backup-v1" {
            (v["mnemonic"].as_str().and_then(seed_of_phrase))
                .or_else(|| v["seed_hex"].as_str().and_then(hex_seed))
                .ok_or("the backup holds neither a phrase nor a seed that reads")?
        } else if let Some(seed) = v["seed"].as_str() {
            hex_seed(seed).ok_or("the stored state's seed does not read")?
        } else {
            return Err("neither a backup of the web wallet nor its stored state".into());
        };
        let hints = (v["deposits"].as_array().into_iter().flatten())
            .filter_map(|d| d["key_index"].as_u64().and_then(|n| u32::try_from(n).ok()))
            .collect();
        return Ok(Restored { seed, network, hints });
    }
    let seed = (seed_of_phrase(text).or_else(|| hex_seed(text)))
        .ok_or("not a recovery phrase: 12 or 24 words of the BIP-39 list, whose last word checks the others")?;
    Ok(Restored { seed, network: None, hints: Vec::new() })
}

/// The phrase or the file at `path`; `-` reads it from the terminal, without echo.
fn take(path: &str) -> Result<String, String> {
    use std::io::{BufRead, IsTerminal, Write};
    if path != "-" {
        return std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"));
    }
    let tty = std::io::stdin().is_terminal();
    let stty = |arg: &str| {
        let _ = std::process::Command::new("stty").arg(arg).stdin(std::process::Stdio::inherit()).status();
    };
    if tty {
        eprint!("Recovery phrase (not shown): ");
        let _ = std::io::stderr().flush();
        stty("-echo");
    }
    let mut line = String::new();
    let read = std::io::stdin().lock().read_line(&mut line);
    if tty {
        stty("echo");
        eprintln!();
    }
    read.map_err(|e| e.to_string())?;
    Ok(line)
}

/// A directory only its owner can enter, made for this; one with a wallet in it is refused.
fn fresh_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    for kept in ["seed.hex", "deposits.json", "sent.jsonl"] {
        if dir.join(kept).exists() {
            return Err(format!("{} holds a wallet already: restore into a new directory", dir.display()));
        }
    }
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())
}

fn write_private(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new();
    f.write(true).create_new(true).mode(0o600);
    (f.open(path).and_then(|mut f| f.write_all(text.as_bytes()))).map_err(|e| format!("{}: {e}", path.display()))
}

/// Usage: deposits-wallet restore <file | -> --data-dir <new dir> --network <net> --relay <url> [--relay <url>...]
///
/// `<file>`: the recovery phrase, the web wallet's downloaded backup, or its stored state (the paused page
/// saves it); `-` asks for the phrase on the terminal.
pub async fn restore(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let usage = "Usage: deposits-wallet restore <phrase file | backup | stored state | -> --data-dir <new dir> --network <net> --relay <url>";
    let (path, rest) = args.split_first().ok_or(usage)?;
    if path.starts_with("--") {
        return Err(usage.into());
    }
    if rest.iter().any(|a| a == "--seed") {
        return Err("the seed is read from the file or the terminal, not from the command line".into());
    }
    let restored = read(&take(path)?)?;
    let data_dir = rest.windows(2).find(|w| w[0] == "--data-dir").map(|w| std::path::PathBuf::from(&w[1]));
    let data_dir = data_dir.ok_or("give the new wallet a directory of its own: --data-dir")?;
    fresh_dir(&data_dir)?;
    write_private(&data_dir.join("seed.hex"), &hex::encode(restored.seed))?;
    // From here the wallet is the directory's: parse_config reads the seed off it.
    let config = super::parse_config(rest)?;
    if let Some(net) = restored.network.filter(|n| *n != config.network) {
        return Err(format!("the backup is of {net}, and this is {}: give --network {net}", config.network).into());
    }
    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }
    let transport = NostrTransportBuilder::new(config.nostr_key()?);
    let transport = (config.relays.iter().skip(1)).fold(transport.relay(&config.relays[0]), |t, r| t.relay(r));
    let transport = transport.build().await?;
    let secp = Secp256k1::new();
    let id_of = |n: u32| -> Option<(String, String)> {
        let key = derive_secret_key_at_index(&config.seed, config.network, n).ok()?;
        let descriptor = format!("pk({})", key.public_key(&secp));
        Some((hex::encode(deposits_core::types::compute_deposit_id(&descriptor)), descriptor))
    };

    // Which keys the relays show a deposit of: from where each kind of wallet began, on past each one found,
    // until more keys than a wallet ever leaves unused (MOST_SKIPPED) show none. The web wallet counted from
    // 0, this one from its network's first.
    let mut used = BTreeSet::new();
    let mut opened = Vec::new();
    // every key looked for, by its descriptor: a deposit rotated to one of them is still this seed's
    let mut looked = std::collections::HashMap::new();
    let starts: BTreeSet<u32> = [0, first_of(config.network)].into_iter().chain(restored.hints.iter().copied()).collect();
    for start in starts {
        let mut from = start;
        loop {
            let numbers: Vec<u32> = (from..from.saturating_add(MOST_SKIPPED + 1)).filter(|n| !used.contains(n)).collect();
            let ids: Vec<(String, u32)> = numbers
                .iter()
                .filter_map(|n| {
                    let (id, descriptor) = id_of(*n)?;
                    looked.insert(descriptor, *n);
                    Some((id, *n))
                })
                .collect();
            let names: Vec<String> = ids.iter().map(|(id, _)| id.clone()).collect();
            let found = transport.deposits_opened(&names).await?;
            let last = found.iter().filter_map(|(d, _)| ids.iter().find(|(id, _)| id == d).map(|(_, n)| *n)).max();
            for (deposit, ledger) in found {
                let n = ids.iter().find(|(id, _)| *id == deposit).map(|(_, n)| *n).expect("asked for");
                used.insert(n);
                opened.push((n, deposit, ledger));
            }
            match last {
                Some(last) => from = last + 1,
                None => break,
            }
        }
    }

    let mut deposits = Vec::new();
    let mut refused = Vec::new();
    for (n, deposit, ledger) in &opened {
        let (_, descriptor) = id_of(*n).expect("derived before");
        let id: [u8; 16] = hex::decode(deposit)?.try_into().map_err(|_| "a deposit id of 16 bytes")?;
        let view = super::ledger_view(&transport, ledger).await;
        let short = &ledger[..16.min(ledger.len())];
        let what = format!("{deposit} on ledger {short}...");
        match view.opened(&transport, &id).await {
            Ok(Some(o)) if o.at_open != descriptor => refused.push(format!("{what}: opened there with another descriptor, {}", o.at_open)),
            // Rotated: to another key of this seed, it is ours under that key; else not ours to sign for alone.
            Ok(Some(o)) if o.now.as_ref().is_some_and(|now| *now != descriptor && !looked.contains_key(now)) => refused.push(format!(
                "{what}: opened with key {n}, and its descriptor is {} now, which no key of this seed looked for signs for alone",
                o.now.unwrap_or_default()
            )),
            Ok(Some(o)) => {
                let (descriptor, n) = match &o.now {
                    Some(now) if *now != descriptor => (now.clone(), looked[now]),
                    _ => (descriptor, *n),
                };
                deposits.push((
                    serde_json::json!({
                        "alias": format!("restored-{}", deposits.len() + 1),
                        "ledger_id": ledger,
                        "descriptor": descriptor,
                        "deposit_id": deposit,
                        "key_index": n,
                        "status": "open",
                    }),
                    o.held,
                ))
            }
            Ok(None) => refused.push(format!("{what}: a relay names it, and the ledger's verified chain does not")),
            Err(why) => refused.push(format!("{what}: {why}; run restore again later")),
        }
    }
    let records: Vec<&serde_json::Value> = deposits.iter().map(|(d, _)| d).collect();
    write_private(&data_dir.join("deposits.json"), &serde_json::to_string_pretty(&records)?)?;
    // No key number is kept: the next deposit's key is found as for a directory that knows nothing
    // (keys::for_a_new_deposit), past the last the relays show and the keys a relay not asked may know.

    println!("Restored into {} (readable by you alone).", data_dir.display());
    println!("Relays asked: {}", config.relays.join(", "));
    println!("  A deposit known only to a relay not asked is missed: run restore again with every relay the wallet used (--relay, more than once).");
    println!(
        "Looked for: deposits of one key, pk(<key n>), for keys from 0 and from {}, on past each one found by {MOST_SKIPPED}. \
         A deposit of another descriptor (several keys, a timelock) is not found this way.",
        first_of(config.network)
    );
    for (d, held) in &deposits {
        // Anybody can open a deposit of our key on a ledger of its own: what it holds is the ledger's word.
        let holds = match held {
            Some((balance, locked)) => format!("holds {} sats, {} of them locked", balance / 1000, locked / 1000),
            None => "what it holds: `deposits-wallet balance` asks its operator".to_string(),
        };
        let field = |k: &str| d[k].as_str().unwrap_or("").to_string();
        println!("  {}  deposit {} on ledger {}: {holds}", field("alias"), field("deposit_id"), field("ledger_id"));
    }
    if deposits.is_empty() {
        println!("  No deposit of this seed was found on the ledgers these relays serve, among the keys looked for.");
    }
    for why in &refused {
        println!("  Not taken: {why}");
    }
    println!("This directory has no list of what was paid: before a payment the wallet reads the ledgers for it.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // BIP-39's own vector: "abandon" x11 + "about", no passphrase.
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn a_phrase_is_the_web_wallets_seed() {
        let seed = seed_of_phrase(PHRASE).unwrap();
        // the first 32 bytes of its BIP-39 seed (5eb00bbd...), which is what the web wallet kept
        assert_eq!(hex::encode(seed), "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1");
        assert_eq!(seed_of_phrase(&PHRASE.to_uppercase().replace(' ', "  ")), Some(seed));
        assert_eq!(seed_of_phrase(&PHRASE.replace("about", "abandon")), None, "the checksum");
        assert_eq!(seed_of_phrase("abandon about"), None);
    }

    #[test]
    fn a_backup_a_state_and_a_phrase_read() {
        let seed = seed_of_phrase(PHRASE).unwrap();
        let backup = serde_json::json!({ "format": "deposits-wallet-backup-v1", "network": "signet", "mnemonic": PHRASE, "seed_hex": "00".repeat(32) });
        assert_eq!(read(&backup.to_string()), Ok(Restored { seed, network: Some(Network::Signet), hints: vec![] }));
        let state = serde_json::json!({ "seed": "11".repeat(32), "network": "mainnet", "deposits": [{ "key_index": 4 }, {}] });
        assert_eq!(read(&state.to_string()), Ok(Restored { seed: [0x11; 32], network: Some(Network::Bitcoin), hints: vec![4] }));
        assert_eq!(read(&format!("  {PHRASE}\n")).unwrap().seed, seed);
        assert!(read("{\"other\": 1}").is_err() && read("twelve words that are not a phrase").is_err());
    }
}
