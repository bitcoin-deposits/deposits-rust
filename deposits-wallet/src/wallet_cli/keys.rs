//! Which key a new deposit gets.
//!
//! What a deposit signs does not say which ledger it is for (until ruleset v10), and ledgers are public:
//! a payment signed on one is valid on every other where the same key has a deposit, and anybody can take
//! it there. So no key is used twice. They come off the seed by number, and the number to go on from is
//! kept in the data directory; but the same seed may be in another directory, on another network, or
//! restored from its phrase. What has been used is on the ledgers, so that is where it is looked for.

use super::{derive_secret_key_at_index, WalletConfig};
use bitcoin::Network;
use std::collections::HashSet;

/// Where each network's keys begin, so that one seed has no key on two of them.
pub fn first_of(network: Network) -> u32 {
    match network {
        Network::Bitcoin => 0,
        Network::Testnet => 1 << 24,
        Network::Signet => 2 << 24,
        Network::Regtest => 3 << 24,
        _ => 4 << 24,
    }
}

/// How many keys past the last one seen are looked at before the rest counts as unused.
pub const LOOK_AHEAD: u32 = 200;
/// How far a directory that does not know what its seed was used for begins past the last key seen: one
/// may have been given to an operator, in an offer nobody paid or on a relay not asked.
pub const UNSEEN: u32 = 50;

/// The most keys the allocator can leave unused before one it hands out: a directory that knows nothing
/// begins [`UNSEEN`] past the last key seen, or, where no relay answers, past a whole look ahead. A restore
/// looks on past one key it finds by at least this many before it stops ([`super::restore`]).
pub const MOST_SKIPPED: u32 = LOOK_AHEAD + UNSEEN;

/// The first key from `from` with none used in the [`MOST_SKIPPED`] after it: a look ahead alone stopped
/// short of a key a fresh directory was given past it, and handed out keys up to it (review, 2026-12-22).
/// `used`: which of these numbers the relays show a deposit of, or `None` if they did not answer.
pub async fn first_unused<F: std::future::Future<Output = Option<HashSet<u32>>>>(
    from: u32,
    used: impl Fn(std::ops::Range<u32>) -> F,
) -> Option<u32> {
    let mut next = from;
    while let Some(last) = used(next..next + MOST_SKIPPED + 1).await?.into_iter().max() {
        next = last + 1;
    }
    Some(next)
}

/// The key number for a new deposit. `known`: what the directory has kept, `None` if nothing. With
/// nothing kept, or no relay answering, it begins further on and says so.
pub async fn for_a_new_deposit(
    transport: &deposits_nostr::NostrTransport,
    config: &WalletConfig,
    known: Option<u32>,
) -> Result<u32, Box<dyn std::error::Error>> {
    let from = known.unwrap_or(0).max(first_of(config.network));
    let ids = |numbers: std::ops::Range<u32>| -> Vec<(String, u32)> {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        (numbers.filter_map(|n| {
            let key = derive_secret_key_at_index(&config.seed, config.network, n).ok()?;
            let descriptor = format!("pk({})", key.public_key(&secp));
            Some((hex::encode(deposits_core::types::compute_deposit_id(&descriptor)), n))
        }))
        .collect()
    };
    // The keys this directory's deposits sign with: one rotated to a key of this seed (restore takes it) has no
    // deposit of that key's own id for a relay to show.
    let records = std::fs::read_to_string(config.data_dir.join("deposits.json")).ok();
    let records: Vec<serde_json::Value> = records.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let held: HashSet<u32> =
        records.iter().filter_map(|d| d["key_index"].as_u64().and_then(|n| u32::try_from(n).ok())).collect();
    let held = &held;
    let used = |numbers: std::ops::Range<u32>| {
        let ids = ids(numbers);
        async move {
            let names: Vec<String> = ids.iter().map(|(id, _)| id.clone()).collect();
            let seen = transport.deposits_seen(&names).await.ok()?;
            Some(ids.into_iter().filter(|(id, n)| seen.contains(id) || held.contains(n)).map(|(_, n)| n).collect())
        }
    };
    let fresh = known.is_none();
    let (next, why) = match first_unused(from, used).await {
        Some(next) if !fresh => return Ok(next),
        Some(next) => (next + UNSEEN, "this directory does not say what its seed was used for"),
        None => (
            from + if fresh { LOOK_AHEAD + UNSEEN } else { 0 },
            "the relay did not answer which keys of this seed have a deposit",
        ),
    };
    println!(
        "  Note: {why}. This deposit gets key {next}. A key used on two ledgers lets a payment on one \
         be taken on the other too: ask every relay the seed was used with (--relay)."
    );
    Ok(next)
}

/// Deposits on different ledgers that have one key, to be named when a program starts that signs for
/// them: (deposit id, ledgers).
pub fn shared(deposits: impl IntoIterator<Item = (String, String)>) -> Vec<(String, Vec<String>)> {
    let mut on = std::collections::BTreeMap::<String, std::collections::BTreeSet<String>>::new();
    for (ledger, deposit) in deposits {
        on.entry(deposit).or_default().insert(ledger);
    }
    on.into_iter()
        .filter(|(_, ledgers)| ledgers.len() > 1)
        .map(|(deposit, ledgers)| (deposit, ledgers.into_iter().collect()))
        .collect()
}

/// [`shared`], as it is said.
pub fn warn_of_shared(deposits: impl IntoIterator<Item = (String, String)>) {
    for (deposit, ledgers) in shared(deposits) {
        eprintln!(
            "WARNING: deposit {deposit} has one key on {} ledgers ({}). A lock or payment signed on one is \
             valid on the others, and anybody can take it there. Open deposits with a key each and move \
             the money.",
            ledgers.len(),
            ledgers.join(", ")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_new_deposit_gets_no_key_that_was_used() {
        let seen = |used: &'static [u32]| {
            move |r: std::ops::Range<u32>| async move {
                Some(used.iter().copied().filter(|n| r.contains(n)).collect::<HashSet<u32>>())
            }
        };
        assert_eq!(first_unused(0, seen(&[])).await, Some(0));
        assert_eq!(first_unused(3, seen(&[0, 1, 2])).await, Some(3));
        // another directory of the same seed went on from here
        assert_eq!(first_unused(3, seen(&[3, 4, 9])).await, Some(10));
        // and far on, a look at a time
        assert_eq!(first_unused(0, seen(&[199, 398, 597])).await, Some(598));
        assert_eq!(first_unused(0, seen(&[250])).await, Some(251), "as far as a directory is ever given one");
        assert_eq!(first_unused(0, seen(&[251])).await, Some(0), "past what is looked at");
        assert_eq!(first_unused(0, |_| async { None }).await, None);
    }

    #[test]
    fn no_key_on_two_networks() {
        let all = [Network::Bitcoin, Network::Testnet, Network::Signet, Network::Regtest];
        let firsts: HashSet<u32> = all.iter().map(|n| first_of(*n)).collect();
        assert_eq!(firsts.len(), 4);
        assert!(firsts.iter().all(|n| *n < 1 << 31));
    }

    #[test]
    fn one_key_on_two_ledgers_is_named() {
        let d = |l: &str, d: &str| (l.to_string(), d.to_string());
        assert!(shared([d("a", "1"), d("a", "1"), d("b", "2")]).is_empty());
        let both = vec![("1".to_string(), vec!["a".to_string(), "b".to_string()])];
        assert_eq!(shared([d("b", "1"), d("a", "1"), d("b", "2")]), both);
    }
}
