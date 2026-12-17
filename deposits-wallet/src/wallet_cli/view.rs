//! What the wallet knows of a ledger, and how it knows it.
//!
//! A relay returns whatever anyone published under a ledger's tag, and a response is matched to
//! its request by an id that is public. So nothing read off a relay is the ledger's until it is on
//! the chain the ledger's id commits to: the `LedgerOpen` that derives the id, then each update
//! authentic, by whoever could write it, cosigned at its tier's threshold, and applying
//! (`deposits_core::chain`, the rules a node rebuilds a replica by). [`LedgerView::read`] builds
//! that chain; an update that is not on it is, to the wallet, absent.
//!
//! When the chain cannot be built (the relay does not return the genesis, or returns less than
//! the chain), the view is UNVERIFIED and says why. All that is then proven of an update is that
//! the key it names signed it; whether that key is the ledger's operator is not. The wallet
//! shows nothing from such a view as fact, and releases nothing against it.

pub use bitcoin::secp256k1::PublicKey;
use deposits_core::chain::{Reader, Taken};
use deposits_core::ledger::Ledger;
use deposits_core::messages::LedgerOperation;
use deposits_core::tlv::{TlvDecode, TlvEncode};
use deposits_core::SignedLedgerUpdate;
use deposits_nostr::NostrTransport;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub struct LedgerView {
    pub ledger_id: String,
    /// The chain, from the authentic updates read so far under the ledger's tag.
    reader: Reader,
    /// Those read so far, by their whole encoding.
    seen: HashSet<[u8; 32]>,
    newest: Option<u64>,
    /// When everything was last asked for again, and how long that holds.
    reread: Option<(Instant, Duration)>,
    cache: Option<PathBuf>,
    /// Why the last read did not finish, if it did not: the ledger may have gone on since.
    pub unanswered: Option<String>,
}

/// Between two times everything is asked for again because something seems to be missing; doubled
/// each time, 16-fold at most.
const REREAD_AFTER: Duration = Duration::from_secs(60);

/// The x-only form nostr signs events with.
pub fn nostr_key(pk: &PublicKey) -> nostr_sdk::PublicKey {
    nostr_sdk::PublicKey::from_slice(&pk.serialize()[1..]).expect("32 bytes")
}

/// What tells one update from every other: the hash of its whole encoding.
fn encoding_id(u: &SignedLedgerUpdate) -> [u8; 32] {
    use bitcoin::hashes::{sha256, Hash};
    sha256::Hash::hash(&u.tlv_encode()).to_byte_array()
}

impl LedgerView {
    /// Read the ledger off the relays and say who may answer for it: from here on `transport`
    /// drops a response about this ledger that its operator (or the delegate the operator's own
    /// advertisement names) did not sign. `data_dir` keeps what was read, so the next read asks
    /// only for what is new.
    pub async fn read(
        transport: &NostrTransport,
        ledger_id: &str,
        data_dir: Option<&Path>,
    ) -> Self {
        let mut view = Self::empty(ledger_id);
        view.cache = data_dir.map(|d| d.join("chains").join(format!("{ledger_id}.log")));
        view.load();
        view.refresh(transport).await;
        if view.unanswered.is_some() {
            view.refresh_within(transport, transport.read_timeout() * 3)
                .await;
        }
        view
    }

    /// A view of `updates` alone (tests, and a chain handed over out of band).
    pub fn of(ledger_id: &str, updates: &[SignedLedgerUpdate]) -> Self {
        let mut view = Self::empty(ledger_id);
        view.take(
            updates
                .iter()
                .filter(|u| u.verify_authentic().is_ok())
                .cloned(),
        );
        view
    }

    fn empty(ledger_id: &str) -> Self {
        LedgerView {
            ledger_id: ledger_id.to_string(),
            reader: Reader::new(ledger_id),
            seen: HashSet::new(),
            newest: None,
            reread: None,
            cache: None,
            unanswered: None,
        }
    }

    fn take(&mut self, updates: impl IntoIterator<Item = SignedLedgerUpdate>) -> Taken {
        // By the whole encoding, never by a hash: a copy with a key's parity byte flipped has
        // the update's hashes and verifies, and kept under the hash it kept the update out
        // (the wallet stopped short of the tip, or went on naming an ousted operator).
        let mut now = HashSet::new();
        let fresh: Vec<_> = updates
            .into_iter()
            .filter(|u| {
                let id = encoding_id(u);
                !self.seen.contains(&id) && now.insert(id)
            })
            .collect();
        let taken = self.reader.take(fresh);
        self.seen.extend(taken.keep.iter().map(encoding_id));
        taken
    }

    /// Ask the relays for what is new and judge it.
    pub async fn refresh(&mut self, transport: &NostrTransport) {
        self.refresh_within(transport, transport.read_timeout())
            .await
    }

    async fn refresh_within(&mut self, transport: &NostrTransport, timeout: Duration) {
        // A minute of overlap: relays index by second and clocks differ.
        let since = self.newest.map(|t| t.saturating_sub(60));
        let reread = self.fetch(transport, since, timeout).await;
        // Something read lies past the chain's end: there may be a hole before it (a kept file
        // cut short, a relay that was behind). Read it all once more, and again after a while if
        // that did not fill it. A stranger's update says nothing of a hole.
        let due = self.reread.is_none_or(|(at, hold)| at.elapsed() >= hold);
        if since.is_some() && (reread || (due && self.reader.has_loose_ends())) {
            let hold = self
                .reread
                .map_or(REREAD_AFTER, |(_, h)| (h * 2).min(REREAD_AFTER * 16));
            self.fetch(transport, None, timeout).await;
            if self.unanswered.is_none() {
                self.reread = Some((Instant::now(), hold));
            }
        }
        let keys = match self.operator() {
            Some(operator) => {
                let key = nostr_key(&operator);
                let mut keys = vec![key];
                // The delegate is the operator's to name, in an advertisement it signed itself.
                if let Ok(Some(ad)) = transport
                    .fetch_ledger_advertisement_by(&self.ledger_id, key)
                    .await
                {
                    if let Some(delegate) = ad.expected_responder() {
                        if ad.operator_pubkey == hex::encode(operator.serialize())
                            && !keys.contains(&delegate)
                        {
                            keys.push(delegate);
                        }
                    }
                }
                keys
            }
            // Unverified: all there is to go by is whoever the newest advertisement names, and
            // anyone can publish one. Callers show what such a responder says as unverified.
            None => match transport.fetch_ledger_advertisement(&self.ledger_id).await {
                Ok(Some(ad)) => ad.expected_responder().into_iter().collect(),
                _ => Vec::new(),
            },
        };
        tracing::debug!(
            "ledger {}: {}; {} may answer",
            self.ledger_id,
            self.standing(),
            keys.len()
        );
        transport.expect_responders(&self.ledger_id, keys, self.operator().is_some());
        transport.note_unfinished(&self.ledger_id, self.unanswered.is_some());
    }

    /// Whether everything has to be read again ([`Taken::reread`]).
    async fn fetch(
        &mut self,
        transport: &NostrTransport,
        since: Option<u64>,
        timeout: Duration,
    ) -> bool {
        match transport
            .fetch_ledger_updates_since(&self.ledger_id, since, timeout)
            .await
        {
            Ok((updates, newest, whole)) => {
                self.unanswered = (!whole).then(|| "no relay answered to the end".into());
                let taken = self.take(updates);
                // No later than now: an event is dated by whoever signs it, and one dated next
                // year would have us ask for nothing that comes before it.
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                self.newest = self.newest.max(newest).map(|t| t.min(now));
                self.store(&taken.keep);
                taken.reread
            }
            Err(e) => {
                self.unanswered = Some(e.to_string());
                if self.reader.judged == 0 {
                    self.reader
                        .set_unread(format!("the relays did not answer: {e}"));
                }
                false
            }
        }
    }

    /// `<data>/chains/<ledger>.log`: one update a line, appended as read; `.at`: the newest
    /// `created_at` asked for so far.
    fn load(&mut self) {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        let Some(path) = self.cache.clone() else {
            return;
        };
        let at = std::fs::read_to_string(path.with_extension("at")).ok();
        let Ok(text) = std::fs::read_to_string(&path) else {
            return;
        };
        // "2 <created_at>". A file that holds the number alone was kept by a wallet that kept
        // updates by chain hash: an altered copy in it may have kept the update itself out, and
        // asking only for what is new would never bring that back. Its updates are still read,
        // and the whole history is asked for once more.
        let newest = at.and_then(|t| t.trim().strip_prefix("2 ")?.parse::<u64>().ok());
        // Ours, written after each was checked; checked again, since a file is only a file.
        let updates: Vec<_> = text
            .lines()
            .filter_map(|l| BASE64.decode(l).ok())
            .filter_map(|b| SignedLedgerUpdate::decode_authentic(&b).ok())
            .collect();
        self.take(updates);
        self.newest = newest;
    }

    fn store(&self, fresh: &[SignedLedgerUpdate]) {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        use std::io::Write;
        let (Some(path), Some(newest)) = (&self.cache, self.newest) else {
            return;
        };
        let mut text = String::new();
        for u in fresh {
            text.push_str(&BASE64.encode(u.tlv_encode()));
            text.push('\n');
        }
        let written = path
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|_| {
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
            })
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .and_then(|_| std::fs::write(path.with_extension("at"), format!("2 {newest}")));
        if let Err(e) = written {
            tracing::debug!("could not keep {}: {e}", path.display());
        }
    }

    /// The ledger, if its chain was built.
    pub fn verified(&self) -> Option<&Ledger> {
        self.reader.ledger().as_ref().ok()
    }

    /// The ledger, or a refusal to do `what` on one that is not verified, or may be old: for
    /// whatever moves value or gives a secret away.
    pub fn require(&self, what: &str) -> Result<&Ledger, Box<dyn std::error::Error>> {
        let ledger = self.require_verified(what)?;
        if let Some(why) = &self.unanswered {
            return Err(format!(
                "refusing to {what}: {why}, and ledger {}... may have gone on since {}. Try \
                 again when the relays answer.",
                &self.ledger_id[..16.min(self.ledger_id.len())],
                self.standing()
            )
            .into());
        }
        Ok(ledger)
    }

    /// The ledger, old or not: to show something of it.
    pub fn require_verified(&self, what: &str) -> Result<&Ledger, Box<dyn std::error::Error>> {
        self.reader.ledger().as_ref().map_err(|why| {
            format!(
                "refusing to {what}: ledger {}... is UNVERIFIED ({why}). Nothing the relays \
                 returned for it is proven to be its chain.",
                &self.ledger_id[..16.min(self.ledger_id.len())]
            )
            .into()
        })
    }

    /// "verified through seq N", or why not.
    pub fn standing(&self) -> String {
        match self.reader.ledger() {
            Ok(l) => format!("verified through seq {}", l.state.sequence),
            Err(why) => format!("UNVERIFIED: {why}"),
        }
    }

    /// Whether `update` is on the ledger's verified chain.
    pub fn holds(&self, update: &SignedLedgerUpdate) -> bool {
        self.reader.is_on_chain(&update.chain_hash())
    }

    /// The verified chain's operations, oldest first; none when unverified.
    pub fn ops(&self) -> Vec<(&SignedLedgerUpdate, LedgerOperation)> {
        self.verified().map_or(Vec::new(), |l| {
            l.history
                .iter()
                .filter_map(|u| Some((u, LedgerOperation::tlv_decode(&u.message).ok()?)))
                .collect()
        })
    }

    /// A transfer the chain has locked and not yet settled, that `want` accepts: its id. A
    /// `TransferLock` read off a relay is not this. Anyone can sign one, and one that was on the
    /// chain may since have been completed or refunded: none of a chain that may be old.
    pub fn pending_lock(
        &self,
        want: impl Fn(&deposits_core::types::PendingTransfer) -> bool,
    ) -> Option<[u8; 32]> {
        if self.unanswered.is_some() {
            return None;
        }
        let state = &self.verified()?.state;
        state
            .pending_transfers
            .values()
            .find(|t| want(t))
            .map(|t| t.transfer_id)
    }

    /// What the chain's `TransferComplete` of `transfer_id` revealed (its witness's first item).
    pub fn revealed(&self, transfer_id: &[u8; 32]) -> Option<[u8; 32]> {
        self.ops().into_iter().rev().find_map(|(_, op)| match op {
            LedgerOperation::TransferComplete {
                transfer_id: tid,
                script_witness,
                ..
            } if tid == *transfer_id => script_witness.stack.first()?.as_slice().try_into().ok(),
            _ => None,
        })
    }

    /// Who operates the ledger now, as its chain says.
    pub fn operator(&self) -> Option<PublicKey> {
        self.verified().map(|l| l.state.parent_pubkey)
    }

    /// The keys the chain seats in the quorum now.
    pub fn members(&self) -> Vec<PublicKey> {
        self.verified().map_or_else(Vec::new, |l| {
            l.state.quorum_members.iter().map(|m| m.pubkey).collect()
        })
    }

    /// Whether `key` (compared x-only: a cosignature's parity is not its signer's) sits in the
    /// quorum the chain seats now.
    pub fn is_member(&self, key: &PublicKey) -> bool {
        self.verified().is_some_and(|l| {
            l.state
                .quorum_members
                .iter()
                .any(|m| m.pubkey.serialize()[1..] == key.serialize()[1..])
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What reading a long ledger costs, and what one more update costs then. Read-only, and only
    /// when asked: `RECORDED=<a node's ledger_*.json> TAKE=40000 cargo test --release
    /// -p deposits-wallet --lib recorded_ledger_cost -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn recorded_ledger_cost() {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        use std::io::BufRead;
        let path = std::env::var("RECORDED").unwrap();
        let take: usize = std::env::var("TAKE").unwrap().parse().unwrap();
        let file = std::io::BufReader::new(std::fs::File::open(path).unwrap());
        let t = std::time::Instant::now();
        let mut updates: Vec<SignedLedgerUpdate> = file
            .lines()
            .take(take)
            .map(|l| l.unwrap())
            .filter_map(|l| BASE64.decode(l.trim_matches(['[', ']', ',', '"', ' '])).ok())
            .filter_map(|b| SignedLedgerUpdate::decode_authentic(&b).ok())
            .collect();
        println!("{} updates read and checked: {:?}", updates.len(), t.elapsed());
        let last = updates.pop().unwrap();
        let id = last.ledger_id_hex();
        let t = std::time::Instant::now();
        let mut view = LedgerView::of(&id, &updates);
        println!("judged: {:?}; {}", t.elapsed(), view.standing());
        let t = std::time::Instant::now();
        view.take([last]);
        println!("one more: {:?}; {}", t.elapsed(), view.standing());
    }
}
