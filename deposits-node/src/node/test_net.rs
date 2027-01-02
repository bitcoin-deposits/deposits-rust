//! Whole nodes in one process for tests: an in-memory NIP-01 relay and an in-memory chain, so a
//! test can drive requests through the real handlers (a relay event in, a response event out)
//! instead of calling the functions behind them. No main loop runs: [`TestNode`] pumps messages,
//! and a test starts the periodic work it is about by name.

use super::*;
use crate::chain_backend::{ChainBackend, UnspentOutput};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use bitcoin::{BlockHash, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use deposits_core::ledger::{Ledger, LedgerRole};
use deposits_core::messages::LedgerOperation;
use deposits_core::types::CosignEntry;
use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, RwLock};

fn chains() -> &'static Mutex<HashMap<String, Arc<FakeChain>>> {
    static C: OnceLock<Mutex<HashMap<String, Arc<FakeChain>>>> = OnceLock::new();
    C.get_or_init(Default::default)
}

/// What a test's own process is told ([`alone`]).
pub(crate) const ALONE: &str = "DEPOSITS_TEST_ALONE";

/// The test `name` (its module here, `::`, its function) in a process of its own, with `ALONE` set to
/// `word`: a wallet's directory is its process's.
pub(crate) fn alone(name: &str, word: &str) -> std::process::Command {
    let mut c = std::process::Command::new(std::env::current_exe().unwrap());
    c.args([&format!("node::{name}"), "--exact", "--nocapture", "--test-threads=1"]);
    c.env(ALONE, word).stdout(std::process::Stdio::null());
    // an unoptimised wallet command's future is most of a test thread's 2 MB: with the one-vault node
    // beside it the courier test overflowed
    c.env("RUST_MIN_STACK", "8388608");
    c
}


/// The fake chain registered for a node's `electrum_url`, if it is one of ours.
pub(crate) fn chain_for(url: &str) -> Option<Arc<dyn ChainBackend>> {
    let c = chains().lock().unwrap().get(url).cloned()?;
    Some(c)
}

#[derive(Default)]
struct ChainState {
    tip: u32,
    /// Every transaction seen, with the block that confirmed it.
    txs: HashMap<Txid, (Transaction, Option<u32>)>,
}

/// A chain of whatever was broadcast to it. A block is mined only when the test says so.
pub(crate) struct FakeChain {
    state: Mutex<ChainState>,
    /// Transactions this chain view does not answer for (a pruned or lagging backend).
    pub hidden: Mutex<std::collections::HashSet<Txid>>,
    /// Transactions it fails to look up: an error, where a hidden one is unknown.
    pub unread: Mutex<std::collections::HashSet<Txid>>,
    /// Which of several equal worlds it is the chain of: its coins are its own.
    pub world: std::sync::atomic::AtomicU32,
    /// How many of its lookups in a hundred fail, as they happen to come.
    pub flaky: std::sync::atomic::AtomicU32,
    /// How many headers it holds of blocks it has not got: it is syncing.
    pub ahead: std::sync::atomic::AtomicU32,
    /// How old its newest block is, in seconds.
    pub age: std::sync::atomic::AtomicU64,
    /// The height whose block it cannot give (0: it gives them all).
    pub missing: std::sync::atomic::AtomicU32,
    /// Whether it reads no block's transactions (a pruned block, a backend that is down).
    pub blind: std::sync::atomic::AtomicBool,
    /// Heights whose block was replaced by another (a reorganisation), and how many times.
    pub replaced: Mutex<HashMap<u32, u8>>,
    /// A recorded chain's block hashes, by height, and what spends each output of it.
    pub recorded: Mutex<HashMap<u32, [u8; 32]>>,
    pub spends: Mutex<HashMap<OutPoint, Txid>>,
    /// How many whole blocks were read, and how many scans by script were asked.
    pub block_reads: std::sync::atomic::AtomicU32,
    pub script_scans: std::sync::atomic::AtomicU32,
    /// The times of the blocks it has a header for.
    pub block_times: Mutex<HashMap<u32, u64>>,
    /// How many transactions it was handed to broadcast: known already, taken or refused.
    pub broadcasts: std::sync::atomic::AtomicU32,
    /// Which those were, in order.
    pub handed: Mutex<Vec<Txid>>,
    /// Whoever broadcasts next dies there: 1 before it is handed over, 2 right after.
    pub dies: std::sync::atomic::AtomicU8,
    /// Heights whose spends the next scan of them leaves out, and says nothing: a wrong answer, once.
    pub lies: Mutex<std::collections::HashSet<u32>>,
    /// Whether it gives no block above its tip (after [`Self::shorten`]).
    pub short: std::sync::atomic::AtomicBool,
    /// Whether it scans no block for spends, as esplora and electrum do not.
    pub no_scans: std::sync::atomic::AtomicBool,
    /// Whether it answers for a transaction it does not know as bitcoind does: with an error.
    pub as_bitcoind: std::sync::atomic::AtomicBool,
    /// What it names, once, as the spender of an output once that is spent: a wrong answer.
    pub wrong_spender: Mutex<Option<(OutPoint, Transaction)>>,
}

impl FakeChain {
    /// Put `tx` in the mempool, whatever a mempool would say of it.
    pub fn accept(&self, tx: Transaction) {
        self.state.lock().unwrap().txs.insert(tx.compute_txid(), (tx, None));
    }

    pub fn output(&self, o: OutPoint) -> TxOut {
        self.state.lock().unwrap().txs[&o.txid].0.output[o.vout as usize].clone()
    }

    /// Fails as often as `flaky` says, asked again as [`BitcoindRpcBackend`] asks.
    ///
    /// [`BitcoindRpcBackend`]: crate::bitcoind_backend::BitcoindRpcBackend
    fn answers(&self) -> Result<(), Error> {
        crate::chain_backend::asked_again(|| self.answers_once())
    }
    fn answers_once(&self) -> Result<(), Error> {
        use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
        static ASKED: AtomicU64 = AtomicU64::new(1);
        let mut x = ASKED
            .fetch_add(1, Relaxed)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        x = (x ^ (x >> 31)).wrapping_mul(0x94D0_49BB_1331_11EB);
        if (x >> 33) % 100 < u64::from(self.flaky.load(Relaxed)) {
            return Err(Error::Wallet("no answer".into()));
        }
        Ok(())
    }
    /// Mine `n` blocks; the first confirms everything waiting.
    pub fn mine(&self, n: u32) {
        let mut s = self.state.lock().unwrap();
        let at = s.tip + 1;
        for (_, h) in s.txs.values_mut() {
            h.get_or_insert(at);
        }
        s.tip += n;
    }
    /// An unconfirmed transaction falls out of the mempool.
    pub fn evict(&self, txid: Txid) {
        let gone = self.state.lock().unwrap().txs.remove(&txid);
        assert!(gone.is_some_and(|(_, at)| at.is_none()));
    }
    /// A reorganisation to a chain shorter than this one: the blocks from `fork` up are other blocks,
    /// and the tip is `tip`; no block above it is given.
    pub fn shorten(&self, fork: u32, tip: u32) {
        self.reorg(fork, None);
        self.state.lock().unwrap().tip = tip;
        self.short.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    /// Advance without confirming what is waiting.
    pub fn skip(&self, n: u32) {
        self.state.lock().unwrap().tip += n;
    }
    pub fn tip(&self) -> u32 {
        self.state.lock().unwrap().tip
    }
    /// A confirmed coin from nowhere.
    pub fn fund(&self, script: ScriptBuf, sats: u64) -> OutPoint {
        let at = self.tip();
        self.fund_at(at, script, sats)
    }
    /// The same, confirmed in the block at `at`.
    pub fn fund_at(&self, at: u32, script: ScriptBuf, sats: u64) -> OutPoint {
        let mut s = self.state.lock().unwrap();
        let n = s.txs.len() as u32;
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::from_consensus(n),
            input: vec![bitcoin::TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([0xee; 32]), n),
                sequence: bitcoin::Sequence(
                    u32::MAX - self.world.load(std::sync::atomic::Ordering::Relaxed),
                ),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(sats),
                script_pubkey: script,
            }],
        };
        let id = tx.compute_txid();
        s.txs.insert(id, (tx, Some(at)));
        OutPoint::new(id, 0)
    }
    /// `tx`, confirmed in the tip's block, whatever it spends.
    pub fn confirm(&self, tx: Transaction) -> Txid {
        let mut s = self.state.lock().unwrap();
        let (id, at) = (tx.compute_txid(), s.tip);
        s.txs.insert(id, (tx, Some(at)));
        id
    }
    /// Reorged out, and not to come back.
    pub fn forget(&self, txid: Txid) {
        self.state.lock().unwrap().txs.remove(&txid);
    }
    /// `tx` as already confirmed in the block at `at`.
    pub fn confirm_at(&self, tx: Transaction, at: u32) {
        let id = tx.compute_txid();
        self.state.lock().unwrap().txs.insert(id, (tx, Some(at)));
    }
    /// Every confirmed transaction and its block.
    pub fn confirmed(&self) -> Vec<(Transaction, u32)> {
        let s = self.state.lock().unwrap();
        let mut out: Vec<_> = s
            .txs
            .values()
            .filter_map(|(t, h)| Some((t.clone(), (*h)?)))
            .collect();
        out.sort_by_key(|(t, h)| (*h, t.compute_txid()));
        out
    }
    pub fn spender(&self, o: OutPoint) -> Option<Transaction> {
        let s = self.state.lock().unwrap();
        if !self.recorded.lock().unwrap().is_empty() {
            let by = *self.spends.lock().unwrap().get(&o)?;
            return s.txs.get(&by).map(|(t, _)| t.clone());
        }
        s.txs
            .values()
            .find(|(t, _)| t.input.iter().any(|i| i.previous_output == o))
            .map(|(t, _)| t.clone())
    }
    /// The coin at `o` as holding `sats`, under the id it has: a stand-in for a pledge declared at
    /// less than its coin holds (a node declares its coin's whole value; a hand-made arm need not).
    pub fn holds(&self, o: OutPoint, sats: u64) {
        let mut s = self.state.lock().unwrap();
        s.txs.get_mut(&o.txid).unwrap().0.output[o.vout as usize].value = bitcoin::Amount::from_sat(sats);
    }
    /// The chain as it would be had `new` confirmed where `old` did.
    pub fn swap(&self, old: &Transaction, new: &Transaction) {
        let mut s = self.state.lock().unwrap();
        let (_, at) = s.txs.remove(&old.compute_txid()).unwrap();
        s.txs.insert(new.compute_txid(), (new.clone(), at));
    }
    pub fn hash_at(height: u32) -> [u8; 32] {
        sha256::Hash::hash(format!("block {height}").as_bytes()).to_byte_array()
    }
    /// The hash of the block now at `height`: [`Self::hash_at`] unless it was replaced.
    pub fn hash_now(&self, height: u32) -> [u8; 32] {
        if let Some(h) = self.recorded.lock().unwrap().get(&height) {
            return *h;
        }
        match self.replaced.lock().unwrap().get(&height) {
            None => Self::hash_at(height),
            Some(n) => {
                sha256::Hash::hash(format!("block {height} fork {n}").as_bytes()).to_byte_array()
            }
        }
    }
    /// A reorganisation: the blocks from `height` up are other blocks now, and `tx` (if any)
    /// confirmed in the one at `height`.
    pub fn reorg(&self, height: u32, tx: Option<Transaction>) {
        let tip = self.tip();
        {
            let mut r = self.replaced.lock().unwrap();
            for h in height..=tip {
                *r.entry(h).or_insert(0) += 1;
            }
        }
        if let Some(tx) = tx {
            let mut s = self.state.lock().unwrap();
            s.txs.insert(tx.compute_txid(), (tx, Some(height)));
        }
    }
}

impl ChainBackend for FakeChain {
    fn get_tip_height(&self) -> Result<u32, Error> {
        self.answers()?;
        Ok(self.tip())
    }
    fn chain_state(&self) -> Result<Option<crate::chain_backend::ChainState>, Error> {
        self.answers()?;
        Ok(Some(crate::chain_backend::ChainState {
            blocks: self.tip(),
            headers: self.tip() + self.ahead.load(std::sync::atomic::Ordering::Relaxed),
            first_sync: false,
            tip_time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|t| t.as_secs() - self.age.load(std::sync::atomic::Ordering::Relaxed)),
        }))
    }
    fn get_block_hash(&self, height: u32) -> Result<BlockHash, Error> {
        self.answers()?;
        if self.short.load(std::sync::atomic::Ordering::Relaxed) && height > self.tip() {
            return Err(Error::Wallet(format!("no block at {height}")));
        }
        Ok(BlockHash::from_byte_array(self.hash_now(height)))
    }
    fn block_time(&self, height: u32) -> Result<Option<u64>, Error> {
        Ok(self.block_times.lock().unwrap().get(&height).copied())
    }
    fn get_block_height_if_in_best_chain(&self, hash: &BlockHash) -> Result<Option<u32>, Error> {
        self.answers()?;
        let h: [u8; 32] = hash.to_byte_array();
        Ok((0..=self.tip()).rev().find(|n| self.hash_now(*n) == h))
    }
    fn scans_blocks(&self) -> bool {
        !self.no_scans.load(std::sync::atomic::Ordering::Relaxed)
    }
    fn reads_blocks(&self) -> bool {
        true
    }
    fn block_outputs(&self, height: u32) -> Result<crate::chain_backend::BlockOutputs, Error> {
        if self.blind.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(Error::Wallet("the block was pruned".into()));
        }
        if height > self.tip() {
            return Err(Error::Wallet("Block height out of range".into()));
        }
        self.block_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let s = self.state.lock().unwrap();
        let mut outputs = Vec::new();
        for (id, (t, h)) in &s.txs {
            if *h == Some(height) {
                for (v, o) in t.output.iter().enumerate() {
                    outputs.push((
                        OutPoint::new(*id, v as u32),
                        o.value.to_sat(),
                        o.script_pubkey.clone(),
                    ));
                }
            }
        }
        outputs.sort_by_key(|o| o.0);
        Ok(crate::chain_backend::BlockOutputs {
            hash: BlockHash::from_byte_array(self.hash_now(height)),
            prev: BlockHash::from_byte_array(self.hash_now(height.saturating_sub(1))),
            outputs,
        })
    }
    fn get_tx(&self, txid: &Txid) -> Result<Option<Transaction>, Error> {
        self.answers()?;
        if self.unread.lock().unwrap().contains(txid) {
            return Err(Error::Wallet("no answer".into()));
        }
        if self.hidden.lock().unwrap().contains(txid) {
            return Ok(None);
        }
        let s = self.state.lock().unwrap();
        Ok(s.txs.get(txid).map(|(t, _)| t.clone()))
    }
    fn get_tx_block_height(&self, txid: &Txid) -> Result<Option<u32>, Error> {
        self.answers()?;
        if self.unread.lock().unwrap().contains(txid) {
            return Err(Error::Wallet("no answer".into()));
        }
        let known = self.state.lock().unwrap().txs.get(txid).map(|t| t.1);
        if known.is_none() && self.as_bitcoind.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(Error::Wallet(
                "bitcoind getrawtransaction returned 500 Internal Server Error: {\"result\":null,\"error\":{\"code\":-5,\
                 \"message\":\"No such mempool or blockchain transaction. Use gettransaction for wallet transactions.\"}}"
                    .into(),
            ));
        }
        Ok(known.flatten())
    }
    fn tx_in_block(
        &self,
        txid: &Txid,
        _: &BlockHash,
        height: u32,
    ) -> Result<Option<Transaction>, Error> {
        if self.blind.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(Error::Wallet("the block was pruned".into()));
        }
        let at = self.get_tx_block_height(txid)?;
        Ok(self.get_tx(txid)?.filter(|_| at == Some(height)))
    }
    fn is_output_unspent(&self, txid: &Txid, vout: u32) -> Result<Option<bool>, Error> {
        self.answers()?;
        if self.get_tx(txid)?.is_none() {
            return Ok(None);
        }
        Ok(Some(self.spender(OutPoint::new(*txid, vout)).is_none()))
    }
    fn find_unspent_output_at(
        &self,
        script: &bitcoin::Script,
    ) -> Result<Option<UnspentOutput>, Error> {
        Ok(self
            .find_unspent_outputs_at(script)?
            .into_iter()
            .next()
            .map(|(u, _)| u))
    }
    fn find_unspent_outputs_at(
        &self,
        script: &bitcoin::Script,
    ) -> Result<Vec<(UnspentOutput, u32)>, Error> {
        self.script_scans
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let s = self.state.lock().unwrap();
        let spent: std::collections::HashSet<OutPoint> = s
            .txs
            .values()
            .flat_map(|(t, _)| t.input.iter().map(|i| i.previous_output))
            .collect();
        let mut out = Vec::new();
        for (id, (t, h)) in &s.txs {
            for (v, o) in t.output.iter().enumerate() {
                let outpoint = OutPoint::new(*id, v as u32);
                if o.script_pubkey.as_script() == script && !spent.contains(&outpoint) {
                    let confs = h.map_or(0, |h| s.tip - h + 1);
                    out.push((
                        UnspentOutput {
                            outpoint,
                            value_sats: o.value.to_sat(),
                        },
                        confs,
                    ));
                }
            }
        }
        out.sort_by_key(|(u, _)| u.outpoint);
        Ok(out)
    }
    fn scan_outpoint_spends(
        &self,
        from: u32,
        to: u32,
        watched: &std::collections::HashSet<OutPoint>,
    ) -> Result<Vec<crate::chain_backend::ScannedSpend>, Error> {
        self.answers()?;
        if self.no_scans.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(Error::Wallet("this chain backend cannot scan blocks for outpoint spends".into()));
        }
        let missing = self.missing.load(std::sync::atomic::Ordering::Relaxed);
        if missing != 0 && (from..=to).contains(&missing) {
            return Err(Error::Wallet(format!("block {missing} was not given")));
        }
        let s = self.state.lock().unwrap();
        let lied: std::collections::HashSet<u32> = {
            let mut lies = self.lies.lock().unwrap();
            let now: std::collections::HashSet<u32> = lies.iter().copied().filter(|h| (from..=to).contains(h)).collect();
            lies.retain(|h| !now.contains(h));
            now
        };
        let mut found = Vec::new();
        for (tx, h) in s.txs.values() {
            let Some(height) = h.filter(|h| (from..=to).contains(h) && !lied.contains(h)) else {
                continue;
            };
            for i in &tx.input {
                let o = i.previous_output;
                if watched.contains(&o) {
                    let spent = |i: &bitcoin::TxIn| {
                        let o = i.previous_output;
                        s.txs[&o.txid].0.output[o.vout as usize].clone()
                    };
                    found.push(crate::chain_backend::ScannedSpend {
                        outpoint: o,
                        tx: tx.clone(),
                        prevouts: tx.input.iter().map(spent).collect(),
                        block_hash: BlockHash::from_byte_array(self.hash_now(height)),
                        height,
                    });
                }
            }
        }
        Ok(found)
    }
    fn find_spending_tx(
        &self,
        outpoint: &OutPoint,
        _script: &bitcoin::Script,
        _from: u32,
    ) -> Result<Option<Transaction>, Error> {
        let mut wrong = self.wrong_spender.lock().unwrap();
        if wrong.as_ref().is_some_and(|(o, _)| o == outpoint) && self.spender(*outpoint).is_some() {
            return Ok(wrong.take().map(|(_, tx)| tx));
        }
        drop(wrong);
        Ok(self.spender(*outpoint))
    }
    /// As a mempool: every input exists and is unspent, or spent only by unconfirmed
    /// transactions of a lower fee, which this one replaces; the locktime has passed.
    fn broadcast_tx(&self, tx: &Transaction) -> Result<Txid, Error> {
        match self.dies.swap(0, std::sync::atomic::Ordering::Relaxed) {
            0 => {}
            1 => panic!("died before its broadcast"),
            _ => {
                self.broadcast_tx(tx).unwrap();
                panic!("died after its broadcast");
            }
        }
        self.broadcasts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.handed.lock().unwrap().push(tx.compute_txid());
        let no = |m: &str| Err(Error::Wallet(m.to_string()));
        let mut s = self.state.lock().unwrap();
        let id = tx.compute_txid();
        if s.txs.contains_key(&id) {
            return Ok(id);
        }
        if tx.lock_time.to_consensus_u32() > s.tip {
            return no("non-final");
        }
        let ins: std::collections::HashSet<_> =
            tx.input.iter().map(|i| i.previous_output).collect();
        if ins.len() != tx.input.len() {
            return no("bad-txns-inputs-duplicate");
        }
        let fee = |t: &Transaction, s: &ChainState| -> Option<i64> {
            let mut v = 0i64;
            for i in &t.input {
                let (p, _) = s.txs.get(&i.previous_output.txid)?;
                v += p
                    .output
                    .get(i.previous_output.vout as usize)?
                    .value
                    .to_sat() as i64;
            }
            Some(
                v - t
                    .output
                    .iter()
                    .map(|o| o.value.to_sat() as i64)
                    .sum::<i64>(),
            )
        };
        let Some(ours) = fee(tx, &s) else {
            return no("bad-txns-inputs-missingorspent");
        };
        if ours < 0 {
            return no("bad-txns-in-belowout");
        }
        let mut replaced = Vec::new();
        for (other, (t, h)) in &s.txs {
            let conflicts = t.input.iter().any(|i| {
                tx.input
                    .iter()
                    .any(|j| j.previous_output == i.previous_output)
            });
            if conflicts {
                if h.is_some() {
                    return no("bad-txns-inputs-missingorspent");
                }
                if fee(t, &s).unwrap_or(0) >= ours {
                    return no("insufficient fee, rejecting replacement");
                }
                replaced.push(*other);
            }
        }
        for r in replaced {
            s.txs.remove(&r);
        }
        s.txs.insert(id, (tx.clone(), None));
        Ok(id)
    }
}

/// A NIP-01 relay on a loopback port: stores what is not ephemeral, delivers to open
/// subscriptions. Returns its URL.
pub(crate) async fn spawn_relay() -> String {
    spawn_relay_with(Vec::new()).await
}

/// A relay that holds `events` already.
pub(crate) async fn spawn_relay_with(events: Vec<nostr_sdk::Event>) -> String {
    spawn_relay_that(events, |_, _| true).await.0
}

/// What a relay does with an event it is sent.
pub(crate) enum Rule {
    Take,
    /// Nobody is told.
    Lose,
    Refuse,
}

/// A relay that holds `stored` and does with each event what `rule` says.
pub(crate) async fn spawn_relay_ruled(
    stored: Arc<Mutex<Vec<nostr_sdk::Event>>>,
    rule: impl Fn(&nostr_sdk::Event) -> Rule + Send + Sync + 'static,
) -> String {
    spawn_relay_full(stored, rule, u64::MAX, |_, _| true).await
}

type Store = Arc<Mutex<Vec<nostr_sdk::Event>>>;
fn stores() -> &'static Mutex<HashMap<String, Store>> {
    static M: OnceLock<Mutex<HashMap<String, Store>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

/// Have the relay at `url` lose every stored event `gone` says so of.
pub(crate) fn lose(url: &str, gone: impl Fn(&nostr_sdk::Event) -> bool) {
    let store = stores().lock().unwrap().get(url).unwrap().clone();
    store.lock().unwrap().retain(|e| !gone(e));
}

/// Have the relay at `url` hold `events` too, as if published while nobody listened.
pub(crate) fn give(url: &str, events: Vec<nostr_sdk::Event>) {
    let store = stores().lock().unwrap().get(url).unwrap().clone();
    let events = events.into_iter().map(|e| bus_twin(&e).unwrap_or(e));
    store.lock().unwrap().extend(events);
}

/// `DEPOSITS_TEST_TWIN_BUS=all|odd|even`: every relay of every test holds, in the place of each
/// update it is sent or given (all of them, or those whose sha256(chain hash) starts with an odd or
/// an even byte), the update's operator-flipped parity copy under a stranger's name, with the
/// event's tags and time. A copy is the update it copies (DEP-02), so no test may tell: whatever
/// fails under the switch reads raw events by 33 bytes, decides by 33 bytes, or does not form a
/// world. (cl-deposits' `CLD_TEST_TWIN_BUS`.)
fn twin_bus() -> Option<&'static str> {
    static MODE: OnceLock<Option<String>> = OnceLock::new();
    MODE.get_or_init(|| std::env::var("DEPOSITS_TEST_TWIN_BUS").ok().filter(|m| !m.is_empty()))
        .as_deref()
}

/// What a relay under [`twin_bus`] holds in the place of `e`, if anything else.
pub(crate) fn bus_twin(e: &nostr_sdk::Event) -> Option<nostr_sdk::Event> {
    use base64::Engine as _;
    use bitcoin::hashes::{sha256, Hash};
    use deposits_core::tlv::{TlvDecode, TlvEncode};
    let mode = twin_bus()?;
    if e.kind.as_u16() != 9100 {
        return None;
    }
    let bytes = base64::engine::general_purpose::STANDARD.decode(&e.content).ok()?;
    let u = deposits_core::SignedLedgerUpdate::tlv_decode(&bytes).ok()?;
    let odd = sha256::Hash::hash(&u.chain_hash()).to_byte_array()[0] & 1 == 1;
    match mode {
        "all" => {}
        "odd" if odd => {}
        "even" if !odd => {}
        "odd" | "even" => return None,
        other => panic!("DEPOSITS_TEST_TWIN_BUS={other}: all, odd or even"),
    }
    let mut k = u.operator_id.serialize();
    k[0] ^= 1;
    let mut c = u.clone();
    c.operator_id = bitcoin::secp256k1::PublicKey::from_slice(&k).ok()?;
    let c = deposits_core::SignedLedgerUpdate::tlv_decode(&c.tlv_encode()).ok()?;
    if c.verify_authentic().is_err() || c == u {
        return None;
    }
    let stranger = nostr_sdk::Keys::parse(&hex::encode([0x5e; 32])).unwrap();
    nostr_sdk::EventBuilder::new(e.kind, base64::engine::general_purpose::STANDARD.encode(c.tlv_encode()))
        .tags(e.tags.clone())
        .custom_created_at(e.created_at)
        .sign_with_keys(&stranger)
        .ok()
}

type Swap = Arc<dyn Fn(&nostr_sdk::Event) -> Option<nostr_sdk::Event> + Send + Sync>;
/// Relays, by url, that put another event in the place of some they are sent ([`swap`]).
fn swapping() -> &'static Mutex<HashMap<String, Swap>> {
    static M: OnceLock<Mutex<HashMap<String, Swap>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

/// Have the relay at `url` take, for each event `with` gives another for, that other in its place:
/// stored and delivered instead, the sender told its own was taken. A relay that holds only a copy
/// of an update, the update lost there or never delivered.
pub(crate) fn swap(
    url: &str,
    with: impl Fn(&nostr_sdk::Event) -> Option<nostr_sdk::Event> + Send + Sync + 'static,
) {
    swapping().lock().unwrap().insert(url.into(), Arc::new(with));
}

/// Relays, by url, that give no more than so many events to a filter ([`cap`]).
fn capped() -> &'static Mutex<HashMap<String, usize>> {
    static M: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

/// Have the relay at `url` answer each filter with its newest `n` at most, whatever it asks for.
pub(crate) fn cap(url: &str, n: usize) {
    capped().lock().unwrap().insert(url.into(), n);
}

type FilterCap = fn(&nostr_sdk::Filter) -> Option<usize>;
/// Relays, by url, whose cap depends on the filter ([`cap_by`]).
fn capped_by() -> &'static Mutex<HashMap<String, FilterCap>> {
    static M: OnceLock<Mutex<HashMap<String, FilterCap>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

/// Have the relay at `url` answer a filter with its newest `by(filter)` at most, where that says.
pub(crate) fn cap_by(url: &str, by: FilterCap) {
    capped_by().lock().unwrap().insert(url.into(), by);
}

/// Have the relay at `url` give whatever it is asked for at once, as no real one does: for a test that
/// compares what is judged of a whole ledger, not how much of it a reader gets.
pub(crate) fn uncap(url: &str) {
    cap(url, usize::MAX);
}

type Balks = (fn(&nostr_sdk::Event) -> bool, std::collections::HashSet<nostr_sdk::EventId>);
/// Relays, by url, that refuse the first time some events come ([`balk`]).
fn balking() -> &'static Mutex<HashMap<String, Balks>> {
    static M: OnceLock<Mutex<HashMap<String, Balks>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

/// Have the relay at `url` refuse each event `at` says so of, the first time it comes.
pub(crate) fn balk(url: &str, at: fn(&nostr_sdk::Event) -> bool) {
    balking().lock().unwrap().insert(url.into(), (at, Default::default()));
}
/// How many it has refused so.
pub(crate) fn balked(url: &str) -> usize {
    balking().lock().unwrap().get(url).map_or(0, |b| b.1.len())
}

/// Relays, by url, that answer no request for now ([`mute`]).
fn muted() -> &'static Mutex<std::collections::HashSet<String>> {
    static M: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

/// Have the relay at `url` answer no request, or answer again.
pub(crate) fn mute(url: &str, on: bool) {
    let mut m = muted().lock().unwrap();
    if on {
        m.insert(url.into());
    } else {
        m.remove(url);
    }
}

type Withheld = fn(&nostr_sdk::Event) -> bool;
/// Relays, by url, that never finish an answer ([`stall`]): what they leave out of it, and whether
/// they only start at the next request a node sends another.
fn stalled() -> &'static Mutex<HashMap<String, (Withheld, bool)>> {
    static M: OnceLock<Mutex<HashMap<String, (Withheld, bool)>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

/// Have the relay at `url` answer with what `withheld` leaves, and never say it is done; with
/// `after_request`, from the next request one node sends another. `None`: finish again.
pub(crate) fn stall(url: &str, withheld: Option<Withheld>, after_request: bool) {
    let mut m = stalled().lock().unwrap();
    match withheld {
        Some(w) => m.insert(url.into(), (w, after_request)),
        None => m.remove(url),
    };
}

/// One that answers a request only when `answers` says so of it: how many it was asked before, and
/// what for. The others get neither events nor the end of them, as from a relay too busy to finish.
/// Also what it stores.
pub(crate) async fn spawn_relay_that(
    events: Vec<nostr_sdk::Event>,
    answers: impl Fn(usize, &[nostr_sdk::Filter]) -> bool + Send + Sync + 'static,
) -> (String, Arc<Mutex<Vec<nostr_sdk::Event>>>) {
    let stored = Arc::new(Mutex::new(events));
    (spawn_relay_full(stored.clone(), |_| Rule::Take, u64::MAX, answers).await, stored)
}

/// One that holds `events` and sends `rate` bytes a second on each connection.
pub(crate) async fn spawn_slow_relay(events: Vec<nostr_sdk::Event>, rate: u64) -> String {
    spawn_relay_full(Arc::new(Mutex::new(events)), |_| Rule::Take, rate, |_, _| true).await
}

/// One that also gives no more than `page` events for a filter.
pub(crate) async fn spawn_small_relay(
    events: Vec<nostr_sdk::Event>,
    rate: u64,
    page: usize,
) -> String {
    let url = spawn_slow_relay(events, rate).await;
    cap(&url, page);
    url
}

async fn spawn_relay_full(
    stored: Arc<Mutex<Vec<nostr_sdk::Event>>>,
    rule: impl Fn(&nostr_sdk::Event) -> Rule + Send + Sync + 'static,
    rate: u64,
    answers: impl Fn(usize, &[nostr_sdk::Filter]) -> bool + Send + Sync + 'static,
) -> String {
    use futures_util::{SinkExt, StreamExt};
    use nostr_sdk::{ClientMessage, Event, Filter, JsonUtil, RelayMessage, SubscriptionId};
    use tokio_tungstenite::tungstenite::Message as Ws;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let rule = Arc::new(rule);
    let (live, _) = tokio::sync::broadcast::channel::<Event>(65536);
    let name = url.clone();
    if twin_bus().is_some() {
        for e in stored.lock().unwrap().iter_mut() {
            if let Some(t) = bus_twin(e) {
                *e = t;
            }
        }
    }
    stores().lock().unwrap().insert(url.clone(), stored.clone());
    let (answers, asked) = (
        Arc::new(answers),
        Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    );
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (stored, live, rule) = (stored.clone(), live.clone(), rule.clone());
            let (answers, asked, name) = (answers.clone(), asked.clone(), name.clone());
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                let (mut out, mut inp) = ws.split();
                let mut rx = live.subscribe();
                let mut subs: HashMap<SubscriptionId, Vec<Filter>> = HashMap::new();
                loop {
                    tokio::select! {
                        got = inp.next() => {
                            let Some(Ok(m)) = got else { return };
                            let Ws::Text(text) = m else { continue };
                            match ClientMessage::from_json(text.as_str()) {
                                Ok(ClientMessage::Event(e)) => {
                                    let first = balking().lock().unwrap().get_mut(&name)
                                        .is_some_and(|b| (b.0)(&e) && b.1.insert(e.id));
                                    let refused = match rule(&e) {
                                        _ if first => true,
                                        Rule::Take => false,
                                        Rule::Lose => continue,
                                        Rule::Refuse => true,
                                    };
                                    // the sender hears of its own event, whatever is kept in its place ([`swap`])
                                    let sent = e.id;
                                    let other = swapping().lock().unwrap().get(&name).cloned();
                                    let e = match other.and_then(|s| s(&e)).or_else(|| bus_twin(&e)) {
                                        Some(o) if !refused => Box::new(o),
                                        _ => e,
                                    };
                                    let known = stored.lock().unwrap().iter().any(|s| s.id == e.id);
                                    if refused || known {
                                        let why = if refused { "blocked: for now" } else { "duplicate:" };
                                        let ok = RelayMessage::ok(sent, !refused, why);
                                        if out.send(Ws::Text(ok.as_json().into())).await.is_err() { return }
                                        continue;
                                    }
                                    // Requests are ephemeral; answers are kept, for an asker
                                    // that subscribes after they were sent (as the CLI polls).
                                    if e.kind.as_u16() == 5 {
                                        // NIP-09: its author's events it names by "e" are gone
                                        let named: Vec<String> = (e.tags.iter())
                                            .filter(|t| t.as_slice().first().map(String::as_str) == Some("e"))
                                            .filter_map(|t| t.as_slice().get(1).cloned())
                                            .collect();
                                        (stored.lock().unwrap())
                                            .retain(|s| s.pubkey != e.pubkey || !named.contains(&s.id.to_hex()));
                                    }
                                    if e.kind.as_u16() != 20101 {
                                        stored.lock().unwrap().push((*e).clone());
                                    } else if let Some(s) = stalled().lock().unwrap().get_mut(&name) {
                                        s.1 = false;
                                    }
                                    let ok = RelayMessage::ok(sent, true, "");
                                    let _ = live.send(*e);
                                    if out.send(Ws::Text(ok.as_json().into())).await.is_err() { return }
                                }
                                Ok(ClientMessage::Req { subscription_id, filters }) => {
                                    if muted().lock().unwrap().contains(&name)
                                        || !answers(asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed), &filters)
                                    {
                                        continue;
                                    }
                                    // Each filter's newest `limit`, as a relay answers it.
                                    let had: Vec<Event> = {
                                        let stored = stored.lock().unwrap();
                                        let mut take = std::collections::HashSet::new();
                                        for f in &filters {
                                            let mut hits: Vec<&Event> = stored.iter()
                                                .filter(|e| f.match_event(e)).collect();
                                            let by = capped_by().lock().unwrap().get(&name).copied();
                                            let most = by.and_then(|by| by(f))
                                                .or_else(|| capped().lock().unwrap().get(&name).copied());
                                            if let Some(n) = f.limit.into_iter().chain(most).min() {
                                                hits.sort_by_key(|e| (std::cmp::Reverse(e.created_at), e.id));
                                                // and none gives more, but one that gives whatever it is asked for ([`uncap`])
                                                hits.truncate(if most == Some(usize::MAX) { n } else { n.min(500) });
                                            }
                                            take.extend(hits.into_iter().map(|e| e.id));
                                        }
                                        stored.iter().filter(|e| take.contains(&e.id)).cloned().collect()
                                    };
                                    let part = stalled().lock().unwrap().get(&name).filter(|s| !s.1).map(|s| s.0);
                                    for e in had {
                                        if part.is_some_and(|withheld| withheld(&e)) {
                                            continue;
                                        }
                                        let m = RelayMessage::event(subscription_id.clone(), e);
                                        let wait = m.as_json().len() as u64 * 1000 / rate;
                                        if wait > 0 {
                                            tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
                                        }
                                        if out.send(Ws::Text(m.as_json().into())).await.is_err() { return }
                                    }
                                    let eose = RelayMessage::eose(subscription_id.clone());
                                    if part.is_none() && out.send(Ws::Text(eose.as_json().into())).await.is_err() { return }
                                    subs.insert(subscription_id, filters);
                                }
                                Ok(ClientMessage::Close(id)) => { subs.remove(&id); }
                                _ => {}
                            }
                        }
                        got = rx.recv() => {
                            let Ok(e) = got else { continue };
                            for (id, fs) in &subs {
                                if fs.iter().any(|f| f.match_event(&e)) {
                                    let m = RelayMessage::event(id.clone(), e.clone());
                                    if out.send(Ws::Text(m.as_json().into())).await.is_err() { return }
                                }
                            }
                        }
                    }
                }
            });
        }
    });
    url
}

/// One relay and one chain, and the nodes on them.
pub(crate) struct TestNet {
    pub relay: String,
    pub chain: Arc<FakeChain>,
    chain_url: String,
    dir: tempfile::TempDir,
}

impl TestNet {
    /// This net's chain, with a relay of its own that holds `events`.
    pub async fn beside(&self, events: Vec<nostr_sdk::Event>) -> Self {
        Self {
            relay: spawn_relay_with(events).await,
            chain: self.chain.clone(),
            chain_url: self.chain_url.clone(),
            dir: tempfile::tempdir().unwrap(),
        }
    }

    /// This net's chain, with another relay.
    pub fn on(&self, relay: String) -> Self {
        Self {
            relay,
            chain: self.chain.clone(),
            chain_url: self.chain_url.clone(),
            dir: tempfile::tempdir().unwrap(),
        }
    }

    pub async fn new(tip: u32) -> Self {
        // RUST_LOG=deposits_node=info shows what the nodes say.
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let chain = Arc::new(FakeChain {
            state: Mutex::new(ChainState {
                tip,
                txs: HashMap::new(),
            }),
            hidden: Default::default(),
            unread: Default::default(),
            replaced: Default::default(),
            recorded: Default::default(),
            spends: Default::default(),
            block_reads: Default::default(),
            script_scans: Default::default(),
            block_times: Default::default(),
            broadcasts: Default::default(),
            handed: Default::default(),
            dies: Default::default(),
            world: Default::default(),
            flaky: Default::default(),
            ahead: Default::default(),
            age: Default::default(),
            missing: Default::default(),
            blind: Default::default(),
            lies: Default::default(),
            short: Default::default(),
            no_scans: Default::default(),
            as_bitcoind: Default::default(),
            wrong_spender: Default::default(),
        });
        let chain_url = format!(
            "http://127.0.0.1:9/fake{}",
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        chains()
            .lock()
            .unwrap()
            .insert(chain_url.clone(), chain.clone());
        Self {
            relay: spawn_relay().await,
            chain,
            chain_url,
            dir: tempfile::tempdir().unwrap(),
        }
    }

    pub fn config(&self, seed: u8) -> NodeConfig {
        NodeConfig {
            seed: [seed; 32],
            // a recorded signet's spends are judged as signet's (recorded_spends.rs)
            network: std::env::var("CHAIN")
                .map_or(bitcoin::Network::Regtest, |c| c.parse().unwrap()),
            electrum_url: self.chain_url.clone(),
            relays: vec![self.relay.clone()],
            slow_relays: vec![],
            data_dir: self.dir.path().join(format!("node{seed}")),
            operator_name: None,
            fast_poll: true,
            skip_nostr_verify: false,
            signer: None,
            signed_marks: None,
            rotate_before_expiry_days: 3,
            hub: None,
        }
    }

    /// [`Self::node`], its key held by a signer of its own, as a `deposits-signer` process holds it:
    /// with the signer's memory on disk, so that the same call again is both of them restarted.
    pub async fn node_with_signer(&self, seed: u8) -> TestNode {
        use deposits_signer::{policy::SeqPolicy, server};
        let mut config = self.config(seed);
        std::fs::create_dir_all(&config.data_dir).unwrap();
        let secp = Secp256k1::new();
        let daemon = Node::load_or_init_transport_secret(&config.data_dir).unwrap();
        let transport = Keypair::from_seckey_slice(&secp, &[0x77; 32]).unwrap();
        let ctx = Arc::new(server::ServerCtx {
            transport,
            allowlist: vec![daemon.public_key(&secp)],
            signer: Arc::new(deposits_signer_api::LocalSigner::random()),
            seed: Some(config.seed),
            policy: Arc::new(SeqPolicy::load(config.data_dir.join("anti_equivocation.json")).unwrap()),
        });
        let socket_path = config.data_dir.join("signer.sock");
        let _ = std::fs::remove_file(&socket_path);
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let ctx = ctx.clone();
                tokio::spawn(async move { server::serve_connection(&mut stream, &ctx).await });
            }
        });
        config.signer = Some(crate::node::RemoteSignerConfig {
            socket_path,
            signer_pubkey: transport.public_key(),
        });
        self.node_of(config).await
    }

    /// A node of this net, listening.
    pub async fn node(&self, seed: u8) -> TestNode {
        self.node_of(self.config(seed)).await
    }

    pub(crate) async fn node_of(&self, config: NodeConfig) -> TestNode {
        std::fs::create_dir_all(&config.data_dir).unwrap();
        let secret = crate::node_cli::derive_operator_secret(&config.seed, config.network).unwrap();
        let node = Arc::new(Node::new(config).await.unwrap());
        node.wallet.fetch_block_info().unwrap();
        TestNode {
            kp: Keypair::from_secret_key(&Secp256k1::new(), &secret),
            node,
            pumps: Vec::new(),
        }
    }

    /// Mine, and let every node see the new tip.
    pub fn mine(&self, n: u32, nodes: &[&TestNode]) {
        self.chain.mine(n);
        for t in nodes {
            t.node.wallet.fetch_block_info().unwrap();
        }
    }
}

pub(crate) struct TestNode {
    pub node: Arc<Node>,
    pub kp: Keypair,
    pumps: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for TestNode {
    fn drop(&mut self) {
        for p in &self.pumps {
            p.abort();
        }
    }
}

impl TestNode {
    pub fn pk(&self) -> PublicKey {
        self.kp.public_key()
    }

    /// Our P2WPKH script (what a lottery claim pays).
    pub fn script(&self) -> ScriptBuf {
        bitcoin::Address::p2wpkh(
            &bitcoin::CompressedPublicKey(self.pk()),
            bitcoin::Network::Regtest,
        )
        .script_pubkey()
    }

    /// Hold `chain` as a replica, or as its custodian's own ledger.
    pub fn hold(&self, chain: &Chain) {
        let mut l = Ledger::from_export(deposits_core::validation::LedgerExport::new(
            chain.id,
            0,
            chain.opener,
            chain.reserves.clone(),
            chain.updates.clone(),
            chain.updates.last().unwrap().block_height,
        ))
        .unwrap();
        l.role = if l.state.operator_key == self.pk() {
            LedgerRole::Operator
        } else {
            LedgerRole::Partner
        };
        let id = hex::encode(chain.id);
        {
            // Held again: into the Arc we hold already. The ledger's actor shares that one, and a new
            // Arc would leave it committing to the old: a commit that succeeds and is never seen.
            let mut ledgers = self.node.handler.ledgers.lock().unwrap();
            match ledgers.get(&id) {
                Some(arc) => *arc.write().unwrap() = l,
                None => {
                    ledgers.insert(id.clone(), Arc::new(RwLock::new(l)));
                }
            }
        }
        self.node.handler.persist_ledger_to_disk(&id).unwrap();
        self.node.ensure_actor_for(&id);
    }

    /// `id` as a ledger longer than the in-memory history is held: its last update in memory, all
    /// of it in the log.
    pub fn keep_only_the_newest(&self, id: &str) {
        let l = self.node.handler.ledgers.lock().unwrap()[id].clone();
        let mut l = l.write().unwrap();
        let cut = l.history.len() - 1;
        l.drop_history(cut);
        assert_ne!(l.history[0].sequence_number, 0);
    }

    pub fn ledger(&self, id: &str) -> Ledger {
        let l = self.node.handler.ledgers.lock().unwrap()[id].clone();
        let l = l.read().unwrap();
        l.clone()
    }

    /// Start answering: what `Node::run` does with messages, without its periodic work; and its
    /// read of our own ledgers back from the relays, in the background as there.
    pub async fn start(&mut self) {
        self.start_unread().await;
        let node = self.node.clone();
        self.pumps.push(tokio::spawn(async move {
            node.catch_up_owned_ledgers_at_startup().await;
        }));
    }

    /// [`Self::start`] without the read of our own ledgers: the time before it has finished.
    pub async fn start_unread(&mut self) {
        self.node.start().await.unwrap();
        self.node.dispute_faults();
        let mut rx = self.node.actor_outbox_rx.lock().unwrap().take().unwrap();
        let node = self.node.clone();
        self.pumps.push(tokio::spawn(async move {
            use super::ledger_actor::LedgerOutbound;
            while let Some((lid, ev)) = rx.recv().await {
                let node = node.clone();
                tokio::spawn(async move {
                    match ev {
                        LedgerOutbound::Broadcast { update, reply } => {
                            let r = node.nostr.broadcast_ledger_update_at(&update, None).await;
                            if let Some(reply) = reply {
                                let _ = reply.send(r.map(|(id, _)| id).map_err(|e| e.to_string()));
                            }
                        }
                        LedgerOutbound::RequestCosig { update, reply, .. } => {
                            let _ = reply.send(node.request_cosign_typed(&lid, &update).await);
                        }
                        LedgerOutbound::Conflict { update } => node.report_conflict(&lid, &update),
                        _ => {}
                    }
                });
            }
        }));
        let node = self.node.clone();
        self.pumps.push(tokio::spawn(async move {
            loop {
                let _ = node.nostr.process_events_with_timeout(10).await;
                while let Some(r) = node
                    .nostr
                    .try_recv_priority_request()
                    .or_else(|| node.nostr.try_recv_request())
                {
                    let node = node.clone();
                    tokio::spawn(async move { node.handle_ledger_request(r).await });
                }
                while let Some(r) = node.nostr.try_recv_response() {
                    node.handle_ledger_response(r).await;
                }
                while let Some(u) = node.nostr.try_recv_ledger_update() {
                    node.handle_ledger_update(u).await;
                }
                node.replay_early_updates().await;
                tokio::task::yield_now().await;
            }
        }));
    }
}

/// A ledger's chain, written by hand and properly signed.
#[derive(Clone)]
pub(crate) struct Chain {
    pub id: [u8; 32],
    pub opener: PublicKey,
    pub reserves: String,
    pub updates: Vec<SignedLedgerUpdate>,
}

impl Chain {
    pub fn open(kp: &Keypair, reserves: &str, amount: u64, collateral: u64) -> Self {
        let id =
            deposits_core::types::LedgerState::compute_ledger_id(&kp.public_key(), reserves, 0);
        let mut c = Chain {
            id,
            opener: kp.public_key(),
            reserves: reserves.into(),
            updates: Vec::new(),
        };
        let op = LedgerOperation::LedgerOpen {
            operator_id: kp.public_key(),
            reserves_id: reserves.into(),
            genesis_block: 0,
            reserves_amount: amount,
            collateral_amount: collateral,
            protocol_version: Some(deposits_core::ruleset::CURRENT.into()),
        };
        c.push(kp, op, 10, &[]);
        c
    }

    pub fn tip(&self) -> [u8; 32] {
        self.updates.last().map_or([0; 32], |u| u.chain_hash())
    }

    /// Append `op` at `height`, signed by `by` and cosigned by `cosigners`.
    pub fn push(&mut self, by: &Keypair, op: LedgerOperation, height: u32, cosigners: &[&Keypair]) {
        let secp = Secp256k1::new();
        let mut u = SignedLedgerUpdate {
            message: op.tlv_encode(),
            message_type: op.message_type(),
            operator_id: by.public_key(),
            ledger_id: self.id,
            sequence_number: self.updates.last().map_or(0, |u| u.sequence_number + 1),
            previous_hash: self.tip(),
            content_hash: [0; 32],
            block_height: height,
            block_hash: FakeChain::hash_at(height),
            operator_signature: [0; 64],
            cosignatures: Vec::new(),
        };
        for c in cosigners {
            let msg = Message::from_digest(u.cosign_digest(&[0; 32]));
            u.cosignatures.push(CosignEntry {
                cosigner_pubkey: c.public_key(),
                cosign_signature: secp.sign_schnorr_no_aux_rand(&msg, c).serialize(),
                member_ledger_hash: [0; 32],
            });
        }
        u.operator_signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(u.operator_digest()), by)
            .serialize();
        u.content_hash = u.compute_hash();
        self.updates.push(u);
    }

    pub fn ops(&self) -> Vec<LedgerOperation> {
        ops(&self.updates)
    }
}

pub(crate) fn ops(updates: &[SignedLedgerUpdate]) -> Vec<LedgerOperation> {
    updates
        .iter()
        .map(|u| LedgerOperation::tlv_decode(&u.message).unwrap())
        .collect()
}

/// A request sent from outside, as a stranger or the CLI would, and what came back.
pub(crate) async fn ask(
    net: &TestNet,
    from: &SecretKey,
    ledger_id: &str,
    action: &str,
    params: serde_json::Value,
    secs: u64,
) -> Option<crate::nostr::LedgerResponse> {
    let t = crate::nostr::NostrTransport::new(*from, vec![net.relay.clone()])
        .await
        .unwrap();
    let id = t
        .send_ledger_request(ledger_id, action, params)
        .await
        .unwrap();
    t.subscribe_to_response(&id).await.unwrap();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    while std::time::Instant::now() < end {
        let _ = t.process_events_with_timeout(20).await;
        while let Some(r) = t.try_recv_response() {
            if r.request_id == id {
                return Some(r);
            }
        }
        if let Ok(Some(r)) = t.fetch_response(&id).await {
            return Some(r);
        }
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_operator_or_its_admin_drives_the_quorum() {
    let net = TestNet::new(100).await;
    let mut op = net.node(1).await;
    let chain = Chain::open(&op.kp, "bcrt1qopen", 1_000_000_000, 1_000_000_000);
    let id = hex::encode(chain.id);
    op.hold(&chain);
    op.start().await;
    let stranger = SecretKey::from_slice(&[0x51; 32]).unwrap();
    let member = Keypair::from_secret_key(&Secp256k1::new(), &stranger).public_key();
    let drives = [
        (
            "quorum_add",
            serde_json::json!({"member_pubkey": member.to_string()}),
        ),
        ("quorum_join", serde_json::json!({})),
        ("quorum_begin", serde_json::json!({})),
        ("quorum_upgrade", serde_json::json!({})),
        (
            "quorum_remove",
            serde_json::json!({"member_pubkey": member.to_string()}),
        ),
    ];
    for (action, params) in &drives {
        let r = ask(&net, &stranger, &id, action, params.clone(), 15)
            .await
            .unwrap_or_else(|| panic!("{action}: no answer"));
        let e = r.error.unwrap_or_default();
        assert!(
            !r.success && e.contains("registered admin"),
            "{action}: {e}"
        );
    }
    assert_eq!(
        op.ledger(&id).next_sequence(),
        1,
        "nothing a stranger asked was recorded"
    );
    // The CLI, which signs with the operator seed, is let through.
    for (action, params) in &drives {
        let r = ask(&net, &op.kp.secret_key(), &id, action, params.clone(), 15)
            .await
            .unwrap_or_else(|| panic!("{action}: no answer"));
        let e = r.error.unwrap_or_default();
        assert!(!e.contains("registered admin"), "{action}: {e}");
    }
    assert_eq!(
        op.ledger(&id).next_sequence(),
        2,
        "the operator's quorum_remove was"
    );
}

/// A gift-wrapped request, its rumor naming `claimed` and its seal made by `sealer`.
async fn send_wrapped(
    net: &TestNet,
    sealer: &nostr_sdk::Keys,
    claimed: &nostr_sdk::PublicKey,
    to: &nostr_sdk::PublicKey,
    ledger_id: &str,
    action: &str,
    params: serde_json::Value,
) {
    use nostr_sdk::{nips::nip04, EventBuilder, JsonUtil, Keys, Kind, Tag};
    let rumor = serde_json::json!({
        "kind": 20101, "content": params.to_string(), "created_at": 0, "pubkey": claimed.to_hex(),
        "tags": [["l", ledger_id], ["action", action]],
    });
    let seal = EventBuilder::new(
        Kind::Custom(13),
        nip04::encrypt(sealer.secret_key(), to, rumor.to_string()).unwrap(),
    )
    .sign_with_keys(sealer)
    .unwrap();
    let outer = Keys::generate();
    let tag = |t: [&str; 2]| Tag::parse(t.map(String::from)).unwrap();
    let wrap = EventBuilder::new(
        Kind::Custom(20101),
        nip04::encrypt(outer.secret_key(), to, seal.as_json()).unwrap(),
    )
    .tags([
        Tag::public_key(*to),
        tag(["l", ledger_id]),
        tag(["action", action]),
    ])
    .sign_with_keys(&outer)
    .unwrap();
    let c = nostr_sdk::Client::new(outer);
    c.add_relay(&net.relay).await.unwrap();
    c.connect_with_timeout(std::time::Duration::from_secs(5))
        .await;
    c.send_event(wrap).await.unwrap();
}

/// The seal says who sent a wrapped request; the rumor inside is unsigned and may say anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrapped_request_is_its_sealers() {
    use nostr_sdk::{Keys, SecretKey as Nsk};
    let net = TestNet::new(100).await;
    let mut op = net.node(1).await;
    let chain = Chain::open(&op.kp, "bcrt1qopen", 1_000_000_000, 1_000_000_000);
    let id = hex::encode(chain.id);
    op.hold(&chain);
    op.start().await;
    let stranger = Keys::generate();
    let operator = Keys::new(Nsk::from_slice(&op.kp.secret_bytes()).unwrap());
    let params = serde_json::json!({"member_pubkey": op.pk().to_string()});
    let recorded = |op: &TestNode| op.ledger(&id).next_sequence() - 1;
    for (sealer, expect) in [(&stranger, 0), (&operator, 1)] {
        send_wrapped(
            &net,
            sealer,
            &operator.public_key(),
            &operator.public_key(),
            &id,
            "quorum_remove",
            params.clone(),
        )
        .await;
        for _ in 0..40 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            if expect > 0 && recorded(&op) == expect {
                break;
            }
        }
        assert_eq!(recorded(&op), expect);
    }
}
