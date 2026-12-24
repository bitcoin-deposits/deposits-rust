//! Pluggable bitcoin chain-data backend.
//!
//! Today's `deposits-node` constructs `EsploraBuilder::new(&url).build_blocking()`
//! at ~14 sites in `wallet.rs` (plus a few in `ledger_wallet.rs` and
//! `recovery.rs`) — hardcoded to the esplora HTTP API. That forces every
//! operator to also run an esplora instance, even when they already have
//! `bitcoind` (Umbrel/Start9 default) or `electrs` (common in larger
//! self-host stacks). This module is the structural fix.
//!
//! The trait
//! lands first as the EsploraBackend impl wrapping current behaviour, then
//! `BitcoindRpcBackend` / `ElectrumBackend` follow as separate commits.
//!
//! ## Relationship to BDK
//!
//! BDK has its own chain-source abstraction (`bdk_esplora`, `bdk_bitcoind_rpc`,
//! `bdk_electrum`) used inside its `Wallet::sync` path. This trait sits
//! *above* BDK for the operations BDK doesn't cover (broadcast, fetch-by-id,
//! get-tip, output-status, fee-estimate) and *parallel to* BDK for the sync
//! path — each backend impl wires the matching BDK chain source for sync.
//! BDK stays in-process; this trait isn't an attempt to replace it.
//!
//! ## Why neutral types
//!
//! Same reasoning as `lightning_backend`: surfacing one backend's response
//! struct directly would force the others to fabricate values to satisfy
//! the type. The neutral types here are the intersection of what the
//! backends agree on plus what daemon callers actually consume.
//!
//! ## Sync vs async
//!
//! Sync for the same reasons `LightningBackend` is sync — every current
//! caller is sync; async-native impls (bitcoind-rpc's async clients,
//! electrum-client async) block on their own tokio runtime via the
//! [`crate::remote_signer::RemoteSigner`] worker-thread pattern if needed.
//! A few callers today are `async` because `bdk_esplora` exposes both;
//! those callers migrate to sync (or wrap on the trait) when the caller
//! migration lands.

use bitcoin::{BlockHash, OutPoint, Script, Transaction, Txid};

use crate::Error;
use deposits_core::fraud::ChainOutput;

/// Bitcoin chain-data backend the daemon talks to for non-BDK chain
/// operations. See module docs for design rationale and the path to
/// bitcoind-rpc / electrum impls.
pub trait ChainBackend: Send + Sync {
    /// Best block height the backend has seen.
    fn get_tip_height(&self) -> Result<u32, Error>;

    /// Block hash at the given height. Errors if the backend doesn't have
    /// the block (typically: height > tip, or pre-prune for backends with
    /// pruning).
    fn get_block_hash(&self, height: u32) -> Result<BlockHash, Error>;

    /// The time in the header of the block at `height` (unix seconds). `Ok(None)` when the backend
    /// cannot say.
    fn block_time(&self, _height: u32) -> Result<Option<u64>, Error> {
        Ok(None)
    }

    /// Height of a block hash IF the backend recognizes the hash AND it's
    /// in the best chain. `Ok(None)` for unknown hashes and for known
    /// hashes on a stale fork — both mean "this block isn't confirming
    /// anything from the caller's perspective."
    fn get_block_height_if_in_best_chain(&self, hash: &BlockHash) -> Result<Option<u32>, Error>;

    /// Fetch a transaction by id. `Ok(None)` if the backend doesn't know
    /// the txid (typically: not in mempool, not in chain, or backend
    /// doesn't index unrelated txs — bitcoind without `txindex=1` only
    /// knows its own wallet txs).
    fn get_tx(&self, txid: &Txid) -> Result<Option<Transaction>, Error>;

    /// Confirmation height of a transaction.
    /// - `Ok(Some(height))` — confirmed in the best chain at this height.
    /// - `Ok(None)` — known but unconfirmed (mempool), OR unknown.
    ///   Callers that need to distinguish should also call `get_tx`.
    fn get_tx_block_height(&self, txid: &Txid) -> Result<Option<u32>, Error>;

    /// `txid` as the block `block` holds it, a block of the best chain at `height` (the caller
    /// looked): `Ok(None)` when the block has no such transaction. Anything else that keeps the
    /// answer from being read is an error, never `None`.
    fn tx_in_block(
        &self,
        txid: &Txid,
        _block: &BlockHash,
        height: u32,
    ) -> Result<Option<Transaction>, Error> {
        let Some(tx) = self.get_tx(txid)? else {
            return Ok(None);
        };
        Ok((self.get_tx_block_height(txid)? == Some(height)).then_some(tx))
    }

    /// Whether [`Self::scan_outpoint_spends`] is answered. A backend that cannot read whole blocks
    /// with their prevouts (esplora, electrum) says no: the vault watch then asks it for each vault's
    /// spender instead ([`Self::find_spending_tx`]: esplora's outspend).
    fn scans_blocks(&self) -> bool {
        false
    }

    /// Whether [`Self::block_outputs`] is answered. A backend with no way to fetch a block (the
    /// Electrum protocol serves headers only) says no.
    fn reads_blocks(&self) -> bool {
        false
    }

    /// The block at `height` of the best chain, read once: its hash, its parent's, and every
    /// output in it. The offer watch (`Node::auto_complete_deposits`) reads each new block this
    /// way and matches the outputs against every watched address, so its chain calls do not grow
    /// with the number of offers, and a payment spent since is seen as any other. An error is a
    /// block that was not read, never an empty one.
    fn block_outputs(&self, height: u32) -> Result<BlockOutputs, Error> {
        Err(Error::Wallet(format!(
            "this chain backend reads no whole block (height {height})"
        )))
    }

    /// Whether a transaction output is currently unspent per the backend's
    /// mempool+chain view.
    /// - `Ok(Some(true))` — output exists and is unspent.
    /// - `Ok(Some(false))` — output exists but is spent.
    /// - `Ok(None)` — backend doesn't know the outpoint at all.
    fn is_output_unspent(&self, txid: &Txid, vout: u32) -> Result<Option<bool>, Error>;

    /// DEP-03 Reference feerate: floor(4 × Σ fee / Σ weight) over the block's non-coinbase
    /// transactions (getblockstats `avgfeerate`). `Ok(None)` when the backend cannot say.
    fn block_feerate(&self, _height: u32) -> Result<Option<u64>, Error> {
        Ok(None)
    }

    /// Find the first unspent output paying to `script`, if any. Used by
    /// the reserves-UTXO scan path — callers want "the live UTXO at this
    /// address" without paginating through the address's full history.
    ///
    /// Different backends have different cost models for this:
    /// esplora exposes it via `/scripthash/{hash}/utxo`; electrum via
    /// `script_hash.listunspent`; bitcoind needs `scantxoutset` (which is
    /// expensive but doesn't require `txindex`).
    fn find_unspent_output_at(&self, script: &Script) -> Result<Option<UnspentOutput>, Error>;

    /// Every unspent output at `script`, each with its confirmation count. A backend that
    /// can only name one answers with that one, counted as confirmed once.
    fn find_unspent_outputs_at(&self, script: &Script) -> Result<Vec<(UnspentOutput, u32)>, Error> {
        Ok(self
            .find_unspent_output_at(script)?
            .into_iter()
            .map(|u| (u, 1))
            .collect())
    }

    /// Find the transaction that SPENDS `outpoint`, if the backend can
    /// see one. Used by the forfeit-sweep flow to locate the lottery
    /// claim TX (the spender of the confiscation TX's vout 0) so the
    /// revealer set can be extracted from its witness.
    ///
    /// `script` is the outpoint's scriptPubKey — electrum can only key
    /// lookups by scripthash, so it's required there and ignored by
    /// esplora. `scan_from_height` is a lower bound on the spender's
    /// block height — bitcoind (which has no spent-output index without
    /// `txindex` add-ons) walks raw blocks from there to the tip, so
    /// callers should pass the funding TX's confirmation height to keep
    /// the walk bounded.
    ///
    /// `Ok(None)` — the outpoint is unspent, unknown, or the spend isn't
    /// visible to this backend (e.g. mempool-only spend on bitcoind).
    fn find_spending_tx(
        &self,
        outpoint: &OutPoint,
        script: &Script,
        scan_from_height: u32,
    ) -> Result<Option<Transaction>, Error>;

    /// The unconfirmed transaction that spends `outpoint`, if any: for backends whose
    /// [`Self::find_spending_tx`] reads the mempool, that.
    fn unconfirmed_spend(
        &self,
        outpoint: &OutPoint,
        script: &Script,
    ) -> Result<Option<Transaction>, Error> {
        self.find_spending_tx(outpoint, script, self.get_tip_height()?)
    }

    /// How far the chain behind this backend is, where it says: `None` from one that does not.
    fn chain_state(&self) -> Result<Option<ChainState>, Error> {
        self.get_tip_height().map(|_| None)
    }

    /// Every transaction confirmed in blocks `from..=to` that spends one of
    /// `watched`, with the prevouts of all its inputs (the taproot sighash
    /// commits to them) and the block it is in. One pass over the range, so
    /// the cost does not grow with the number of watched outpoints. Only a
    /// backend that can read whole blocks with prevouts implements it
    /// (bitcoind, `getblock` verbosity 3); the default declines.
    fn scan_outpoint_spends(
        &self,
        _from: u32,
        _to: u32,
        _watched: &std::collections::HashSet<OutPoint>,
    ) -> Result<Vec<ScannedSpend>, Error> {
        Err(Error::Wallet(
            "this chain backend cannot scan blocks for outpoint spends".into(),
        ))
    }

    /// Where `outpoint` was spent on the confirmed chain: `SpentAt(h)` for a
    /// spend found in blocks `scan_from..=tip`, `SpentBefore(scan_from)` for a
    /// confirmed spend before that, `Unspent` when no confirmed spend exists
    /// (a mempool-only spend counts as unspent), `Unknown` when the outpoint is in no block the
    /// backend can see. DEP-03's eligibility cut
    /// reads only the confirmed chain, so cosigners agree.
    fn confirmed_spend(
        &self,
        outpoint: &OutPoint,
        script: &Script,
        scan_from: u32,
    ) -> Result<ConfirmedSpend, Error> {
        match self.is_output_unspent(&outpoint.txid, outpoint.vout)? {
            Some(false) => {}
            _ => return Ok(ConfirmedSpend::Unspent),
        }
        match self.find_spending_tx(outpoint, script, scan_from)? {
            Some(tx) => match self.get_tx_block_height(&tx.compute_txid())? {
                Some(h) => Ok(ConfirmedSpend::SpentAt(h)),
                None => Ok(ConfirmedSpend::Unspent),
            },
            None => Ok(ConfirmedSpend::SpentBefore(scan_from)),
        }
    }

    /// Whether a block holds a spend of `outpoint`, for a caller that does not need to know which:
    /// [`Self::confirmed_spend`], where a backend that answers that by reading blocks reads none.
    fn spent_in_a_block(
        &self,
        outpoint: &OutPoint,
        script: &Script,
    ) -> Result<ConfirmedSpend, Error> {
        self.confirmed_spend(outpoint, script, self.get_tip_height()?.saturating_sub(1008))
    }

    /// The height of a confirmed spend of `outpoint` in blocks `from..=to`, or
    /// `None` (unspent, mempool-only, or spent after `to`). The answer for a
    /// fixed range never changes, so a caller asking "spent at or before a
    /// snapshot?" never needs to look past the snapshot (DEP-03 eligibility).
    fn spent_within(
        &self,
        outpoint: &OutPoint,
        script: &Script,
        from: u32,
        to: u32,
    ) -> Result<Option<u32>, Error> {
        match self.confirmed_spend(outpoint, script, from)? {
            ConfirmedSpend::SpentAt(h) if h <= to => Ok(Some(h)),
            ConfirmedSpend::SpentBefore(h) => Ok(Some(h)),
            _ => Ok(None),
        }
    }

    /// Broadcast a signed transaction. Returns the txid on success.
    /// Backends propagate to mempool; whether the broadcast actually
    /// reaches the rest of the network depends on the backend's peer
    /// connectivity (always fine for esplora/electrum public hosts; for
    /// bitcoind RPC, depends on the node's peer count).
    fn broadcast_tx(&self, tx: &Transaction) -> Result<Txid, Error>;
}

/// What bitcoind says of how far its chain is (`getblockchaininfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainState {
    pub blocks: u32,
    pub headers: u32,
    pub first_sync: bool,
    /// The newest block's time, unix seconds.
    pub tip_time: Option<u64>,
}

/// A confirmed spend of a watched outpoint, as found by
/// [`ChainBackend::scan_outpoint_spends`].
#[derive(Debug, Clone)]
pub struct ScannedSpend {
    /// The watched outpoint spent.
    pub outpoint: OutPoint,
    /// The spending transaction.
    pub tx: Transaction,
    /// The output each of `tx`'s inputs spends, in input order.
    pub prevouts: Vec<bitcoin::TxOut>,
    /// The block it confirmed in.
    pub block_hash: BlockHash,
    /// That block's height.
    pub height: u32,
}

/// One block's outputs, as [`ChainBackend::block_outputs`] reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockOutputs {
    pub hash: BlockHash,
    pub prev: BlockHash,
    /// Every output of every transaction: where, how many sats, to which script.
    pub outputs: Vec<(OutPoint, u64, bitcoin::ScriptBuf)>,
}

impl BlockOutputs {
    pub fn of(block: &bitcoin::Block) -> Self {
        BlockOutputs {
            hash: block.block_hash(),
            prev: block.header.prev_blockhash,
            outputs: block
                .txdata
                .iter()
                .flat_map(|tx| {
                    let txid = tx.compute_txid();
                    tx.output.iter().enumerate().map(move |(v, o)| {
                        (
                            OutPoint::new(txid, v as u32),
                            o.value.to_sat(),
                            o.script_pubkey.clone(),
                        )
                    })
                })
                .collect(),
        }
    }
}

/// A single unspent UTXO at a script. Used as the return shape of
/// [`ChainBackend::find_unspent_output_at`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnspentOutput {
    /// Where the UTXO lives on-chain.
    pub outpoint: OutPoint,
    /// Output value, sats.
    pub value_sats: u64,
}

/// Build the [`ChainBackend`] selected at runtime via environment.
///
/// `CHAIN_BACKEND` selects the impl. Defaults to `esplora` so existing
/// deployments keep working without any env changes.
///
/// `url` is the esplora-only fallback hint — every caller passes it from
/// their wallet's config because esplora is the default. The other backends
/// read their own connection config from env (and ignore `url`):
/// - `esplora`  — uses `url` directly
/// - `bitcoind` — `BITCOIND_RPC_URL`, `BITCOIND_RPC_USER`+`BITCOIND_RPC_PASS`
///   or `BITCOIND_COOKIE_FILE`
/// - `electrum` — `ELECTRUM_HOST`, `ELECTRUM_PORT`
///
/// Construction errors panic — these are startup-time misconfiguration
/// the operator needs to see immediately.
/// See [`ChainBackend::confirmed_spend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmedSpend {
    Unspent,
    SpentAt(u32),
    SpentBefore(u32),
    /// The outpoint is in no block this backend can see: it never existed (a transaction never
    /// broadcast, or never confirmed), or the backend cannot tell (bitcoind without `txindex`, for
    /// a transaction whose outputs are all spent). Not a spend: a caller must not read it as one
    /// (signet 2026-12-12: members refused ledger D's cosigns with "the vault's confiscation
    /// confirmed" for a rung that was never broadcast).
    Unknown,
}

/// What a missing confirmed output means once no spend of it was found from `scan_from` to the
/// tip: its transaction confirmed at `funding_height` (`None`: no block holds it).
pub fn missing_output_verdict(funding_height: Option<u32>, scan_from: u32) -> ConfirmedSpend {
    match funding_height {
        // confirmed before the scanned range, gone from the UTXO set: spent before it
        Some(h) if h < scan_from => ConfirmedSpend::SpentBefore(scan_from),
        // never confirmed, or confirmed inside the range with no spend in it (no such output)
        _ => ConfirmedSpend::Unknown,
    }
}

/// A fraud proof's view of the chain through a backend (DEP-06 §The payment): a lookup that fails
/// is [`ChainOutput::Unread`], never an answer.
pub struct ChainOracle<'a>(pub &'a dyn ChainBackend);

impl deposits_core::fraud::BlockOracle for ChainOracle<'_> {
    fn confirms(&self, block_hash: &[u8; 32]) -> Option<u32> {
        use bitcoin::hashes::Hash as _;
        self.0
            .get_block_height_if_in_best_chain(&BlockHash::from_byte_array(*block_hash))
            .ok()
            .flatten()
    }

    fn confirms_read(&self, block_hash: &[u8; 32]) -> Result<Option<u32>, String> {
        use bitcoin::hashes::Hash as _;
        self.0
            .get_block_height_if_in_best_chain(&BlockHash::from_byte_array(*block_hash))
            .map_err(|e| e.to_string())
    }

    fn output_in_block(&self, txid: &[u8; 32], vout: u32, block_hash: &[u8; 32]) -> ChainOutput {
        use bitcoin::hashes::Hash as _;
        let block = BlockHash::from_byte_array(*block_hash);
        let read = || -> Result<ChainOutput, Error> {
            // The tip first: a block missing from a chain read after it is missing below it.
            let tip = self.0.get_tip_height()?;
            let Some(height) = self.0.get_block_height_if_in_best_chain(&block)? else {
                return Ok(ChainOutput::NoBlock(tip));
            };
            Ok(self
                .0
                .tx_in_block(&Txid::from_byte_array(*txid), &block, height)?
                .and_then(|tx| tx.output.into_iter().nth(vout as usize))
                .map_or(ChainOutput::Absent, |o| ChainOutput::Paid {
                    height,
                    script: o.script_pubkey.into_bytes(),
                    sats: o.value.to_sat(),
                }))
        };
        read().unwrap_or_else(|e| ChainOutput::Unread(e.to_string()))
    }

    fn output_confirmed(&self, txid: &[u8; 32], vout: u32) -> ChainOutput {
        use bitcoin::hashes::Hash as _;
        let txid = Txid::from_byte_array(*txid);
        let read = || -> Result<ChainOutput, Error> {
            let Some(height) = self.0.get_tx_block_height(&txid)? else {
                return Ok(ChainOutput::Absent);
            };
            let tx = self
                .0
                .get_tx(&txid)?
                .ok_or_else(|| Error::Wallet(format!("{txid} is confirmed and was not served")))?;
            Ok(tx
                .output
                .into_iter()
                .nth(vout as usize)
                .map_or(ChainOutput::Absent, |o| ChainOutput::Paid {
                    height,
                    script: o.script_pubkey.into_bytes(),
                    sats: o.value.to_sat(),
                }))
        };
        read().unwrap_or_else(|e| ChainOutput::Unread(e.to_string()))
    }
}

pub fn from_env(url: &str) -> std::sync::Arc<dyn ChainBackend> {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, OnceLock};
    // One backend per configuration for the life of the process. Building one constructs an
    // HTTP client (reqwest's blocking client spawns a thread and a runtime); doing that on
    // every lookup made a burst of anchor checks on the main loop take minutes.
    static CACHE: OnceLock<Mutex<HashMap<String, Arc<dyn ChainBackend>>>> = OnceLock::new();
    let kind = std::env::var("CHAIN_BACKEND").unwrap_or_else(|_| "esplora".to_string());
    #[cfg(test)]
    if let Some(b) = crate::node::test_net::chain_for(url) {
        return b;
    }
    let var = |k: &str| std::env::var(k).unwrap_or_default();
    let key = [
        kind.as_str(),
        url,
        &var("BITCOIND_RPC_URL"),
        &var("BITCOIND_RPC_USER"),
        &var("BITCOIND_RPC_PASS"),
        &var("BITCOIND_COOKIE_FILE"),
        &var("ELECTRUM_HOST"),
        &var("ELECTRUM_PORT"),
    ]
    .join("\0");
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(b) = cache.lock().unwrap().get(&key) {
        return b.clone();
    }
    let built: Arc<dyn ChainBackend> = match kind.as_str() {
        "esplora" => Arc::new(crate::esplora_backend::EsploraBackend::new(url)),
        "bitcoind" => Arc::new(
            crate::bitcoind_backend::BitcoindRpcBackend::from_env()
                .unwrap_or_else(|e| panic!("bitcoind backend init failed: {}", e)),
        ),
        "electrum" => Arc::new(
            crate::electrum_backend::ElectrumBackend::from_env()
                .unwrap_or_else(|e| panic!("electrum backend init failed: {}", e)),
        ),
        other => panic!(
            "CHAIN_BACKEND={:?} not supported. Supported: \"esplora\", \"bitcoind\", \"electrum\".",
            other
        ),
    };
    cache.lock().unwrap().entry(key).or_insert(built).clone()
}

// -- "Scan already in progress" --------------------------------------------
//
// bitcoind runs one `scantxoutset` at a time per node and fails a second
// concurrent call at once with RPC error -8 "Scan already in progress". The
// devnet shares one bitcoind among every node, so reference members arming
// on the same equivocation all scan for their replacement collateral within
// the same second: before this retry the losers armed with no collateral,
// which strict cosigners refuse (DEP-03 §"Replacement collateral
// declaration"), stalling the confiscation. Other backends never produce
// this error, so the retry is a no-op for them.

/// Retry schedule for a UTXO scan that bitcoind refused because another scan
/// was running.
#[derive(Clone, Debug)]
pub struct ScanRetry {
    /// Total attempts, the first included.
    pub attempts: u32,
    /// Each wait is uniform in `[min_wait, max_wait]`; the jitter keeps
    /// members that collided once from colliding again in lockstep.
    pub min_wait: std::time::Duration,
    pub max_wait: std::time::Duration,
}

impl Default for ScanRetry {
    /// 12 attempts, 1-5 s apart: at most 55 s (about 33 s expected) before
    /// giving up. A regtest/signet scan takes milliseconds and a mainnet one
    /// seconds, so a dozen other scans can finish in that time.
    fn default() -> Self {
        Self {
            attempts: 12,
            min_wait: std::time::Duration::from_secs(1),
            max_wait: std::time::Duration::from_secs(5),
        }
    }
}

impl ScanRetry {
    /// A short schedule for lookups on a path that must not stall: the
    /// inbound handlers (5 s timeouts), the periodic tasks (10 s) and the
    /// blocking `Wallet::find_utxo_for_script`. 4 attempts, 0.25-1 s apart,
    /// at most 3 s. The dispute arm falls back to the background re-arm
    /// pass, which uses the full [`ScanRetry::default`].
    pub fn quick() -> Self {
        Self {
            attempts: 4,
            min_wait: std::time::Duration::from_millis(250),
            max_wait: std::time::Duration::from_millis(1000),
        }
    }

    /// No waiting between attempts (tests).
    pub fn immediate(attempts: u32) -> Self {
        Self {
            attempts,
            min_wait: std::time::Duration::ZERO,
            max_wait: std::time::Duration::ZERO,
        }
    }

    fn jittered_wait(&self) -> std::time::Duration {
        use rand::Rng;
        if self.max_wait <= self.min_wait {
            return self.min_wait;
        }
        let lo = self.min_wait.as_millis() as u64;
        let hi = self.max_wait.as_millis() as u64;
        std::time::Duration::from_millis(rand::thread_rng().gen_range(lo..=hi))
    }
}

/// Whether `e` is bitcoind refusing a `scantxoutset` because another is
/// running (RPC error -8, "Scan already in progress, use action \"abort\"
/// or \"status\"").
pub fn is_scan_in_progress(e: &Error) -> bool {
    e.to_string().contains("Scan already in progress")
}

/// [`ChainBackend::find_unspent_output_at`], retried per `retry` while the
/// backend reports a scan already in progress. Any other error, and the
/// last "in progress" error once the attempts run out, is returned. The
/// waits are async so a daemon task does not hold a worker thread.
pub async fn find_unspent_output_retrying(
    backend: &dyn ChainBackend,
    script: &Script,
    retry: &ScanRetry,
) -> Result<Option<UnspentOutput>, Error> {
    let mut attempt = 1;
    loop {
        match backend.find_unspent_output_at(script) {
            Err(e) if is_scan_in_progress(&e) && attempt < retry.attempts => {
                let wait = retry.jittered_wait();
                tracing::info!(
                    "UTXO scan: another scan is in progress (attempt {}/{}); retrying in {:?}",
                    attempt,
                    retry.attempts,
                    wait
                );
                tokio::time::sleep(wait).await;
                attempt += 1;
            }
            other => return other,
        }
    }
}

/// [`ChainBackend::find_unspent_outputs_at`], retried like [`find_unspent_output_retrying`].
pub async fn find_unspent_outputs_retrying(
    backend: &dyn ChainBackend,
    script: &Script,
    retry: &ScanRetry,
) -> Result<Vec<(UnspentOutput, u32)>, Error> {
    let mut attempt = 1;
    loop {
        match backend.find_unspent_outputs_at(script) {
            Err(e) if is_scan_in_progress(&e) && attempt < retry.attempts => {
                let wait = retry.jittered_wait();
                tracing::info!(
                    "UTXO scan: another scan is in progress (attempt {}/{}); retrying in {:?}",
                    attempt,
                    retry.attempts,
                    wait
                );
                tokio::time::sleep(wait).await;
                attempt += 1;
            }
            other => return other,
        }
    }
}

/// Blocking form of [`find_unspent_output_retrying`] for the synchronous
/// callers (`Wallet::find_utxo_for_script`, the CLI). On a multi-threaded
/// tokio runtime the wait goes through `block_in_place`, so the runtime
/// moves its other tasks off this worker meanwhile.
pub fn find_unspent_output_retrying_blocking(
    backend: &dyn ChainBackend,
    script: &Script,
    retry: &ScanRetry,
) -> Result<Option<UnspentOutput>, Error> {
    let mut attempt = 1;
    loop {
        match backend.find_unspent_output_at(script) {
            Err(e) if is_scan_in_progress(&e) && attempt < retry.attempts => {
                let wait = retry.jittered_wait();
                tracing::info!(
                    "UTXO scan: another scan is in progress (attempt {}/{}); retrying in {:?}",
                    attempt,
                    retry.attempts,
                    wait
                );
                sleep_blocking(wait);
                attempt += 1;
            }
            other => return other,
        }
    }
}

/// The output at `outpoint`, if it pays `script` and is unspent: its value and confirmation
/// count (0 in the mempool). An output known by its OUTPOINT, never "an unspent output at this
/// script": two outputs can pay one script (DEP-06: a lottery's script commits to its
/// participants and voters only, so two disputes with the same sole armer and quorum pay the
/// same one, regtest 2026-11-20), and a by-script lookup then picks either.
pub fn unspent_output_paying(
    backend: &dyn ChainBackend,
    outpoint: &OutPoint,
    script: &Script,
) -> Result<Option<(u64, u32)>, Error> {
    let Some(tx) = backend.get_tx(&outpoint.txid)? else {
        return Ok(None);
    };
    let Some(out) = tx.output.get(outpoint.vout as usize) else {
        return Ok(None);
    };
    if out.script_pubkey.as_script() != script {
        return Ok(None);
    }
    // Unknown counts as unspent: the transaction exists, so the output does.
    if backend.is_output_unspent(&outpoint.txid, outpoint.vout)? == Some(false) {
        return Ok(None);
    }
    let confs = match backend.get_tx_block_height(&outpoint.txid)? {
        Some(h) => backend
            .get_tip_height()?
            .saturating_sub(h)
            .saturating_add(1),
        None => 0,
    };
    Ok(Some((out.value.to_sat(), confs)))
}

fn sleep_blocking(d: std::time::Duration) {
    off_budget(|| std::thread::sleep(d))
}

/// Run blocking I/O from wherever a synchronous chain call happens to be made,
/// including inside an async task, without tokio's cooperative budget.
///
/// `reqwest::blocking` hands each request to its own runtime and waits on a
/// `tokio::sync::oneshot`. Polled on a tokio worker, that oneshot spends the
/// calling task's coop budget (128 a poll). A task that makes more synchronous
/// calls than that in one poll (a block walk) finds the budget spent: the
/// receiver returns Pending and *defers* its wake-up until the task yields to
/// the scheduler. It never yields (it is parked inside reqwest), so a request
/// bitcoind already answered sits out reqwest's whole 60 s timeout. That was
/// the claim pass's "getblock times out every minute" (regtest 2026-10-14).
///
/// On a multi-threaded runtime `block_in_place` runs `f` outside any task
/// budget (and moves the worker's other tasks elsewhere meanwhile); on a
/// current-thread runtime `f` runs on a scoped thread outside the runtime.
pub(crate) fn off_budget<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(f),
        Ok(_) => std::thread::scope(|s| s.spawn(f).join().expect("blocking I/O thread panicked")),
        Err(_) => f(),
    }
}

/// `read`, asked again up to three times where it fails within two seconds, a moment apart. A judge's or
/// a voter's answer rests on some forty reads: with one in twenty failing, as a busy bitcoind's may,
/// hardly any vote got through, and each was asked for again only with the next proposal, two minutes on.
pub(crate) fn asked_again<R>(mut read: impl FnMut() -> Result<R, Error>) -> Result<R, Error> {
    for wait in [50, 200, 500] {
        let asked = std::time::Instant::now();
        match read() {
            Err(_) if asked.elapsed() < std::time::Duration::from_secs(2) => {
                std::thread::sleep(std::time::Duration::from_millis(wait));
            }
            answer => return answer,
        }
    }
    read()
}

/// A scripted [`ChainBackend`] for tests: `find_unspent_output_at` returns
/// the queued results in order (then `Ok(None)`); everything else is empty.
#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::sync::Mutex;

    pub(crate) struct ScriptedScans {
        pub scans: Mutex<std::collections::VecDeque<Result<Option<UnspentOutput>, Error>>>,
        pub calls: std::sync::atomic::AtomicU32,
    }

    impl ScriptedScans {
        pub(crate) fn new(results: Vec<Result<Option<UnspentOutput>, Error>>) -> Self {
            Self {
                scans: Mutex::new(results.into()),
                calls: std::sync::atomic::AtomicU32::new(0),
            }
        }

        pub(crate) fn scan_in_progress() -> Error {
            Error::Wallet(
                "bitcoind scantxoutset error -8: Scan already in progress, use action \
                 \"abort\" or \"status\""
                    .to_string(),
            )
        }

        pub(crate) fn calls(&self) -> u32 {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl ChainBackend for ScriptedScans {
        fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(0)
        }
        fn get_block_hash(&self, _: u32) -> Result<BlockHash, Error> {
            Err(Error::Wallet("fake".into()))
        }
        fn get_block_height_if_in_best_chain(&self, _: &BlockHash) -> Result<Option<u32>, Error> {
            Ok(None)
        }
        fn get_tx(&self, _: &Txid) -> Result<Option<Transaction>, Error> {
            Ok(None)
        }
        fn get_tx_block_height(&self, _: &Txid) -> Result<Option<u32>, Error> {
            Ok(None)
        }
        fn is_output_unspent(&self, _: &Txid, _: u32) -> Result<Option<bool>, Error> {
            Ok(None)
        }
        fn find_unspent_output_at(&self, _: &Script) -> Result<Option<UnspentOutput>, Error> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.scans.lock().unwrap().pop_front().unwrap_or(Ok(None))
        }
        fn find_spending_tx(
            &self,
            _: &OutPoint,
            _: &Script,
            _: u32,
        ) -> Result<Option<Transaction>, Error> {
            Ok(None)
        }
        fn broadcast_tx(&self, _: &Transaction) -> Result<Txid, Error> {
            Err(Error::Wallet("fake".into()))
        }
    }
}

#[cfg(test)]
mod from_env_tests {
    use super::*;

    // Only CHAIN_BACKEND's default (esplora) is exercised: no test sets CHAIN_BACKEND, and an
    // esplora backend is built without touching the network.
    #[test]
    fn one_backend_per_configuration() {
        let a = from_env("http://127.0.0.1:1/memo-test-a");
        let a2 = from_env("http://127.0.0.1:1/memo-test-a");
        let b = from_env("http://127.0.0.1:1/memo-test-b");
        assert!(
            std::sync::Arc::ptr_eq(&a, &a2),
            "same configuration, same backend"
        );
        assert!(
            !std::sync::Arc::ptr_eq(&a, &b),
            "different url, different backend"
        );
    }
}

#[cfg(test)]
mod outpoint_tests {
    use super::*;
    use bitcoin::{Amount, ScriptBuf, TxOut};
    use std::collections::{HashMap, HashSet};

    /// Two transactions whose output 0 pays one script; the by-script scan answers the decoy.
    struct TwoAtOneScript {
        txs: HashMap<Txid, (Transaction, u32)>,
        spent: HashSet<OutPoint>,
        decoy: UnspentOutput,
    }

    fn tx(lock: u32, spk: &ScriptBuf, sats: u64) -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::from_consensus(lock),
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: spk.clone(),
            }],
        }
    }

    impl ChainBackend for TwoAtOneScript {
        fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(110)
        }
        fn get_block_hash(&self, _: u32) -> Result<BlockHash, Error> {
            Err(Error::Wallet("fake".into()))
        }
        fn get_block_height_if_in_best_chain(&self, _: &BlockHash) -> Result<Option<u32>, Error> {
            Ok(None)
        }
        fn get_tx(&self, t: &Txid) -> Result<Option<Transaction>, Error> {
            Ok(self.txs.get(t).map(|(x, _)| x.clone()))
        }
        fn get_tx_block_height(&self, t: &Txid) -> Result<Option<u32>, Error> {
            Ok(self.txs.get(t).map(|(_, h)| *h))
        }
        fn is_output_unspent(&self, t: &Txid, v: u32) -> Result<Option<bool>, Error> {
            Ok(Some(!self.spent.contains(&OutPoint::new(*t, v))))
        }
        fn find_unspent_output_at(&self, _: &Script) -> Result<Option<UnspentOutput>, Error> {
            Ok(Some(self.decoy.clone()))
        }
        fn find_spending_tx(
            &self,
            _: &OutPoint,
            _: &Script,
            _: u32,
        ) -> Result<Option<Transaction>, Error> {
            Ok(None)
        }
        fn broadcast_tx(&self, _: &Transaction) -> Result<Txid, Error> {
            Err(Error::Wallet("fake".into()))
        }
    }

    #[test]
    fn the_named_outpoint_is_the_answer_not_whatever_pays_its_script() {
        let spk = ScriptBuf::from_bytes(vec![0x51, 0x20, 7, 7, 7]);
        // regtest 2026-11-20: a606a4ca's round-2 output and 70b0abb3's, same script and value.
        let ours = tx(1, &spk, 49_998_956);
        let other = tx(2, &spk, 49_998_956);
        let ours_op = OutPoint::new(ours.compute_txid(), 0);
        let other_op = OutPoint::new(other.compute_txid(), 0);
        let mut b = TwoAtOneScript {
            txs: [(ours_op.txid, (ours, 100)), (other_op.txid, (other, 50))].into(),
            spent: HashSet::new(),
            decoy: UnspentOutput {
                outpoint: other_op,
                value_sats: 49_998_956,
            },
        };
        assert_eq!(
            b.find_unspent_output_at(&spk).unwrap().unwrap().outpoint,
            other_op,
            "the scan answers the other dispute's output"
        );
        assert_eq!(
            unspent_output_paying(&b, &ours_op, &spk).unwrap(),
            Some((49_998_956, 11))
        );
        // Spent: gone, and the other output at the script never stands in for it.
        b.spent.insert(ours_op);
        assert_eq!(unspent_output_paying(&b, &ours_op, &spk).unwrap(), None);
        // An outpoint that pays another script is not the output asked for.
        let elsewhere = ScriptBuf::from_bytes(vec![0x51, 0x20, 9]);
        assert_eq!(
            unspent_output_paying(&b, &other_op, &elsewhere).unwrap(),
            None
        );
        // Unknown transaction, or a vout past its outputs.
        assert_eq!(
            unspent_output_paying(&b, &OutPoint::new(other_op.txid, 1), &spk).unwrap(),
            None
        );
    }
}

#[cfg(test)]
mod missing_output_tests {
    use super::{missing_output_verdict, ConfirmedSpend};

    /// An outpoint that never existed is not a spend (signet 2026-12-12: a never-broadcast rung
    /// read as "the vault's confiscation confirmed").
    #[test]
    fn a_never_existing_outpoint_is_not_spent() {
        assert_eq!(missing_output_verdict(None, 1000), ConfirmedSpend::Unknown);
        // confirmed inside the scanned range, no spend in it, not in the UTXO set: no such output
        assert_eq!(
            missing_output_verdict(Some(1000), 1000),
            ConfirmedSpend::Unknown
        );
        assert_eq!(
            missing_output_verdict(Some(1500), 1000),
            ConfirmedSpend::Unknown
        );
        // confirmed before the range and gone: spent before it
        assert_eq!(
            missing_output_verdict(Some(999), 1000),
            ConfirmedSpend::SpentBefore(1000)
        );
    }
}
