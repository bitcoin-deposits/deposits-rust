//! [`ChainBackend`] impl talking directly to a bitcoind node via JSON-RPC.
//!
//! The audience payoff is biggest here:
//! every Umbrel/Start9/self-host operator already has a `bitcoind`
//! running, so this backend lets them skip electrs/esplora entirely.
//!
//! ## Auth
//!
//! HTTP basic auth using either an explicit `rpcuser:rpcpassword`
//! (env: `BITCOIND_RPC_USER` + `BITCOIND_RPC_PASS`) or a cookie file
//! (env: `BITCOIND_COOKIE_FILE`). The cookie file is bitcoind's preferred
//! mechanism — auto-generated on each restart at
//! `~/.bitcoin/<network>/.cookie`, contains `__cookie__:<random>` in
//! cleartext, and rotates on every bitcoind restart so we re-read it
//! each call rather than caching.
//!
//! ## Required bitcoind config
//!
//! - `-server=1` (RPC enabled)
//! - `-txindex=1` for `get_tx` on arbitrary txids. Without `txindex`,
//!   `getrawtransaction` only finds wallet-owned txs, which won't cover
//!   fraud-proof verification. Document this requirement in the operator
//!   deployment docs.
//!
//! No ZMQ required for the trait's surface — that's only useful for
//! sub-second mempool notifications, which we don't currently need.
//!
//! ## `find_unspent_output_at`
//!
//! Uses `scantxoutset` with a `raw(<scriptpubkey-hex>)` descriptor. The
//! command rescans the entire UTXO set each call — order of seconds on a
//! mainnet node, milliseconds on regtest. Not on the hot path; called for
//! reserves discovery and recovery flows, both human-driven. If a future
//! caller wants address scanning on the hot path, the right answer is to
//! import the address as watch-only into bitcoind's wallet and use
//! `listunspent`; for now `scantxoutset` is simpler.

use serde::Deserialize;
use std::time::Duration;

use crate::chain_backend::{ChainBackend, UnspentOutput};
use crate::Error;

/// bitcoind JSON-RPC impl of [`ChainBackend`]. Backend selection:
/// `CHAIN_BACKEND=bitcoind`.
pub struct BitcoindRpcBackend {
    /// Base URL of the RPC endpoint, e.g. `http://127.0.0.1:8332`.
    /// Note: bitcoind's RPC port differs from its P2P port; mainnet
    /// default is 8332.
    url: String,
    /// HTTP basic auth source. The cookie path reloads on every call so
    /// bitcoind restarts (which rotate the cookie) don't lock us out.
    auth: AuthSource,
    client: reqwest::blocking::Client,
}

enum AuthSource {
    /// Explicit `rpcuser:rpcpassword` pair, loaded once.
    UserPass { user: String, pass: String },
    /// Path to bitcoind's `.cookie` file; read on every request.
    CookieFile(std::path::PathBuf),
}

impl BitcoindRpcBackend {
    /// bitcoind says no block holds `txid`: it is in the mempool, or unknown to its transaction
    /// index. False where it cannot say (no `txindex`, or one still being built).
    fn in_no_block(&self, txid: &bitcoin::Txid) -> Result<bool, Error> {
        let got: Result<GetRawTransactionVerbose, Error> = self.call(
            "getrawtransaction",
            serde_json::json!([txid.to_string(), true]),
        );
        match got {
            Ok(tx) => Ok(tx.blockhash.is_none()),
            Err(e) => {
                let e = e.to_string();
                Ok(e.contains("error -5") && e.contains("No such mempool or blockchain transaction"))
            }
        }
    }

    fn http_client(timeout: Duration) -> Result<reqwest::blocking::Client, Error> {
        // Built on a thread of its own: the blocking client starts a runtime while it is
        // built, and doing that on a thread that is inside one panics (the daemon's first
        // height read at startup is such a thread).
        std::thread::scope(|s| {
            s.spawn(|| {
                reqwest::blocking::Client::builder()
                    .timeout(timeout)
                    // Keep connections alive and reuse them, and drop an idle one before
                    // bitcoind's -rpcservertimeout (30 s) does. A fresh connection per call
                    // (thousands a minute in a block walk) piles up TIME_WAIT sockets until
                    // connects to the RPC port stall and requests time out unsent.
                    .pool_idle_timeout(Duration::from_secs(20))
                    .build()
            })
            .join()
        })
        .map_err(|_| Error::Wallet("build bitcoind http client: builder thread died".to_string()))?
        .map_err(|e| Error::Wallet(format!("build bitcoind http client: {}", e)))
    }

    /// Build from explicit config. See [`Self::from_env`] for env-driven
    /// construction.
    pub fn new(
        url: impl Into<String>,
        user: impl Into<String>,
        pass: impl Into<String>,
    ) -> Result<Self, Error> {
        let client = Self::http_client(Duration::from_secs(60))?;
        Ok(Self {
            url: url.into(),
            auth: AuthSource::UserPass {
                user: user.into(),
                pass: pass.into(),
            },
            client,
        })
    }

    /// Build from a cookie file (bitcoind's auto-rotated auth file).
    pub fn from_cookie(
        url: impl Into<String>,
        cookie_file: impl Into<std::path::PathBuf>,
    ) -> Result<Self, Error> {
        let client = Self::http_client(Duration::from_secs(60))?;
        Ok(Self {
            url: url.into(),
            auth: AuthSource::CookieFile(cookie_file.into()),
            client,
        })
    }

    /// Build from environment:
    /// - `BITCOIND_RPC_URL`     (default `http://127.0.0.1:8332`)
    /// - `BITCOIND_RPC_USER` + `BITCOIND_RPC_PASS`, OR
    /// - `BITCOIND_COOKIE_FILE` (path to `.cookie` file)
    pub fn from_env() -> Result<Self, Error> {
        let url = std::env::var("BITCOIND_RPC_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8332".to_string());
        match (
            std::env::var("BITCOIND_RPC_USER"),
            std::env::var("BITCOIND_RPC_PASS"),
            std::env::var("BITCOIND_COOKIE_FILE"),
        ) {
            (Ok(u), Ok(p), _) => Self::new(url, u, p),
            (_, _, Ok(c)) => Self::from_cookie(url, c),
            _ => Err(Error::Wallet(
                "BitcoindRpcBackend: must set either BITCOIND_RPC_USER+BITCOIND_RPC_PASS \
                 or BITCOIND_COOKIE_FILE"
                    .to_string(),
            )),
        }
    }

    fn current_auth(&self) -> Result<(String, String), Error> {
        match &self.auth {
            AuthSource::UserPass { user, pass } => Ok((user.clone(), pass.clone())),
            AuthSource::CookieFile(path) => {
                let s = std::fs::read_to_string(path).map_err(|e| {
                    Error::Wallet(format!("read bitcoind cookie {}: {}", path.display(), e))
                })?;
                let (u, p) = s.trim_end().split_once(':').ok_or_else(|| {
                    Error::Wallet(format!(
                        "bitcoind cookie {} not in user:pass form",
                        path.display()
                    ))
                })?;
                Ok((u.to_string(), p.to_string()))
            }
        }
    }

    /// Issue a single JSON-RPC call. Returns the parsed `result` field or
    /// surfaces the bitcoind error.
    fn call<P: serde::Serialize, R: for<'de> serde::Deserialize<'de> + Send>(
        &self,
        method: &str,
        params: P,
    ) -> Result<R, Error> {
        let req = serde_json::json!({
            "jsonrpc": "1.0",
            "id": "deposits-node",
            "method": method,
            "params": params,
        });
        // Off tokio's coop budget: see `off_budget` (a block walk's 129th call
        // otherwise waits out the whole timeout for an answer already in).
        // An exchange that fails is no answer, and is tried again; an error bitcoind reports is one.
        // Never a broadcast: its second answer is "already known".
        let envelope = crate::chain_backend::off_budget(|| match method {
            "sendrawtransaction" => self.exchange(method, &req),
            _ => crate::chain_backend::asked_again(|| self.exchange(method, &req)),
        })?;
        decode_envelope(method, envelope)
    }

    fn exchange<R: for<'de> serde::Deserialize<'de>>(
        &self,
        method: &str,
        req: &serde_json::Value,
    ) -> Result<BitcoindRpcResponse<R>, Error> {
        let (user, pass) = self.current_auth()?;
        let resp = self
            .client
            .post(&self.url)
            .basic_auth(user, Some(pass))
            .json(req)
            .send()
            .map_err(|e| {
                // reqwest's Display hides the cause (timeout, refused, reset).
                let mut msg = format!("bitcoind {}: {}", method, e);
                let mut src = std::error::Error::source(&e);
                while let Some(c) = src {
                    msg.push_str(&format!(": {}", c));
                    src = c.source();
                }
                Error::Wallet(msg)
            })?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().unwrap_or_default();
            // bitcoind sends what it reports of a call with a failing status: an answer, not a
            // request to make again, unless it is warming up (-28)
            if let Ok(BitcoindRpcResponse { error: Some(e), .. }) =
                serde_json::from_str::<BitcoindRpcResponse<serde_json::Value>>(&body)
            {
                if e.code != -28 {
                    return Ok(BitcoindRpcResponse { result: None, error: Some(e) });
                }
            }
            return Err(Error::Wallet(format!(
                "bitcoind {} returned {}: {}",
                method, status, body
            )));
        }
        resp.json()
            .map_err(|e| Error::Wallet(format!("bitcoind parse {}: {}", method, e)))
    }
}

/// The `result` of a JSON-RPC envelope, or the error bitcoind reported.
fn decode_envelope<R: for<'de> serde::Deserialize<'de>>(
    method: &str,
    envelope: BitcoindRpcResponse<R>,
) -> Result<R, Error> {
    if let Some(err) = envelope.error {
        return Err(Error::Wallet(format!(
            "bitcoind {} error {}: {}",
            method, err.code, err.message
        )));
    }
    // `"result": null` is a real answer for some calls (gettxout on a spent or unknown
    // output): serde folds it into the envelope's `None`, so give it to R as null, which
    // succeeds when R is an Option and fails as before otherwise.
    match envelope.result {
        Some(r) => Ok(r),
        None => serde_json::from_value(serde_json::Value::Null).map_err(|_| {
            Error::Wallet(format!(
                "bitcoind {}: response had neither result nor error",
                method
            ))
        }),
    }
}

// -- JSON-RPC framing ------------------------------------------------------

#[derive(Deserialize)]
struct BitcoindRpcResponse<T> {
    result: Option<T>,
    error: Option<BitcoindRpcError>,
}

#[derive(Deserialize)]
struct BitcoindRpcError {
    code: i64,
    message: String,
}

// -- Method response types -------------------------------------------------

#[derive(Deserialize)]
struct GetBlockVerbose1 {
    /// Number of confirmations; negative when the block is on a stale fork,
    /// 0 when in mempool (n/a for blocks), positive when in best chain.
    confirmations: i64,
    height: u32,
}

#[derive(Deserialize)]
struct GetRawTransactionVerbose {
    #[serde(default)]
    blockhash: Option<String>,
    /// `getrawtransaction` with verbosity=1 returns confirmations as a
    /// distinct field. Used for `get_tx_block_height` confirmation.
    #[serde(default)]
    confirmations: Option<i64>,
}

#[derive(Deserialize)]
struct GetTxOut {
    /// Value in BTC. Multiply by 100_000_000 to get sats.
    value: f64,
}

#[derive(Deserialize)]
struct ScanTxOutSetResult {
    success: bool,
    /// The tip the scan ran at.
    #[serde(default)]
    height: Option<u32>,
    #[serde(default)]
    unspents: Vec<ScanTxOutUnspent>,
}

#[derive(Deserialize)]
struct ScanTxOutUnspent {
    txid: String,
    vout: u32,
    /// BTC; convert to sats.
    amount: f64,
    /// The block the output confirmed in.
    #[serde(default)]
    height: Option<u32>,
}

// -- ChainBackend impl -----------------------------------------------------

impl ChainBackend for BitcoindRpcBackend {
    fn get_tip_height(&self) -> Result<u32, Error> {
        self.call("getblockcount", serde_json::json!([]))
    }

    fn chain_state(&self) -> Result<Option<crate::chain_backend::ChainState>, Error> {
        let v: serde_json::Value = self.call("getblockchaininfo", serde_json::json!([]))?;
        let n = |k: &str| v.get(k).and_then(|x| x.as_u64());
        let (Some(blocks), Some(headers)) = (n("blocks"), n("headers")) else {
            return Err(Error::Wallet("getblockchaininfo named no height".into()));
        };
        Ok(Some(crate::chain_backend::ChainState {
            blocks: blocks as u32,
            headers: headers as u32,
            first_sync: v.get("initialblockdownload").and_then(|x| x.as_bool()) == Some(true),
            tip_time: n("time").or_else(|| n("mediantime")),
        }))
    }

    fn block_feerate(&self, height: u32) -> Result<Option<u64>, Error> {
        let v: serde_json::Value =
            self.call("getblockstats", serde_json::json!([height, ["avgfeerate"]]))?;
        Ok(v.get("avgfeerate").and_then(|f| f.as_u64()))
    }

    fn scans_blocks(&self) -> bool {
        true
    }

    fn reads_blocks(&self) -> bool {
        true
    }

    /// One `getblockhash` and one `getblock` (verbosity 0: the serialized block, which holds
    /// everything verbosity 2 would spell out) per block.
    fn block_outputs(&self, height: u32) -> Result<crate::chain_backend::BlockOutputs, Error> {
        let hash = self.get_block_hash(height)?;
        let block_hex: String = self.call("getblock", serde_json::json!([hash.to_string(), 0]))?;
        let bytes = hex::decode(&block_hex)
            .map_err(|e| Error::Wallet(format!("bitcoind block hex: {}", e)))?;
        let block: bitcoin::Block = bitcoin::consensus::deserialize(&bytes)
            .map_err(|e| Error::Wallet(format!("bitcoind block consensus decode: {}", e)))?;
        Ok(crate::chain_backend::BlockOutputs::of(&block))
    }

    fn get_block_hash(&self, height: u32) -> Result<bitcoin::BlockHash, Error> {
        let s: String = self.call("getblockhash", serde_json::json!([height]))?;
        s.parse()
            .map_err(|e| Error::Wallet(format!("bitcoind getblockhash parse: {}", e)))
    }

    fn block_time(&self, height: u32) -> Result<Option<u64>, Error> {
        let hash = self.get_block_hash(height)?;
        let v: serde_json::Value =
            self.call("getblockheader", serde_json::json!([hash.to_string()]))?;
        Ok(v.get("time").and_then(|t| t.as_u64()))
    }

    fn get_block_height_if_in_best_chain(
        &self,
        hash: &bitcoin::BlockHash,
    ) -> Result<Option<u32>, Error> {
        // verbosity=1 returns the header summary including confirmations.
        // confirmations > 0 → in best chain at the returned height.
        // confirmations < 0 → known but on a stale fork.
        // RPC error -5 → unknown block → map to Ok(None).
        let result: Result<GetBlockVerbose1, Error> =
            self.call("getblock", serde_json::json!([hash.to_string(), 1]));
        match result {
            Ok(b) => {
                if b.confirmations > 0 {
                    Ok(Some(b.height))
                } else {
                    Ok(None)
                }
            }
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("error -5") || msg.contains("Block not found") {
                    Ok(None)
                } else {
                    Err(e)
                }
            }
        }
    }

    fn get_tx(&self, txid: &bitcoin::Txid) -> Result<Option<bitcoin::Transaction>, Error> {
        // verbosity=0 returns serialized hex (matches what we want to decode).
        // RPC error -5 → unknown txid → Ok(None). Requires -txindex=1 for
        // unrelated txs; without it bitcoind only knows its own wallet txs.
        let result: Result<String, Error> = self.call(
            "getrawtransaction",
            serde_json::json!([txid.to_string(), 0]),
        );
        match result {
            Ok(hex_str) => {
                use bitcoin::consensus::deserialize;
                let bytes = hex::decode(&hex_str)
                    .map_err(|e| Error::Wallet(format!("bitcoind tx hex: {}", e)))?;
                let tx: bitcoin::Transaction = deserialize(&bytes)
                    .map_err(|e| Error::Wallet(format!("bitcoind tx consensus decode: {}", e)))?;
                Ok(Some(tx))
            }
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("error -5")
                    || msg.contains("No such mempool or blockchain transaction")
                {
                    Ok(None)
                } else {
                    Err(e)
                }
            }
        }
    }

    fn tx_in_block(
        &self,
        txid: &bitcoin::Txid,
        block: &bitcoin::BlockHash,
        _height: u32,
    ) -> Result<Option<bitcoin::Transaction>, Error> {
        // Named with its block, a transaction is read from the block itself: no -txindex needed,
        // and "not in that block" is told apart from "we cannot look" (a pruned block, RPC down).
        let read: Result<String, Error> = self.call(
            "getrawtransaction",
            serde_json::json!([txid.to_string(), 0, block.to_string()]),
        );
        match read {
            Ok(h) => bitcoin::consensus::encode::deserialize_hex(&h)
                .map(Some)
                .map_err(|e| Error::Wallet(format!("bitcoind tx decode: {e}"))),
            Err(e) if e.to_string().contains("in the provided block") => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn get_tx_block_height(&self, txid: &bitcoin::Txid) -> Result<Option<u32>, Error> {
        // verbose=true (or verbosity=1) returns the JSON header. Look up
        // the blockhash + walk into getblock for the height. If
        // confirmations is None or 0, it's mempool / not confirmed.
        let result: Result<GetRawTransactionVerbose, Error> = self.call(
            "getrawtransaction",
            serde_json::json!([txid.to_string(), true]),
        );
        let info = match result {
            Ok(i) => i,
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("error -5") {
                    return Ok(None);
                }
                return Err(e);
            }
        };
        match (info.blockhash, info.confirmations) {
            (Some(h), Some(c)) if c > 0 => {
                let bh: bitcoin::BlockHash = h
                    .parse()
                    .map_err(|e| Error::Wallet(format!("blockhash parse: {}", e)))?;
                self.get_block_height_if_in_best_chain(&bh)
            }
            _ => Ok(None),
        }
    }

    fn is_output_unspent(&self, txid: &bitcoin::Txid, vout: u32) -> Result<Option<bool>, Error> {
        // gettxout: include_mempool=true (third positional arg).
        // Returns null when the output is spent OR doesn't exist; we
        // distinguish those two cases by following up with get_tx if needed.
        let result: Result<Option<GetTxOut>, Error> = self.call(
            "gettxout",
            serde_json::json!([txid.to_string(), vout, true]),
        );
        match result {
            Ok(Some(_)) => Ok(Some(true)),
            Ok(None) => {
                // Distinguish spent (Some(false)) from unknown (None) by
                // checking whether the tx exists at all. If it doesn't,
                // the output is "unknown" — None. If it does, the output
                // exists but is spent — Some(false).
                match self.get_tx(txid)? {
                    Some(tx) => {
                        if (vout as usize) < tx.output.len() {
                            Ok(Some(false))
                        } else {
                            Ok(None)
                        }
                    }
                    None => Ok(None),
                }
            }
            Err(e) => Err(e),
        }
    }

    fn find_unspent_output_at(
        &self,
        script: &bitcoin::Script,
    ) -> Result<Option<UnspentOutput>, Error> {
        // scantxoutset start [{"desc":"raw(<hex>)"}] rescans the UTXO set
        // for outputs matching the descriptor. Expensive (seconds on mainnet,
        // ms on regtest) but doesn't require -txindex and doesn't need the
        // address to be in bitcoind's wallet.
        let desc = format!("raw({})", hex::encode(script.as_bytes()));
        let result: ScanTxOutSetResult = self.call(
            "scantxoutset",
            serde_json::json!(["start", [{ "desc": desc }]]),
        )?;
        if !result.success {
            return Err(Error::Wallet(
                "bitcoind scantxoutset returned success=false".to_string(),
            ));
        }
        let first = match result.unspents.into_iter().next() {
            Some(u) => u,
            None => return Ok(None),
        };
        let txid: bitcoin::Txid = first
            .txid
            .parse()
            .map_err(|e| Error::Wallet(format!("scantxoutset txid parse: {}", e)))?;
        // Convert BTC → sats with rounding to avoid f64 representation drift.
        let value_sats = (first.amount * 100_000_000.0).round() as u64;
        Ok(Some(UnspentOutput {
            outpoint: bitcoin::OutPoint::new(txid, first.vout),
            value_sats,
        }))
    }

    fn find_unspent_outputs_at(
        &self,
        script: &bitcoin::Script,
    ) -> Result<Vec<(UnspentOutput, u32)>, Error> {
        let desc = format!("raw({})", hex::encode(script.as_bytes()));
        let result: ScanTxOutSetResult = self.call(
            "scantxoutset",
            serde_json::json!(["start", [{ "desc": desc }]]),
        )?;
        if !result.success {
            return Err(Error::Wallet(
                "bitcoind scantxoutset returned success=false".to_string(),
            ));
        }
        let tip = result.height.unwrap_or(0);
        result
            .unspents
            .into_iter()
            .map(|u| {
                let txid: bitcoin::Txid = u
                    .txid
                    .parse()
                    .map_err(|e| Error::Wallet(format!("scantxoutset txid parse: {}", e)))?;
                let confs = u.height.map_or(1, |h| tip.saturating_sub(h) + 1);
                Ok((
                    UnspentOutput {
                        outpoint: bitcoin::OutPoint::new(txid, u.vout),
                        value_sats: (u.amount * 100_000_000.0).round() as u64,
                    },
                    confs,
                ))
            })
            .collect()
    }

    fn unconfirmed_spend(
        &self,
        outpoint: &bitcoin::OutPoint,
        _script: &bitcoin::Script,
    ) -> Result<Option<bitcoin::Transaction>, Error> {
        let asked = serde_json::json!([[{"txid": outpoint.txid.to_string(), "vout": outpoint.vout}]]);
        let found: Vec<serde_json::Value> = self.call("gettxspendingprevout", asked)?;
        let by = found.first().and_then(|f| f.get("spendingtxid")?.as_str()?.parse().ok());
        match by {
            Some(txid) => self.get_tx(&txid),
            None => Ok(None),
        }
    }

    fn find_spending_tx(
        &self,
        outpoint: &bitcoin::OutPoint,
        _script: &bitcoin::Script,
        scan_from_height: u32,
    ) -> Result<Option<bitcoin::Transaction>, Error> {
        // bitcoind has no spent-output index, so walk raw blocks from
        // `scan_from_height` (the funding TX's confirmation height, per
        // the trait contract) up to the tip and scan every tx's inputs.
        // getblock verbosity=0 returns consensus-serialized hex, which
        // avoids depending on the verbose JSON's field shapes.
        //
        // Mempool-only spends are NOT found (we don't trawl getrawmempool
        // — unbounded on mainnet). For the forfeit-sweep caller this is
        // fine: the claim TX it hunts for is necessarily older than the
        // CSV delay, hence confirmed.
        let tip = self.get_tip_height()?;
        let (start, end) = spend_scan_window(scan_from_height, tip);
        for height in start..=end {
            let hash = self.get_block_hash(height)?;
            let block_hex: String =
                self.call("getblock", serde_json::json!([hash.to_string(), 0]))?;
            let block_bytes = hex::decode(&block_hex)
                .map_err(|e| Error::Wallet(format!("bitcoind block hex: {}", e)))?;
            let block: bitcoin::Block = bitcoin::consensus::deserialize(&block_bytes)
                .map_err(|e| Error::Wallet(format!("bitcoind block consensus decode: {}", e)))?;
            for tx in block.txdata {
                if tx.input.iter().any(|i| i.previous_output == *outpoint) {
                    return Ok(Some(tx));
                }
            }
        }
        if end < tip {
            return Err(Error::Wallet(format!(
                "bitcoind find_spending_tx: no spend of {} in {}..={} and the tip is {}; \
                 scans stop after {} blocks: pass a tighter scan_from_height or use an \
                 esplora/electrum backend",
                outpoint, start, end, tip, SPEND_SCAN_MAX_BLOCKS
            )));
        }
        Ok(None)
    }

    fn confirmed_spend(
        &self,
        outpoint: &bitcoin::OutPoint,
        script: &bitcoin::Script,
        scan_from: u32,
    ) -> Result<crate::chain_backend::ConfirmedSpend, Error> {
        use crate::chain_backend::ConfirmedSpend;
        // include_mempool=false: null means spent on the confirmed chain (the
        // caller has already checked the output exists).
        let confirmed: Option<GetTxOut> = self.call(
            "gettxout",
            serde_json::json!([outpoint.txid.to_string(), outpoint.vout, false]),
        )?;
        if confirmed.is_some() {
            return Ok(ConfirmedSpend::Unspent);
        }
        // An output no block holds has no spend to look for. The walk below reads a block a call:
        // a member asked to cosign the rotation of a vault that never confirmed took 64 s over a
        // thousand blocks, at every request, while its ledger's other requests waited (signet
        // rehearsal, 2026-12; the requester waits 30 s).
        if self.in_no_block(&outpoint.txid)? {
            return Ok(ConfirmedSpend::Unknown);
        }
        match self.find_spending_tx(outpoint, script, scan_from)? {
            Some(tx) => match self.get_tx_block_height(&tx.compute_txid())? {
                Some(h) => Ok(ConfirmedSpend::SpentAt(h)),
                None => Ok(ConfirmedSpend::SpentBefore(scan_from)),
            },
            // Not in the UTXO set and no spend from `scan_from`: spent earlier only if its
            // transaction confirmed earlier. One that never existed is not "spent before".
            None => Ok(crate::chain_backend::missing_output_verdict(
                self.get_tx_block_height(&outpoint.txid)?,
                scan_from,
            )),
        }
    }

    fn spent_in_a_block(
        &self,
        outpoint: &bitcoin::OutPoint,
        _script: &bitcoin::Script,
    ) -> Result<crate::chain_backend::ConfirmedSpend, Error> {
        use crate::chain_backend::{missing_output_verdict, ConfirmedSpend};
        let unspent: Option<GetTxOut> = self.call(
            "gettxout",
            serde_json::json!([outpoint.txid.to_string(), outpoint.vout, false]),
        )?;
        if unspent.is_some() {
            return Ok(ConfirmedSpend::Unspent);
        }
        // In a block and not among the unspent: spent, in some block up to the tip.
        Ok(missing_output_verdict(
            self.get_tx_block_height(&outpoint.txid)?,
            self.get_tip_height()?.saturating_add(1),
        ))
    }

    fn spent_within(
        &self,
        outpoint: &bitcoin::OutPoint,
        _script: &bitcoin::Script,
        from: u32,
        to: u32,
    ) -> Result<Option<u32>, Error> {
        // Walk only `from..=min(to, tip)`: a bounded, fixed range, unlike
        // find_spending_tx's walk to the tip (which grows every block).
        let confirmed: Option<GetTxOut> = self.call(
            "gettxout",
            serde_json::json!([outpoint.txid.to_string(), outpoint.vout, false]),
        )?;
        if confirmed.is_some() {
            return Ok(None);
        }
        let end = to.min(self.get_tip_height()?);
        for height in from..=end {
            let hash = self.get_block_hash(height)?;
            let block_hex: String =
                self.call("getblock", serde_json::json!([hash.to_string(), 0]))?;
            let block_bytes = hex::decode(&block_hex)
                .map_err(|e| Error::Wallet(format!("bitcoind block hex: {}", e)))?;
            let block: bitcoin::Block = bitcoin::consensus::deserialize(&block_bytes)
                .map_err(|e| Error::Wallet(format!("bitcoind block consensus decode: {}", e)))?;
            if block
                .txdata
                .iter()
                .any(|tx| tx.input.iter().any(|i| i.previous_output == *outpoint))
            {
                return Ok(Some(height));
            }
        }
        Ok(None)
    }

    fn scan_outpoint_spends(
        &self,
        from: u32,
        to: u32,
        watched: &std::collections::HashSet<bitcoin::OutPoint>,
    ) -> Result<Vec<crate::chain_backend::ScannedSpend>, Error> {
        let mut out = Vec::new();
        for height in from..=to {
            let hash = self.get_block_hash(height)?;
            // Verbosity 3 is the one that carries each input's `prevout`.
            let block: serde_json::Value =
                self.call("getblock", serde_json::json!([hash.to_string(), 3]))?;
            let txs = block["tx"].as_array().cloned().unwrap_or_default();
            for t in txs {
                let vin = t["vin"].as_array().cloned().unwrap_or_default();
                let spends: Vec<bitcoin::OutPoint> = vin
                    .iter()
                    .filter_map(|i| {
                        Some(bitcoin::OutPoint::new(
                            i["txid"].as_str()?.parse().ok()?,
                            i["vout"].as_u64()? as u32,
                        ))
                    })
                    .collect();
                if !spends.iter().any(|o| watched.contains(o)) {
                    continue;
                }
                let tx_hex = t["hex"]
                    .as_str()
                    .ok_or_else(|| Error::Wallet("getblock 3: tx without hex".into()))?;
                let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(
                    &hex::decode(tx_hex)
                        .map_err(|e| Error::Wallet(format!("getblock 3: tx hex: {}", e)))?,
                )
                .map_err(|e| Error::Wallet(format!("getblock 3: tx decode: {}", e)))?;
                let prevouts = vin
                    .iter()
                    .map(|i| {
                        let p = &i["prevout"];
                        let sats = (p["value"].as_f64().ok_or("no prevout value")? * 100_000_000.0)
                            .round() as u64;
                        let spk = hex::decode(
                            p["scriptPubKey"]["hex"]
                                .as_str()
                                .ok_or("no prevout script")?,
                        )
                        .map_err(|_| "prevout script hex")?;
                        Ok(bitcoin::TxOut {
                            value: bitcoin::Amount::from_sat(sats),
                            script_pubkey: bitcoin::ScriptBuf::from_bytes(spk),
                        })
                    })
                    .collect::<Result<Vec<_>, &str>>()
                    .map_err(|e| Error::Wallet(format!("getblock 3: {}", e)))?;
                for outpoint in spends.into_iter().filter(|o| watched.contains(o)) {
                    out.push(crate::chain_backend::ScannedSpend {
                        outpoint,
                        tx: tx.clone(),
                        prevouts: prevouts.clone(),
                        block_hash: hash,
                        height,
                    });
                }
            }
        }
        Ok(out)
    }

    fn broadcast_tx(&self, tx: &bitcoin::Transaction) -> Result<bitcoin::Txid, Error> {
        use bitcoin::consensus::serialize;
        let hex_str = hex::encode(serialize(tx));
        let _accepted_txid: String =
            self.call("sendrawtransaction", serde_json::json!([hex_str]))?;
        Ok(tx.compute_txid())
    }
}

/// How far one `find_spending_tx` walks on bitcoind (no spent-output index): ~30 days.
const SPEND_SCAN_MAX_BLOCKS: u32 = 4320;

/// The blocks a `find_spending_tx` from `scan_from` walks: at most
/// [`SPEND_SCAN_MAX_BLOCKS`] past it. The cap used to refuse any range to the tip longer than
/// that before looking, so an old output spent soon after `scan_from` was unfindable once the
/// chain had moved on (regtest 2026-11-19: "scan range 582..=19166 exceeds 4320 blocks" from
/// every re-arm pass and every lottery_rearm_sign on a dispute armed at 582).
fn spend_scan_window(scan_from: u32, tip: u32) -> (u32, u32) {
    let start = scan_from.min(tip);
    (start, tip.min(start.saturating_add(SPEND_SCAN_MAX_BLOCKS)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compile-time check: `BitcoindRpcBackend` satisfies `ChainBackend`.
    #[test]
    fn bitcoind_backend_implements_chain_backend() {
        fn assert_backend<T: ChainBackend>() {}
        assert_backend::<BitcoindRpcBackend>();
    }

    /// `getblock <hash> 1` returns a confirmations field that distinguishes
    /// best-chain blocks (positive) from stale-fork blocks (negative).
    #[test]
    fn parses_getblock_verbose1() {
        let json = r#"{
            "hash":"0000000000000000000000000000000000000000000000000000000000000001",
            "confirmations":42,"height":850000,"size":1234,"strippedsize":1234,
            "weight":4936,"version":536870912,"versionHex":"20000000",
            "merkleroot":"abc","tx":[],"time":1700000000,"mediantime":1699999000,
            "nonce":0,"bits":"1d00ffff","difficulty":1,"chainwork":"abc",
            "nTx":0,"previousblockhash":"abc"
        }"#;
        let b: GetBlockVerbose1 = serde_json::from_str(json).unwrap();
        assert_eq!(b.confirmations, 42);
        assert_eq!(b.height, 850_000);
    }

    /// `getrawtransaction <txid> 1` carries blockhash + confirmations when
    /// the tx is confirmed; both are absent for mempool entries.
    #[test]
    fn parses_getrawtransaction_verbose() {
        let confirmed = r#"{
            "txid":"abc","hash":"abc","size":100,"vsize":100,"weight":400,
            "version":2,"locktime":0,"vin":[],"vout":[],
            "blockhash":"0000abc","confirmations":7,"time":1700,"blocktime":1700
        }"#;
        let v: GetRawTransactionVerbose = serde_json::from_str(confirmed).unwrap();
        assert_eq!(v.blockhash.as_deref(), Some("0000abc"));
        assert_eq!(v.confirmations, Some(7));

        let mempool = r#"{
            "txid":"abc","hash":"abc","size":100,"vsize":100,"weight":400,
            "version":2,"locktime":0,"vin":[],"vout":[]
        }"#;
        let v: GetRawTransactionVerbose = serde_json::from_str(mempool).unwrap();
        assert!(v.blockhash.is_none());
        assert!(v.confirmations.is_none());
    }

    /// scantxoutset returns BTC amounts as floats — common bitcoind
    /// gotcha. Verify the round-to-sats conversion handles realistic
    /// gettxout on a spent or unknown output answers `"result": null`; that is `None`, not
    /// an error, for a caller asking for an `Option`.
    #[test]
    fn null_result_is_none_for_an_option() {
        let env: BitcoindRpcResponse<Option<GetTxOut>> =
            serde_json::from_str(r#"{"result":null,"error":null,"id":"x"}"#).unwrap();
        assert!(decode_envelope("gettxout", env).unwrap().is_none());
        let env: BitcoindRpcResponse<u32> =
            serde_json::from_str(r#"{"result":null,"error":null,"id":"x"}"#).unwrap();
        assert!(decode_envelope("getblockcount", env).is_err());
        let env: BitcoindRpcResponse<Option<GetTxOut>> =
            serde_json::from_str(r#"{"result":null,"error":{"code":-8,"message":"bad"},"id":"x"}"#)
                .unwrap();
        assert!(decode_envelope("gettxout", env).is_err());
    }

    /// precision (1 sat = 0.00000001 BTC).
    #[test]
    fn scantxoutset_amount_round_trip() {
        let amount_btc = 0.42_f64;
        let sats = (amount_btc * 100_000_000.0).round() as u64;
        assert_eq!(sats, 42_000_000);
        // Edge case: 1 sat.
        let one_sat = (0.00000001_f64 * 100_000_000.0).round() as u64;
        assert_eq!(one_sat, 1);
    }

    /// Cookie file format: `__cookie__:<random hex>`. Splitter must
    /// handle that AND `user:pass` form (some operators put a real
    /// rpcuser in bitcoin.conf and ignore the cookie).
    /// A stub JSON-RPC server answering every request at once, keep-alive.
    /// Answers 42, but drops every `drops`-th request unanswered (0: none).
    fn stub_rpc(drops: usize) -> String {
        stub_rpc_with(drops, |_| {
            r#"{"result":42,"error":null,"id":"deposits-node"}"#.into()
        })
    }

    /// The same, answering each request's body with `answer` of it.
    fn stub_rpc_of(answer: impl Fn(&str) -> String + Clone + Send + 'static) -> String {
        stub_rpc_with(0, answer)
    }

    fn stub_rpc_with(
        drops: usize,
        answer: impl Fn(&str) -> String + Clone + Send + 'static,
    ) -> String {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let answer = answer.clone();
                std::thread::spawn(move || {
                    conn.set_nodelay(true).unwrap();
                    let mut r = BufReader::new(conn.try_clone().unwrap());
                    let mut w = conn;
                    loop {
                        let mut len = 0usize;
                        loop {
                            let mut line = String::new();
                            if r.read_line(&mut line).unwrap_or(0) == 0 {
                                return;
                            }
                            let l = line.to_ascii_lowercase();
                            if let Some(v) = l.strip_prefix("content-length:") {
                                len = v.trim().parse().unwrap();
                            }
                            if line == "\r\n" {
                                break;
                            }
                        }
                        let mut body = vec![0; len];
                        r.read_exact(&mut body).unwrap();
                        static ASKED: std::sync::atomic::AtomicUsize =
                            std::sync::atomic::AtomicUsize::new(0);
                        if drops > 0
                            && ASKED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % drops == 0
                        {
                            return;
                        }
                        let out = answer(&String::from_utf8(body).unwrap());
                        let status = if out.contains("\"error\":{") { "500 Internal Server Error" } else { "200 OK" };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            out.len(),
                            out
                        );
                        let _ = w.write_all(resp.as_bytes());
                    }
                });
            }
        });
        format!("http://{}", addr)
    }

    /// An output no block holds is answered without a walk of the chain; where bitcoind has no
    /// transaction index it cannot say so, and the walk is made.
    #[test]
    fn the_spend_of_an_output_no_block_holds_is_not_searched_for() {
        use crate::chain_backend::ConfirmedSpend;
        let walked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for (says, walks) in [
            (
                r#"{"result":null,"error":{"code":-5,"message":"No such mempool or blockchain transaction. Use gettransaction for wallet transactions."},"id":"x"}"#,
                false,
            ),
            (
                r#"{"result":null,"error":{"code":-5,"message":"No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries. Use gettransaction for wallet transactions."},"id":"x"}"#,
                true,
            ),
        ] {
            let seen = walked.clone();
            seen.store(0, std::sync::atomic::Ordering::SeqCst);
            let url = stub_rpc_of(move |body| {
                let v: serde_json::Value = serde_json::from_str(body).unwrap();
                match v["method"].as_str().unwrap() {
                    "gettxout" => r#"{"result":null,"error":null,"id":"x"}"#.into(),
                    "getrawtransaction" => says.into(),
                    "getblockcount" => r#"{"result":10,"error":null,"id":"x"}"#.into(),
                    _ => {
                        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        r#"{"result":null,"error":{"code":-1,"message":"walked"},"id":"x"}"#.into()
                    }
                }
            });
            let b = BitcoindRpcBackend {
                url,
                auth: AuthSource::UserPass {
                    user: "u".into(),
                    pass: "p".into(),
                },
                client: BitcoindRpcBackend::http_client(Duration::from_secs(5)).unwrap(),
            };
            let o = bitcoin::OutPoint::null();
            let got = b.confirmed_spend(&o, bitcoin::Script::new(), 1);
            let n = walked.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!(n > 0, walks, "{says}");
            if !walks {
                assert!(matches!(got, Ok(ConfirmedSpend::Unknown)), "{got:?}");
            }
        }
    }

    /// The mempool's spend of an output is read from `gettxspendingprevout` (its answer as bitcoind
    /// 29.1 gives it), and without a walk. With SPENT=txid:vout and BITCOIND_RPC_URL,
    /// BITCOIND_COOKIE_FILE set, from that node.
    #[test]
    fn an_unconfirmed_spend_is_read_from_the_mempool() {
        if let Ok(spent) = std::env::var("SPENT") {
            let b = BitcoindRpcBackend::from_env().unwrap();
            let spend = b.unconfirmed_spend(&spent.parse().unwrap(), bitcoin::Script::new());
            println!("SPEND {}", spend.unwrap().unwrap().compute_txid());
        }
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![Default::default()],
            output: vec![],
        };
        let (id, hex) = (tx.compute_txid(), bitcoin::consensus::encode::serialize_hex(&tx));
        for spent in [true, false] {
            let hex = hex.clone();
            let url = stub_rpc_of(move |body| {
                let v: serde_json::Value = serde_json::from_str(body).unwrap();
                let by = if spent { format!(r#","spendingtxid":"{id}""#) } else { String::new() };
                let txid = <bitcoin::Txid as bitcoin::hashes::Hash>::all_zeros();
                match v["method"].as_str().unwrap() {
                    "gettxspendingprevout" => {
                        assert_eq!(v["params"][0][0]["vout"], 3);
                        format!(r#"{{"result":[{{"txid":"{txid}","vout":3{by}}}],"error":null,"id":"x"}}"#)
                    }
                    "getrawtransaction" => format!(r#"{{"result":"{hex}","error":null,"id":"x"}}"#),
                    other => panic!("read {other}"),
                }
            });
            let b = BitcoindRpcBackend {
                url,
                auth: AuthSource::UserPass {
                    user: "u".into(),
                    pass: "p".into(),
                },
                client: BitcoindRpcBackend::http_client(Duration::from_secs(5)).unwrap(),
            };
            let o = bitcoin::OutPoint::new(<bitcoin::Txid as bitcoin::hashes::Hash>::all_zeros(), 3);
            let got = b.unconfirmed_spend(&o, bitcoin::Script::new()).unwrap();
            assert_eq!(got.map(|t| t.compute_txid()), spent.then_some(id));
        }
    }

    /// Whether a vault is spent is answered without reading a block, the vault in one or in none.
    #[test]
    fn whether_an_output_is_spent_takes_no_walk() {
        use crate::chain_backend::ConfirmedSpend;
        for confirmed in [true, false] {
            let url = stub_rpc_of(move |body| {
                let v: serde_json::Value = serde_json::from_str(body).unwrap();
                match v["method"].as_str().unwrap() {
                    "gettxout" => r#"{"result":null,"error":null,"id":"x"}"#.into(),
                    "getblockcount" => r#"{"result":5000,"error":null,"id":"x"}"#.into(),
                    // the header alone, for the height
                    "getblock" if v["params"][1] == 1 => {
                        r#"{"result":{"height":7,"confirmations":4994},"error":null,"id":"x"}"#.into()
                    }
                    "getrawtransaction" if confirmed => format!(
                        r#"{{"result":{{"hex":"","blockhash":"{}","confirmations":4994}},"error":null,"id":"x"}}"#,
                        "11".repeat(32)
                    ),
                    "getrawtransaction" => r#"{"result":null,"error":{"code":-5,"message":"No such mempool or blockchain transaction."},"id":"x"}"#.into(),
                    other => panic!("read {other}"),
                }
            });
            let b = BitcoindRpcBackend {
                url,
                auth: AuthSource::UserPass {
                    user: "u".into(),
                    pass: "p".into(),
                },
                client: BitcoindRpcBackend::http_client(Duration::from_secs(5)).unwrap(),
            };
            let got = b
                .spent_in_a_block(&bitcoin::OutPoint::null(), bitcoin::Script::new())
                .unwrap();
            match confirmed {
                true => assert!(matches!(got, ConfirmedSpend::SpentBefore(_)), "{got:?}"),
                false => assert!(matches!(got, ConfirmedSpend::Unknown), "{got:?}"),
            }
        }
    }

    /// Many synchronous calls inside one async task poll (a block walk run from
    /// a periodic task). reqwest::blocking's response oneshot spends the task's
    /// coop budget; past 128 the wake is deferred to a yield that never comes,
    /// and each later call sat out the whole timeout (the claim pass's
    /// "getblock times out every minute"). `call` runs off the budget.
    #[test]
    fn a_block_walk_in_one_task_poll_does_not_stall() {
        let url = stub_rpc(0);
        let mk = |timeout| {
            std::sync::Arc::new(BitcoindRpcBackend {
                url: url.clone(),
                auth: AuthSource::UserPass {
                    user: "u".into(),
                    pass: "p".into(),
                },
                client: BitcoindRpcBackend::http_client(timeout).unwrap(),
            })
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        // The hazard: the bare exchange, in one task poll, stalls once the budget is spent.
        // (Release builds only: in debug, reqwest's blocking client refuses outright to run
        // inside an async context, which is the same mistake caught louder.)
        let raw = mk(Duration::from_secs(2));
        if !cfg!(debug_assertions) {
            let r = raw.clone();
            let stalled = rt.block_on(rt.spawn(async move {
                (0..300).find_map(|i| {
                    let req = serde_json::json!({"method": "getblockcount", "params": []});
                    r.exchange::<u32>("getblockcount", &req)
                        .err()
                        .map(|e| (i, e))
                })
            }));
            let (i, e) = stalled
                .unwrap()
                .expect("the bare exchange stalls inside one task poll");
            assert!(
                i >= 100,
                "only once the coop budget is spent (call {i}): {e}"
            );
        }
        // The fix: the same walk through `call` finishes, and quickly.
        // A stalled call waits its whole timeout; one a busy host kept waiting does not.
        let b = mk(Duration::from_secs(60));
        let b2 = b.clone();
        let took = rt
            .block_on(rt.spawn(async move {
                let t = std::time::Instant::now();
                for _ in 0..300 {
                    assert_eq!(b2.get_tip_height().unwrap(), 42);
                }
                t.elapsed()
            }))
            .unwrap();
        assert!(took < Duration::from_secs(60), "300 calls took {took:?}");
        // reqwest's blocking client must be dropped outside the runtime.
        drop(rt);
        drop((raw, b));
    }

    /// A dropped request is asked again; a broadcast is not, and a bitcoind that is gone is an error.
    #[test]
    fn a_dropped_request_is_asked_again() {
        let backend = |url: String| BitcoindRpcBackend::new(url, "u", "p").unwrap();
        let b = backend(stub_rpc(2));
        for _ in 0..20 {
            assert_eq!(b.get_tip_height().unwrap(), 42);
        }
        let sent = (0..4)
            .filter(|_| {
                b.call::<_, u32>("sendrawtransaction", serde_json::json!(["00"]))
                    .is_err()
            })
            .count();
        assert!(sent > 0, "a broadcast is sent once");
        assert!(backend("http://127.0.0.1:1".into())
            .get_tip_height()
            .is_err());
    }

    /// What bitcoind reports of a call comes with status 500 and is its answer: a transaction it
    /// does not know is asked for once, and is no failure to read.
    #[test]
    fn an_error_bitcoind_reports_is_its_answer() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        let url = stub_rpc_of(|_| {
            ASKED.fetch_add(1, Ordering::Relaxed);
            r#"{"result":null,"error":{"code":-5,"message":"No such mempool or blockchain transaction. Use gettransaction for wallet transactions."},"id":"deposits-node"}"#.into()
        });
        let b = BitcoindRpcBackend::new(url, "u", "p").unwrap();
        let id: bitcoin::Txid = bitcoin::hashes::Hash::from_byte_array([7; 32]);
        assert!(b.get_tx(&id).unwrap().is_none());
        assert_eq!(b.get_tx_block_height(&id).unwrap(), None);
        assert_eq!(ASKED.load(Ordering::Relaxed), 2, "once each");
    }

    #[test]
    fn cookie_split() {
        let cookie = "__cookie__:abcdef1234567890\n";
        let (u, p) = cookie.trim_end().split_once(':').unwrap();
        assert_eq!(u, "__cookie__");
        assert_eq!(p, "abcdef1234567890");
    }
}

#[cfg(test)]
mod spend_scan_window_tests {
    use super::{spend_scan_window, SPEND_SCAN_MAX_BLOCKS};

    #[test]
    fn a_scan_walks_at_most_the_cap_from_where_it_starts() {
        // The dispute armed at 582 on a chain at 19166: walk 582..=4902, not refuse.
        assert_eq!(
            spend_scan_window(582, 19_166),
            (582, 582 + SPEND_SCAN_MAX_BLOCKS)
        );
        // A tight start reaches the tip.
        assert_eq!(spend_scan_window(18_935, 19_166), (18_935, 19_166));
        // A start past the tip scans the tip only.
        assert_eq!(spend_scan_window(20_000, 19_166), (19_166, 19_166));
    }
}
