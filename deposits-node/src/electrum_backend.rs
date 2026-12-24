//! [`ChainBackend`] impl talking to an Electrum server (electrs / fulcrum /
//! ElectrumX) over its plain-TCP JSON-RPC protocol.
//!
//! Covers operators who already run electrs
//! (or fulcrum) for other apps and don't want to also expose bitcoind RPC.
//!
//! ## Protocol
//!
//! Newline-delimited JSON-RPC 2.0 over TCP. Standard ports: 50001 (plain)
//! and 50002 (TLS). This impl supports plain TCP only for v1 — TLS adds
//! cert-pinning complexity that's not worth it when most operators run
//! their electrs on localhost. A future enhancement can add TLS.
//!
//! ## Mapping notes
//!
//! - **`get_block_height_if_in_best_chain`**: electrum has no direct
//!   block-by-hash lookup. We batch-fetch the last 2016 headers (~2 weeks
//!   of confirmations) via `blockchain.block.headers(start, count)`,
//!   double-SHA256 each header, compare to the candidate. Within the
//!   window: returns Some(height). Outside: returns Ok(None). Callers
//!   needing deeper confirmation (cold fraud-proof verification) should
//!   use bitcoind or esplora.
//!
//! - **`is_output_unspent`**: electrum keys outputs by scripthash, not
//!   outpoint. Two round-trips: fetch the tx (`blockchain.transaction.get`)
//!   to learn the output's scriptpubkey, hash it, then check
//!   `blockchain.scripthash.listunspent` for an entry matching
//!   (txid, vout).

use serde::Deserialize;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use crate::chain_backend::{ChainBackend, UnspentOutput};
use crate::Error;

/// Electrum protocol impl of [`ChainBackend`]. Backend selection:
/// `CHAIN_BACKEND=electrum`.
pub struct ElectrumBackend {
    addr: String,
    timeout: Duration,
    /// Monotonic JSON-RPC id, in case the server cares about uniqueness.
    next_id: AtomicU64,
    /// Persistent connection. Electrum servers are happy with long-lived
    /// connections and we save the connect cost per call. Mutex serializes
    /// concurrent calls (electrum is request/response; out-of-order replies
    /// would need a correlation table we don't have).
    conn: Mutex<Option<(TcpStream, BufReader<TcpStream>)>>,
}

impl ElectrumBackend {
    pub fn new(host: impl AsRef<str>, port: u16) -> Self {
        Self {
            addr: format!("{}:{}", host.as_ref(), port),
            timeout: Duration::from_secs(30),
            next_id: AtomicU64::new(1),
            conn: Mutex::new(None),
        }
    }

    /// Build from environment:
    /// - `ELECTRUM_HOST` (default `127.0.0.1`)
    /// - `ELECTRUM_PORT` (default `50001`)
    pub fn from_env() -> Result<Self, Error> {
        let host = std::env::var("ELECTRUM_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
        let port = std::env::var("ELECTRUM_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(50001_u16);
        Ok(Self::new(host, port))
    }

    fn connect(&self) -> Result<(TcpStream, BufReader<TcpStream>), Error> {
        let stream = TcpStream::connect(&self.addr)
            .map_err(|e| Error::Wallet(format!("electrum connect {}: {}", self.addr, e)))?;
        stream
            .set_read_timeout(Some(self.timeout))
            .and_then(|_| stream.set_write_timeout(Some(self.timeout)))
            .map_err(|e| Error::Wallet(format!("electrum socket timeout: {}", e)))?;
        let reader = BufReader::new(
            stream
                .try_clone()
                .map_err(|e| Error::Wallet(format!("electrum stream clone: {}", e)))?,
        );
        Ok((stream, reader))
    }

    /// One request and its answer: the line that carries its id. A server pushes notifications
    /// for what we subscribed to (`blockchain.headers.subscribe` for the tip) on the same
    /// connection, at any time; those are no answer, and are skipped. The reader lives with the
    /// connection, so what it read ahead of one answer is there for the next.
    fn call<P: serde::Serialize, R: for<'de> serde::Deserialize<'de>>(
        &self,
        method: &str,
        params: P,
    ) -> Result<R, Error> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| Error::Wallet("electrum conn mutex poisoned".to_string()))?;
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut req_bytes = serde_json::to_vec(&req)
            .map_err(|e| Error::Wallet(format!("electrum serialize {}: {}", method, e)))?;
        req_bytes.push(b'\n');
        let exchange = |conn: &mut (TcpStream, BufReader<TcpStream>)| -> Result<serde_json::Value, Error> {
            conn.0
                .write_all(&req_bytes)
                .and_then(|_| conn.0.flush())
                .map_err(|e| Error::Wallet(format!("electrum write {}: {}", method, e)))?;
            loop {
                let mut line = String::new();
                conn.1
                    .read_line(&mut line)
                    .map_err(|e| Error::Wallet(format!("electrum read {}: {}", method, e)))?;
                if line.is_empty() {
                    return Err(Error::Wallet(format!("electrum {}: empty response (socket closed?)", method)));
                }
                let v: serde_json::Value = serde_json::from_str(&line).map_err(|e| {
                    Error::Wallet(format!("electrum parse {}: {} (raw: {})", method, e, line.trim()))
                })?;
                if v.get("id").and_then(|i| i.as_u64()) == Some(id) {
                    return Ok(v);
                }
                // a notification, or the answer to a request we gave up on
            }
        };
        // One retry on connection-level error: common after idle.
        if guard.is_none() {
            *guard = Some(self.connect()?);
        }
        let v = match exchange(guard.as_mut().expect("connected above")) {
            Ok(v) => v,
            Err(_) => {
                *guard = None;
                let mut conn = self.connect()?;
                let v = exchange(&mut conn);
                *guard = Some(conn);
                v?
            }
        };
        let resp: ElectrumRpcResponse<R> = serde_json::from_value(v.clone()).map_err(|e| {
            Error::Wallet(format!("electrum parse {}: {} (raw: {})", method, e, v))
        })?;
        if let Some(err) = resp.error {
            return Err(Error::Wallet(format!("electrum {} error: {}", method, err)));
        }
        resp.result.ok_or_else(|| {
            Error::Wallet(format!(
                "electrum {}: response had neither result nor error",
                method
            ))
        })
    }

    /// The spender of `outpoint` asked by the outpoint (`blockchain.outpoint.subscribe`, protocol
    /// 1.6, which Fulcrum serves), and the subscription dropped at once. `Ok(None)`: the server has
    /// no such method; `Ok(Some(None))`: it says the output is unspent or unknown.
    fn spender_by_outpoint(&self, outpoint: &bitcoin::OutPoint) -> Result<Option<Option<bitcoin::Txid>>, Error> {
        let args = serde_json::json!([outpoint.txid.to_string(), outpoint.vout]);
        let status: serde_json::Value = match self.call("blockchain.outpoint.subscribe", args.clone()) {
            Ok(v) => v,
            // the server's own answer, an error: it has no such method (electrs, ElectrumX)
            Err(e) if e.to_string().contains("electrum blockchain.outpoint.subscribe error:") => return Ok(None),
            Err(e) => return Err(e),
        };
        let _: Result<serde_json::Value, Error> = self.call("blockchain.outpoint.unsubscribe", args);
        let spender = match status.get("spender_txhash").and_then(|t| t.as_str()) {
            Some(t) => Some(
                t.parse()
                    .map_err(|e| Error::Wallet(format!("electrum spender_txhash parse: {}", e)))?,
            ),
            None => None,
        };
        Ok(Some(spender))
    }
}

// -- JSON-RPC framing ------------------------------------------------------

#[derive(Deserialize)]
struct ElectrumRpcResponse<T> {
    result: Option<T>,
    error: Option<serde_json::Value>,
}

// -- Method response types -------------------------------------------------

#[derive(Deserialize)]
struct HeadersSubscribe {
    height: u32,
    // Other fields like `hex` exist; we don't read them.
}

#[derive(Deserialize)]
struct BlockHeaders {
    count: usize,
    hex: String,
    // `max` field optional, ignored.
}

#[derive(Deserialize)]
struct TxGetVerbose {
    hex: String,
    #[serde(default)]
    confirmations: Option<u64>,
    #[serde(default)]
    blockhash: Option<String>,
}

#[derive(Deserialize)]
struct ScripthashUnspent {
    tx_hash: String,
    tx_pos: u32,
    value: u64,
    // height: u32 — emitted by electrum but we don't currently surface it.
}

#[derive(Deserialize)]
struct ScripthashHistoryItem {
    tx_hash: String,
    // height: i64 — 0/-1 for mempool entries; not currently surfaced.
}

// -- ChainBackend impl -----------------------------------------------------

impl ChainBackend for ElectrumBackend {
    fn get_tip_height(&self) -> Result<u32, Error> {
        let r: HeadersSubscribe =
            self.call("blockchain.headers.subscribe", serde_json::json!([]))?;
        Ok(r.height)
    }

    fn get_block_hash(&self, height: u32) -> Result<bitcoin::BlockHash, Error> {
        let hex_str: String = self.call("blockchain.block.header", serde_json::json!([height]))?;
        block_hash_from_header_hex(&hex_str)
    }

    fn block_time(&self, height: u32) -> Result<Option<u64>, Error> {
        let hex_str: String = self.call("blockchain.block.header", serde_json::json!([height]))?;
        let header: bitcoin::block::Header = bitcoin::consensus::encode::deserialize_hex(&hex_str)
            .map_err(|e| Error::Wallet(format!("electrum header: {}", e)))?;
        Ok(Some(header.time.into()))
    }

    fn get_block_height_if_in_best_chain(
        &self,
        hash: &bitcoin::BlockHash,
    ) -> Result<Option<u32>, Error> {
        // Walk the last `WINDOW` blocks via batched header fetches; hash each
        // and compare. Outside the window: return Ok(None).
        const WINDOW: u32 = 2016; // ~2 weeks
        const BATCH: u32 = 256;
        let tip = self.get_tip_height()?;
        let start_floor = tip.saturating_sub(WINDOW);
        // Iterate from tip backwards in BATCH-sized chunks. Each batch is
        // returned as concatenated 80-byte headers in hex.
        let mut high = tip;
        while high >= start_floor {
            let batch_start = high.saturating_sub(BATCH - 1).max(start_floor);
            let count = (high - batch_start + 1) as usize;
            let batch: BlockHeaders = self.call(
                "blockchain.block.headers",
                serde_json::json!([batch_start, count]),
            )?;
            if batch.count != count {
                // Server gave us fewer headers than requested — probably
                // means we walked past genesis. Stop.
                break;
            }
            let bytes = hex::decode(&batch.hex)
                .map_err(|e| Error::Wallet(format!("electrum headers hex: {}", e)))?;
            if bytes.len() != 80 * count {
                return Err(Error::Wallet(format!(
                    "electrum headers length mismatch: {} bytes for {} headers",
                    bytes.len(),
                    count
                )));
            }
            for i in 0..count {
                let header = &bytes[80 * i..80 * (i + 1)];
                let h = header_hash(header);
                if &h == hash {
                    return Ok(Some(batch_start + i as u32));
                }
            }
            if batch_start == 0 {
                break;
            }
            high = batch_start - 1;
        }
        Ok(None)
    }

    fn get_tx(&self, txid: &bitcoin::Txid) -> Result<Option<bitcoin::Transaction>, Error> {
        // verbose=false returns raw hex. Map known "not found" error to None;
        // surface other errors.
        let result: Result<String, Error> = self.call(
            "blockchain.transaction.get",
            serde_json::json!([txid.to_string(), false]),
        );
        match result {
            Ok(hex_str) => {
                use bitcoin::consensus::deserialize;
                let bytes = hex::decode(&hex_str)
                    .map_err(|e| Error::Wallet(format!("electrum tx hex: {}", e)))?;
                let tx: bitcoin::Transaction = deserialize(&bytes)
                    .map_err(|e| Error::Wallet(format!("electrum tx consensus decode: {}", e)))?;
                Ok(Some(tx))
            }
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("missing transaction") || msg.contains("No such mempool") {
                    Ok(None)
                } else {
                    Err(e)
                }
            }
        }
    }

    fn get_tx_block_height(&self, txid: &bitcoin::Txid) -> Result<Option<u32>, Error> {
        // verbose=true returns a JSON object with `confirmations` and
        // `blockhash`. Mempool: no blockhash, confirmations=0 or absent.
        let result: Result<TxGetVerbose, Error> = self.call(
            "blockchain.transaction.get",
            serde_json::json!([txid.to_string(), true]),
        );
        let verbose = match result {
            Ok(v) => v,
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("missing transaction") {
                    return Ok(None);
                }
                return Err(e);
            }
        };
        let _ = verbose.hex; // unused; the trait only wants the block height.
        let confs = verbose.confirmations.unwrap_or(0);
        if confs == 0 {
            return Ok(None);
        }
        let bh: bitcoin::BlockHash = match verbose.blockhash {
            Some(h) => h
                .parse()
                .map_err(|e| Error::Wallet(format!("electrum blockhash parse: {}", e)))?,
            None => return Ok(None),
        };
        self.get_block_height_if_in_best_chain(&bh)
    }

    fn is_output_unspent(&self, txid: &bitcoin::Txid, vout: u32) -> Result<Option<bool>, Error> {
        // Electrum keys outputs by scripthash, not outpoint. Two round
        // trips: fetch the tx to learn the output's scriptpubkey, then
        // look it up in the script's listunspent.
        let tx = match self.get_tx(txid)? {
            Some(t) => t,
            None => return Ok(None),
        };
        let output = match tx.output.get(vout as usize) {
            Some(o) => o,
            None => return Ok(None),
        };
        // by the outpoint where the server can: dust paid to the address fails its list, as its history
        if let Some(spender) = self.spender_by_outpoint(&bitcoin::OutPoint::new(*txid, vout))? {
            return Ok(Some(spender.is_none()));
        }
        let sh = scripthash_hex(&output.script_pubkey);
        let unspents: Vec<ScripthashUnspent> =
            self.call("blockchain.scripthash.listunspent", serde_json::json!([sh]))?;
        let txid_hex = txid.to_string();
        let is_unspent = unspents
            .iter()
            .any(|u| u.tx_hash == txid_hex && u.tx_pos == vout);
        Ok(Some(is_unspent))
    }

    fn find_unspent_output_at(
        &self,
        script: &bitcoin::Script,
    ) -> Result<Option<UnspentOutput>, Error> {
        let sh = scripthash_hex(script);
        let unspents: Vec<ScripthashUnspent> =
            self.call("blockchain.scripthash.listunspent", serde_json::json!([sh]))?;
        let first = match unspents.into_iter().next() {
            Some(u) => u,
            None => return Ok(None),
        };
        let txid: bitcoin::Txid = first
            .tx_hash
            .parse()
            .map_err(|e| Error::Wallet(format!("electrum tx_hash parse: {}", e)))?;
        Ok(Some(UnspentOutput {
            outpoint: bitcoin::OutPoint::new(txid, first.tx_pos),
            value_sats: first.value,
        }))
    }

    fn find_spending_tx(
        &self,
        outpoint: &bitcoin::OutPoint,
        script: &bitcoin::Script,
        _scan_from_height: u32,
    ) -> Result<Option<bitcoin::Transaction>, Error> {
        // Electrum keys everything by scripthash. The spender of an
        // outpoint necessarily appears in the script's history (it
        // touches the script by consuming the output), so walk the
        // history and find the tx whose inputs include the outpoint.
        // Asked by the outpoint where the server can: an address's history is one call with no
        // paging, servers cap it, and anyone can pay dust to a vault's address until it fails.
        if let Some(spender) = self.spender_by_outpoint(outpoint)? {
            let Some(txid) = spender else {
                return Ok(None);
            };
            return self.get_tx(&txid);
        }
        let sh = scripthash_hex(script);
        let history: Vec<ScripthashHistoryItem> = self
            .call("blockchain.scripthash.get_history", serde_json::json!([sh]))
            .map_err(|e| {
                Error::Wallet(format!(
                    "the history of {outpoint}'s address cannot be read whole, and this server is not \
                     asked by outpoint ({e}): its spender is unknown"
                ))
            })?;
        let funding_txid_hex = outpoint.txid.to_string();
        for item in history {
            // Skip the funding tx itself — it pays TO the script, it
            // doesn't spend from it.
            if item.tx_hash == funding_txid_hex {
                continue;
            }
            let txid: bitcoin::Txid = item
                .tx_hash
                .parse()
                .map_err(|e| Error::Wallet(format!("electrum tx_hash parse: {}", e)))?;
            if let Some(tx) = self.get_tx(&txid)? {
                if tx.input.iter().any(|i| i.previous_output == *outpoint) {
                    return Ok(Some(tx));
                }
            }
        }
        Ok(None)
    }

    fn broadcast_tx(&self, tx: &bitcoin::Transaction) -> Result<bitcoin::Txid, Error> {
        use bitcoin::consensus::serialize;
        let hex_str = hex::encode(serialize(tx));
        let _accepted_txid: String = self.call(
            "blockchain.transaction.broadcast",
            serde_json::json!([hex_str]),
        )?;
        Ok(tx.compute_txid())
    }
}

// -- Hash helpers ----------------------------------------------------------

/// Double-SHA256 a serialized block header and wrap in a BlockHash.
fn header_hash(header: &[u8]) -> bitcoin::BlockHash {
    use bitcoin::hashes::Hash as _;
    bitcoin::BlockHash::hash(header)
}

fn block_hash_from_header_hex(hex_str: &str) -> Result<bitcoin::BlockHash, Error> {
    let bytes =
        hex::decode(hex_str).map_err(|e| Error::Wallet(format!("electrum header hex: {}", e)))?;
    if bytes.len() != 80 {
        return Err(Error::Wallet(format!(
            "electrum header length {} != 80",
            bytes.len()
        )));
    }
    Ok(header_hash(&bytes))
}

/// Electrum's scripthash convention: SHA256(scriptpubkey), then BIG-ENDIAN hex
/// (i.e., reverse the bytes before display). This is the inverse of bitcoin's
/// normal little-endian hash display.
fn scripthash_hex(script: &bitcoin::Script) -> String {
    use bitcoin::hashes::{sha256, Hash as _};
    let h = sha256::Hash::hash(script.as_bytes());
    // Reverse: electrum_scripthash is big-endian hex of the raw SHA256.
    let mut bytes = h.to_byte_array();
    bytes.reverse();
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compile-time check: `ElectrumBackend` satisfies `ChainBackend`.
    #[test]
    fn electrum_backend_implements_chain_backend() {
        fn assert_backend<T: ChainBackend>() {}
        assert_backend::<ElectrumBackend>();
    }

    /// Bitcoin block 0 (genesis) header — sanity-check that we hash the
    /// header the same way bitcoind does. Genesis hash on mainnet is
    /// 000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f.
    #[test]
    fn header_hash_matches_genesis() {
        // 160 hex chars = 80 bytes. Concatenated without whitespace.
        let genesis_header_hex = concat!(
            "010000000000000000000000000000000000000000000000000000000000000000000000",
            "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a",
            "29ab5f49",
            "ffff001d",
            "1dac2b7c",
        );
        let h = block_hash_from_header_hex(genesis_header_hex).unwrap();
        assert_eq!(
            h.to_string(),
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        );
    }

    /// Electrum's scripthash is SHA256(scriptpubkey), bytes REVERSED for
    /// display. Spot-check against a known fixture: an empty script → its
    /// scripthash is sha256(empty) reversed.
    #[test]
    fn scripthash_byte_order_matches_electrum_convention() {
        let empty = bitcoin::ScriptBuf::new();
        let sh = scripthash_hex(empty.as_script());
        // sha256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        // electrum reverses it before hex:
        //                = 55b85278 1b9995a4 4c939b64 e441ae27 24b96f99 c8f4fb9a 141cfc98 42c4b0e3
        assert_eq!(
            sh,
            "55b852781b9995a44c939b64e441ae2724b96f99c8f4fb9a141cfc9842c4b0e3"
        );
    }

    /// Verify the JSON-RPC envelope shape we expect from electrum servers.
    #[test]
    fn parses_envelope_with_result() {
        let json = r#"{"jsonrpc":"2.0","id":1,"result":42}"#;
        let r: ElectrumRpcResponse<u32> = serde_json::from_str(json).unwrap();
        assert_eq!(r.result, Some(42));
        assert!(r.error.is_none());
    }

    #[test]
    fn parses_envelope_with_error() {
        let json = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"bad"}}"#;
        let r: ElectrumRpcResponse<u32> = serde_json::from_str(json).unwrap();
        assert!(r.result.is_none());
        assert!(r.error.is_some());
    }

    /// A server on loopback that answers each method as `answer` says (`Err`: a JSON-RPC error),
    /// and pushes a header notification before every answer.
    fn fake_server(
        answer: impl Fn(&str, &serde_json::Value) -> Result<serde_json::Value, String> + Send + 'static,
    ) -> (String, u16) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(mut conn) = conn else { return };
                let mut lines = BufReader::new(conn.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    if lines.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let note = serde_json::json!({"jsonrpc": "2.0", "method": "blockchain.headers.subscribe", "params": [{"height": 7}]});
                    let body = match answer(req["method"].as_str().unwrap(), &req["params"]) {
                        Ok(r) => serde_json::json!({"jsonrpc": "2.0", "id": req["id"], "result": r}),
                        Err(m) => serde_json::json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32601, "message": m}}),
                    };
                    let out = format!("{note}\n{body}\n");
                    if conn.write_all(out.as_bytes()).is_err() {
                        break;
                    }
                }
            }
        });
        ("127.0.0.1".to_string(), port)
    }

    fn spends(o: bitcoin::OutPoint) -> bitcoin::Transaction {
        bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn { previous_output: o, ..Default::default() }],
            output: vec![bitcoin::TxOut { value: bitcoin::Amount::from_sat(1), script_pubkey: bitcoin::ScriptBuf::new() }],
        }
    }

    /// Review 2026-12-22: an address's history is one call with no paging, and servers cap it, so
    /// anyone could pay dust to a vault's address until the call failed, and its theft was never
    /// read. Asked by the outpoint where the server can; where it cannot, the failure is an error
    /// (never "unspent"). Every answer comes after a notification, which is no answer.
    #[test]
    fn a_vault_s_spender_is_asked_by_outpoint_and_a_capped_history_is_no_answer() {
        use bitcoin::hashes::Hash as _;
        let vault = bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array([7; 32]), 1);
        let theft = spends(vault);
        let (txid, raw) = (theft.compute_txid().to_string(), hex::encode(bitcoin::consensus::serialize(&theft)));
        let get = move |m: &str, p: &serde_json::Value, by_outpoint: bool, history: bool| match m {
            "blockchain.outpoint.subscribe" if by_outpoint => {
                Ok(serde_json::json!({"height": 5, "spender_txhash": txid, "spender_height": 6}))
            }
            "blockchain.outpoint.unsubscribe" if by_outpoint => Ok(serde_json::json!(true)),
            "blockchain.scripthash.get_history" if history => Ok(serde_json::json!([{"tx_hash": txid, "height": 6}])),
            "blockchain.scripthash.get_history" => Err("history too large".to_string()),
            "blockchain.transaction.get" if p[0] == serde_json::json!(txid) => Ok(serde_json::json!(raw)),
            _ => Err(format!("unknown method {m}")),
        };
        let script = bitcoin::ScriptBuf::new();
        // Fulcrum: by outpoint, whatever the history
        let g = get.clone();
        let (h, port) = fake_server(move |m, p| g(m, p, true, false));
        let found = ElectrumBackend::new(h, port).find_spending_tx(&vault, &script, 0).unwrap();
        assert_eq!(found.map(|t| t.compute_txid()), Some(theft.compute_txid()), "by outpoint");
        // and whether it is spent at all, which is asked first (`spends_by_outpoint`), the list capped
        let made = bitcoin::Transaction { output: vec![bitcoin::TxOut { value: bitcoin::Amount::from_sat(1), script_pubkey: script.clone() }; 2], ..theft.clone() };
        let (mt, raw) = (made.compute_txid(), hex::encode(bitcoin::consensus::serialize(&made)));
        for spender in [Some(theft.compute_txid().to_string()), None] {
            let (raw, spent) = (raw.clone(), spender.is_some());
            let (h, port) = fake_server(move |m, p| match m {
                "blockchain.transaction.get" if p[0] == serde_json::json!(mt.to_string()) => Ok(serde_json::json!(raw)),
                "blockchain.outpoint.subscribe" => Ok(match &spender { Some(t) => serde_json::json!({"height": 5, "spender_txhash": t}), None => serde_json::json!({"height": 5}) }),
                "blockchain.outpoint.unsubscribe" => Ok(serde_json::json!(true)),
                _ => Err("history too large".to_string()),
            });
            assert_eq!(ElectrumBackend::new(h, port).is_output_unspent(&mt, 1).unwrap(), Some(!spent));
        }
        // electrs: no such method, the history whole
        let g = get.clone();
        let (h, port) = fake_server(move |m, p| g(m, p, false, true));
        let found = ElectrumBackend::new(h, port).find_spending_tx(&vault, &script, 0).unwrap();
        assert_eq!(found.map(|t| t.compute_txid()), Some(theft.compute_txid()), "by history");
        // and the history capped: no answer, said
        let (h, port) = fake_server(move |m, p| get(m, p, false, false));
        let e = ElectrumBackend::new(h, port).find_spending_tx(&vault, &script, 0).unwrap_err();
        assert!(e.to_string().contains("cannot be read whole"), "{e}");
    }
}
