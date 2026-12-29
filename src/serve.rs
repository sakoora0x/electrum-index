//! Local ElectrumX-compatible JSON-RPC shim backed by the sequential scan
//! index. It answers the script-hash calls needed for address lookups:
//!
//! * `blockchain.scripthash.get_history`
//! * `blockchain.scripthash.listunspent`
//! * `blockchain.scripthash.get_balance`
//!
//! plus `server.version`, `server.ping` and `server.banner`.
//!
//! History heights come straight from the index; per-address txid/UTXO detail
//! is resolved on demand by fetching the few blocks involved from the local
//! `bitcoind` RPC and using `gettxout` (chainstate) to distinguish spent from
//! unspent. That keeps lookups fully local with no external API.

use crate::rpc::Rpc;
use crate::store::Store;
use anyhow::{Context, Result};
use bitcoin::consensus::deserialize;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::{Block, Transaction};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const BLOCK_CACHE: usize = 256;

/// `(height, transaction, output index, value in sats)`.
type MatchingOutput = (u32, Arc<Transaction>, u32, u64);

/// Above this many indexed block-appearances a script's history is returned as
/// one synthetic entry per appearance instead of resolving every block (keeps
/// high-activity scripts from stalling a lookup).
const HISTORY_RESOLVE_LIMIT: usize = 300;

/// Hard ceiling on how many blocks are fetched to resolve one script's
/// outputs. Scripts appearing in more blocks are refused with an RPC error.
const MAX_RESOLVE: usize = 300;

struct BlockCache {
    map: HashMap<u32, Arc<Block>>,
    order: VecDeque<u32>,
}

impl BlockCache {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&mut self, h: u32) -> Option<Arc<Block>> {
        self.map.get(&h).cloned()
    }

    fn put(&mut self, h: u32, b: Arc<Block>) {
        if self.map.insert(h, b).is_none() {
            self.order.push_back(h);
        }
        while self.order.len() > BLOCK_CACHE {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
    }
}

/// ElectrumX-protocol server backed by a [`Store`] and a Bitcoin Core [`Rpc`].
pub struct Server {
    store: Arc<Store>,
    rpc: Rpc,
    cache: Arc<Mutex<BlockCache>>,
}

impl Server {
    /// Create a server for a built index and RPC endpoint.
    #[must_use]
    pub fn new(store: Arc<Store>, rpc: Rpc) -> Self {
        Self {
            store,
            rpc,
            cache: Arc::new(Mutex::new(BlockCache::new())),
        }
    }

    /// Listen on `bind` and serve connections until the process is stopped.
    ///
    /// # Errors
    ///
    /// Returns an error when `bind` cannot be bound.
    pub fn run(self, bind: &str) -> Result<()> {
        let listener =
            TcpListener::bind(bind).with_context(|| format!("bind electrum shim on {bind}"))?;
        eprintln!(
            "[shim] listening on {bind} ({} indexed script entries)",
            self.store.total_records()
        );
        let shared = Arc::new(self);
        for conn in listener.incoming() {
            match conn {
                Ok(stream) => {
                    let s = shared.clone();
                    std::thread::spawn(move || {
                        if let Err(e) = s.handle(stream) {
                            eprintln!("[shim] connection error: {e:#}");
                        }
                    });
                }
                Err(e) => eprintln!("[shim] accept error: {e}"),
            }
        }
        Ok(())
    }

    fn handle(&self, stream: TcpStream) -> Result<()> {
        stream.set_nodelay(true).ok();
        stream.set_read_timeout(Some(Duration::from_secs(300)))?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut writer = stream;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                return Ok(());
            }
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let request: Value = match serde_json::from_str(line) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let response = if let Some(arr) = request.as_array() {
                Value::Array(arr.iter().map(|r| self.dispatch(r)).collect())
            } else {
                self.dispatch(&request)
            };
            writer.write_all(response.to_string().as_bytes())?;
            writer.write_all(b"\n")?;
            writer.flush()?;
        }
    }

    fn dispatch(&self, req: &Value) -> Value {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req
            .get("params")
            .cloned()
            .unwrap_or_else(|| Value::Array(vec![]));
        let result = match method {
            "server.version" => Ok(json!(["electrum-index", "1.4"])),
            "server.ping" => Ok(Value::Null),
            "server.banner" => Ok(json!("electrum-index local shim")),
            "blockchain.scripthash.get_history" => self.get_history(&params),
            "blockchain.scripthash.listunspent" => self.list_unspent(&params),
            "blockchain.scripthash.get_balance" => self.get_balance(&params),
            other => Err(anyhow::anyhow!("unknown method {other}")),
        };
        match result {
            Ok(v) => json!({"jsonrpc":"2.0","id":id,"result":v}),
            Err(e) => {
                json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":e.to_string()}})
            }
        }
    }

    /// Parse an Electrum scripthash (hex of reverse(sha256(script))) into the
    /// raw sha256(script) bytes plus the 8-byte index prefix.
    fn parse_scripthash(params: &Value) -> Result<([u8; 32], [u8; 8])> {
        let hexs = params
            .get(0)
            .and_then(Value::as_str)
            .context("missing scripthash param")?;
        let mut bytes = hex::decode(hexs).context("scripthash must be 64 hex chars")?;
        if bytes.len() != 32 {
            anyhow::bail!("scripthash must be 32 bytes");
        }
        bytes.reverse(); // display order -> raw sha256
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&bytes);
        let mut key = [0u8; 8];
        key.copy_from_slice(&raw[0..8]);
        Ok((raw, key))
    }

    fn get_block(&self, height: u32) -> Result<Arc<Block>> {
        if let Some(b) = self.cache.lock().unwrap().get(height) {
            return Ok(b);
        }
        let hash_str = self
            .rpc
            .call("getblockhash", json!([height]))?
            .as_str()
            .context("getblockhash result")?
            .to_string();
        let raw_hex = self
            .rpc
            .call("getblock", json!([hash_str, 0]))?
            .as_str()
            .context("getblock result")?
            .to_string();
        let raw = hex::decode(&raw_hex).context("decode block hex")?;
        let block: Block = deserialize(&raw).context("deserialize block")?;
        let arc = Arc::new(block);
        self.cache.lock().unwrap().put(height, arc.clone());
        Ok(arc)
    }

    /// Outputs across the indexed heights whose full script hash == `raw`.
    fn matching_outputs(&self, raw: &[u8; 32], key: &[u8; 8]) -> Result<Vec<MatchingOutput>> {
        let heights = self.store.heights(key);
        if heights.len() > MAX_RESOLVE {
            anyhow::bail!(
                "script appears in {} blocks; refusing to resolve (limit {MAX_RESOLVE})",
                heights.len()
            );
        }
        let mut out = Vec::new();
        for h in heights {
            let block = self.get_block(h)?;
            for tx in &block.txdata {
                for (vout, o) in tx.output.iter().enumerate() {
                    let d = sha256::Hash::hash(o.script_pubkey.as_bytes());
                    if d.as_byte_array() == raw {
                        out.push((h, Arc::new(tx.clone()), vout as u32, o.value.to_sat()));
                    }
                }
            }
        }
        Ok(out)
    }

    fn get_history(&self, params: &Value) -> Result<Value> {
        let (raw, key) = Self::parse_scripthash(params)?;
        let heights = self.store.heights(&key);
        if heights.is_empty() {
            return Ok(Value::Array(vec![]));
        }
        if heights.len() > HISTORY_RESOLVE_LIMIT {
            let v: Vec<Value> = heights
                .iter()
                .enumerate()
                .map(|(i, h)| json!({"tx_hash": synthetic_txid(*h, i as u32), "height": *h}))
                .collect();
            return Ok(Value::Array(v));
        }
        let mut seen: HashMap<String, i64> = HashMap::new();
        for (h, tx, _, _) in self.matching_outputs(&raw, &key)? {
            seen.entry(tx.compute_txid().to_string())
                .or_insert(i64::from(h));
        }
        let mut v: Vec<Value> = seen
            .into_iter()
            .map(|(txid, h)| json!({"tx_hash": txid, "height": h}))
            .collect();
        v.sort_by_key(|e| e["height"].as_i64().unwrap_or(0));
        Ok(Value::Array(v))
    }

    fn list_unspent(&self, params: &Value) -> Result<Value> {
        let (raw, key) = Self::parse_scripthash(params)?;
        let mut v = Vec::new();
        for (h, tx, vout, value) in self.matching_outputs(&raw, &key)? {
            let txid = tx.compute_txid().to_string();
            // Chainstate lookup decides spent-vs-unspent (txindex not required).
            let txout = self.rpc.call("gettxout", json!([txid, vout]))?;
            if txout.is_null() {
                continue;
            }
            v.push(json!({"tx_hash": txid, "tx_pos": vout, "value": value, "height": h}));
        }
        v.sort_by_key(|e| e["height"].as_i64().unwrap_or(0));
        Ok(Value::Array(v))
    }

    fn get_balance(&self, params: &Value) -> Result<Value> {
        let (raw, key) = Self::parse_scripthash(params)?;
        let mut confirmed: u64 = 0;
        for (_, tx, vout, value) in self.matching_outputs(&raw, &key)? {
            let txid = tx.compute_txid().to_string();
            if !self.rpc.call("gettxout", json!([txid, vout]))?.is_null() {
                confirmed += value;
            }
        }
        Ok(json!({"confirmed": confirmed, "unconfirmed": 0}))
    }
}

/// Deterministic 64-hex placeholder used when a script has too much history to
/// resolve real txids cheaply. Unique per (height, occurrence).
fn synthetic_txid(height: u32, i: u32) -> String {
    format!("{height:032x}{i:032x}")
}
