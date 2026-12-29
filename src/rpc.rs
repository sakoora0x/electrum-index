//! Minimal Bitcoin Core JSON-RPC client (HTTP/1.1 POST over a fresh TCP
//! connection per call). Only what the indexer and the Electrum shim need:
//! `getblockchaininfo`, batched `getblockhash`, `getblock`, `gettxout`.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

#[derive(Clone)]
/// Minimal synchronous Bitcoin Core RPC client.
pub struct Rpc {
    addr: String,
    auth: String,
}

impl Rpc {
    /// Create a client using explicit credentials.
    #[must_use]
    pub fn new(addr: &str, user: &str, pass: &str) -> Self {
        let raw = format!("{user}:{pass}");
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
        Self {
            addr: addr.to_string(),
            auth: format!("Basic {encoded}"),
        }
    }

    /// Create a client using a Bitcoin Core cookie file (`user:password`).
    ///
    /// # Errors
    ///
    /// Returns an error when the cookie cannot be read or has no `:` separator.
    pub fn with_cookie(addr: &str, cookie_path: &std::path::Path) -> Result<Self> {
        let raw = std::fs::read_to_string(cookie_path)
            .with_context(|| format!("read RPC cookie {}", cookie_path.display()))?;
        let raw = raw.trim();
        let (user, pass) = raw
            .split_once(':')
            .ok_or_else(|| anyhow!("invalid RPC cookie (expected user:password)"))?;
        Ok(Self::new(addr, user, pass))
    }

    fn post(&self, body: &str) -> Result<Value> {
        let mut stream = TcpStream::connect(&self.addr)
            .with_context(|| format!("connect to bitcoind rpc {}", self.addr))?;
        stream.set_read_timeout(Some(Duration::from_secs(600)))?;
        stream.set_write_timeout(Some(Duration::from_secs(120)))?;
        let req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.addr,
            self.auth,
            body.len(),
            body
        );
        stream.write_all(req.as_bytes())?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut status = String::new();
        reader.read_line(&mut status)?;
        let mut content_length: Option<usize> = None;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                break;
            }
            let t = line.trim_end();
            if t.is_empty() {
                break;
            }
            let lower = t.to_ascii_lowercase();
            if let Some(rest) = lower.strip_prefix("content-length:") {
                content_length = rest.trim().parse().ok();
            }
        }
        let mut body = Vec::new();
        match content_length {
            Some(n) => {
                body.resize(n, 0);
                reader.read_exact(&mut body)?;
            }
            None => {
                reader.read_to_end(&mut body)?;
            }
        }
        let text = String::from_utf8_lossy(&body);
        let v: Value = serde_json::from_str(&text).with_context(|| {
            format!(
                "bad json-rpc response (status {}): {}",
                status.trim(),
                &text[..text.len().min(300)]
            )
        })?;
        Ok(v)
    }

    /// Single JSON-RPC call; returns the `result` field or errors on `error`.
    ///
    /// # Errors
    ///
    /// Returns transport, JSON, or RPC error details.
    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({"jsonrpc":"1.0","id":1,"method":method,"params":params}).to_string();
        let v = self.post(&body)?;
        if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
            bail!("bitcoind {method} error: {err}");
        }
        v.get("result")
            .cloned()
            .ok_or_else(|| anyhow!("bitcoind {method}: missing result"))
    }

    /// Batched `getblockhash` for heights `start..=end` (inclusive), in order.
    ///
    /// # Errors
    ///
    /// Returns transport, JSON, or RPC error details.
    pub fn block_hashes(&self, start: u64, end: u64) -> Result<Vec<bitcoin::BlockHash>> {
        use std::str::FromStr;
        let mut batch = Vec::with_capacity((end - start + 1) as usize);
        for (i, h) in (start..=end).enumerate() {
            batch.push(json!({"jsonrpc":"1.0","id":i,"method":"getblockhash","params":[h]}));
        }
        let body = Value::Array(batch).to_string();
        let v = self.post(&body)?;
        let arr = v
            .as_array()
            .ok_or_else(|| anyhow!("batch getblockhash: not an array"))?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            if let Some(err) = item.get("error").filter(|e| !e.is_null()) {
                bail!("getblockhash error: {err}");
            }
            let s = item
                .get("result")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("getblockhash: missing result"))?;
            out.push(bitcoin::BlockHash::from_str(s)?);
        }
        Ok(out)
    }
}
