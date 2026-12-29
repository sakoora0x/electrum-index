//! A compact, local scripthash history index built from Bitcoin Core's
//! `blk*.dat` files, plus a minimal ElectrumX-compatible JSON-RPC server on
//! top of it.
//!
//! * [`build`] — sequential block-file scan → 256 sorted bucket files of
//!   `sha256(scriptPubKey)[0..8] || height_be` (12-byte records).
//! * [`store`] — memory-mapped read side with binary-search lookups.
//! * [`serve`] — ElectrumX methods `blockchain.scripthash.get_history`,
//!   `listunspent`, `get_balance`, `server.version`, `server.ping`,
//!   `server.banner`. Per-address txids/UTXOs are resolved on demand from the
//!   local `bitcoind` RPC and `gettxout` decides spent vs unspent.
//! * [`rpc`] — minimal Bitcoin Core JSON-RPC client.
//! * [`utxo`] — parses a `dumptxoutset` snapshot into a compact in-RAM
//!   `sha256(script)[0..8] -> total_unspent_value` oracle.

pub mod build;
pub mod rpc;
pub mod serve;
pub mod store;
pub mod utxo;
