# electrum-index

A compact, local scripthash history index built from Bitcoin Core's
`blk*.dat` files, plus a minimal ElectrumX-compatible JSON-RPC server on top
of it. No external API, no RocksDB, no random reads while indexing.

## How it works

`electrum-index build` does one sequential pass over `blocks/blk*.dat`
(de-obfuscating Core's `xor.dat` on the fly) and builds:

- record = `sha256(scriptPubKey)[0..8] || height_be` (12 bytes),
- partitioned into 256 buckets by the first key byte,
- each bucket sorted + deduplicated into `index/hist-NNN.bin`.

Only blocks on the active chain (from `getblockhash` over RPC) are indexed, so
stale forks never show up as history. A mainnet index is tens of GB from a
single sequential scan.

`electrum-index serve` speaks newline-delimited Electrum JSON-RPC on top of the
index:

- `blockchain.scripthash.get_history`
- `blockchain.scripthash.listunspent`
- `blockchain.scripthash.get_balance`
- `server.version`, `server.ping`, `server.banner`

History heights come from the index. Per-address txids/UTXOs are resolved on
demand by fetching the involved blocks from the local `bitcoind` RPC and using
`gettxout` to decide spent vs unspent — so spent and unspent history are exact
without requiring `txindex`. Scripts appearing in more than 300 indexed blocks
are refused rather than allowed to stall a lookup; very long histories degrade
to synthetic per-appearance txids.

`electrum-index utxo-build` parses a `dumptxoutset` snapshot into a compact
in-RAM table (`sha256(script)[0..8] -> total_unspent_value`, 16-byte records)
for fast funds lookups; `utxo-lookup` queries it.

## Usage

```bash
# build (reads <datadir>/blocks, writes <out>/index)
electrum-index build \
    --datadir /path/to/bitcoin --out /path/to/electrum-index \
    --rpc 127.0.0.1:8332 --rpc-user bitcoin --rpc-password "$PW" --workers 4
# or: --rpc-cookie /path/to/bitcoin/.cookie

# serve the ElectrumX subset on 127.0.0.1:50001
electrum-index serve \
    --index /path/to/electrum-index/index --bind 127.0.0.1:50001 \
    --rpc 127.0.0.1:8332 --rpc-cookie /path/to/bitcoin/.cookie

# debug lookup of an Electrum scripthash
electrum-index lookup --index /path/to/electrum-index/index --scripthash <64-hex>

# UTXO funds oracle from a dumptxoutset snapshot
electrum-index utxo-build --dump utxo-snapshot.dat --out oracle.bin
electrum-index utxo-lookup --oracle oracle.bin --key <16-hex>
```

Pair it with the `electrumx-client` crate for a small Rust client, or point any
Electrum client at the shim.

## Limitations

- The index is a point-in-time snapshot: rebuild it to pick up newer blocks.
- Only the active chain at build time is included.
- The server is a subset of ElectrumX, not a drop-in for every Electrum client
  feature (no subscriptions, no transactions, no headers).
- Plain TCP, no authentication: bind to localhost or a private network.

## Build and test

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

## License

Dual-licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
