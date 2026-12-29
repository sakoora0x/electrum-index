//! `electrum-index` command-line interface.

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use electrum_index::{build, rpc::Rpc, serve::Server, store::Store, utxo};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "electrum-index",
    version,
    about = "Compact blk-file scripthash index + local ElectrumX-compatible shim"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan blk files and build the scripthash history index
    Build {
        /// bitcoind datadir (contains blocks/)
        #[arg(long)]
        datadir: PathBuf,
        /// output directory (index/ + temporary scratch/)
        #[arg(long)]
        out: PathBuf,
        /// bitcoind RPC endpoint (host:port)
        #[arg(long, default_value = "127.0.0.1:8332")]
        rpc: String,
        /// bitcoind RPC username
        #[arg(long, default_value = "bitcoin")]
        rpc_user: String,
        /// bitcoind RPC password
        #[arg(long, default_value = "")]
        rpc_password: String,
        /// read RPC credentials from a cookie file instead of user/password
        #[arg(long)]
        rpc_cookie: Option<PathBuf>,
        /// parallel scan workers
        #[arg(long, default_value_t = 4)]
        workers: usize,
        /// only scan the first N blk files (smoke test)
        #[arg(long)]
        max_files: Option<usize>,
    },
    /// Serve the ElectrumX protocol subset from a built index
    Serve {
        /// index directory produced by `build`
        #[arg(long)]
        index: PathBuf,
        /// bind address for the shim
        #[arg(long, default_value = "127.0.0.1:50001")]
        bind: String,
        /// bitcoind RPC endpoint (host:port)
        #[arg(long, default_value = "127.0.0.1:8332")]
        rpc: String,
        /// bitcoind RPC username
        #[arg(long, default_value = "bitcoin")]
        rpc_user: String,
        /// bitcoind RPC password
        #[arg(long, default_value = "")]
        rpc_password: String,
        /// read RPC credentials from a cookie file instead of user/password
        #[arg(long)]
        rpc_cookie: Option<PathBuf>,
    },
    /// Debug: print indexed heights for an Electrum scripthash
    Lookup {
        /// index directory produced by `build`
        #[arg(long)]
        index: PathBuf,
        /// electrum scripthash (hex of reverse(sha256(script)))
        #[arg(long)]
        scripthash: String,
    },
    /// Build the compact UTXO oracle from a `dumptxoutset` snapshot
    UtxoBuild {
        /// snapshot file from `bitcoin-cli dumptxoutset`
        #[arg(long)]
        dump: PathBuf,
        /// output oracle file
        #[arg(long)]
        out: PathBuf,
    },
    /// Query a UTXO oracle by 8-byte script key prefix (16 hex chars)
    UtxoLookup {
        /// oracle file produced by `utxo-build`
        #[arg(long)]
        oracle: PathBuf,
        /// 16-hex-character key (`sha256(script)[0..8]`)
        #[arg(long)]
        key: String,
    },
}

fn make_rpc(addr: &str, user: &str, password: &str, cookie: Option<&PathBuf>) -> Result<Rpc> {
    match cookie {
        Some(path) => Rpc::with_cookie(addr, path),
        None => Ok(Rpc::new(addr, user, password)),
    }
}

fn main() -> Result<()> {
    raise_fd_limit();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Build {
            datadir,
            out,
            rpc,
            rpc_user,
            rpc_password,
            rpc_cookie,
            workers,
            max_files,
        } => {
            let rpc_client = make_rpc(&rpc, &rpc_user, &rpc_password, rpc_cookie.as_ref())?;
            build::build(&build::BuildArgs {
                datadir,
                out,
                rpc,
                rpcuser: rpc_user,
                rpcpassword: rpc_password,
                workers,
                max_files,
                rpc_client: Some(rpc_client),
            })
        }
        Cmd::Serve {
            index,
            bind,
            rpc,
            rpc_user,
            rpc_password,
            rpc_cookie,
        } => {
            let store = Arc::new(Store::open(&index)?);
            let rpc_client = make_rpc(&rpc, &rpc_user, &rpc_password, rpc_cookie.as_ref())?;
            let server = Server::new(store, rpc_client);
            server.run(&bind)
        }
        Cmd::Lookup { index, scripthash } => {
            let store = Store::open(&index)?;
            let mut bytes = hex::decode(&scripthash).context("scripthash must be hex")?;
            if bytes.len() != 32 {
                bail!("scripthash must be 32 bytes");
            }
            bytes.reverse();
            let mut key = [0u8; 8];
            key.copy_from_slice(&bytes[0..8]);
            let heights = store.heights(&key);
            println!("{} heights: {heights:?}", heights.len());
            Ok(())
        }
        Cmd::UtxoBuild { dump, out } => utxo::build(&dump, &out),
        Cmd::UtxoLookup { oracle, key } => {
            let bytes = hex::decode(&key).context("key must be hex")?;
            if bytes.len() != 8 {
                bail!("key must be exactly 8 bytes (16 hex characters)");
            }
            let mut key8 = [0u8; 8];
            key8.copy_from_slice(&bytes);
            let oracle = utxo::Oracle::load(&oracle)?;
            match oracle.value(&key8) {
                Some(value) => {
                    println!("{value}");
                    Ok(())
                }
                None => {
                    println!("0");
                    Ok(())
                }
            }
        }
    }
}

/// Raise the soft open-file limit to the hard limit (the builder keeps one
/// writer per bucket per worker, so the default 1024 is far too low).
#[allow(unsafe_code)]
fn raise_fd_limit() {
    unsafe {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
            rl.rlim_cur = rl.rlim_max;
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
        }
    }
}
