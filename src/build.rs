//! Sequential block-file scan → compact scripthash history index.
//!
//! Bitcoin Core v28+ XOR-obfuscates `blk*.dat` with an 8-byte repeating key
//! from `blocks/xor.dat`. We read the files sequentially, de-obfuscate on the
//! fly, deserialize each block, and for every output script emit a record
//! `sha256(script)[0..8] || height_be`. Records are partitioned into 256
//! buckets by the first key byte, then each bucket is sorted + deduplicated
//! into a fixed-width (12-byte) lookup file.
//!
//! Only blocks on the active chain are indexed (stale forks in blk files are
//! ignored), so lookups never report phantom history.

use crate::rpc::Rpc;
use anyhow::{Context, Result};
use bitcoin::consensus::deserialize;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::BlockHash;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Bitcoin mainnet block magic.
pub const MAGIC: [u8; 4] = [0xf9, 0xbe, 0xb4, 0xd9];
const MAX_BLOCK: u32 = 8_000_000;
/// Number of first-key-byte buckets.
pub const NUM_BUCKETS: usize = 256;
/// Record width: 8-byte key prefix + 4-byte big-endian height.
pub const REC: usize = 12;

/// Arguments for [`build`].
pub struct BuildArgs {
    /// Bitcoin Core datadir (must contain `blocks/`).
    pub datadir: PathBuf,
    /// Output directory (`index/` and temporary `scratch/`).
    pub out: PathBuf,
    /// Bitcoin Core RPC endpoint (`host:port`).
    pub rpc: String,
    /// RPC username.
    pub rpcuser: String,
    /// RPC password.
    pub rpcpassword: String,
    /// Parallel scan workers.
    pub workers: usize,
    /// Only scan the first N blk files (smoke tests).
    pub max_files: Option<usize>,
    /// RPC client to use instead of the default HTTP one.
    pub rpc_client: Option<Rpc>,
}

/// Read the blk-file XOR key (all-zero when absent, i.e. pre-obfuscation).
#[must_use]
pub fn read_xor_key(blocks_dir: &Path) -> [u8; 8] {
    let p = blocks_dir.join("xor.dat");
    match fs::read(&p) {
        Ok(b) if b.len() == 8 => {
            let mut k = [0u8; 8];
            k.copy_from_slice(&b);
            k
        }
        _ => [0u8; 8],
    }
}

/// `Read` adapter that XORs every byte with a repeating 8-byte key, tracking
/// the absolute file offset so multi-read calls stay aligned.
struct XorReader<R> {
    inner: R,
    key: [u8; 8],
    pos: u64,
}

impl<R: Read> XorReader<R> {
    fn new(inner: R, key: [u8; 8]) -> Self {
        Self { inner, key, pos: 0 }
    }
}

impl<R: Read> Read for XorReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        for (i, b) in buf[..n].iter_mut().enumerate() {
            *b ^= self.key[((self.pos as usize) + i) % 8];
        }
        self.pos += n as u64;
        Ok(n)
    }
}

/// Scan `datadir/blocks` and build the scripthash history index.
///
/// # Errors
///
/// Returns an error for a missing `blocks/` directory, RPC failures, or I/O
/// errors while writing the index.
pub fn build(args: &BuildArgs) -> Result<()> {
    let blocks_dir = args.datadir.join("blocks");
    if !blocks_dir.is_dir() {
        anyhow::bail!(
            "not a datadir: {} (missing blocks/)",
            args.datadir.display()
        );
    }
    let key = read_xor_key(&blocks_dir);
    eprintln!("[index] blk xor key: {}", hex(&key));

    let rpc = match &args.rpc_client {
        Some(rpc) => rpc.clone(),
        None => Rpc::new(&args.rpc, &args.rpcuser, &args.rpcpassword),
    };
    let info = rpc.call("getblockchaininfo", json!([]))?;
    let tip = info["blocks"]
        .as_u64()
        .context("no blocks in getblockchaininfo")?;
    eprintln!("[index] active tip height {tip}; fetching active block hashes...");

    let mut active: HashMap<BlockHash, u32> = HashMap::with_capacity((tip + 1) as usize);
    let batch: u64 = 4000;
    let mut h = 0u64;
    while h <= tip {
        let end = (h + batch - 1).min(tip);
        for (i, bh) in rpc.block_hashes(h, end)?.into_iter().enumerate() {
            active.insert(bh, (h + i as u64) as u32);
        }
        h = end + 1;
    }
    eprintln!("[index] {} active blocks mapped", active.len());

    let scratch = args.out.join("scratch");
    let index_dir = args.out.join("index");
    fs::create_dir_all(&scratch)?;
    fs::create_dir_all(&index_dir)?;

    let mut files: Vec<PathBuf> = fs::read_dir(&blocks_dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("blk") && n.ends_with(".dat"))
        })
        .collect();
    files.sort();
    if let Some(m) = args.max_files {
        files.truncate(m);
    }
    let total_files = files.len();
    let total_bytes: u64 = files
        .iter()
        .filter_map(|p| fs::metadata(p).ok().map(|m| m.len()))
        .sum();
    eprintln!(
        "[index] {} blk files, {:.1} GiB to scan",
        total_files,
        total_bytes as f64 / 1_073_741_824.0
    );

    let workers = args.workers.max(1);
    let files = Arc::new(files);
    let active = Arc::new(active);
    let scratch = Arc::new(scratch);

    let scanned_bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let records = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let last_report = Arc::new(std::sync::Mutex::new(std::time::Instant::now()));

    std::thread::scope(|s| -> Result<()> {
        let mut handles = Vec::new();
        for w in 0..workers {
            let files = files.clone();
            let active = active.clone();
            let scratch = scratch.clone();
            let scanned = scanned_bytes.clone();
            let records = records.clone();
            let last = last_report.clone();
            handles.push(s.spawn(move || -> Result<()> {
                worker(
                    w, workers, &files, &active, key, &scratch, &scanned, &records, &last,
                )
            }));
        }
        for handle in handles {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("worker panicked"))??;
        }
        Ok(())
    })?;

    eprintln!("[index] scan complete; merging buckets...");
    for b in 0..NUM_BUCKETS {
        finalize_bucket(b, &scratch, &index_dir)?;
        if b % 32 == 0 {
            eprintln!("[index] merged bucket {b}/{NUM_BUCKETS}");
        }
    }
    let _ = fs::remove_dir_all(scratch.as_path());
    eprintln!("[index] done -> {}", index_dir.display());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn worker(
    id: usize,
    n: usize,
    files: &[PathBuf],
    active: &HashMap<BlockHash, u32>,
    key: [u8; 8],
    scratch: &Path,
    scanned: &std::sync::atomic::AtomicU64,
    records: &std::sync::atomic::AtomicU64,
    last_report: &std::sync::Mutex<std::time::Instant>,
) -> Result<()> {
    let mut outs: Vec<BufWriter<File>> = (0..NUM_BUCKETS)
        .map(|b| -> Result<BufWriter<File>> {
            let f = File::create(scratch.join(format!("w{id:02}-b{b:03}.bin")))?;
            Ok(BufWriter::with_capacity(1 << 17, f))
        })
        .collect::<Result<_>>()?;

    let mut set: HashSet<[u8; 8]> = HashSet::new();
    let mut blockbuf: Vec<u8> = Vec::new();
    let mut hdr = [0u8; 8];

    for (idx, path) in files.iter().enumerate() {
        if idx % n != id {
            continue;
        }
        let fh = File::open(path)?;
        let mut rd = XorReader::new(BufReader::with_capacity(1 << 20, fh), key);
        let mut file_bytes: u64 = 0;
        loop {
            match rd.read_exact(&mut hdr) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }
            if hdr[0..4] != MAGIC {
                break;
            }
            let size = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            if size == 0 || size > MAX_BLOCK {
                break;
            }
            blockbuf.resize(size as usize, 0);
            match rd.read_exact(&mut blockbuf) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }
            file_bytes += u64::from(size);
            let block = match deserialize::<bitcoin::Block>(&blockbuf) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!(
                        "[index] warn: block decode failed in {}: {e}",
                        path.display()
                    );
                    break;
                }
            };
            let Some(&height) = active.get(&block.block_hash()) else {
                continue;
            };
            set.clear();
            for tx in &block.txdata {
                for out in &tx.output {
                    let d = sha256::Hash::hash(out.script_pubkey.as_bytes());
                    let mut k = [0u8; 8];
                    k.copy_from_slice(&d[0..8]);
                    set.insert(k);
                }
            }
            for k in &set {
                let b = k[0] as usize;
                outs[b].write_all(k)?;
                outs[b].write_all(&height.to_be_bytes())?;
            }
            records.fetch_add(set.len() as u64, std::sync::atomic::Ordering::Relaxed);
        }
        let done = scanned.fetch_add(file_bytes, std::sync::atomic::Ordering::Relaxed) + file_bytes;
        if let Ok(mut last) = last_report.lock() {
            if last.elapsed().as_secs() >= 15 {
                *last = std::time::Instant::now();
                eprintln!(
                    "[index] scanned {:.1} GiB, {} records emitted",
                    done as f64 / 1_073_741_824.0,
                    records.load(std::sync::atomic::Ordering::Relaxed)
                );
            }
        }
    }
    for mut o in outs {
        o.flush()?;
    }
    Ok(())
}

fn finalize_bucket(bucket: usize, scratch: &Path, index_dir: &Path) -> Result<()> {
    let mut recs: Vec<[u8; REC]> = Vec::new();
    let suffix = format!("-b{bucket:03}.bin");
    let mut files: Vec<PathBuf> = fs::read_dir(scratch)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(&suffix))
        })
        .collect();
    files.sort();
    for path in files {
        let data = fs::read(&path)?;
        if data.len() % REC != 0 {
            anyhow::bail!("corrupt scratch file {}", path.display());
        }
        for chunk in data.chunks_exact(REC) {
            let mut r = [0u8; REC];
            r.copy_from_slice(chunk);
            recs.push(r);
        }
        let _ = fs::remove_file(&path);
    }
    recs.sort_unstable();
    recs.dedup();
    let out = index_dir.join(format!("hist-{bucket:03}.bin"));
    let mut w = BufWriter::with_capacity(1 << 20, File::create(&out)?);
    for r in &recs {
        w.write_all(r)?;
    }
    w.flush()?;
    Ok(())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
