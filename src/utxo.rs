//! UTXO funds oracle: parse a Bitcoin Core `dumptxoutset` snapshot into a
//! compact, in-RAM `sha256(script)[0..8] -> total_unspent_value` table.
//!
//! Format (Bitcoin Core): magic `utxo\xff`, u16 version, 4-byte network magic,
//! 32-byte blockhash, u64 coin count, then per coin:
//! `outpoint(32 txid + 4 n LE) + VARINT((height<<1)|coinbase) +
//! VARINT(CompressAmount(value)) + ScriptCompression(script)`.
//!
//! Output records are 16 bytes: `key8 || total_value_le_u64`, sorted by key.

use anyhow::{bail, Context, Result};
use bitcoin::hashes::{sha256, Hash};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

/// Parse a `dumptxoutset` snapshot file and write the compact oracle file.
///
/// # Errors
///
/// Returns an error for unreadable/corrupt snapshots or write failures.
pub fn build(dump: &Path, out: &Path) -> Result<()> {
    let mut f = BufReader::with_capacity(
        1 << 22,
        File::open(dump).with_context(|| format!("open {}", dump.display()))?,
    );
    let mut header = [0u8; 51];
    f.read_exact(&mut header).context("read snapshot header")?;
    if &header[0..5] != b"utxo\xff" {
        bail!("not a utxo snapshot (bad magic)");
    }
    let version = u16::from_le_bytes([header[5], header[6]]);
    let count = u64::from_le_bytes(header[43..51].try_into().unwrap_or_default());
    eprintln!("[utxo] snapshot v{version}, {count} coins");

    let mut recs: Vec<[u8; 16]> = Vec::with_capacity(count.min(usize::MAX as u64) as usize);
    let mut skips = 0u64;
    let mut parsed = 0u64;
    let mut txid = [0u8; 32];
    'outer: loop {
        if f.read_exact(&mut txid).is_err() {
            break; // EOF
        }
        let group = read_compact_size(&mut f)?; // coins sharing this txid
        for _ in 0..group {
            let _n = read_compact_size(&mut f)?; // output index (CompactSize)
            let _code = read_bi_varint(&mut f)?; // (height<<1)|coinbase (VARINT/VLQ)
            let value = decompress_amount(read_bi_varint(&mut f)?);
            let nsize = read_bi_varint(&mut f)?;
            let script = if nsize < 6 {
                let sz = if nsize <= 1 { 20 } else { 32 };
                let mut buf = vec![0u8; sz];
                f.read_exact(&mut buf)?;
                match reconstruct_script(nsize as u8, &buf) {
                    Ok(s) => s,
                    Err(e) => {
                        skips += 1;
                        if skips <= 5 {
                            let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
                            eprintln!(
                                "[utxo] skip coin {parsed} (code {nsize}): {e} payload={hex}"
                            );
                        }
                        parsed += 1;
                        if parsed >= count {
                            break 'outer;
                        }
                        continue;
                    }
                }
            } else {
                let n = (nsize - 6) as usize;
                let mut buf = vec![0u8; n];
                f.read_exact(&mut buf)?;
                buf
            };
            let d = sha256::Hash::hash(&script);
            let mut r = [0u8; 16];
            r[0..8].copy_from_slice(&d[0..8]);
            r[8..16].copy_from_slice(&value.to_le_bytes());
            recs.push(r);
            parsed += 1;
            if parsed % 20_000_000 == 0 {
                eprintln!("[utxo] parsed {parsed}/{count} (skips {skips})");
            }
            if parsed >= count {
                break 'outer;
            }
        }
    }
    eprintln!("[utxo] parsed {parsed}/{count} coins (skips {skips})");
    if recs.len() as u64 != count {
        eprintln!("[utxo] warn: parsed {} of {} coins", recs.len(), count);
    }
    recs.sort_unstable();
    // Merge duplicate script keys by summing unspent value.
    let mut merged: Vec<[u8; 16]> = Vec::new();
    let mut i = 0;
    while i < recs.len() {
        let key = recs[i][0..8].to_vec();
        let mut sum = u64::from_le_bytes(recs[i][8..16].try_into().unwrap_or_default());
        let mut j = i + 1;
        while j < recs.len() && recs[j][0..8] == key[..] {
            sum = sum.saturating_add(u64::from_le_bytes(
                recs[j][8..16].try_into().unwrap_or_default(),
            ));
            j += 1;
        }
        let mut r = [0u8; 16];
        r[0..8].copy_from_slice(&key);
        r[8..16].copy_from_slice(&sum.to_le_bytes());
        merged.push(r);
        i = j;
    }
    let total: u64 = merged
        .iter()
        .map(|r| u64::from_le_bytes(r[8..16].try_into().unwrap_or_default()))
        .sum();
    let mut w = BufWriter::with_capacity(1 << 22, File::create(out)?);
    for r in &merged {
        w.write_all(r)?;
    }
    w.flush()?;
    eprintln!(
        "[utxo] wrote {} distinct scripts, {:.0} BTC to {}",
        merged.len(),
        total as f64 / 1e8,
        out.display()
    );
    Ok(())
}

/// In-RAM oracle backed by a 16-byte-record file (sorted by key8).
pub struct Oracle {
    data: Vec<u8>,
}

impl Oracle {
    /// Load an oracle file built by [`build`].
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be read or is misaligned.
    pub fn load(path: &Path) -> Result<Self> {
        let data =
            std::fs::read(path).with_context(|| format!("load utxo oracle {}", path.display()))?;
        if data.len() % 16 != 0 {
            bail!("utxo oracle not 16-byte aligned");
        }
        Ok(Self { data })
    }

    /// Number of distinct script keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.data.len() / 16
    }

    /// True when the oracle has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Total unspent value in satoshis for a script key, if present.
    #[must_use]
    pub fn value(&self, key: &[u8; 8]) -> Option<u64> {
        let n = self.data.len() / 16;
        let (mut lo, mut hi) = (0usize, n);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let rec = &self.data[mid * 16..mid * 16 + 8];
            if rec < &key[..] {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo < n {
            let base = lo * 16;
            if self.data[base..base + 8] == key[..] {
                return Some(u64::from_le_bytes(
                    self.data[base + 8..base + 16]
                        .try_into()
                        .unwrap_or_default(),
                ));
            }
        }
        None
    }
}

fn read_compact_size<R: Read>(r: &mut R) -> Result<u64> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(match b[0] {
        0..=0xfc => u64::from(b[0]),
        0xfd => {
            let mut x = [0u8; 2];
            r.read_exact(&mut x)?;
            u64::from(u16::from_le_bytes(x))
        }
        0xfe => {
            let mut x = [0u8; 4];
            r.read_exact(&mut x)?;
            u64::from(u32::from_le_bytes(x))
        }
        0xff => {
            let mut x = [0u8; 8];
            r.read_exact(&mut x)?;
            u64::from_le_bytes(x)
        }
    })
}

/// Core's `VARINT` macro encoding (big-endian VLQ with +1 bias per
/// continuation byte) — distinct from CompactSize; used for Coin code/amount
/// and script size.
fn read_bi_varint<R: Read>(r: &mut R) -> Result<u64> {
    let mut n: u64 = 0;
    loop {
        let mut b = [0u8; 1];
        r.read_exact(&mut b)?;
        n = (n << 7) | u64::from(b[0] & 0x7f);
        if b[0] & 0x80 != 0 {
            n += 1;
        } else {
            return Ok(n);
        }
    }
}

/// Core's `DecompressAmount` (inverse of `CompressAmount`).
fn decompress_amount(x: u64) -> u64 {
    if x == 0 {
        return 0;
    }
    let mut x = x - 1;
    let e = x % 10;
    x /= 10;
    let mut n;
    if e < 9 {
        let d = (x % 9) + 1;
        x /= 9;
        n = x * 10 + d;
    } else {
        n = x + 1;
    }
    for _ in 0..e {
        n *= 10;
    }
    n
}

/// Rebuild a compressed script's `scriptPubKey` (codes 0..5).
fn reconstruct_script(code: u8, buf: &[u8]) -> Result<Vec<u8>> {
    Ok(match code {
        0x00 => {
            let mut s = vec![0x76, 0xa9, 0x14];
            s.extend_from_slice(&buf[..20]);
            s.extend_from_slice(&[0x88, 0xac]);
            s
        }
        0x01 => {
            let mut s = vec![0xa9, 0x14];
            s.extend_from_slice(&buf[..20]);
            s.push(0x87);
            s
        }
        0x02 | 0x03 => {
            let mut s = vec![0x21, code];
            s.extend_from_slice(&buf[..32]);
            s.push(0xac);
            s
        }
        0x04 | 0x05 => {
            // Stored payload is the 32-byte x-coordinate; rebuild the
            // uncompressed P2PK key (try the indicated parity, then the other).
            let mut unc = None;
            for first in [code - 2, (code - 2) ^ 1] {
                let mut comp = vec![first];
                comp.extend_from_slice(&buf[..32]);
                if let Ok(pk) = bitcoin::secp256k1::PublicKey::from_slice(&comp) {
                    unc = Some(pk.serialize_uncompressed());
                    break;
                }
            }
            let unc = unc.context("decompress p2pk pubkey")?;
            let mut s = vec![0x41];
            s.extend_from_slice(&unc);
            s.push(0xac);
            s
        }
        _ => bail!("unknown special script code {code}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compress_amount_for_test(value: u64) -> u64 {
        // Core's CompressAmount, used only to build a valid snapshot fixture.
        if value == 0 {
            return 0;
        }
        let mut n = value;
        let mut e = 0u64;
        while n % 10 == 0 && e < 9 {
            n /= 10;
            e += 1;
        }
        if e < 9 {
            let d = n % 10;
            n /= 10;
            return 1 + (n * 9 + d - 1) * 10 + e;
        }
        1 + (n - 1) * 10 + 9
    }

    fn write_bi_varint(out: &mut Vec<u8>, mut n: u64) {
        // Core's WriteVarInt: big-endian base-128 groups, high bit on all
        // groups except the last, with a -1 bias after each shift.
        let mut bytes = Vec::new();
        loop {
            let mut b = (n & 0x7f) as u8;
            if !bytes.is_empty() {
                b |= 0x80;
            }
            bytes.push(b);
            n >>= 7;
            if n == 0 {
                break;
            }
            n -= 1;
        }
        bytes.reverse();
        out.extend_from_slice(&bytes);
    }

    #[test]
    fn decompress_known_values() {
        assert_eq!(decompress_amount(0), 0);
        assert_eq!(decompress_amount(1), 1);
        assert_eq!(decompress_amount(9), 100_000_000); // 1 BTC
        assert_eq!(decompress_amount(10), 1_000_000_000); // 10 BTC
        for v in [0, 1, 2, 10, 99, 100, 250, 1000, 100_000_000, 123_456_789] {
            assert_eq!(decompress_amount(compress_amount_for_test(v)), v);
        }
    }

    #[test]
    fn reconstruct_compressed_p2pkh() {
        let buf = [0x11u8; 20];
        let script = reconstruct_script(0x00, &buf).unwrap();
        assert_eq!(script.len(), 25);
        assert_eq!(&script[0..3], &[0x76, 0xa9, 0x14]);
        assert_eq!(&script[3..23], &buf);
        assert_eq!(&script[23..25], &[0x88, 0xac]);
        assert!(reconstruct_script(0x09, &buf).is_err());
    }

    #[test]
    fn build_and_query_snapshot() {
        // Minimal dumptxoutset snapshot with a single raw P2PKH output.
        let script = [0x76, 0xa9, 0x14]
            .into_iter()
            .chain([0x22u8; 20])
            .chain([0x88, 0xac])
            .collect::<Vec<u8>>();
        let value: u64 = 100_000_000; // 1 BTC
        let mut snap = Vec::new();
        snap.extend_from_slice(b"utxo\xff");
        snap.extend_from_slice(&1u16.to_le_bytes()); // version
        snap.extend_from_slice(&[0xf9, 0xbe, 0xb4, 0xd9]); // mainnet magic
        snap.extend_from_slice(&[0u8; 32]); // block hash
        snap.extend_from_slice(&1u64.to_le_bytes()); // coin count
        snap.extend_from_slice(&[0xabu8; 32]); // txid
        snap.extend_from_slice(&[1u8]); // group size (CompactSize)
        snap.push(0); // output index 0 (CompactSize)
        write_bi_varint(&mut snap, 100 << 1); // code = (height << 1) | coinbase
        write_bi_varint(&mut snap, compress_amount_for_test(value));
        write_bi_varint(&mut snap, 6 + script.len() as u64);
        snap.extend_from_slice(&script);

        let dir = std::env::temp_dir();
        let dump = dir.join(format!("electrum-index-utxo-{}.dump", std::process::id()));
        let out = dir.join(format!("electrum-index-utxo-{}.bin", std::process::id()));
        std::fs::write(&dump, &snap).unwrap();
        build(&dump, &out).unwrap();

        let oracle = Oracle::load(&out).unwrap();
        assert_eq!(oracle.len(), 1);
        assert!(!oracle.is_empty());
        let digest = sha256::Hash::hash(&script);
        let mut key = [0u8; 8];
        key.copy_from_slice(&digest[0..8]);
        assert_eq!(oracle.value(&key), Some(value));
        assert_eq!(oracle.value(&[0u8; 8]), None);
        std::fs::remove_file(&dump).ok();
        std::fs::remove_file(&out).ok();
    }
}
