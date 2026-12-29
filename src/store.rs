//! Read side of the history index: memory-mapped, fixed-width (12-byte)
//! sorted files, one per first-key-byte bucket. Lookup = binary search for the
//! key prefix, then collect the contiguous run of heights.

#![allow(unsafe_code)]

use crate::build::{NUM_BUCKETS, REC};
use anyhow::{Context, Result};
use memmap2::Mmap;
use std::fs::File;
use std::path::Path;

/// Memory-mapped scripthash history index.
pub struct Store {
    buckets: Vec<Mmap>,
}

impl Store {
    /// Open all 256 bucket files from `index_dir`.
    ///
    /// # Errors
    ///
    /// Returns an error when a bucket file is missing or cannot be mapped.
    pub fn open(index_dir: &Path) -> Result<Self> {
        let mut buckets = Vec::with_capacity(NUM_BUCKETS);
        for b in 0..NUM_BUCKETS {
            let path = index_dir.join(format!("hist-{b:03}.bin"));
            let f = File::open(&path)
                .with_context(|| format!("open index bucket {}", path.display()))?;
            // SAFETY: the index files are immutable for the lifetime of the
            // mapping (the builder writes them before serving starts).
            let mmap = unsafe { Mmap::map(&f)? };
            buckets.push(mmap);
        }
        Ok(Self { buckets })
    }

    /// All block heights where a script whose `sha256(script)[0..8] == key`
    /// appears, ascending. (Callers resolve full-hash equality via a block
    /// fetch; prefix collisions are astronomically rare but handled there.)
    #[must_use]
    pub fn heights(&self, key: &[u8; 8]) -> Vec<u32> {
        let data: &[u8] = &self.buckets[key[0] as usize][..];
        let n = data.len() / REC;
        // lower_bound: first record whose key prefix >= key
        let (mut lo, mut hi) = (0usize, n);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let r = &data[mid * REC..mid * REC + 8];
            if r < &key[..] {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut out = Vec::new();
        let mut i = lo;
        while i < n {
            let base = i * REC;
            if data[base..base + 8] != key[..] {
                break;
            }
            out.push(u32::from_be_bytes([
                data[base + 8],
                data[base + 9],
                data[base + 10],
                data[base + 11],
            ]));
            i += 1;
        }
        out
    }

    /// Total number of records across all buckets.
    #[must_use]
    pub fn total_records(&self) -> u64 {
        self.buckets.iter().map(|m| (m.len() / REC) as u64).sum()
    }

    /// Raw sorted records for one bucket (`key8 || height_be`, 12 bytes each).
    #[must_use]
    pub fn bucket(&self, b: usize) -> &[u8] {
        &self.buckets[b]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn heights_binary_search() {
        let dir = std::env::temp_dir().join(format!("electrum-index-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for b in 0..NUM_BUCKETS {
            let mut data = Vec::new();
            if b == 0x12 {
                let mut rec = |key: [u8; 8], height: u32| {
                    data.extend_from_slice(&key);
                    data.extend_from_slice(&height.to_be_bytes());
                };
                let key_a = [0x12, 0, 0, 0, 0, 0, 0, 0];
                let key_b = [0x12, 1, 0, 0, 0, 0, 0, 0];
                rec(key_a, 5);
                rec(key_a, 9);
                rec(key_b, 7);
            }
            let mut f = File::create(dir.join(format!("hist-{b:03}.bin"))).unwrap();
            f.write_all(&data).unwrap();
        }
        let store = Store::open(&dir).unwrap();
        assert_eq!(store.total_records(), 3);
        let key_a = [0x12, 0, 0, 0, 0, 0, 0, 0];
        let key_b = [0x12, 1, 0, 0, 0, 0, 0, 0];
        assert_eq!(store.heights(&key_a), vec![5, 9]);
        assert_eq!(store.heights(&key_b), vec![7]);
        assert!(store.heights(&[0x12, 2, 0, 0, 0, 0, 0, 0]).is_empty());
        assert_eq!(store.bucket(0x12).len(), 3 * REC);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
