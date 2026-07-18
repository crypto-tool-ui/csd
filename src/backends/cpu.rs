//! CPU mining backend — multi-threaded SHA-256d.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::core::sha256d::{finish_sha256d_from_midstate_fast, midstate_of_first_chunk_fast};
use super::{DeviceError, MiningBackend, MiningResult};

pub struct CpuBackend {
    threads: usize,
}

impl CpuBackend {
    pub fn new(threads: usize) -> Self {
        CpuBackend { threads }
    }
}

impl MiningBackend for CpuBackend {
    fn name(&self) -> &'static str {
        "cpu"
    }

    fn hash_range(
        &self,
        header_84: [u8; 84],
        target: [u8; 32],
        nonce_start: u32,
        nonce_end: u32,
        stop: Arc<AtomicBool>,
    ) -> Result<Option<MiningResult>, DeviceError> {
        let midstate = midstate_of_first_chunk_fast(&header_84);

        let range_size = nonce_end.saturating_sub(nonce_start);
        let chunk_size = (range_size / self.threads as u32).max(1);

        let mut handles = Vec::new();
        for t in 0..self.threads {
            let start = nonce_start.wrapping_add(t as u32 * chunk_size);
            let end = if t == self.threads - 1 {
                nonce_end
            } else {
                start.wrapping_add(chunk_size)
            };
            let mid = midstate;
            let tgt = target;
            let stop_flag = Arc::clone(&stop);

            let handle = std::thread::spawn(move || {
                for nonce in start..end {
                    if stop_flag.load(Ordering::Relaxed) {
                        return None;
                    }

                    // Build header with this nonce
                    let mut hdr = header_84;
                    hdr[80..84].copy_from_slice(&nonce.to_le_bytes());

                    // Extract tail: bytes 64..84 = merkle_tail(4) | time(8) | bits(4) | nonce(4)
                    let mut tail = [0u8; 20];
                    tail.copy_from_slice(&hdr[64..84]);

                    // SHA-256d with correct tail (includes nonce)
                    let hash = finish_sha256d_from_midstate_fast(&mid, &tail);

                    // Check target (big-endian lexicographic compare)
                    if hash_meets_target(&hash, &tgt) {
                        return Some(MiningResult { nonce, hash });
                    }
                }
                None
            });
            handles.push(handle);
        }

        for handle in handles {
            if let Some(result) = handle.join().unwrap_or(None) {
                return Ok(Some(result));
            }
        }
        Ok(None)
    }
}

/// Big-endian lexicographic compare: hash <= target.
#[inline]
fn hash_meets_target(hash: &[u8; 32], target: &[u8; 32]) -> bool {
    for i in 0..32 {
        if hash[i] < target[i] {
            return true;
        }
        if hash[i] > target[i] {
            return false;
        }
    }
    true // equal
}
