//! Mining backends.

pub mod cpu;

pub use cpu::CpuBackend;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

/// Result of a single nonce that meets the target.
#[derive(Debug, Clone, Copy)]
pub struct MiningResult {
    pub nonce: u32,
    pub hash: [u8; 32],
}

/// A device-level failure.
#[derive(Debug, Clone)]
pub struct DeviceError(pub String);

impl std::fmt::Display for DeviceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The mining backend trait.
pub trait MiningBackend: Send + Sync {
    fn name(&self) -> &'static str;

    /// Sweep `[nonce_start, nonce_end)` for a nonce that meets `target`.
    /// `stop` is checked between each thread chunk; set it to abort the sweep.
    fn hash_range(
        &self,
        header_84: [u8; 84],
        target: [u8; 32],
        nonce_start: u32,
        nonce_end: u32,
        stop: Arc<AtomicBool>,
    ) -> Result<Option<MiningResult>, DeviceError>;
}
