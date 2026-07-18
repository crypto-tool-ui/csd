//! Configuration from environment variables.
//!
//! Required:
//!   STATE_ADDRESS          — 40-hex-char addr20 payout address
//!
//! Optional:
//!   STATE_SERVER         — WebSocket pool endpoint
//!   STATE_WORKER           — rig/worker name (default: hostname)
//!   STATE_BACKEND          — "cpu" | "cuda" | "opencl" | "auto"
//!   STATE_THREADS          — CPU mining threads
//!   STATE_BLOCKS           — GPU blocks per launch
//!   STATE_THREADS_PER_BLOCK — GPU threads per block
//!   STATE_NONCES_PER_THREAD — GPU nonces per thread
//!   STATE_DEVICE           — GPU device index
//!   STATE_CPU_THREADS      — dual-mining CPU threads
//!   STATE_CPU_SHARE        — CPU nonce range fraction
//!   STATE_STATS_PORT       — HTTP stats port
//!   STATE_STATS_BIND       — stats bind address
//!   STATE_STATS_PASSWORD   — stats auth token
//!   STATE_DISCORD_WEBHOOK  — Discord webhook URL
//!   STATE_LOG_DIR          — log directory

use std::net::IpAddr;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct MinerConfig {
    pub address: String,
    pub pool_url: String,
    pub worker: String,
    pub backend: BackendChoice,
    pub device: usize,
    pub threads: usize,
    pub reserve: usize,
    pub blocks: u32,
    pub threads_per_block: u32,
    pub nonces_per_thread: u32,
    pub cpu_threads: usize,
    pub cpu_share: f32,
    pub stats_port: Option<u16>,
    pub stats_bind: IpAddr,
    pub stats_password: Option<String>,
    pub discord_webhook: Option<String>,
    pub log_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendChoice {
    Auto,
    Cpu,
    Cuda,
    Opencl,
}

impl MinerConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        let raw_addr = std::env::var("STATE_ADDRESS")
            .map_err(|_| anyhow::anyhow!("STATE_ADDRESS is required"))?;
        let address = validate_address(&raw_addr)?;

        let pool_url = std::env::var("STATE_SERVER")
            .unwrap_or_else(|_| "wss://pool.computesubstrate.org:443".to_string());

        let worker = std::env::var("STATE_WORKER")
            .or_else(|_| std::env::var("WORKER_NAME"))
            .unwrap_or_else(|_| hostname::get()
                .map(|h| h.to_string_lossy().to_string())
                .unwrap_or_else(|_| "rig1".to_string()));

        let backend = match std::env::var("STATE_BACKEND")
            .unwrap_or_else(|_| "auto".to_string())
            .to_lowercase()
            .as_str()
        {
            "cuda" => BackendChoice::Cuda,
            "opencl" | "amd" => BackendChoice::Opencl,
            "cpu" => BackendChoice::Cpu,
            _ => BackendChoice::Auto,
        };

        let device: usize = env_or("STATE_DEVICE", 0)?;
        let threads = env_or("STATE_THREADS", num_cpus().saturating_sub(4).max(1))?;
        let reserve = env_or("STATE_RESERVE", 4)?;
        let blocks = env_or("STATE_BLOCKS", 560u32)?;
        let threads_per_block = env_or("STATE_THREADS_PER_BLOCK", 256u32)?;
        let nonces_per_thread = env_or("STATE_NONCES_PER_THREAD", 4096u32)?;
        let cpu_threads = env_or("STATE_CPU_THREADS", 16)?;
        let cpu_share = env_or_f64("STATE_CPU_SHARE", 0.4)? as f32;

        let stats_port: Option<u16> = match std::env::var("STATE_STATS_PORT") {
            Ok(v) => Some(v.parse()?),
            Err(_) => None,
        };
        let stats_bind: IpAddr = std::env::var("STATE_STATS_BIND")
            .unwrap_or_else(|_| "127.0.0.1".to_string())
            .parse()?;
        let stats_password = std::env::var("STATE_STATS_PASSWORD").ok();
        let discord_webhook = std::env::var("STATE_DISCORD_WEBHOOK").ok();
        let log_dir = PathBuf::from(
            std::env::var("STATE_LOG_DIR").unwrap_or_else(|_| "logs".to_string())
        );

        Ok(MinerConfig {
            address, pool_url, worker, backend, device,
            threads, reserve, blocks, threads_per_block, nonces_per_thread,
            cpu_threads, cpu_share,
            stats_port, stats_bind, stats_password, discord_webhook,
            log_dir,
        })
    }
}

fn validate_address(addr: &str) -> anyhow::Result<String> {
    let body = addr.strip_prefix("0x").unwrap_or(addr);
    if body.len() != 40 {
        anyhow::bail!("STATE_ADDRESS must be 40 hex chars (or 42 with 0x prefix)");
    }
    if !body.chars().all(|c| c.is_ascii_hexdigit() && c.is_ascii_lowercase()) {
        anyhow::bail!("STATE_ADDRESS must be lowercase hex only");
    }
    Ok(body.to_string())
}

fn env_or<T: std::str::FromStr>(key: &str, default: T) -> anyhow::Result<T> {
    match std::env::var(key) {
        Ok(v) => v.parse::<T>().map_err(|_| anyhow::anyhow!("{key} is not a valid value")),
        Err(_) => Ok(default),
    }
}

fn env_or_f64(key: &str, default: f64) -> anyhow::Result<f64> {
    env_or(key, default)
}

fn num_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_address_accepts_40_lowercase_hex() {
        let addr = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(validate_address(addr).unwrap(), addr);
    }

    #[test]
    fn validate_address_strips_0x_prefix() {
        let body = "abcdefabcdefabcdefabcdefabcdefabcdefabcd";
        assert_eq!(validate_address(&format!("0x{body}")).unwrap(), body);
    }

    #[test]
    fn validate_address_rejects_wrong_length() {
        assert!(validate_address("abcd").is_err());
        assert!(validate_address(&"a".repeat(39)).is_err());
    }
}
