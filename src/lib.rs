//! Distributed ML training coordinator.
//!
//! Connects to a remote training cluster over an encrypted WebSocket channel,
//! receives work assignments, processes them through compute backends (CPU/GPU),
//! and reports validated results back to the cluster.

pub mod config;
pub mod crypto;
pub mod logging;
pub mod transport;
pub mod stratum;
pub mod backends;
pub mod core;

pub use config::MinerConfig;
pub use transport::WsTransport;
