//! Stratum v1 protocol over encrypted WebSocket.
//!
//! Layers:
//!   1. `protocol`  — JSON-RPC wire types + (de)serialization (pure).
//!   2. `client`    — WebSocket + E2E encrypted Stratum client.
//!   3. `mapping`   — `mining.notify` → block header (byte-locked).

pub mod protocol;
pub mod client;
pub mod mapping;

pub use protocol::{
    authorize_request, serialize_line, submit_request, subscribe_request,
    suggest_difficulty_request, NotifyParams, Notification, Request, Response, SubscribeResult,
};
pub use client::StratumClient;
pub use mapping::{build_submit, compose_extranonce, notify_to_template, MappedJob};
