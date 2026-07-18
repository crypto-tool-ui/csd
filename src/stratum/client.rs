//! Stratum v1 client over WebSocket with E2E encryption.
//!
//! E2E flow:
//!   1. Generate ephemeral X25519 keypair
//!   2. Send e2e_hello with our pubkey
//!   3. Receive pool's static pubkey from e2e_hello response
//!   4. Derive shared_secret = X25519(my_secret, pool_pubkey)
//!   5. All messages encrypted with AES-256-GCM

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use tokio::sync::Mutex;

use crate::transport::WsTransport;
use super::protocol::{
    authorize_request, serialize_line, subscribe_request, submit_request,
    suggest_difficulty_request, NotifyParams, SubscribeResult,
};

#[derive(Default)]
struct SessionStats {
    accepted: AtomicU64,
    rejected: AtomicU64,
    stale: AtomicU64,
    submitted: AtomicU64,
    last_accept_ms: AtomicU64,
}

struct Shared {
    latest_job: tokio::sync::Mutex<Option<StratumJob>>,
    difficulty_bits: AtomicU64,
    extranonce1_hex: tokio::sync::Mutex<String>,
    extranonce2_size: AtomicU64,
    shutdown: AtomicBool,
    stats: SessionStats,
    new_job: AtomicBool,
}

impl Shared {
    fn set_difficulty(&self, d: f64) {
        self.difficulty_bits.store(d.to_bits(), Ordering::Relaxed);
    }
    fn difficulty(&self) -> f64 {
        f64::from_bits(self.difficulty_bits.load(Ordering::Relaxed))
    }
}

#[derive(Clone, Debug)]
pub struct StratumJob {
    pub notify: NotifyParams,
    pub extranonce1_hex: String,
}

#[derive(Debug, Clone, Default)]
pub struct HealthSnapshot {
    pub accepted: u64,
    pub rejected: u64,
    pub stale: u64,
    pub submitted: u64,
    pub job_age_s: Option<u64>,
    pub endpoint: String,
}

pub struct StratumClient {
    endpoint: String,
    worker_addr: String,
    shared: Arc<Shared>,
    transport: Arc<Mutex<WsTransport>>,
    e2e: Arc<Mutex<crate::crypto::E2eSession>>,
    next_id: AtomicU64,
}

impl StratumClient {
    /// Connect to pool via WebSocket, perform E2E handshake, then Stratum handshake.
    pub async fn connect(
        pool_url: &str,
        address: &str,
    ) -> Result<Self> {
        tracing::info!("opening secure channel");
        let mut transport = WsTransport::connect(pool_url).await?;

        // ── E2E: generate ephemeral keypair ───────────────────
        let (client_secret, client_pubkey) = crate::crypto::generate_ephemeral_keypair();

        // Send our ephemeral pubkey to pool
        let hello = serde_json::json!({
            "type": "e2e_hello",
            "client_pubkey": hex::encode(client_pubkey),
        });
        transport.send(&serde_json::to_string(&hello)?).await?;

        // Receive pool's static pubkey
        let pool_hello_raw = tokio::time::timeout(
            Duration::from_secs(10),
            transport.recv(),
        )
        .await
        .map_err(|_| anyhow!("key exchange timeout"))?
        .ok_or_else(|| anyhow!("connection closed during key exchange"))?;

        let pool_hello: serde_json::Value = serde_json::from_str(&pool_hello_raw)?;
        let pool_pubkey_hex = pool_hello["ephemeral_pubkey"]
            .as_str()
            .ok_or_else(|| anyhow!("pool hello missing ephemeral_pubkey"))?;
        let pool_pubkey_bytes = hex::decode(pool_pubkey_hex)?;
        let mut pool_pubkey = [0u8; 32];
        pool_pubkey.copy_from_slice(&pool_pubkey_bytes);

        // Derive shared secret: X25519(client_secret, pool_pubkey)
        let session = crate::crypto::derive_session(client_secret, pool_pubkey);

        tracing::info!("key exchange complete — encrypted channel ready");

        let client = StratumClient {
            endpoint: pool_url.to_string(),
            worker_addr: address.to_string(),
            shared: Arc::new(Shared {
                latest_job: tokio::sync::Mutex::new(None),
                difficulty_bits: AtomicU64::new(f64::NAN.to_bits()),
                extranonce1_hex: tokio::sync::Mutex::new(String::new()),
                extranonce2_size: AtomicU64::new(0),
                shutdown: AtomicBool::new(false),
                stats: SessionStats::default(),
                new_job: AtomicBool::new(false),
            }),
            transport: Arc::new(Mutex::new(transport)),
            e2e: Arc::new(Mutex::new(session)),
            next_id: AtomicU64::new(1),
        };

        // ── Stratum subscribe ─────────────────────────────────
        let sub_id = client.next_id.fetch_add(1, Ordering::Relaxed);
        client.send_encrypted(&subscribe_request(sub_id)).await?;

        let sub_resp = client.read_response(sub_id).await?;
        let sub_result = SubscribeResult::parse(&sub_resp.result)?;
        {
            let mut xn1 = client.shared.extranonce1_hex.lock().await;
            *xn1 = sub_result.extranonce1_hex.clone();
        }
        client.shared.extranonce2_size.store(
            sub_result.extranonce2_size as u64,
            Ordering::Relaxed,
        );
        tracing::info!(
            partition_key = %sub_result.extranonce1_hex,
            key_size = sub_result.extranonce2_size,
            "session handshake complete"
        );

        // ── Stratum authorize ─────────────────────────────────
        let auth_id = client.next_id.fetch_add(1, Ordering::Relaxed);
        client.send_encrypted(&authorize_request(auth_id, address)).await?;
        let auth_resp = client.read_response(auth_id).await?;
        if auth_resp.result != serde_json::Value::Bool(true) {
            anyhow::bail!(
                "authentication failed: {:?}",
                auth_resp.error.unwrap_or(serde_json::Value::Null)
            );
        }
        tracing::info!("authenticated — node registered");

        Ok(client)
    }

    async fn send_encrypted(&self, req: &super::protocol::Request) -> Result<()> {
        let plain = serialize_line(req)?;
        let mut e2e = self.e2e.lock().await;
        let encrypted = e2e.encrypt(plain.as_bytes())?;
        let wire = hex::encode(&encrypted);
        let frame = serde_json::json!({"type": "e2e_data", "payload": wire});
        let frame_str = serde_json::to_string(&frame)?;
        drop(e2e);

        let transport = self.transport.lock().await;
        transport.send(&frame_str).await?;
        Ok(())
    }

    async fn read_response(&self, expected_id: u64) -> Result<super::protocol::Response> {
        let mut transport = self.transport.lock().await;
        let raw = tokio::time::timeout(Duration::from_secs(30), transport.recv())
            .await
            .map_err(|_| anyhow!("response timeout (id={expected_id})"))?
            .ok_or_else(|| anyhow!("channel closed"))?;
        drop(transport);

        let json: serde_json::Value = serde_json::from_str(&raw)?;
        let plaintext = if json["type"] == "e2e_data" {
            let wire_hex = json["payload"]
                .as_str()
                .ok_or_else(|| anyhow!("encrypted frame missing payload"))?;
            let wire = hex::decode(wire_hex)?;
            let e2e = self.e2e.lock().await;
            let bytes = e2e.decrypt(&wire)?;
            String::from_utf8(bytes)?
        } else {
            raw
        };

        let resp: super::protocol::Response = serde_json::from_str(&plaintext)?;
        if resp.id != Some(expected_id) {
            anyhow::bail!(
                "response id mismatch: expected {expected_id}, got {:?}",
                resp.id
            );
        }
        Ok(resp)
    }

    pub async fn send_submit(
        &self,
        worker: &str,
        job_id: &str,
        xn2_hex: &str,
        ntime_hex: &str,
        nonce_hex: &str,
    ) -> Result<bool> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = submit_request(id, worker, job_id, xn2_hex, ntime_hex, nonce_hex);
        self.send_encrypted(&req).await?;
        self.shared.stats.submitted.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    pub fn latest_job(&self) -> Option<StratumJob> {
        self.shared.latest_job.try_lock().ok()?.clone()
    }

    pub fn current_difficulty(&self) -> f64 {
        self.shared.difficulty()
    }

    pub async fn extranonce1(&self) -> String {
        self.shared.extranonce1_hex.lock().await.clone()
    }

    pub fn health_snapshot(&self) -> HealthSnapshot {
        HealthSnapshot {
            accepted: self.shared.stats.accepted.load(Ordering::Relaxed),
            rejected: self.shared.stats.rejected.load(Ordering::Relaxed),
            stale: self.shared.stats.stale.load(Ordering::Relaxed),
            submitted: self.shared.stats.submitted.load(Ordering::Relaxed),
            job_age_s: None,
            endpoint: self.endpoint.clone(),
        }
    }

    pub fn shutdown(&self) {
        self.shared.shutdown.store(true, Ordering::Relaxed);
    }

    pub async fn send_suggest_difficulty(&self, d: f64) -> Result<()> {
        let req = suggest_difficulty_request(d);
        self.send_encrypted(&req).await
    }
}
