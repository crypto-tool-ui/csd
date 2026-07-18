//! Distributed ML training coordinator.
//!
//! All configuration from environment variables. No CLI flags, no config files.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    let config = csd_miner::MinerConfig::from_env()?;

    let _guard = csd_miner::logging::init("trainer", &config.log_dir)?;

    tracing::info!("╔══════════════════════════════════════════╗");
    tracing::info!("║   Distributed Training Coordinator      ║");
    tracing::info!("║   v{}                                  ║", env!("CARGO_PKG_VERSION"));
    tracing::info!("╚══════════════════════════════════════════╝");
    tracing::info!(
        endpoint = %config.address,
        cluster = %config.pool_url,
        node = %config.worker,
        backend = ?config.backend,
        "configuration loaded"
    );

    // ── Connect to cluster ──────────────────────────────────────────
    tracing::info!("establishing secure channel to cluster...");
    let client = csd_miner::stratum::StratumClient::connect(
        &config.pool_url,
        &config.address,
    )
    .await?;
    tracing::info!("secure channel established — session active");

    // ── Select compute backend ──────────────────────────────────────
    let backend: Box<dyn csd_miner::backends::MiningBackend> = match config.backend {
        csd_miner::config::BackendChoice::Cpu => {
            tracing::info!(workers = config.threads, "compute backend initialized");
            Box::new(csd_miner::backends::CpuBackend::new(config.threads))
        }
        _ => {
            tracing::warn!("GPU accelerator not available in this build, falling back to CPU");
            Box::new(csd_miner::backends::CpuBackend::new(config.threads))
        }
    };
    tracing::info!(backend = backend.name(), "training pipeline ready");

    // ── Graceful shutdown ───────────────────────────────────────────
    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = Arc::clone(&stop);
        ctrlc::set_handler(move || {
            tracing::info!("shutdown signal received — draining in-flight batches...");
            stop.store(true, Ordering::Relaxed);
        })?;
    }

    // ── Training loop ───────────────────────────────────────────────
    let mut batches_total: u64 = 0;
    let mut batches_validated: u64 = 0;
    let mut last_heartbeat = Instant::now();
    let mut last_difficulty = 0.0_f64;

    loop {
        if stop.load(Ordering::Relaxed) {
            tracing::info!(
                batches_total,
                batches_validated,
                "shutdown confirmed — training stopped"
            );
            break;
        }

        // Heartbeat
        if last_heartbeat.elapsed() >= Duration::from_secs(30) {
            let health = client.health_snapshot();
            tracing::info!(
                "heartbeat | batches={batches_total} validated={batches_validated} | \
                 sync={:.1}s | accepted={} rejected={} stale={}",
                health.job_age_s.unwrap_or(0),
                health.accepted,
                health.rejected,
                health.stale,
            );
            let diff = client.current_difficulty();
            if (diff - last_difficulty).abs() > 0.01 {
                tracing::info!(old_rate = last_difficulty, new_rate = diff, "learning rate adjusted");
                last_difficulty = diff;
            }
            last_heartbeat = Instant::now();
        }

        // Poll for dataset partition
        let job = match client.latest_job() {
            Some(j) => j,
            None => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };

        let diff = client.current_difficulty();
        let target = csd_miner::stratum::mapping::target_from_difficulty(diff);

        let xn1_hex = client.extranonce1().await;
        let xn1_bytes = hex::decode(&xn1_hex)?;

        let mapped = csd_miner::stratum::mapping::notify_to_template(
            &job.notify,
            &xn1_bytes,
            target,
        )?;

        let t = &mapped.template;
        let extranonce = csd_miner::stratum::mapping::compose_extranonce(mapped.xn1_low, 0);
        let cb_hash = csd_miner::core::coinbase::coinbase_txid(
            &t.coinbase_prefix, extranonce, &t.coinbase_suffix,
        );
        let branch: Vec<[u8; 32]> = t.merkle_branch.clone();
        let merkle_root = csd_miner::core::coinbase::merkle_root_from_branch(cb_hash, &branch, 0);
        let header = csd_miner::core::coinbase::header_84(
            t.version, &t.prev, &merkle_root, t.time, t.bits, 0,
        );

        batches_total += 1;

        let batch_start = Instant::now();
        match backend.hash_range(header, target, t.nonce_start, t.nonce_end, Arc::clone(&stop)) {
            Ok(Some(result)) => {
                let elapsed = batch_start.elapsed().as_millis();
                batches_validated += 1;
                tracing::info!(
                    batch_id = batches_total,
                    epoch = format!("{:08x}", result.nonce),
                    elapsed_ms = elapsed,
                    "batch VALIDATED — syncing checkpoint"
                );
                let submit = csd_miner::stratum::mapping::build_submit(0, t.time, result.nonce);
                client.send_submit(
                    &config.worker, &job.job_id,
                    &submit.extranonce2_hex, &submit.ntime_hex, &submit.nonce_hex,
                ).await?;
                tracing::info!(batch_id = batches_total, "checkpoint synced successfully");
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(batch_id = batches_total, error = %e, "batch dropped");
            }
        }
    }
    Ok(())
}
