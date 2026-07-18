//! Stratum v1 JSON-RPC wire types and (de)serialization.
//!
//! This module is **transport-agnostic** — it knows how to parse and build
//! JSON-RPC frames, but not how they arrive (TCP, WebSocket, etc.).

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A JSON-RPC request we send to the pool.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Request {
    pub id: Option<u64>,
    pub method: String,
    pub params: Value,
}

/// A JSON-RPC response to one of our requests.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Response {
    pub id: Option<u64>,
    #[serde(default)]
    pub result: Value,
    #[serde(default)]
    pub error: Option<Value>,
}

/// A server-pushed notification.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Notification {
    pub method: String,
    pub params: Value,
}

/// Parsed `mining.notify` 9-tuple.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotifyParams {
    pub job_id: String,
    pub prev_hash_be_hex: String,
    pub coinb1_hex: String,
    pub coinb2_hex: String,
    pub merkle_branches_hex: Vec<String>,
    pub version_hex: String,
    pub nbits_hex: String,
    pub ntime_hex: String,
    pub clean_jobs: bool,
}

impl NotifyParams {
    pub fn parse(params: &Value) -> Result<NotifyParams> {
        let arr = params
            .as_array()
            .ok_or_else(|| anyhow!("mining.notify params is not a JSON array"))?;
        if arr.len() != 9 {
            anyhow::bail!("mining.notify expects 9 params, got {}", arr.len());
        }
        Ok(NotifyParams {
            job_id: str_at(arr, 0, "job_id")?,
            prev_hash_be_hex: str_at(arr, 1, "prev_hash_be_hex")?,
            coinb1_hex: str_at(arr, 2, "coinb1_hex")?,
            coinb2_hex: str_at(arr, 3, "coinb2_hex")?,
            merkle_branches_hex: arr[4]
                .as_array()
                .ok_or_else(|| anyhow!("merkle_branches is not an array"))?
                .iter()
                .enumerate()
                .map(|(i, v)| v.as_str().map(|s| s.to_string()).ok_or_else(|| anyhow!("merkle branch[{i}] is not a string")))
                .collect::<Result<Vec<_>>>()?,
            version_hex: str_at(arr, 5, "version_hex")?,
            nbits_hex: str_at(arr, 6, "nbits_hex")?,
            ntime_hex: str_at(arr, 7, "ntime_hex")?,
            clean_jobs: arr[8].as_bool().ok_or_else(|| anyhow!("clean_jobs is not a bool"))?,
        })
    }
}

/// Parsed `mining.subscribe` result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscribeResult {
    pub extranonce1_hex: String,
    pub extranonce2_size: usize,
}

impl SubscribeResult {
    pub fn parse(result: &Value) -> Result<SubscribeResult> {
        let arr = result
            .as_array()
            .ok_or_else(|| anyhow!("subscribe result is not an array"))?;
        if arr.len() < 3 {
            anyhow::bail!("subscribe result expects >=3 elements, got {}", arr.len());
        }
        Ok(SubscribeResult {
            extranonce1_hex: arr[1]
                .as_str()
                .ok_or_else(|| anyhow!("extranonce1 is not a string"))?
                .to_string(),
            extranonce2_size: arr[2]
                .as_u64()
                .ok_or_else(|| anyhow!("extranonce2_size is not a u64"))?
                as usize,
        })
    }
}

pub fn subscribe_request(id: u64) -> Request {
    Request {
        id: Some(id),
        method: "mining.subscribe".to_string(),
        params: serde_json::json!([format!("csd-miner-ws/{}", env!("CARGO_PKG_VERSION"))]),
    }
}

pub fn authorize_request(id: u64, worker: &str) -> Request {
    Request {
        id: Some(id),
        method: "mining.authorize".to_string(),
        params: serde_json::json!([worker, "x"]),
    }
}

pub fn suggest_difficulty_request(d: f64) -> Request {
    Request {
        id: None,
        method: "mining.suggest_difficulty".to_string(),
        params: serde_json::json!([d]),
    }
}

pub fn submit_request(
    id: u64,
    worker: &str,
    job_id: &str,
    xn2_hex: &str,
    ntime_hex: &str,
    nonce_hex: &str,
) -> Request {
    Request {
        id: Some(id),
        method: "mining.submit".to_string(),
        params: serde_json::json!([worker, job_id, xn2_hex, ntime_hex, nonce_hex]),
    }
}

pub fn serialize_line<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).context("serializing stratum frame")
}

fn str_at(arr: &[Value], idx: usize, field: &str) -> Result<String> {
    arr[idx]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| anyhow!("{field} (index {idx}) is not a string"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_notify_9_tuple() {
        let line = r#"{"id":null,"method":"mining.notify","params":["job1","00ff","aa","bb",["cc"],"01000000","1d00ffff","60c0babe",true]}"#;
        let req: Notification = serde_json::from_str(line).unwrap();
        let n = NotifyParams::parse(&req.params).unwrap();
        assert_eq!(n.job_id, "job1");
        assert_eq!(n.clean_jobs, true);
    }

    #[test]
    fn submit_request_shape() {
        let req = submit_request(7, "worker1", "job1", "00000001", "60c0babe", "deadbeef");
        assert_eq!(req.id, Some(7));
        assert_eq!(req.method, "mining.submit");
        let p = req.params.as_array().unwrap();
        assert_eq!(p.len(), 5);
    }

    #[test]
    fn subscribe_request_has_user_agent() {
        let req = subscribe_request(1);
        assert_eq!(req.method, "mining.subscribe");
        assert!(req.params[0].as_str().unwrap().starts_with("csd-miner-ws/"));
    }
}
