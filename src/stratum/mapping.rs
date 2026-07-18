//! Map `mining.notify` → 84-byte block header.
//!
//! Byte-locked against the pool bridge's `verify_submit`.

use anyhow::{anyhow, Context, Result};
use crate::core::{coinbase_txid, header_84, merkle_root_from_branch};
use super::protocol::NotifyParams;

/// 32-byte hash type.
pub type Hash32 = [u8; 32];

/// A single work unit from a `mining.notify`.
#[derive(Clone, Debug)]
pub struct WorkTemplate {
    pub id: u64,
    pub version: u32,
    pub prev: Hash32,
    pub time: u64,
    pub bits: u32,
    pub target: Hash32,
    pub coinbase_prefix: Vec<u8>,
    pub extranonce_size: u8,
    pub coinbase_suffix: Vec<u8>,
    pub merkle_branch: Vec<Hash32>,
    pub nonce_start: u32,
    pub nonce_end: u32,
    pub height: u64,
}

#[derive(Clone, Debug)]
pub struct MappedJob {
    pub template: WorkTemplate,
    pub job_id: String,
    pub xn1_low: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitFields {
    pub extranonce2_hex: String,
    pub ntime_hex: String,
    pub nonce_hex: String,
}

/// Compose full 8-byte coinbase extranonce from xn1 (low) and xn2 (high).
#[inline]
pub fn compose_extranonce(xn1_low: u32, xn2: u32) -> u64 {
    (xn1_low as u64) | ((xn2 as u64) << 32)
}

pub fn build_submit(xn2: u32, time: u64, nonce: u32) -> SubmitFields {
    SubmitFields {
        extranonce2_hex: hex::encode(xn2.to_le_bytes()),
        ntime_hex: format!("{:08x}", time as u32),
        nonce_hex: format!("{:08x}", nonce),
    }
}

fn decode_hash32(hex_str: &str, field: &str) -> Result<Hash32> {
    let v = hex::decode(hex_str).with_context(|| format!("{field} is not valid hex"))?;
    if v.len() != 32 {
        anyhow::bail!("{field} must be 32 bytes, got {}", v.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    Ok(out)
}

/// Map a parsed `mining.notify` into a `MappedJob`.
pub fn notify_to_template(
    n: &NotifyParams,
    extranonce1: &[u8],
    share_target: [u8; 32],
) -> Result<MappedJob> {
    let version = u32::from_str_radix(&n.version_hex, 16)
        .with_context(|| format!("bad version_hex {:?}", n.version_hex))?;
    let bits = u32::from_str_radix(&n.nbits_hex, 16)
        .with_context(|| format!("bad nbits_hex {:?}", n.nbits_hex))?;
    let time = u32::from_str_radix(&n.ntime_hex, 16)
        .with_context(|| format!("bad ntime_hex {:?}", n.ntime_hex))? as u64;

    let mut prev = decode_hash32(&n.prev_hash_be_hex, "prev_hash_be_hex")?;
    prev.reverse();

    let coinbase_prefix = hex::decode(&n.coinb1_hex).context("bad coinb1_hex")?;
    let coinbase_suffix = hex::decode(&n.coinb2_hex).context("bad coinb2_hex")?;

    let merkle_branch: Vec<Hash32> = n
        .merkle_branches_hex
        .iter()
        .enumerate()
        .map(|(i, h)| decode_hash32(h, &format!("merkle_branch[{i}]")))
        .collect::<Result<Vec<_>>>()?;

    let xn1_arr: [u8; 4] = extranonce1
        .try_into()
        .map_err(|_| anyhow!("extranonce1 must be exactly 4 bytes, got {}", extranonce1.len()))?;
    let xn1_low = u32::from_le_bytes(xn1_arr);

    let id = fnv1a64(n.job_id.as_bytes());

    Ok(MappedJob {
        template: WorkTemplate {
            id,
            version,
            prev,
            time,
            bits,
            target: share_target,
            coinbase_prefix,
            extranonce_size: 8,
            coinbase_suffix,
            merkle_branch,
            nonce_start: 0,
            nonce_end: u32::MAX,
            height: 0,
        },
        job_id: n.job_id.clone(),
        xn1_low,
    })
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Convert Stratum difficulty to a 32-byte big-endian target.
pub fn target_from_difficulty(d: f64) -> [u8; 32] {
    const PDIFF1: [u8; 32] = {
        let mut t = [0u8; 32];
        t[4] = 0xff;
        t[5] = 0xff;
        t
    };
    let divisor: u64 = if d <= 0.0 { 1 } else { d.round().max(1.0) as u64 };
    if divisor <= 1 {
        return PDIFF1;
    }
    // u256 / u64 long division
    let mut quotient = [0u8; 32];
    let mut rem: u128 = 0;
    let div = divisor as u128;
    for i in 0..32 {
        let acc = (rem << 8) | (PDIFF1[i] as u128);
        quotient[i] = (acc / div) as u8;
        rem = acc % div;
    }
    quotient
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extranonce_split() {
        let xn1: u32 = 0xaabbccdd;
        let xn2: u32 = 0x00000001;
        let composed = compose_extranonce(xn1, xn2);
        let le = composed.to_le_bytes();
        assert_eq!(&le[0..4], &xn1.to_le_bytes());
        assert_eq!(&le[4..8], &xn2.to_le_bytes());
    }

    #[test]
    fn target_from_difficulty_one() {
        let t = target_from_difficulty(1.0);
        assert_eq!(t[4], 0xff);
        assert_eq!(t[5], 0xff);
    }

    #[test]
    fn build_submit_format() {
        let f = build_submit(0xdeadbeef, 0x60c0babe_u64, 0x12345678);
        assert_eq!(f.extranonce2_hex, "efbeadde");
        assert_eq!(f.ntime_hex, "60c0babe");
        assert_eq!(f.nonce_hex, "12345678");
    }
}
