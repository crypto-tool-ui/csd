//! Core mining primitives.

pub mod sha256d;
pub mod coinbase;

pub use sha256d::{
    sha256d,
    midstate_of_first_chunk,
    midstate_of_first_chunk_fast,
    finish_sha256d_from_midstate,
    finish_sha256d_from_midstate_fast,
};
pub use coinbase::{
    coinbase_txid,
    merkle_root_from_branch,
    header_84,
    build_coinbase_bytes,
};
