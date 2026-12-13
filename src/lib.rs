//! Local mail store under development. No public protocol support.
pub const CHUNK_BYTES: usize = 64 * 1024;
pub mod admin;
pub mod config;
mod error;
pub mod storage;
pub use error::{Error, Result};
