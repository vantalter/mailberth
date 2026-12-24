//! Local mail store under development. Optional SMTP receipt and submission. Experimental IMAP over TLS.
pub const CHUNK_BYTES: usize = 64 * 1024;
pub mod admin;
pub mod config;
mod error;
pub mod storage;
pub use error::{Error, Result};
mod imap;
mod relay;
mod smtp;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use smtp::fuzzing;
mod telemetry;

#[cfg(test)]
mod corpus;
