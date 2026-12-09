//! Klavo: team secrets in your repo, unlocked through your SSH agent.
//!
//! The binary is a thin layer over this library: finding SSH agents,
//! deriving people's age keys, and reading and writing `.sops.yaml`.

pub mod agent;
pub mod cli;
pub mod config;
mod error;
pub mod files;
pub mod git;
pub mod key;
pub mod ops;
pub mod prompt;
pub mod sops;
pub mod suggest;
pub mod term;
pub mod unlock;
pub mod workspace;

pub use error::Error;
