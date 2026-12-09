#![allow(dead_code)]

#[cfg(unix)]
pub mod agent_server;
pub mod child;
pub mod fake_agent;
pub mod http;
pub mod repo;
pub mod secrets;
pub mod sops;

use std::path::PathBuf;

#[allow(unused_imports)]
pub use sops::sops_path;

/// A file under `tests/fixtures`.
pub fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// A fresh, empty directory for one test.
pub fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kt-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
