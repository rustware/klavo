#![allow(dead_code)]

#[cfg(unix)]
pub mod agent_server;
pub mod child;
pub mod corpus;
pub mod fake_agent;
pub mod http;
pub mod people;
pub mod repo;
pub mod secrets;
pub mod sops;
pub mod tui;

use std::path::PathBuf;

#[allow(unused_imports)]
pub use sops::sops_path;

/// The real `sops` every test runs against.
pub fn sops() -> klavo::sops::Sops {
    klavo::sops::Sops::at(sops_path())
}

/// The environment variable (and its value) that points the `klavo`
/// binary at the same `sops` as [`sops`], installed first so the binary
/// never downloads it.
pub fn klavo_home_for_cli() -> (&'static str, std::ffi::OsString) {
    let path = sops_path();
    if std::env::var_os("KLAVO_TEST_SOPS").is_some() {
        ("KLAVO_SOPS", path.into_os_string())
    } else {
        (
            "KLAVO_HOME",
            PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
                .join("klavo-home")
                .into_os_string(),
        )
    }
}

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
