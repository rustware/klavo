//! A child process for `run` tests: the test binary itself, started again
//! with `--exact child_helper`. The `#[test] fn child_helper` must live in
//! each test file that spawns it and call [`child_helper`].

use std::ffi::OsString;
use std::path::Path;

use sha2::{Digest, Sha256};

/// The command that starts the test binary as the helper child. The caller
/// passes `KLAVO_TEST_CHILD=1` (and the other `KLAVO_TEST_CHILD*` variables)
/// through `run`'s environment.
pub fn child_command() -> Vec<OsString> {
    vec![
        std::env::current_exe().unwrap().into_os_string(),
        "--exact".into(),
        "child_helper".into(),
        "--nocapture".into(),
    ]
}

/// Does nothing unless `KLAVO_TEST_CHILD` is set. Then it reports which of
/// the key variables it sees and the SHA-256 of the variable named by
/// `KLAVO_TEST_CHILD_VAR` (never the value), prints that and, if
/// `KLAVO_TEST_CHILD_OUT` names a file, writes it there, and exits with 7.
pub fn child_helper() {
    if std::env::var_os("KLAVO_TEST_CHILD").is_none() {
        return;
    }
    let seen = |name: &str| {
        if std::env::var_os(name).is_some() {
            "set"
        } else {
            "unset"
        }
    };
    let mut report = format!(
        "KLAVO_AGE_KEY={}\nSOPS_AGE_KEY={}\nSOPS_AGE_KEY_FILE={}\n",
        seen("KLAVO_AGE_KEY"),
        seen("SOPS_AGE_KEY"),
        seen("SOPS_AGE_KEY_FILE")
    );
    if let Some(var) = std::env::var_os("KLAVO_TEST_CHILD_VAR") {
        let hash = std::env::var_os(&var).map(|v| {
            Sha256::digest(v.to_string_lossy().as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        });
        report.push_str(&format!("VAR_SHA256={}\n", hash.unwrap_or_default()));
    }
    print!("{report}");
    if let Some(out) = std::env::var_os("KLAVO_TEST_CHILD_OUT") {
        std::fs::write(Path::new(&out), &report).unwrap();
    }
    std::process::exit(7);
}

/// The hex SHA-256 of `value`, as the helper reports it.
pub fn sha256_hex(value: &str) -> String {
    Sha256::digest(value.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
