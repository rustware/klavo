//! The `sops` binary tests run against.

use std::path::PathBuf;
use std::sync::OnceLock;

/// The `sops` binary for tests: `KLAVO_TEST_SOPS` if set, else the pinned
/// release, installed once into the build's scratch folder.
pub fn sops_path() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        if let Some(path) = std::env::var_os("KLAVO_TEST_SOPS") {
            return PathBuf::from(path);
        }
        let home = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("klavo-home");
        let pin = klavo::sops::pin::current().expect("a supported platform");
        let source = klavo::sops::Source::default();
        klavo::sops::install(&home, &pin, &source, &mut |_| {})
            .unwrap_or_else(|e| panic!("can't install sops for the tests: {e}"))
    })
    .clone()
}
