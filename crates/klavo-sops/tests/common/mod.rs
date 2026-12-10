//! Helpers shared by the integration tests.
#![allow(dead_code)]

use std::path::PathBuf;

pub fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus")
}

/// Fixture names with an `encrypted/` file, for the given extensions.
pub fn corpus(exts: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(corpus_dir().join("encrypted"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| exts.iter().any(|x| n.ends_with(x)))
        .collect();
    names.sort();
    assert!(!names.is_empty(), "no corpus files for {exts:?}");
    names
}

pub fn read(dir: &str, name: &str) -> String {
    std::fs::read_to_string(corpus_dir().join(dir).join(name)).unwrap()
}
