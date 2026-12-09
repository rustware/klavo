//! The repository is public: its code and docs refer to no internal
//! planning documents.

use std::path::{Path, PathBuf};

fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path
                .file_name()
                .is_some_and(|n| n == "fixtures" || n == "corpus")
            {
                continue;
            }
            files_under(&path, out);
        } else if path
            .extension()
            .is_some_and(|e| e == "rs" || e == "md" || e == "toml")
        {
            out.push(path);
        }
    }
}

#[test]
fn no_references_to_planning_documents() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for dir in [
        "crates/klavo/src",
        "crates/klavo/tests",
        "crates/klavo-sops/src",
        "site/src/content/docs",
    ] {
        files_under(&root.join(dir), &mut files);
    }
    let pattern =
        regex::Regex::new(r"(?i)\b(decision|plan|task) \d|§\s?\d|\bruling\b|\bledger\b").unwrap();
    let mut hits = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap();
        for (i, line) in text.lines().enumerate() {
            // This file spells the pattern out.
            if file.ends_with("hygiene.rs") {
                break;
            }
            if pattern.is_match(line) {
                hits.push(format!("{}:{}: {}", file.display(), i + 1, line.trim()));
            }
        }
    }
    assert!(hits.is_empty(), "{}", hits.join("\n"));
}
