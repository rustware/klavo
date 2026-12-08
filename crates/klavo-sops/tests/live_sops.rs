//! Klavo against the real `sops` binary, on random documents. Runs only with
//! `KLAVO_LIVE_SOPS=1` and `sops` on the PATH.

mod common;
mod generate;

use common::{test_identity, test_recipient};
use klavo_sops::stores::json;
use klavo_sops::{Entry, Format, Node, PlainDoc, Rules, Scalar, SopsFile};
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::path::{Path, PathBuf};
use std::process::Command;

const DOCS: usize = 200;
const FORMATS: [(Format, &str); 3] = [
    (Format::Yaml, "yaml"),
    (Format::Json, "json"),
    (Format::Dotenv, "env"),
];

fn live() -> bool {
    let on = std::env::var("KLAVO_LIVE_SOPS").is_ok_and(|v| v == "1");
    if !on {
        eprintln!("skipped: set KLAVO_LIVE_SOPS=1 to run against the sops binary");
    }
    on
}

/// A fresh directory for one test's files (outside the repository, so no
/// `.sops.yaml` applies).
fn workdir(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("klavo-live-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs sops; panics with its stderr (and the input file) if it fails.
fn sops(args: &[&str], file: &Path) -> String {
    let key_file =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/compat/test-key.txt");
    let out = Command::new("sops")
        .args(args)
        .arg(file)
        .env("SOPS_AGE_KEY_FILE", key_file)
        .current_dir(file.parent().unwrap())
        .output()
        .expect("sops must be on the PATH");
    assert!(
        out.status.success(),
        "sops {args:?} failed: {}\n--- input ---\n{}",
        String::from_utf8_lossy(&out.stderr),
        std::fs::read_to_string(file).unwrap_or_default()
    );
    String::from_utf8(out.stdout).unwrap()
}

/// The values of a tree, without comments.
fn values(node: &Node) -> Node {
    match node {
        Node::Map(es) | Node::List(es) => {
            let kept = es
                .iter()
                .filter_map(|e| match e {
                    Entry::Pair(k, v) => Some(Entry::Pair(k.clone(), values(v))),
                    Entry::Item(v) => Some(Entry::Item(values(v))),
                    Entry::Comment(_) => None,
                })
                .collect();
            match node {
                Node::Map(_) => Node::Map(kept),
                _ => Node::List(kept),
            }
        }
        scalar => scalar.clone(),
    }
}

/// The `sops` binary's version, e.g. `(3, 13, 3)`.
fn sops_version() -> (u32, u32, u32) {
    let out = Command::new("sops")
        .args(["--version", "--check-for-updates=false"])
        .output()
        .expect("sops must be on the PATH");
    let text = String::from_utf8_lossy(&out.stdout);
    let version = text
        .split_whitespace()
        .nth(1)
        .unwrap_or_else(|| panic!("unexpected `sops --version` output: {text}"));
    let mut parts = version.split('.').map(|p| p.parse::<u32>().unwrap());
    (
        parts.next().unwrap(),
        parts.next().unwrap(),
        parts.next().unwrap(),
    )
}

/// What `doc` holds once sops has encrypted it with the default rules.
/// Before 3.13.2, sops's JSON store decoded every number as a float, so
/// integers it encrypts come back as floats; unencrypted ones stay as written.
fn as_sops_reads(doc: &PlainDoc, version: (u32, u32, u32)) -> Node {
    fn floats(node: &Node, path: &mut Vec<String>) -> Node {
        match node {
            Node::Map(es) | Node::List(es) => {
                let kept = es
                    .iter()
                    .map(|e| match e {
                        Entry::Pair(k, v) => {
                            path.push(k.clone());
                            let v = floats(v, path);
                            path.pop();
                            Entry::Pair(k.clone(), v)
                        }
                        Entry::Item(v) => Entry::Item(floats(v, path)),
                        Entry::Comment(c) => Entry::Comment(c.clone()),
                    })
                    .collect();
                match node {
                    Node::Map(_) => Node::Map(kept),
                    _ => Node::List(kept),
                }
            }
            Node::Scalar(Scalar::Int(i)) if Rules::sops_default().value_encrypted(path) => {
                Node::Scalar(Scalar::Float(*i as f64))
            }
            scalar => scalar.clone(),
        }
    }
    let tree = values(&doc.tree);
    if doc.format == Format::Json && version < (3, 13, 2) {
        floats(&tree, &mut Vec::new())
    } else {
        tree
    }
}

fn docs(format: Format) -> impl Iterator<Item = (usize, PlainDoc)> {
    let mut rng = StdRng::seed_from_u64(0x6b6c61766f);
    (0..DOCS).map(move |i| {
        let tree = generate::document(&mut rng, format);
        (i, PlainDoc { format, tree })
    })
}

#[test]
fn klavo_to_sops() {
    if !live() {
        return;
    }
    let dir = workdir("klavo-to-sops");
    for (format, ext) in FORMATS {
        for (i, doc) in docs(format) {
            let now = time::OffsetDateTime::now_utc();
            let file =
                SopsFile::encrypt(&doc, &Rules::sops_default(), &[test_recipient()], now).unwrap();
            let path = dir.join(format!("doc{i}.{ext}"));
            std::fs::write(&path, file.to_string()).unwrap();
            let from_sops = sops(&["decrypt", "--output-type", "json"], &path);
            let mine = file.decrypt(&test_identity()).unwrap();
            assert_eq!(
                from_sops,
                json::emit(&mine.tree, None),
                "{}",
                path.display()
            );
        }
    }
}

#[test]
fn sops_to_klavo() {
    if !live() {
        return;
    }
    let dir = workdir("sops-to-klavo");
    let version = sops_version();
    for (format, ext) in FORMATS {
        for (i, doc) in docs(format) {
            let path = dir.join(format!("doc{i}.{ext}"));
            std::fs::write(&path, doc.to_string()).unwrap();
            let encrypted = sops(&["encrypt", "--age", &test_recipient()], &path);
            let file = SopsFile::parse(format, &encrypted).unwrap();
            let mine = file.decrypt(&test_identity()).unwrap();
            assert_eq!(
                values(&mine.tree),
                as_sops_reads(&doc, version),
                "{}",
                path.display()
            );
        }
    }
}

#[test]
fn sops_edits_klavo_file() {
    if !live() {
        return;
    }
    let dir = workdir("sops-edits");
    for (format, ext) in FORMATS {
        for (i, doc) in docs(format).take(20) {
            let Node::Map(entries) = &doc.tree else {
                panic!()
            };
            let Some(key) = entries.iter().find_map(|e| match e {
                Entry::Pair(k, _) => Some(k.clone()),
                _ => None,
            }) else {
                continue;
            };
            let now = time::OffsetDateTime::now_utc();
            let file =
                SopsFile::encrypt(&doc, &Rules::sops_default(), &[test_recipient()], now).unwrap();
            let path = dir.join(format!("doc{i}.{ext}"));
            std::fs::write(&path, file.to_string()).unwrap();
            let index = format!("[\"{key}\"]");
            let out = Command::new("sops")
                .args(["set", path.to_str().unwrap(), &index, "\"set by sops\""])
                .env(
                    "SOPS_AGE_KEY_FILE",
                    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                        .join("../../tests/compat/test-key.txt"),
                )
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let edited = SopsFile::parse(format, &std::fs::read_to_string(&path).unwrap()).unwrap();
            let plain = edited.decrypt(&test_identity()).unwrap();
            let Node::Map(entries) = &plain.tree else {
                panic!()
            };
            let value = entries.iter().find_map(|e| match e {
                Entry::Pair(k, v) if *k == key => Some(v.clone()),
                _ => None,
            });
            assert_eq!(
                value,
                Some(Node::Scalar(Scalar::Str("set by sops".into()))),
                "{}",
                path.display()
            );
        }
    }
}

/// Non-default rules, as Klavo's rules and as a `.sops.yaml` creation rule.
fn rule_sets() -> Vec<(Rules, &'static str)> {
    vec![
        (
            Rules {
                mac_only_encrypted: true,
                ..Rules::sops_default()
            },
            "mac_only_encrypted: true",
        ),
        (
            Rules {
                encrypted_comment_regex: Some("note [0-4]".into()),
                ..Rules::default()
            },
            "encrypted_comment_regex: note [0-4]",
        ),
        (
            Rules {
                unencrypted_comment_regex: Some("note [0-4]".into()),
                ..Rules::default()
            },
            "unencrypted_comment_regex: note [0-4]",
        ),
    ]
}

#[test]
fn rules_both_ways() {
    if !live() {
        return;
    }
    for (r, (rules, rule)) in rule_sets().into_iter().enumerate() {
        let dir = workdir(&format!("rules-{r}"));
        let config = format!(
            "creation_rules:\n  - age: {}\n    {rule}\n",
            test_recipient()
        );
        std::fs::write(dir.join(".sops.yaml"), config).unwrap();
        for (format, ext) in [(Format::Yaml, "yaml"), (Format::Dotenv, "env")] {
            for (i, doc) in docs(format).take(60) {
                // Klavo encrypts, sops decrypts.
                let now = time::OffsetDateTime::now_utc();
                let file = SopsFile::encrypt(&doc, &rules, &[test_recipient()], now).unwrap();
                let path = dir.join(format!("klavo{i}.{ext}"));
                std::fs::write(&path, file.to_string()).unwrap();
                let from_sops = sops(&["decrypt", "--output-type", "json"], &path);
                let mine = file.decrypt(&test_identity()).unwrap();
                assert_eq!(
                    from_sops,
                    json::emit(&mine.tree, None),
                    "{}",
                    path.display()
                );
                // sops encrypts, Klavo decrypts.
                let path = dir.join(format!("sops{i}.{ext}"));
                std::fs::write(&path, doc.to_string()).unwrap();
                let encrypted = sops(&["encrypt"], &path);
                let kept = dir.join(format!("sops{i}.encrypted.{ext}"));
                std::fs::write(&kept, &encrypted).unwrap();
                let file = SopsFile::parse(format, &encrypted).unwrap();
                assert_eq!(file.metadata.rules, rules, "{}", kept.display());
                let mine = file
                    .decrypt(&test_identity())
                    .unwrap_or_else(|e| panic!("{}: {e}", kept.display()));
                assert_eq!(values(&mine.tree), values(&doc.tree), "{}", path.display());
            }
        }
    }
}
