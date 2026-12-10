//! Klavo against real sops output (see tests/corpus/README.md).

use klavo::sops::format::{Entry, Format, Node, PlainDoc, Scalar, SopsFile};
use std::path::Path;
mod common;

use common::corpus::{corpus, corpus_dir, read};

/// The public half of the test-only key in `tests/compat/test-key.txt`.
const TEST_KEY: &str = "age1flnxqlq4ushvm2hxgkdavnxsgfzmh4qnacydrvcu4e89urz5e98s3l8tav";

const FORMATS: [&str; 3] = [".yaml", ".json", ".env"];

fn format_of(name: &str) -> Format {
    Format::from_path(Path::new(name))
}

#[test]
fn decrypted_reemits_byte_identical() {
    let names = corpus(&FORMATS);
    let mut decrypted: Vec<String> = std::fs::read_dir(corpus_dir().join("decrypted"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    decrypted.sort();
    assert_eq!(names, decrypted);
    for name in names {
        let src = read("decrypted", &name);
        let doc = PlainDoc::parse(format_of(&name), &src).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(doc.to_string(), src, "{name}");
    }
}

/// The encrypted files sops wrote read back with their metadata, and with
/// the same keys, lists and comments as what sops decrypts them to.
#[test]
fn encrypted_files_parse_with_their_metadata() {
    for name in corpus(&FORMATS) {
        let format = format_of(&name);
        let file = SopsFile::parse(format, &read("encrypted", &name))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(file.recipients(), [TEST_KEY], "{name}");
        assert_eq!(file.metadata.version, "3.13.3", "{name}");
        assert!(file.metadata.age_only(), "{name}");
        let decrypted = PlainDoc::parse(format, &read("decrypted", &name)).unwrap();
        let (encrypted, enc_comments) = values_and_comments(&file.tree);
        let (decrypted, comments) = values_and_comments(&decrypted.tree);
        assert_eq!(blank(&encrypted), blank(&decrypted), "{name}");
        assert_eq!(enc_comments.len(), comments.len(), "{name}");
    }
}

/// A tree with every scalar replaced by null: its keys and lists alone.
fn blank(node: &Node) -> Node {
    let entries = |es: &[Entry]| {
        es.iter()
            .map(|e| match e {
                Entry::Pair(k, v) => Entry::Pair(k.clone(), blank(v)),
                Entry::Item(v) => Entry::Item(blank(v)),
                Entry::Comment(c) => Entry::Comment(c.clone()),
            })
            .collect()
    };
    match node {
        Node::Map(es) => Node::Map(entries(es)),
        Node::List(es) => Node::List(entries(es)),
        Node::Scalar(_) => Node::Scalar(Scalar::Null),
    }
}

/// The values of a tree without its comments, and its comments' texts, sorted.
fn values_and_comments(node: &Node) -> (Node, Vec<String>) {
    fn strip(n: &Node, comments: &mut Vec<String>) -> Node {
        match n {
            Node::Map(es) | Node::List(es) => {
                let kept = es
                    .iter()
                    .filter_map(|e| match e {
                        Entry::Comment(c) => {
                            comments.push(c.text.clone());
                            None
                        }
                        Entry::Pair(k, v) => Some(Entry::Pair(k.clone(), strip(v, comments))),
                        Entry::Item(v) => Some(Entry::Item(strip(v, comments))),
                    })
                    .collect();
                if matches!(n, Node::Map(_)) {
                    Node::Map(kept)
                } else {
                    Node::List(kept)
                }
            }
            other => other.clone(),
        }
    }
    let mut comments = Vec::new();
    let values = strip(node, &mut comments);
    comments.sort();
    (values, comments)
}

#[test]
fn yaml_plain_fixtures_parse_like_sops_decrypted() {
    // The original plaintext and sops's decrypted output hold the same values.
    for name in corpus(&[".yaml"]) {
        let plain = PlainDoc::parse(Format::Yaml, &read("plain", &name))
            .unwrap()
            .tree;
        let decrypted = PlainDoc::parse(Format::Yaml, &read("decrypted", &name))
            .unwrap()
            .tree;
        assert_eq!(
            values_and_comments(&plain).0,
            values_and_comments(&decrypted).0,
            "{name}"
        );
    }
}

#[test]
fn refuses_what_sops_refuses() {
    let dir = corpus_dir().join("encrypted");
    let mut refused = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let file = entry.unwrap().file_name().into_string().unwrap();
        let Some(name) = file.strip_suffix(".error") else {
            continue;
        };
        refused += 1;
        let result = PlainDoc::parse(format_of(name), &read("plain", name));
        assert!(result.is_err(), "{name}: sops refuses it, Klavo didn't");
    }
    assert!(refused > 0);
}
