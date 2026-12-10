//! Klavo against real sops output (see tests/corpus/README.md).

use klavo_sops::Node;
use klavo_sops::stores::{dotenv, json, yaml};
mod common;

use common::{corpus, read};

#[test]
fn json_reemits_byte_identical() {
    for name in corpus(&[".json"]) {
        let src = read("encrypted", &name);
        let (doc, meta) = json::parse(&src).unwrap();
        assert_eq!(json::emit(&doc, meta.as_ref()), src, "{name}");
    }
}

#[test]
fn env_reemits_byte_identical() {
    for name in corpus(&[".env"]) {
        let src = read("encrypted", &name);
        let (doc, meta) = dotenv::parse(&src).unwrap();
        assert_eq!(dotenv::emit(&doc, meta.as_ref()), src, "{name}");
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
                        klavo_sops::Entry::Comment(c) => {
                            comments.push(c.text.clone());
                            None
                        }
                        klavo_sops::Entry::Pair(k, v) => {
                            Some(klavo_sops::Entry::Pair(k.clone(), strip(v, comments)))
                        }
                        klavo_sops::Entry::Item(v) => {
                            Some(klavo_sops::Entry::Item(strip(v, comments)))
                        }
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
        let (plain, _) = yaml::parse(&read("plain", &name)).unwrap();
        let (decrypted, _) = yaml::parse(&read("decrypted", &name)).unwrap();
        assert_eq!(
            values_and_comments(&plain).0,
            values_and_comments(&decrypted).0,
            "{name}"
        );
    }
}

#[test]
fn yaml_reemits_byte_identical() {
    for name in corpus(&[".yaml"]) {
        let src = read("encrypted", &name);
        let (doc, meta) = yaml::parse(&src).unwrap();
        assert_eq!(yaml::emit(&doc, meta.as_ref()), src, "{name}");
    }
}

#[test]
fn refuses_what_sops_refuses() {
    let dir = common::corpus_dir().join("encrypted");
    let mut refused = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let file = entry.unwrap().file_name().into_string().unwrap();
        let Some(name) = file.strip_suffix(".error") else {
            continue;
        };
        refused += 1;
        let format = klavo_sops::Format::from_path(std::path::Path::new(name));
        let result = klavo_sops::PlainDoc::parse(format, &read("plain", name));
        assert!(result.is_err(), "{name}: sops refuses it, Klavo didn't");
    }
    assert!(refused > 0);
}
