//! Klavo against real sops output (see tests/corpus/README.md).

use klavo_sops::agekey::unwrap_data_key;
use klavo_sops::cipher::decrypt_value;
use klavo_sops::stores::{dotenv, json, yaml};
use klavo_sops::walk::decrypt_tree;
use klavo_sops::{Metadata, Node};
use std::path::PathBuf;
use std::str::FromStr;

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus")
}

/// Fixture names with an `encrypted/` file, for the given extensions.
fn corpus(exts: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(corpus_dir().join("encrypted"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| exts.iter().any(|x| n.ends_with(x)))
        .collect();
    names.sort();
    assert!(!names.is_empty(), "no corpus files for {exts:?}");
    names
}

fn read(dir: &str, name: &str) -> String {
    std::fs::read_to_string(corpus_dir().join(dir).join(name)).unwrap()
}

/// The test-only identity the corpus is encrypted for.
fn test_identity() -> age::x25519::Identity {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/compat/test-key.txt");
    let text = std::fs::read_to_string(path).unwrap();
    let line = text
        .lines()
        .find(|l| l.starts_with("AGE-SECRET-KEY-"))
        .unwrap();
    age::x25519::Identity::from_str(line).unwrap()
}

/// Decrypts a parsed document in place and checks its MAC.
fn decrypt_and_verify(name: &str, doc: &mut Node, meta: &Node) {
    let meta = Metadata::from_node(meta).unwrap();
    let key = unwrap_data_key(&meta.age, &test_identity()).unwrap();
    let computed = decrypt_tree(doc, &meta.rules, &key).unwrap();
    let (stored, _) = decrypt_value(&key, &meta.mac, &meta.lastmodified).unwrap();
    assert_eq!(
        std::str::from_utf8(&stored).unwrap(),
        computed,
        "{name}: MAC"
    );
}

#[test]
fn json_reemits_byte_identical() {
    for name in corpus(&[".json"]) {
        let src = read("encrypted", &name);
        let (doc, meta) = json::parse(&src).unwrap();
        assert_eq!(json::emit(&doc, meta.as_ref()), src, "{name}");
    }
}

#[test]
fn json_decrypts_like_sops() {
    for name in corpus(&[".json"]) {
        let (mut doc, meta) = json::parse(&read("encrypted", &name)).unwrap();
        decrypt_and_verify(&name, &mut doc, meta.as_ref().unwrap());
        assert_eq!(json::emit(&doc, None), read("decrypted", &name), "{name}");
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

#[test]
fn env_decrypts_like_sops() {
    for name in corpus(&[".env"]) {
        let (mut doc, meta) = dotenv::parse(&read("encrypted", &name)).unwrap();
        decrypt_and_verify(&name, &mut doc, meta.as_ref().unwrap());
        assert_eq!(dotenv::emit(&doc, None), read("decrypted", &name), "{name}");
    }
}

#[test]
fn env_quotes_are_part_of_value() {
    let (mut doc, meta) = dotenv::parse(&read("encrypted", "basic.env")).unwrap();
    decrypt_and_verify("basic.env", &mut doc, meta.as_ref().unwrap());
    let Node::Map(entries) = &doc else { panic!() };
    let quoted = entries.iter().find_map(|e| match e {
        klavo_sops::Entry::Pair(k, Node::Scalar(klavo_sops::Scalar::Str(v))) if k == "QUOTED" => {
            Some(v.clone())
        }
        _ => None,
    });
    assert_eq!(quoted.as_deref(), Some("\"has spaces\""));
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
fn yaml_decrypts_like_sops() {
    for name in corpus(&[".yaml"]) {
        let (mut doc, meta) = yaml::parse(&read("encrypted", &name)).unwrap();
        decrypt_and_verify(&name, &mut doc, meta.as_ref().unwrap());
        let (expected, _) = yaml::parse(&read("decrypted", &name)).unwrap();
        assert_eq!(
            values_and_comments(&doc),
            values_and_comments(&expected),
            "{name}"
        );
    }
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
fn yaml_plain_output_like_sops() {
    for name in corpus(&[".yaml"]) {
        let (mut doc, meta) = yaml::parse(&read("encrypted", &name)).unwrap();
        decrypt_and_verify(&name, &mut doc, meta.as_ref().unwrap());
        assert_eq!(yaml::emit(&doc, None), read("decrypted", &name), "{name}");
    }
}
