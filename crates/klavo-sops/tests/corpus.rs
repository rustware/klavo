//! Klavo against real sops output (see tests/corpus/README.md).

use klavo_sops::agekey::unwrap_data_key;
use klavo_sops::cipher::decrypt_value;
use klavo_sops::stores::{dotenv, json, yaml};
use klavo_sops::walk::decrypt_tree;
use klavo_sops::{Metadata, Node};
mod common;

use common::{corpus, read, test_identity};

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

/// A file with everything random (values, data key, MAC, time) replaced by placeholders.
fn layout(src: &str) -> String {
    let enc = regex::Regex::new(r"ENC\[AES256_GCM,[^\]]*\]").unwrap();
    let stamp = regex::Regex::new(r#"lastmodified: "[^"]*""#).unwrap();
    let mut out = String::new();
    let mut in_armor = false;
    for line in src.lines() {
        if line.trim() == "-----BEGIN AGE ENCRYPTED FILE-----" {
            in_armor = true;
        }
        if !in_armor {
            out.push_str(&stamp.replace_all(&enc.replace_all(line, "ENC[]"), "lastmodified: T"));
            out.push('\n');
        }
        if line.trim() == "-----END AGE ENCRYPTED FILE-----" {
            in_armor = false;
        }
    }
    out
}

#[test]
fn yaml_encrypt_layout_like_sops() {
    use klavo_sops::{Format, PlainDoc, SopsFile};
    let recipients = [common::test_recipient()];
    let now = time::OffsetDateTime::now_utc();
    for name in corpus(&[".yaml"]) {
        let encrypted = SopsFile::parse(Format::Yaml, &read("encrypted", &name)).unwrap();
        let rules = encrypted.metadata.rules.clone();
        let doc = PlainDoc::parse(Format::Yaml, &read("plain", &name)).unwrap();
        let file = SopsFile::encrypt(&doc, &rules, &recipients, now).unwrap();
        assert_eq!(
            layout(&file.to_string()),
            layout(&read("encrypted", &name)),
            "{name}"
        );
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
        let format = klavo_sops::Format::from_path(std::path::Path::new(name)).unwrap();
        let result = klavo_sops::PlainDoc::parse(format, &read("plain", name)).and_then(|doc| {
            klavo_sops::SopsFile::encrypt(
                &doc,
                &klavo_sops::Rules::sops_default(),
                &[common::test_recipient()],
                time::OffsetDateTime::now_utc(),
            )
        });
        assert!(result.is_err(), "{name}: sops refuses it, Klavo didn't");
    }
    assert!(refused > 0);
}
