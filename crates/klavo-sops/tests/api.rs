//! The public API: encrypt, decrypt, rewrap.

mod common;

use common::{corpus, read, test_identity, test_recipient};
use klavo_sops::{Entry, Error, Format, Node, PlainDoc, Rules, Scalar, SopsFile};
use std::path::Path;

fn now() -> time::OffsetDateTime {
    time::macros::datetime!(2026-12-08 10:11:12.345 UTC)
}

fn format_of(name: &str) -> Format {
    Format::from_path(Path::new(name)).unwrap()
}

fn enc_strings(src: &str) -> Vec<String> {
    regex::Regex::new(r"ENC\[AES256_GCM,[^\]]*\]")
        .unwrap()
        .find_iter(src)
        .map(|m| m.as_str().to_string())
        .collect()
}

/// Encrypts a plain fixture for the test recipient (and any others).
fn encrypted(name: &str, others: &[String]) -> SopsFile {
    let doc = PlainDoc::parse(format_of(name), &read("plain", name)).unwrap();
    let mut recipients = vec![test_recipient()];
    recipients.extend_from_slice(others);
    SopsFile::encrypt(&doc, &Rules::sops_default(), &recipients, now()).unwrap()
}

#[test]
fn encrypt_decrypt_round_trip() {
    for name in ["basic.yaml", "nested.json", "basic.env"] {
        let file = encrypted(name, &[]);
        let text = file.to_string();
        assert!(
            text.contains("2026-12-08T10:11:12Z"),
            "{name}: lastmodified"
        );
        assert!(text.contains("3.13.3"), "{name}: version");
        let reread = SopsFile::parse(format_of(name), &text).unwrap();
        assert_eq!(reread.recipients(), vec![test_recipient()]);
        let plain = reread.decrypt(&test_identity()).unwrap();
        let expected = PlainDoc::parse(format_of(name), &read("plain", name)).unwrap();
        assert_eq!(plain.tree, expected.tree, "{name}");
        assert_eq!(plain.to_string(), read("decrypted", name), "{name}");
    }
}

#[test]
fn rewrap_keeps_values() {
    let other = age::x25519::Identity::generate();
    let file = encrypted("basic.yaml", &[]);
    let rewrapped = file
        .rewrap(
            &test_identity(),
            &[test_recipient(), other.to_public().to_string()],
        )
        .unwrap();
    let text = rewrapped.to_string();
    assert_eq!(enc_strings(&text), enc_strings(&file.to_string()));
    assert_eq!(rewrapped.metadata.age[0], file.metadata.age[0]);
    let reread = SopsFile::parse(Format::Yaml, &text).unwrap();
    assert_eq!(reread.recipients().len(), 2);
    let mine = reread.decrypt(&test_identity()).unwrap();
    assert_eq!(reread.decrypt(&other).unwrap().tree, mine.tree);
}

#[test]
fn rewrap_refuses_to_remove_a_recipient() {
    let other = age::x25519::Identity::generate().to_public().to_string();
    let file = encrypted("basic.yaml", std::slice::from_ref(&other));
    let err = file.rewrap(&test_identity(), &[other]).unwrap_err();
    assert!(matches!(err, Error::Unsupported(_)), "{err}");
}

#[test]
fn encrypt_rotates() {
    let a = enc_strings(&encrypted("basic.yaml", &[]).to_string());
    let b = enc_strings(&encrypted("basic.yaml", &[]).to_string());
    assert_eq!(a.len(), b.len());
    assert!(a.iter().zip(&b).all(|(x, y)| x != y));
}

#[test]
fn encrypt_validates_rules() {
    let doc = PlainDoc::parse(Format::Yaml, "a: 1\n").unwrap();
    let rules = Rules {
        encrypted_regex: Some("(".into()),
        ..Rules::default()
    };
    let err = SopsFile::encrypt(&doc, &rules, &[test_recipient()], now()).unwrap_err();
    assert!(matches!(err, Error::InvalidRules(_)), "{err}");
}

#[test]
fn encrypt_needs_a_recipient() {
    let doc = PlainDoc::parse(Format::Yaml, "a: 1\n").unwrap();
    assert!(SopsFile::encrypt(&doc, &Rules::sops_default(), &[], now()).is_err());
}

#[test]
fn plain_doc_refuses_encrypted_file() {
    let text = encrypted("basic.yaml", &[]).to_string();
    assert!(PlainDoc::parse(Format::Yaml, &text).is_err());
}

#[test]
fn parse_plain_file_is_no_metadata() {
    let err = SopsFile::parse(Format::Yaml, "a: 1\n").unwrap_err();
    assert!(matches!(err, Error::NoMetadata), "{err}");
}

#[test]
fn decrypt_not_recipient() {
    let other = age::x25519::Identity::generate();
    let file = SopsFile::parse(Format::Yaml, &read("encrypted", "basic.yaml")).unwrap();
    assert!(matches!(file.decrypt(&other), Err(Error::NotARecipient)));
}

#[test]
fn tamper_lastmodified() {
    for name in ["basic.yaml", "nested.json", "basic.env"] {
        let text = encrypted(name, &[]).to_string();
        let tampered = text.replace("2026-12-08T10:11:12Z", "2026-12-09T10:11:12Z");
        assert_ne!(tampered, text);
        let file = SopsFile::parse(format_of(name), &tampered).unwrap();
        let err = file.decrypt(&test_identity()).unwrap_err();
        assert!(
            matches!(err, Error::MacMismatch | Error::Decrypt { .. }),
            "{name}: {err}"
        );
    }
}

/// Every string value and comment of a tree.
fn texts(node: &Node, out: &mut Vec<String>) {
    match node {
        Node::Map(es) | Node::List(es) => {
            for e in es {
                match e {
                    Entry::Pair(_, v) | Entry::Item(v) => texts(v, out),
                    Entry::Comment(c) => out.push(c.text.trim().to_string()),
                }
            }
        }
        Node::Scalar(Scalar::Str(s)) => out.push(s.clone()),
        Node::Scalar(_) => {}
    }
}

/// The ways a corpus file can be damaged.
fn corruptions(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    // A damaged value.
    if let Some(i) = src.find("ENC[AES256_GCM,data:") {
        let at = i + "ENC[AES256_GCM,data:".len();
        let flipped = if &src[at..at + 1] == "A" { "B" } else { "A" };
        out.push(format!("{}{}{}", &src[..at], flipped, &src[at + 1..]));
    }
    // Two values swapped (each moved to another key).
    let encs = enc_strings(src);
    if encs.len() >= 2 && encs[0] != encs[1] {
        out.push(
            src.replacen(&encs[0], "\u{0}", 1)
                .replacen(&encs[1], &encs[0], 1)
                .replacen('\u{0}', &encs[1], 1),
        );
    }
    // A changed timestamp, a truncated file.
    out.push(src.replace("lastmodified", "lastmodified_x"));
    out.push(src[..src.len() / 2].to_string());
    out
}

#[test]
fn error_messages_hold_no_values() {
    for name in corpus(&[".yaml", ".json", ".env"]) {
        let src = read("encrypted", &name);
        let format = format_of(&name);
        let plain = SopsFile::parse(format, &src)
            .unwrap()
            .decrypt(&test_identity())
            .unwrap();
        let mut secrets = Vec::new();
        texts(&plain.tree, &mut secrets);
        secrets.retain(|s| s.len() >= 6);
        let mut errors = Vec::new();
        for bad in corruptions(&src) {
            match SopsFile::parse(format, &bad) {
                Err(e) => errors.push(e.to_string()),
                Ok(file) => {
                    if let Err(e) = file.decrypt(&test_identity()) {
                        errors.push(e.to_string());
                    }
                }
            }
        }
        let other = age::x25519::Identity::generate();
        errors.push(
            SopsFile::parse(format, &src)
                .unwrap()
                .decrypt(&other)
                .unwrap_err()
                .to_string(),
        );
        assert!(errors.len() >= 3, "{name}: {errors:?}");
        for e in &errors {
            for s in &secrets {
                assert!(!e.contains(s.as_str()), "{name}: `{e}` holds `{s}`");
            }
        }
    }
}

#[test]
fn mac_only_flag_injection_is_detected() {
    // Turning on mac_only_encrypted and adding a plaintext key must not pass
    // the MAC check: sops seeds the MAC differently in that mode.
    let text = encrypted("basic.yaml", &[]).to_string();
    let tampered = text
        .replacen("sops:\n", "evil_unencrypted: injected\nsops:\n", 1)
        .replacen(
            "    lastmodified:",
            "    mac_only_encrypted: true\n    lastmodified:",
            1,
        );
    let file = SopsFile::parse(Format::Yaml, &tampered).unwrap();
    assert!(file.metadata.rules.mac_only_encrypted);
    assert!(matches!(
        file.decrypt(&test_identity()),
        Err(Error::MacMismatch)
    ));
}

#[test]
fn undecryptable_comment_is_kept() {
    // Comments aren't covered by the MAC; like sops, a comment that doesn't
    // decrypt (here: moved to another map) is kept as it is.
    let src = read("encrypted", "comments.yaml");
    let line = src
        .lines()
        .find(|l| l.starts_with("    #ENC["))
        .unwrap()
        .to_string();
    let moved = src.replacen(&format!("{line}\n"), "", 1).replacen(
        "other:",
        &format!("{}\nother:", line.trim_start()),
        1,
    );
    let file = SopsFile::parse(Format::Yaml, &moved).unwrap();
    let plain = file.decrypt(&test_identity()).unwrap();
    assert!(plain.to_string().contains(line.trim_start()));
}

#[test]
fn plain_doc_debug_hides_values() {
    let doc = PlainDoc::parse(Format::Yaml, "password: hunter2-secret\n").unwrap();
    let debug = format!("{doc:?}");
    assert!(!debug.contains("hunter2-secret"), "{debug}");
}
