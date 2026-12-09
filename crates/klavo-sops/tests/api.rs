//! The public API: reading plaintext documents and SOPS files.

mod common;

use common::read;
use klavo_sops::{Error, Format, PlainDoc, SopsFile};

#[test]
fn plain_doc_refuses_encrypted_file() {
    let text = read("encrypted", "basic.yaml");
    assert!(PlainDoc::parse(Format::Yaml, &text).is_err());
}

#[test]
fn sops_file_reads_and_writes_back_unchanged() {
    for (name, format) in [
        ("basic.yaml", Format::Yaml),
        ("nested.json", Format::Json),
        ("basic.env", Format::Dotenv),
    ] {
        let src = read("encrypted", name);
        let file = SopsFile::parse(format, &src).unwrap();
        assert_eq!(file.to_string(), src, "{name}");
        assert!(!file.recipients().is_empty(), "{name}");
    }
}

#[test]
fn parse_plain_file_is_no_metadata() {
    let err = SopsFile::parse(Format::Yaml, "a: 1\n").unwrap_err();
    assert!(matches!(err, Error::NoMetadata), "{err}");
}

#[test]
fn plain_doc_debug_hides_values() {
    let doc = PlainDoc::parse(Format::Yaml, "password: hunter2-secret\n").unwrap();
    let debug = format!("{doc:?}");
    assert!(!debug.contains("hunter2-secret"), "{debug}");
}
