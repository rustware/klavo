//! Reading who can open a file, and with which rules, from real `sops` output.
//! The fixtures in `tests/metadata/` are described in its README.

use klavo::sops::format::{Error, Format, Metadata, Rules};
use std::path::{Path, PathBuf};

const KEY_ONE: &str = "age19knczmy3u95jdm3x3g2ghhr70ec4g75y5dd3artc2e0cnw40sazsdpxtem";
const KEY_TWO: &str = "age1rzg9nf5epv8csjq29fdg4ym77jm2kq5ffsa660q4naq2k0lddfws0hl4pl";

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/metadata")
        .join(name);
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn metadata_reads_all_five_formats() {
    let selected = Rules {
        encrypted_regex: Some("^(A|B)$".into()),
        ..Rules::default()
    };
    for (name, format, rules) in [
        ("sample.yaml", Format::Yaml, &selected),
        ("sample.json", Format::Json, &selected),
        ("sample.env", Format::Dotenv, &selected),
        ("sample.ini", Format::Ini, &selected),
        // sops stores no rules for a whole-file (binary) store.
        ("sample.key", Format::Binary, &Rules::default()),
    ] {
        assert_eq!(Format::from_path(Path::new(name)), format, "{name}");
        let meta = Metadata::read(format, &fixture(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let recipients: Vec<&str> = meta.age.iter().map(|a| a.recipient.as_str()).collect();
        assert_eq!(recipients, [KEY_ONE, KEY_TWO], "{name}");
        assert_eq!(&meta.rules, rules, "{name}");
        assert!(meta.age_only(), "{name}");
        assert_eq!(meta.version, "3.13.3", "{name}");
        assert!(meta.mac.starts_with("ENC[AES256_GCM,"), "{name}");
        assert!(
            meta.age.iter().all(|a| a.enc.starts_with("-----BEGIN AGE")),
            "{name}"
        );
    }
}

#[test]
fn ini_without_sops_section_has_no_metadata() {
    for text in ["[db]\npassword = x\n", "", "password = x\n"] {
        assert!(
            matches!(Metadata::read(Format::Ini, text), Err(Error::NoMetadata)),
            "{text:?}"
        );
    }
}

#[test]
fn binary_that_is_not_sops_json_has_no_metadata() {
    for text in ["hello\n", "{\"a\": 1}\n", "{\"sops\": 1}\n", "[1]\n"] {
        assert!(
            matches!(Metadata::read(Format::Binary, text), Err(Error::NoMetadata)),
            "{text:?}"
        );
    }
}

#[test]
fn ini_other_key_sections_are_reported() {
    let text = fixture("sample.ini").replace(
        "encrypted_regex ",
        "kms__list_0__map_arn       = arn:aws:kms:x\nencrypted_regex ",
    );
    let meta = Metadata::read(Format::Ini, &text).unwrap();
    assert!(!meta.age_only());
    assert_eq!(meta.non_age, ["kms"]);
}

/// sops's HuaweiCloud KMS keys are keys sops would reach for too.
#[test]
fn huaweicloud_kms_keys_are_other_keys() {
    let text = fixture("sample.ini").replace(
        "encrypted_regex ",
        "hckms__list_0__map_key_id  = eu-west-0:x\nencrypted_regex ",
    );
    let meta = Metadata::read(Format::Ini, &text).unwrap();
    assert_eq!(meta.non_age, ["hckms"]);
}

#[test]
fn from_path_follows_sops() {
    for (name, format) in [
        ("a.yaml", Format::Yaml),
        ("a.YML", Format::Binary),
        (".env", Format::Dotenv),
        ("x.env.production", Format::Binary),
        ("a.ini", Format::Ini),
        ("a.key", Format::Binary),
        ("dir/a.json", Format::Json),
        ("noextension", Format::Binary),
    ] {
        assert_eq!(Format::from_path(Path::new(name)), format, "{name}");
    }
}

#[test]
fn ini_default_rules_and_quoted_regex_read_back_exactly() {
    let default = Metadata::read(Format::Ini, &fixture("default.ini")).unwrap();
    assert_eq!(default.rules, Rules::sops_default());
    let hash = Metadata::read(Format::Ini, &fixture("hash.ini")).unwrap();
    assert_eq!(hash.rules.encrypted_regex.as_deref(), Some("^(A#B|C)$"));
    assert_eq!(hash.rules.unencrypted_suffix, None);
}

/// `sample.ini` with `lines` added to its `[sops]` section.
fn ini_with(lines: &str) -> String {
    let text =
        fixture("sample.ini").replace("encrypted_regex ", &format!("{lines}\nencrypted_regex "));
    assert!(text.contains(lines));
    text
}

/// sops reads INI keys with `=` or `:`, and matches the metadata's names in
/// any letter case, so all of these make it reach for another kind of key.
#[test]
fn ini_other_keys_in_any_spelling_are_other_keys() {
    for lines in [
        "KMS__list_0__map_arn = arn:aws:kms:x",
        "Kms__list_0__map_arn = arn:aws:kms:x",
        "kms__list_0__map_arn: arn:aws:kms:x",
        "hc_vault__list_0__map_vault_address = https://vault.example",
        "GCP_KMS__list_0__map_resource_id: projects/x",
        "Azure_KV__list_0__map_vault_url = https://x.vault.azure.net",
        "key_groups__list_0__map_age__list_0__map_recipient = age1x",
        "future_kms__list_0__map_id = x",
        "pgp: ABCD",
    ] {
        let meta = Metadata::read(Format::Ini, &ini_with(lines)).unwrap();
        assert!(!meta.age_only(), "{lines}");
    }
}

/// An age recipient written in another case or with `:` is still read.
#[test]
fn ini_age_keys_in_any_spelling_are_recipients() {
    let lines = "AGE__list_2__map_recipient: age1hidden\nAge__List_2__Map_Enc = x\\ny";
    let meta = Metadata::read(Format::Ini, &ini_with(lines)).unwrap();
    let recipients: Vec<&str> = meta.age.iter().map(|a| a.recipient.as_str()).collect();
    assert_eq!(recipients, [KEY_ONE, KEY_TWO, "age1hidden"]);
    assert!(meta.age_only());
}

/// Like sops, the last of a repeated key counts.
#[test]
fn ini_repeated_keys_count_the_last_one() {
    let lines = "age__list_0__map_recipient = age1second\nencrypted_regex = ^C$";
    let text = fixture("sample.ini").replace("lastmodified ", &format!("{lines}\nlastmodified "));
    let meta = Metadata::read(Format::Ini, &text).unwrap();
    assert_eq!(meta.age[0].recipient, "age1second");
    assert_eq!(meta.rules.encrypted_regex.as_deref(), Some("^C$"));
}

/// A section of keys Klavo doesn't know may hold the data key, in any
/// format.
#[test]
fn unknown_key_sections_are_other_keys() {
    let text =
        fixture("sample.yaml").replace("sops:\n", "sops:\n    future_kms:\n        - id: x\n");
    let meta = Metadata::read(Format::Yaml, &text).unwrap();
    assert!(!meta.age_only());
    let text = fixture("sample.yaml").replace("sops:\n", "sops:\n    future_note: hello\n");
    assert!(Metadata::read(Format::Yaml, &text).unwrap().age_only());
}

/// Each of these files lists an AWS KMS key that sops reads, written so
/// that a reader which doesn't parse INI the way sops does would miss it.
/// See `tests/metadata/README.md`.
#[test]
fn ini_keys_hidden_from_a_careless_reader_are_found() {
    let missed = [
        // A later `[SOPS]` section, which sops reads as data, empties them.
        "hidden-by-section.ini",
        // The emptying lines are inside a `"""` value for sops.
        "hidden-by-triple-quote.ini",
        // The emptying line continues the line before it for sops.
        "hidden-by-continuation.ini",
        // A second `[sops]` header with a comment after it.
        "hidden-by-header-comment.ini",
        // An unclosed backtick value carries `[db2]` and the KMS lines.
        "hidden-by-backtick.ini",
        // A byte order mark before the real `[sops]`, and a fake one in a
        // backtick value.
        "hidden-by-bom.ini",
        // The same, with a quoted key holding `=` opening a `"""` value.
        "hidden-by-quoted-key.ini",
    ]
    .into_iter()
    .filter(|name| {
        Metadata::read(Format::Ini, &fixture(name))
            .unwrap()
            .age_only()
    })
    .collect::<Vec<_>>();
    assert!(missed.is_empty(), "read as age-only: {missed:?}");
}

/// An empty later copy of a key never clears an earlier one that holds
/// something; values Klavo uses still take the last copy.
#[test]
fn ini_an_empty_copy_never_clears_another_key() {
    let lines = "kms__list_0__map_arn = arn:aws:kms:x\nkms__list_0__map_arn =";
    let text = fixture("sample.ini").replace("lastmodified ", &format!("{lines}\nlastmodified "));
    assert!(!Metadata::read(Format::Ini, &text).unwrap().age_only());
}

/// sops matches section names exactly: `[SOPS]` is data, not metadata.
#[test]
fn ini_sops_section_name_is_exact() {
    let text =
        "[db]\nA = 1\n\n[SOPS]\nage__list_0__map_recipient = age1x\nlastmodified = t\nmac = m\n";
    assert!(matches!(
        Metadata::read(Format::Ini, text),
        Err(Error::NoMetadata)
    ));
}

/// Values sops writes on one line in quotes, for text holding a backtick,
/// `#` or `;`, read the same either way; a comment never goes on to the
/// next line.
#[test]
fn ini_closed_quoted_values_are_plain_lines() {
    let text =
        fixture("sample.ini").replace("C = three", "C = \"\"\"a`b\"\"\"\nD = `a#b;c`\n; a note \\");
    assert!(text.contains("D = `a#b;c`"));
    assert!(Metadata::read(Format::Ini, &text).unwrap().age_only());
}

/// A file whose only problem is INI syntax Klavo can't check says so,
/// apart from files that list other keys.
#[test]
fn ini_syntax_klavo_cant_check_is_told_apart() {
    let unclear = fixture("sample.ini").replace("C = three", "C = `three\nlines`");
    let meta = Metadata::read(Format::Ini, &unclear).unwrap();
    assert!(!meta.age_only());
    assert!(meta.unchecked_syntax_only());
    let kms = fixture("sample.ini").replace(
        "encrypted_regex ",
        "kms__list_0__map_arn = arn:aws:kms:x\nencrypted_regex ",
    );
    assert!(
        !Metadata::read(Format::Ini, &kms)
            .unwrap()
            .unchecked_syntax_only()
    );
}

/// sops matches the fields of an age entry in any letter case.
#[test]
fn age_fields_match_in_any_letter_case() {
    let variants = [
        (
            Format::Yaml,
            fixture("sample.yaml").replacen("recipient:", "Recipient:", 1),
        ),
        (
            Format::Yaml,
            fixture("sample.yaml").replacen("- enc:", "- ENC:", 1),
        ),
        (
            Format::Json,
            fixture("sample.json").replacen("\"recipient\"", "\"Recipient\"", 1),
        ),
        (
            Format::Dotenv,
            fixture("sample.env").replace("map_recipient=", "map_RECIPIENT="),
        ),
    ];
    for (format, text) in variants {
        let meta = Metadata::read(format, &text).unwrap();
        let recipients: Vec<&str> = meta.age.iter().map(|a| a.recipient.as_str()).collect();
        assert_eq!(recipients, [KEY_ONE, KEY_TWO], "{format:?}");
        assert!(meta.age_only(), "{format:?}");
    }
}

/// An age entry that lacks a field is never skipped: sops would still read it.
#[test]
fn incomplete_age_entry_fails_closed() {
    let yaml: String = fixture("sample.yaml")
        .lines()
        .enumerate()
        .filter(|(i, _)| *i != 13)
        .map(|(_, l)| format!("{l}\n"))
        .collect();
    assert!(Metadata::read(Format::Yaml, &yaml).is_err());

    let env: String = fixture("sample.env")
        .lines()
        .filter(|l| !l.starts_with("sops_age__list_0__map_recipient="))
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(Metadata::read(Format::Dotenv, &env).is_err());

    let ini: String = fixture("sample.ini")
        .lines()
        .filter(|l| !l.starts_with("age__list_1__map_recipient"))
        .map(|l| format!("{l}\n"))
        .collect();
    let meta = Metadata::read(Format::Ini, &ini).unwrap();
    assert!(!meta.age_only());
}

/// sops reads U+0085, U+2028 and U+2029 as line breaks, so a comment can
/// hide a key from a reader that doesn't.
#[test]
fn yaml_line_breaks_sops_reads_are_refused() {
    for c in ['\u{85}', '\u{2028}', '\u{2029}'] {
        let hidden =
            format!("    # note{c}    hc_vault:{c}        - vault_address: http://127.0.0.1:1/\n");
        let text = fixture("sample.yaml").replace("sops:\n", &format!("sops:\n{hidden}"));
        match Metadata::read(Format::Yaml, &text) {
            Err(Error::Parse { message, .. }) => {
                assert!(
                    message.contains(&format!("U+{:04X}", c as u32)),
                    "{message}"
                )
            }
            other => panic!("{c:?}: {other:?}"),
        }
    }
}

#[test]
fn decrypted_yaml_may_hold_line_separators() {
    assert!(klavo::sops::format::PlainDoc::parse(Format::Yaml, "a: \"x\u{2028}y\"\n").is_ok());
}
