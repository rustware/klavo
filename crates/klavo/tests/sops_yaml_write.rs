mod common;

use klavo::Error;
use klavo::config::{Group, Klavo, Machine, Person, SopsYaml};
use klavo::key::Salt;
use similar::{ChangeTag, TextDiff};

const ANA_SSH: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE5FILRuF53fJ5yBd4DN7ciXXw4OT2o8RxxfpB9bjOJM";
const ANA: &str = "age1sj79jep4d8n7wkgvu7j0rxyc7x7xad8dwqztux9y4esk9458adws0vmxnw";
const BEN: &str = "age1lnn4jyawqaqn6cytq3lqdfymkwut8nyqft9e298p5hwfemyr9elq2gqlnj";
const CI: &str = "age1rm2z6mgea80pcsmw8rxh6yhefltseecr3v39lstv9u8u5vrumvhssw4mgl";

fn fixture(name: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/sops_yaml")
            .join(name),
    )
    .unwrap()
}

/// ana alone, in `default` covering `secrets/**`.
fn ana_default() -> Klavo {
    let mut k = Klavo::new();
    k.add_person(Person {
        salt: Some(Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap()),
        name: "ana".into(),
        ssh: ANA_SSH.into(),
        age: ANA.into(),
        proof: None,
    })
    .unwrap();
    k.add_group(Group {
        name: "default".into(),
        paths: vec!["secrets/**".into()],
        members: vec!["ana".into()],
    })
    .unwrap();
    k
}

/// (removed lines, added lines) between two texts.
fn changes(before: &str, after: &str) -> (Vec<String>, Vec<String>) {
    let mut removed = Vec::new();
    let mut added = Vec::new();
    for c in TextDiff::from_lines(before, after).iter_all_changes() {
        let line = c.value().trim_end_matches('\n').to_string();
        match c.tag() {
            ChangeTag::Delete => removed.push(line),
            ChangeTag::Insert => added.push(line),
            ChangeTag::Equal => {}
        }
    }
    (removed, added)
}

#[test]
fn new_file_exact() {
    assert_eq!(
        SopsYaml::new_file(&ana_default()).unwrap(),
        fixture("write/new.expected.yaml")
    );
    let blank = SopsYaml::parse("").unwrap();
    assert_eq!(
        blank.with_klavo(&ana_default()).unwrap(),
        fixture("write/new.expected.yaml")
    );
}

#[test]
fn adopt_exact() {
    let before = fixture("write/adopt.before.yaml");
    let out = SopsYaml::parse(&before)
        .unwrap()
        .with_klavo(&ana_default())
        .unwrap();
    assert_eq!(out, fixture("write/adopt.expected.yaml"));
    let (removed, _) = changes(&before, &out);
    assert!(removed.is_empty(), "{removed:?}");
}

#[test]
fn grant_changes_only_intended_lines() {
    let before = fixture("managed.yaml");
    let s = SopsYaml::parse(&before).unwrap();
    let mut k = s.klavo().unwrap().clone();
    k.grant("ben", "staging").unwrap();
    let after = s.with_klavo(&k).unwrap();
    let (removed, added) = changes(&before, &after);
    assert_eq!(removed, [format!("      {CI}")]);
    assert_eq!(
        added,
        [
            "        - ben".to_string(),
            format!("      {CI},"),
            format!("      {BEN}"),
        ]
    );
    assert_eq!(SopsYaml::parse(&after).unwrap().klavo(), Some(&k));
}

#[test]
fn remove_group_drops_its_rules() {
    let before = fixture("managed.yaml");
    let s = SopsYaml::parse(&before).unwrap();
    let mut k = s.klavo().unwrap().clone();
    k.remove_group("prod").unwrap();
    let after = s.with_klavo(&k).unwrap();
    let (removed, added) = changes(&before, &after);
    assert!(added.is_empty(), "{added:?}");
    assert_eq!(removed.len(), 12, "{removed:?}");
    assert!(removed.iter().all(|l| !l.contains("everything else")));
    let new = SopsYaml::parse(&after).unwrap();
    assert_eq!(new.rules().len(), 2);
    assert!(new.generated_up_to_date());
}

#[test]
fn idempotent() {
    for name in [
        "managed.yaml",
        "write/adopt.expected.yaml",
        "write/new.expected.yaml",
    ] {
        let text = fixture(name);
        let s = SopsYaml::parse(&text).unwrap();
        let k = s.klavo().unwrap().clone();
        assert_eq!(s.with_klavo(&k).unwrap(), text, "{name}");
    }
}

#[test]
fn crlf_kept() {
    let before = fixture("plain.yaml").replace('\n', "\r\n");
    let out = SopsYaml::parse(&before)
        .unwrap()
        .with_klavo(&ana_default())
        .unwrap();
    assert!(out.ends_with("\r\n"));
    assert_eq!(out.matches('\n').count(), out.matches("\r\n").count());
    for line in before.split("\r\n").filter(|l| !l.is_empty()) {
        assert!(out.contains(&format!("{line}\r\n")), "{line}");
    }
}

#[test]
fn no_trailing_newline_kept() {
    let before = fixture("plain.yaml");
    let before = before.trim_end_matches('\n');
    let out = SopsYaml::parse(before)
        .unwrap()
        .with_klavo(&ana_default())
        .unwrap();
    assert!(!out.ends_with('\n'));
    assert!(out.ends_with(&format!(
        "      - {}",
        "age1u69qe8vxc932u2hf2d4uf7z4hxddah2ml93yc3ghya7y0j6zsa9q8r4q0d"
    )));
}

#[test]
fn empty_flow_rules_replaced() {
    let out = SopsYaml::parse("creation_rules: []\n")
        .unwrap()
        .with_klavo(&ana_default())
        .unwrap();
    let s = SopsYaml::parse(&out).unwrap();
    assert_eq!(s.rules().len(), 1);
    assert!(s.generated_up_to_date());
    assert!(out.contains("creation_rules:\n  - path_regex:"), "{out}");
}

#[test]
fn null_rules_replaced() {
    let out = SopsYaml::parse("creation_rules:\n")
        .unwrap()
        .with_klavo(&ana_default())
        .unwrap();
    assert_eq!(SopsYaml::parse(&out).unwrap().rules().len(), 1);
}

#[test]
fn nonempty_flow_rules_refused() {
    let r = SopsYaml::parse(&format!("creation_rules: [{{age: {BEN}}}]\n"))
        .unwrap()
        .with_klavo(&ana_default());
    assert!(matches!(r, Err(Error::FlowRules)), "{r:?}");
}

#[test]
fn no_creation_rules_appended() {
    let before = "stores:\n  yaml:\n    indent: 2\n";
    let out = SopsYaml::parse(before)
        .unwrap()
        .with_klavo(&ana_default())
        .unwrap();
    assert!(
        out.contains("\nstores:\n  yaml:\n    indent: 2\n\ncreation_rules:\n  - path_regex: "),
        "{out}"
    );
}

#[test]
fn edit_check_catches_broken_alias() {
    let mut k = ana_default();
    k.add_machine(Machine {
        name: "ci".into(),
        age: CI.into(),
    })
    .unwrap();
    let text = SopsYaml::new_file(&k)
        .unwrap()
        .replace(&format!("age: {CI}"), &format!("age: &ci {CI}"))
        + "  - path_regex: ^ops/\n    age: *ci\n";
    let s = SopsYaml::parse(&text).unwrap();
    let r = s.with_klavo(s.klavo().unwrap());
    assert!(matches!(r, Err(Error::EditCheck { .. })), "{r:?}");
}

#[test]
fn invalid_model_refused() {
    let mut k = ana_default();
    k.groups[0].members.push("zed".into());
    let r = SopsYaml::parse("").unwrap().with_klavo(&k);
    assert!(matches!(r, Err(Error::UnknownMember { .. })));
}

// Final review fixes.

#[test]
fn lone_cr_does_not_panic() {
    for text in [
        format!("creation_rules:\r  - age: {BEN}\r"),
        format!("# a\r# b\ncreation_rules:\n  - age: {BEN}\n"),
        format!("creation_rules:\n  # a\r  # b\n  - age: {BEN}\n"),
    ] {
        let s = SopsYaml::parse(&text).unwrap();
        let out = s.with_klavo(&ana_default()).unwrap();
        let new = SopsYaml::parse(&out).unwrap();
        assert_eq!(new.rules().last().unwrap().age, [BEN], "{text:?}");
    }
}

#[test]
fn adopt_with_document_start_directive_or_bom() {
    let rules = format!("creation_rules:\n  - age: {BEN}\n");
    for (prefix, keep) in [
        ("---\n", "---\n"),
        ("%YAML 1.2\n---\n", "%YAML 1.2\n---\n"),
        ("\u{feff}", "\u{feff}"),
        ("\u{feff}---\n", "\u{feff}---\n"),
    ] {
        let text = format!("{prefix}{rules}");
        let out = SopsYaml::parse(&text)
            .unwrap()
            .with_klavo(&ana_default())
            .unwrap();
        assert!(
            out.starts_with(&format!("{keep}# Managed by Klavo")),
            "{prefix:?}: {out}"
        );
    }
}

#[test]
fn comment_between_generated_and_unmanaged_kept() {
    let before = fixture("managed.yaml").replace(
        "  # everything else\n",
        "  # Production: ask ops first\n\n  # everything else\n",
    );
    let s = SopsYaml::parse(&before).unwrap();
    let mut k = s.klavo().unwrap().clone();
    k.grant("ben", "staging").unwrap();
    let after = s.with_klavo(&k).unwrap();
    assert!(after.contains("  # Production: ask ops first\n"), "{after}");
}

#[test]
fn trailing_comment_after_generated_kept() {
    let managed = fixture("managed.yaml");
    let cut = managed.find("  # everything else\n").unwrap();
    let before = format!("{}    # - path_regex: ^old/ (disabled)\n", &managed[..cut]);
    let s = SopsYaml::parse(&before).unwrap();
    let k = s.klavo().unwrap().clone();
    let after = s.with_klavo(&k).unwrap();
    assert!(
        after.contains("# - path_regex: ^old/ (disabled)"),
        "{after}"
    );
}

#[test]
fn numeric_member_in_klavo_section_refused() {
    let text = fixture("managed.yaml").replace("        - ci\n", "        - 007\n");
    let r = SopsYaml::parse(&text);
    assert!(matches!(r, Err(Error::SopsYaml { .. })), "{r:?}");
}

#[test]
fn salt_is_written_between_age_and_proof() {
    let mut k = ana_default();
    k.people[0].proof = Some("U1NIU0lHAAAA".into());
    let text = SopsYaml::new_file(&k).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.trim_start().starts_with("age: age1"))
        .unwrap();
    assert_eq!(lines[at + 1], "      salt: \"AAECAwQFBgcICQoLDA0ODw\"");
    assert_eq!(lines[at + 2], "      proof: U1NIU0lHAAAA");
    let back = SopsYaml::parse(&text).unwrap();
    assert_eq!(back.klavo().unwrap(), &k);
}

/// A salt is written quoted, so YAML can't read it as anything but the
/// same text.
#[test]
fn salt_is_quoted() {
    let mut k = ana_default();
    let salt = Salt::parse("-_-_-_-_-_-_-_-_-_-_-A").unwrap();
    k.people[0].salt = Some(salt.clone());
    let text = SopsYaml::new_file(&k).unwrap();
    assert!(
        text.contains("      salt: \"-_-_-_-_-_-_-_-_-_-_-A\"\n"),
        "{text}"
    );
    let back = SopsYaml::parse(&text).unwrap();
    assert_eq!(back.klavo().unwrap().people[0].salt, Some(salt));
}

fn with_selectors(before: &str, group: &str, lines: &str) -> String {
    before.replacen(
        &format!("klavo_group: {group}\n"),
        &format!("klavo_group: {group}\n{lines}"),
        1,
    )
}

fn staging_rules(text: &str) -> Vec<klavo::sops::format::Rules> {
    SopsYaml::parse(text)
        .unwrap()
        .rules()
        .iter()
        .filter(|r| r.group.as_deref() == Some("staging"))
        .map(|r| r.rules.clone())
        .collect()
}

#[test]
fn awkward_selectors_are_written_so_sops_reads_them() {
    for (line, value) in [
        ("encrypted_regex: \"^a\\x01b$\"", "^a\u{1}b$"),
        (
            "unencrypted_regex: \"it's # not: a comment\"",
            "it's # not: a comment",
        ),
    ] {
        let before = with_selectors(
            &fixture("managed.yaml"),
            "staging",
            &format!("    {line}\n"),
        );
        let s = SopsYaml::parse(&before).unwrap();
        let want = staging_rules(&before);
        assert!(
            format!("{:?}", want[0]).contains(&format!("{value:?}")),
            "{want:?}"
        );
        let mut k = s.klavo().unwrap().clone();
        k.grant("ben", "staging").unwrap();
        let after = s.with_klavo(&k).unwrap();
        assert_eq!(staging_rules(&after), want);
        assert!(
            !after.chars().any(|c| c.is_control() && c != '\n'),
            "{after:?}"
        );

        // The real sops accepts the file and applies the selector.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".sops.yaml"), &after).unwrap();
        std::fs::create_dir_all(dir.path().join("secrets/staging")).unwrap();
        std::fs::write(dir.path().join("secrets/staging/a.yaml"), "k: v\n").unwrap();
        let out = std::process::Command::new(common::sops_path())
            .current_dir(dir.path())
            .args(["encrypt", "secrets/staging/a.yaml"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn a_leftover_rule_of_a_removed_group_gives_nothing_to_a_new_group() {
    let before = fixture("managed.yaml").replacen(
        "  # everything else\n",
        &format!(
            "  - klavo_group: qa\n    unencrypted_regex: .*\n    age: {ANA}\n  # everything else\n"
        ),
        1,
    );
    let s = SopsYaml::parse(&before).unwrap();
    let mut k = s.klavo().unwrap().clone();
    k.add_group(Group {
        name: "qa".into(),
        paths: vec!["qa/**".into()],
        members: vec!["ana".into()],
    })
    .unwrap();
    let after = SopsYaml::parse(&s.with_klavo(&k).unwrap()).unwrap();
    let qa = after
        .rules()
        .iter()
        .find(|r| r.group.as_deref() == Some("qa"))
        .unwrap();
    assert_eq!(qa.rules, klavo::sops::format::Rules::default());
}

#[test]
fn each_path_of_a_group_keeps_its_own_selectors() {
    let before = fixture("managed.yaml")
        .replacen(
            "klavo_group: prod\n",
            "klavo_group: prod\n    encrypted_regex: ^one$\n",
            1,
        )
        .replacen(
            "klavo_group: prod\n    age",
            "klavo_group: prod\n    mac_only_encrypted: true\n    age",
            1,
        );
    let s = SopsYaml::parse(&before).unwrap();
    let prod = |s: &SopsYaml| -> Vec<klavo::sops::format::Rules> {
        s.rules()
            .iter()
            .filter(|r| r.group.as_deref() == Some("prod"))
            .map(|r| r.rules.clone())
            .collect()
    };
    let want = prod(&s);
    assert_eq!(want.len(), 2);
    assert_ne!(want[0], want[1]);
    let mut k = s.klavo().unwrap().clone();
    k.grant("ben", "prod").unwrap();
    let after = SopsYaml::parse(&s.with_klavo(&k).unwrap()).unwrap();
    assert_eq!(prod(&after), want);
}
