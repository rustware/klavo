use klavo::Error;
use klavo::config::{Group, Klavo, Machine, Person, SopsYaml};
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
        name: "ana".into(),
        ssh: ANA_SSH.into(),
        age: ANA.into(),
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
