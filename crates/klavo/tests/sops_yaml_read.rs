use klavo::Error;
use klavo::config::{SopsYaml, generated_rules};

const ANA: &str = "age1sj79jep4d8n7wkgvu7j0rxyc7x7xad8dwqztux9y4esk9458adws0vmxnw";
const BEN: &str = "age1lnn4jyawqaqn6cytq3lqdfymkwut8nyqft9e298p5hwfemyr9elq2gqlnj";
const CI: &str = "age1rm2z6mgea80pcsmw8rxh6yhefltseecr3v39lstv9u8u5vrumvhssw4mgl";
const OPS: &str = "age19yc6mv45nd86kd5fkjuu7rj0d2hk2pnarcxkz8wsjltaz79lj4us4p540a";
const OTHER: &str = "age1u69qe8vxc932u2hf2d4uf7z4hxddah2ml93yc3ghya7y0j6zsa9q8r4q0d";

fn fixture(name: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/sops_yaml")
            .join(name),
    )
    .unwrap()
}

fn load(name: &str) -> SopsYaml {
    SopsYaml::parse(&fixture(name)).unwrap()
}

#[test]
fn reads_age_both_forms() {
    let s = load("plain.yaml");
    assert_eq!(s.rules().len(), 2);
    assert_eq!(s.rules()[0].age, [BEN, CI]);
    assert_eq!(s.rules()[1].age, [ANA, OTHER]);
    assert_eq!(s.rules()[0].path_regex.as_deref(), Some(r"\.dev\.yaml$"));
    assert!(s.klavo().is_none());
    assert!(s.rules().iter().all(|r| r.group.is_none() && !r.other_keys));
}

#[test]
fn selectors_read() {
    let s = load("plain.yaml");
    let r = &s.rules()[1].rules;
    assert_eq!(r.encrypted_regex.as_deref(), Some("^(data|stringData)$"));
    assert!(r.mac_only_encrypted);
    assert_eq!(s.rules()[0].rules, klavo::sops::format::Rules::default());
}

#[test]
fn kms_rule_is_other_keys() {
    let s = load("kms.yaml");
    assert!(s.rules()[0].other_keys);
    assert!(s.rules()[1].other_keys);
    assert!(!s.rules()[2].other_keys);
    assert_eq!(s.rules()[2].path_regex, None);
}

#[test]
fn anchors_resolved() {
    let s = load("anchors.yaml");
    assert_eq!(s.rules()[0].age, [OPS]);
}

#[test]
fn managed_reads_model() {
    let s = load("managed.yaml");
    let k = s.klavo().unwrap();
    assert_eq!(k.people.len(), 2);
    assert_eq!(k.machines[0].name, "ci");
    assert_eq!(k.groups[1].paths, ["secrets/prod/**", "deploy/prod/*.yaml"]);
    let groups: Vec<Option<&str>> = s.rules().iter().map(|r| r.group.as_deref()).collect();
    assert_eq!(groups, [Some("staging"), Some("prod"), Some("prod"), None]);
    assert_eq!(s.rules()[0].age, [ANA, CI]);
    assert!(s.generated_up_to_date());
    assert_eq!(&s.rules()[..3], generated_rules(k).as_slice());
}

#[test]
fn rule_for_first_match() {
    let s = load("managed.yaml");
    let r = s.rule_for("secrets/staging/a.yaml").unwrap().unwrap();
    assert_eq!(r.group.as_deref(), Some("staging"));
    let r = s.rule_for("deploy/prod/x.yaml").unwrap().unwrap();
    assert_eq!(r.group.as_deref(), Some("prod"));
    let r = s.rule_for("x.yaml").unwrap().unwrap();
    assert_eq!(r.group, None);
    assert_eq!(r.age, [OTHER]);
    assert!(load("plain.yaml").rule_for("x.txt").unwrap().is_none());
}

#[test]
fn bad_member_is_error() {
    let r = SopsYaml::parse(&fixture("bad-member.yaml"));
    assert!(matches!(r, Err(Error::UnknownMember { ref name, .. }) if name == "zed"));
}

#[test]
fn parse_history_skips_only_the_overlap_check() {
    let text = fixture("managed.yaml").replacen(
        "  groups:\n",
        "  groups:\n    wide:\n      paths:\n        - \"**\"\n      members:\n        - ana\n",
        1,
    );
    assert!(text.contains("    wide:\n"));
    assert!(matches!(
        SopsYaml::parse(&text),
        Err(Error::GroupsOverlap { .. })
    ));
    let s = SopsYaml::parse_history(&text).unwrap();
    assert_eq!(s.klavo().unwrap().machines[0].name, "ci");
    assert!(SopsYaml::parse_history(&fixture("bad-member.yaml")).is_err());
}

#[test]
fn empty_file_no_rules() {
    let s = load("empty.yaml");
    assert!(s.rules().is_empty());
    assert!(s.klavo().is_none());
    let s = SopsYaml::parse("# just a comment\n").unwrap();
    assert!(s.rules().is_empty());
}

#[test]
fn bad_regex_named() {
    let s = SopsYaml::parse("creation_rules:\n  - path_regex: \"(\"\n    age: x\n").unwrap();
    assert!(matches!(
        s.rule_for("a"),
        Err(Error::BadRegex { index: 0, .. })
    ));
}

#[test]
fn stale_generated_detected() {
    let text = fixture("managed.yaml").replacen(
        &format!("klavo_group: prod\n    age: {ANA}"),
        &format!("klavo_group: prod\n    age: {BEN}"),
        1,
    );
    let s = SopsYaml::parse(&text).unwrap();
    assert!(!s.generated_up_to_date());
}

#[test]
fn unknown_klavo_field_refused() {
    let text = fixture("managed.yaml").replace("  version: 1\n", "  version: 1\n  owner: ana\n");
    assert!(matches!(
        SopsYaml::parse(&text),
        Err(Error::SopsYaml { .. })
    ));
}

#[test]
fn not_yaml_is_error() {
    assert!(matches!(
        SopsYaml::parse("creation_rules: [\n"),
        Err(Error::SopsYaml { .. })
    ));
}

fn with_salt(line: &str) -> String {
    let text = fixture("managed.yaml");
    let at = text.find("      age:").expect("an entry with an age line");
    let end = at + text[at..].find('\n').unwrap() + 1;
    let mut out = text.clone();
    out.insert_str(end, &format!("{line}\n"));
    out
}

#[test]
fn salt_is_read() {
    let k = SopsYaml::parse(&with_salt("      salt: AAECAwQFBgcICQoLDA0ODw"))
        .unwrap()
        .klavo()
        .unwrap()
        .clone();
    let salts: Vec<_> = k.people.iter().map(|p| p.salt.clone()).collect();
    assert_eq!(
        salts[0].as_ref().map(|s| s.as_str()),
        Some("AAECAwQFBgcICQoLDA0ODw")
    );
    // The other entries have none.
    assert!(salts[1..].iter().all(Option::is_none), "{salts:?}");
    let plain = SopsYaml::parse(&fixture("managed.yaml")).unwrap();
    assert!(
        plain
            .klavo()
            .unwrap()
            .people
            .iter()
            .all(|p| p.salt.is_none())
    );
}

#[test]
fn malformed_salt_is_refused_by_name() {
    let text = with_salt("      salt: abc");
    let name = SopsYaml::parse(&fixture("managed.yaml"))
        .unwrap()
        .klavo()
        .unwrap()
        .people[0]
        .name
        .clone();
    let err = SopsYaml::parse(&text).unwrap_err().to_string();
    assert!(err.contains(&name), "{err}");
    assert!(
        err.contains(&format!(
            "klavo.people.{name}.salt isn't a Klavo salt (22 characters of base64url): restore that line if you have an earlier copy of .sops.yaml (git's history may have one), which keeps {name}'s age key; otherwise delete the line, then {name} runs `klavo onboard` to list a new one"
        )),
        "{err}"
    );
}

/// The way out the error names works: without the bad `salt:` line the
/// file loads, and the entry needs onboarding.
#[test]
fn deleting_a_malformed_salt_line_loads_the_entry_unproven() {
    let bad = with_salt("      salt: abc");
    assert!(SopsYaml::parse(&bad).is_err());
    let fixed: String = bad
        .lines()
        .filter(|l| l.trim() != "salt: abc")
        .map(|l| format!("{l}\n"))
        .collect();
    let k = SopsYaml::parse(&fixed).unwrap().klavo().unwrap().clone();
    let person = &k.people[0];
    assert_eq!(person.salt, None);
    assert!(!person.proven(), "{person:?}");
    assert!(k.unproven().contains(&person.name), "{:?}", k.unproven());
}

#[test]
fn line_breaks_sops_reads_are_refused() {
    let original = fixture("managed.yaml");
    let text = original.replace(
        "  # everything else\n",
        "  # everything else\u{2028}  - path_regex: .*\n",
    );
    let line = text
        .lines()
        .position(|l| l.contains("# everything else"))
        .unwrap()
        + 1;
    match SopsYaml::parse(&text) {
        Err(Error::SopsYaml {
            line: Some(n),
            reason,
        }) => {
            assert_eq!(n, line);
            assert!(reason.contains("U+2028"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
}
