mod common;

use common::fake_agent::seeded_key;
use klavo::Error;
use klavo::agent::AgentKey;
use klavo::config::{Group, Klavo, Machine, Person};
use klavo::key::Salt;

fn ssh(seed: u8) -> String {
    let k = seeded_key(seed);
    AgentKey {
        blob: k.public_key().to_bytes().unwrap(),
        comment: String::new(),
    }
    .public_line()
}

fn age_key() -> String {
    age::x25519::Identity::generate().to_public().to_string()
}

fn person(name: &str, seed: u8) -> Person {
    Person {
        salt: Some(Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap()),
        name: name.into(),
        ssh: ssh(seed),
        age: age_key(),
        proof: None,
    }
}

#[test]
fn proven_needs_a_salt() {
    let key = seeded_key(1);
    let age = age_key();
    let mut p = person("ana", 1);
    p.ssh = ssh(1);
    p.age = age.clone();
    let salt = Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap();
    p.proof = Some(common::fake_agent::proof(&key, &age, &salt));
    p.salt = None;
    assert!(!p.proven());
    p.salt = Some(salt);
    assert!(p.proven());
}

/// The proof covers the salt: an entry whose salt was changed isn't
/// proven, though its SSH key, age key and proof are as they were.
#[test]
fn proven_needs_the_salt_the_proof_signs() {
    let key = seeded_key(1);
    let age = age_key();
    let mut p = person("ana", 1);
    p.ssh = ssh(1);
    p.age = age.clone();
    let salt = Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap();
    p.proof = Some(common::fake_agent::proof(&key, &age, &salt));
    p.salt = Some(Salt::generate());
    assert!(!p.proven());
}

fn group(name: &str, paths: &[&str], members: &[&str]) -> Group {
    Group {
        name: name.into(),
        paths: paths.iter().map(|s| s.to_string()).collect(),
        members: members.iter().map(|s| s.to_string()).collect(),
    }
}

/// ana, ben, machine ci; staging = [ana, ci], prod = [ana].
fn team() -> Klavo {
    let mut k = Klavo::new();
    k.add_person(person("ana", 1)).unwrap();
    k.add_person(person("ben", 2)).unwrap();
    k.add_machine(Machine {
        name: "ci".into(),
        age: age_key(),
    })
    .unwrap();
    k.add_group(group("staging", &["secrets/staging/**"], &["ana", "ci"]))
        .unwrap();
    k.add_group(group("prod", &["secrets/prod/**"], &["ana"]))
        .unwrap();
    k
}

#[test]
fn new_is_valid() {
    let k = Klavo::new();
    assert_eq!(k.version, 1);
    k.validate().unwrap();
}

#[test]
fn add_and_grant() {
    let mut k = team();
    k.grant("ben", "staging").unwrap();
    let ana = k.people[0].age.clone();
    let ben = k.people[1].age.clone();
    let ci = k.machines[0].age.clone();
    assert_eq!(k.recipients("staging"), [ana, ci, ben]);
    assert!(matches!(
        k.grant("ben", "staging"),
        Err(Error::AlreadyMember { .. })
    ));
}

#[test]
fn duplicate_name_across_people_and_machines() {
    let mut k = team();
    let r = k.add_machine(Machine {
        name: "ana".into(),
        age: age_key(),
    });
    assert!(matches!(r, Err(Error::DuplicateName { ref name }) if name == "ana"));
}

#[test]
fn duplicate_age_key() {
    let mut k = team();
    let mut p = person("cara", 3);
    p.age = k.people[0].age.clone();
    assert!(matches!(k.add_person(p), Err(Error::DuplicateKey { .. })));
    let mut p = person("cara", 3);
    p.ssh = ssh(1);
    assert!(matches!(k.add_person(p), Err(Error::DuplicateKey { .. })));
}

#[test]
fn bad_names() {
    for name in [
        "Ana",
        "-x",
        "a b",
        "",
        &"a".repeat(33),
        "null",
        "true",
        "false",
        "007",
        "1e3",
        "0x1f",
        "1_0",
        "_a",
    ] {
        let mut k = team();
        let r = k.add_person(person(name, 3));
        assert!(matches!(r, Err(Error::BadName { .. })), "{name:?}");
    }
    let mut k = team();
    k.add_person(person(&"a".repeat(32), 3)).unwrap();
}

#[test]
fn bad_group_names() {
    for name in ["null", "007", "true"] {
        let mut k = team();
        let r = k.add_group(group(name, &["other/**"], &["ana"]));
        assert!(matches!(r, Err(Error::BadName { .. })), "{name:?}");
    }
}

#[test]
fn overlaps_the_samples_missed() {
    for (a, b) in [
        ("**/*.yaml", "secrets/**"),
        ("**/prod/*", "secrets/**"),
        ("a/*-prod.yaml", "a/db-*.yaml"),
        ("s/?x", "s/x?"),
        ("x/*.yaml", "*/a.yaml"),
    ] {
        let mut k = Klavo::new();
        k.add_person(person("ana", 1)).unwrap();
        k.add_group(group("one", &[a], &["ana"])).unwrap();
        let r = k.add_group(group("two", &[b], &["ana"]));
        assert!(matches!(r, Err(Error::GroupsOverlap { .. })), "{a} vs {b}");
    }
}

#[test]
fn disjoint_groups_accepted() {
    for (a, b) in [
        ("secrets/staging/**", "secrets/prod/**"),
        ("a/*.yaml", "a/*.json"),
        ("a/*.yaml", "a/x/*.yaml"),
        ("deploy/*.yaml", "deploy/sub/**"),
    ] {
        let mut k = Klavo::new();
        k.add_person(person("ana", 1)).unwrap();
        k.add_group(group("one", &[a], &["ana"])).unwrap();
        k.add_group(group("two", &[b], &["ana"])).unwrap();
    }
}

#[test]
fn bad_keys() {
    let mut k = team();
    let mut p = person("cara", 3);
    p.age = "age1nope".into();
    assert!(matches!(k.add_person(p), Err(Error::BadKey { .. })));
    let mut p = person("cara", 3);
    p.ssh = "ssh-rsa AAAAB3NzaC1yc2E".into();
    assert!(matches!(k.add_person(p), Err(Error::BadKey { .. })));
}

#[test]
fn revoke_last_member_refused() {
    let mut k = team();
    assert!(matches!(
        k.revoke("ana", "prod"),
        Err(Error::LastMember { ref group, .. }) if group == "prod"
    ));
    k.revoke("ci", "staging").unwrap();
    assert!(matches!(
        k.revoke("ben", "staging"),
        Err(Error::NotMember { .. })
    ));
}

#[test]
fn remove_member_refused_if_last_in_a_group() {
    let mut k = team();
    assert!(matches!(
        k.remove_member("ana"),
        Err(Error::LastMember { .. })
    ));
}

#[test]
fn remove_member_lists_groups() {
    let mut k = team();
    k.grant("ben", "staging").unwrap();
    assert_eq!(k.remove_member("ci").unwrap(), ["staging"]);
    assert!(k.machines.is_empty());
    assert_eq!(k.groups[0].members, ["ana", "ben"]);
    assert!(matches!(
        k.remove_member("zed"),
        Err(Error::UnknownMember { .. })
    ));
}

#[test]
fn unknown_member_in_group() {
    let mut k = team();
    k.groups[0].members.push("zed".into());
    assert!(matches!(
        k.validate(),
        Err(Error::UnknownMember { ref name, .. }) if name == "zed"
    ));
}

#[test]
fn empty_groups_refused() {
    let mut k = team();
    assert!(matches!(
        k.add_group(group("ops", &["ops/**"], &[])),
        Err(Error::EmptyGroup { .. })
    ));
    assert!(matches!(
        k.add_group(group("ops", &[], &["ana"])),
        Err(Error::NoPaths { .. })
    ));
}

#[test]
fn overlap_by_sample_path() {
    let mut k = team();
    let r = k.add_group(group("all", &["secrets/**"], &["ana"]));
    assert!(
        matches!(r, Err(Error::GroupsOverlap { file: None, .. })),
        "{r:?}"
    );
    let r = k.set_group_paths("prod", vec!["secrets/staging/x/**".into()]);
    assert!(matches!(r, Err(Error::GroupsOverlap { .. })));
}

#[test]
fn overlap_by_file() {
    // A hand-edited section with overlapping groups: overlaps() names the file.
    let mut k = Klavo::new();
    k.add_person(person("ana", 1)).unwrap();
    k.groups.push(group("a", &["x/*.yaml"], &["ana"]));
    k.groups.push(group("b", &["*/a.yaml"], &["ana"]));
    let found = k.overlaps(&["x/a.yaml".into(), "y/a.yaml".into()]);
    assert_eq!(found[0].file.as_deref(), Some("x/a.yaml"));
    assert_eq!(found[0].groups, ("a".to_string(), "b".to_string()));
    assert!(found.iter().filter(|o| o.file.is_some()).count() == 1);
}

#[test]
fn group_for() {
    let k = team();
    assert_eq!(k.group_for("secrets/prod/db.yaml").unwrap().name, "prod");
    assert!(k.group_for("other.yaml").is_none());
}

#[test]
fn failed_mutation_changes_nothing() {
    let mut k = team();
    let before = k.clone();
    assert!(k.grant("zed", "staging").is_err());
    assert!(
        k.add_group(group("all", &["secrets/**"], &["ana"]))
            .is_err()
    );
    assert!(k.add_person(person("Bad", 4)).is_err());
    assert_eq!(k, before);
}

#[test]
fn version_3_refused() {
    let mut k = team();
    k.version = 3;
    assert!(matches!(
        k.validate(),
        Err(Error::UnsupportedVersion { found: 3 })
    ));
    k.version = 2;
    k.validate().unwrap();
}

#[test]
fn unknown_group() {
    let mut k = team();
    assert!(matches!(
        k.grant("ben", "stagin"),
        Err(Error::UnknownGroup { ref name, .. }) if name == "stagin"
    ));
    assert!(matches!(
        k.remove_group("x"),
        Err(Error::UnknownGroup { .. })
    ));
    k.remove_group("prod").unwrap();
    assert_eq!(k.groups.len(), 1);
}

#[test]
fn unknown_group_suggests() {
    let mut k = team();
    let err = k.grant("ana", "stagin").unwrap_err();
    assert!(matches!(
        err,
        Error::UnknownGroup { did_you_mean: Some(ref s), .. } if s == "staging"
    ));
    assert!(
        err.to_string()
            .ends_with("did you mean \"staging\"? Run `klavo status` to see the groups"),
        "{err}"
    );
}
