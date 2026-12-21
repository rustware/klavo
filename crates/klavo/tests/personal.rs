//! Personal groups: patterns with `{name}`, where each member's files are
//! encrypted for that member alone.

mod common;

use common::people::{People, group};
use common::secrets::{decrypt, try_decrypt};
use klavo::Error;
use klavo::config::{Klavo, SopsYaml, check_pattern, generated_rules};
use klavo::files::{self, FileState};
use klavo::ops::{self, NewFile};
use klavo::sops::format::{Metadata, Rules};
use zeroize::Zeroizing;

const CERTS: &str = "secrets/certs/{name}/**";

fn certs() -> People {
    People::new(vec![
        group("certs", &[CERTS], &["ana", "ben"]),
        group("staging", &["secrets/staging/**"], &["ana", "ben"]),
    ])
}

fn recipients(p: &People, path: &str) -> Vec<String> {
    let meta = Metadata::read(klavo::sops::format::Format::Yaml, &p.read(path))
        .or_else(|_| Metadata::read(klavo::sops::format::Format::Dotenv, &p.read(path)))
        .unwrap();
    meta.age.iter().map(|s| s.recipient.clone()).collect()
}

fn set(
    p: &People,
    seed: u8,
    path: &str,
    name: &str,
    value: &str,
) -> Result<Option<NewFile>, Error> {
    p.as_(seed, |ctx| {
        ops::set(ctx, path, name, Zeroizing::new(value.to_string()))
    })
    .map(|out| out.created)
}

#[test]
fn name_patterns_keep_each_members_files_apart() {
    for ok in [
        "secrets/{name}/**",
        "certs/{name}.pem",
        "certs/{name}.*",
        "{name}/cert.pem",
        "a/b/{name}",
    ] {
        check_pattern(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    for (bad, why) in [
        ("secrets/x{name}/**", "must start a part"),
        ("secrets/{name}x/**", "must be followed by"),
        ("secrets/{name}*/**", "must be followed by"),
        ("**/{name}/cert.pem", "no `*`, `?` or `**`"),
        ("*/{name}/cert.pem", "no `*`, `?` or `**`"),
        ("a/{name}/{name}.pem", "only once"),
        ("secrets/{nam}/**", "isn't supported"),
    ] {
        let err = check_pattern(bad).unwrap_err().to_string();
        assert!(err.contains(why), "{bad}: {err}");
    }
}

#[test]
fn a_group_is_personal_in_all_its_patterns_or_none() {
    let mut k = Klavo::new();
    k.add_person(common::people::person("ana", 1).0).unwrap();
    let err = k
        .add_group(group("mixed", &[CERTS, "shared/**"], &["ana"]))
        .unwrap_err();
    assert!(matches!(err, Error::MixedPersonal { .. }), "{err}");
}

#[test]
fn personal_patterns_overlap_other_groups_for_any_name() {
    let mut k = Klavo::new();
    k.add_person(common::people::person("ana", 1).0).unwrap();
    k.add_group(group("certs", &[CERTS], &["ana"])).unwrap();
    // `shared` isn't anyone's name today, but could be tomorrow.
    let err = k
        .add_group(group("shared", &["secrets/certs/shared/**"], &["ana"]))
        .unwrap_err();
    assert!(matches!(err, Error::GroupsOverlap { .. }), "{err}");
    k.add_group(group("other", &["secrets/other/**"], &["ana"]))
        .unwrap();
}

#[test]
fn each_member_gets_rules_for_their_own_key() {
    let p = certs();
    let k = p.sops_yaml().klavo().unwrap().clone();
    let rules: Vec<_> = generated_rules(&k)
        .into_iter()
        .filter(|r| r.group.as_deref() == Some("certs"))
        .map(|r| (r.path_regex.unwrap(), r.age))
        .collect();
    assert_eq!(
        rules,
        [
            (
                r"^secrets[/\\]certs[/\\]ana[/\\].*$".to_string(),
                vec![p.age("ana")]
            ),
            (
                r"^secrets[/\\]certs[/\\]ben[/\\].*$".to_string(),
                vec![p.age("ben")]
            ),
        ]
    );
    let cfg = p.sops_yaml();
    assert!(cfg.generated_up_to_date());
    assert!(cfg.hand_edited_groups().is_empty());
    let rule = cfg
        .rule_for("secrets/certs/ben/client.env")
        .unwrap()
        .unwrap();
    assert_eq!(rule.age, [p.age("ben")]);
    assert_eq!(rule.group.as_deref(), Some("certs"));

    let readers = k.readers("secrets/certs/ana/client.env").unwrap();
    assert_eq!(readers.group, "certs");
    assert_eq!(readers.members, ["ana"]);
    assert_eq!(readers.owner.as_deref(), Some("ana"));
    let shared = k.readers("secrets/staging/app.env").unwrap();
    assert_eq!(shared.members, ["ana", "ben"]);
    assert_eq!(shared.owner, None);
    // A folder for a name that isn't a member belongs to nobody.
    assert!(k.group_for("secrets/certs/zed/client.env").is_none());
    assert_eq!(
        k.unowned("secrets/certs/zed/client.env"),
        Some(("certs".into(), "zed".into()))
    );
}

/// Klavo 0.1 reads only version 1, and says to update Klavo for any other:
/// a personal group makes the section version 2, and without one it is 1
/// again.
#[test]
fn a_personal_group_makes_the_section_version_2() {
    let p = People::new(vec![group("staging", &["secrets/staging/**"], &["ana"])]);
    assert!(p.read(".sops.yaml").contains("\n  version: 1\n"));
    p.as_(1, |ctx| {
        ops::group_add(ctx, "certs", &[CERTS.into()], &[], false, true)
    })
    .unwrap();
    assert!(p.read(".sops.yaml").contains("\n  version: 2\n"));
    assert_eq!(p.sops_yaml().klavo().unwrap().version, 2);
    // Other changes keep it.
    p.as_(1, |ctx| ops::grant(ctx, "ben", &["certs".into()], true))
        .unwrap();
    assert!(p.read(".sops.yaml").contains("\n  version: 2\n"));
    p.as_(1, |ctx| ops::group_remove(ctx, "certs", true))
        .unwrap();
    assert!(p.read(".sops.yaml").contains("\n  version: 1\n"));
    // What Klavo 0.1 says to a version 2 section.
    let text = Error::UnsupportedVersion { found: 2 }.to_string();
    assert!(text.ends_with("so update Klavo"), "{text}");
}

#[test]
fn granting_adds_a_rule_and_revoking_leaves_the_files_outside() {
    let p = People::new(vec![group("certs", &[CERTS], &["ana"])]);
    p.as_(1, |ctx| ops::grant(ctx, "ben", &["certs".into()], true))
        .unwrap();
    let cfg = p.sops_yaml();
    assert_eq!(
        cfg.rule_for("secrets/certs/ben/a.env")
            .unwrap()
            .unwrap()
            .age,
        [p.age("ben")]
    );
    set(&p, 2, "secrets/certs/ben/a.env", "TOKEN", "b").unwrap();
    p.commit("ben's file");
    p.as_(1, |ctx| ops::revoke(ctx, "ben", &["certs".into()], true))
        .unwrap();
    let cfg = p.sops_yaml();
    let ws = klavo::workspace::Workspace::find(p.repo.path()).unwrap();
    let scanned = files::scan(&ws, &cfg).unwrap();
    let f = scanned
        .iter()
        .find(|f| f.path == "secrets/certs/ben/a.env")
        .unwrap();
    assert_eq!(f.group, None);
    assert_eq!(f.state, FileState::NoGroup);
}

#[test]
fn set_encrypts_a_personal_file_for_its_owner_alone() {
    let p = certs();
    let created = set(&p, 1, "secrets/certs/ana/client.env", "CERT", "ana-cert").unwrap();
    assert_eq!(
        created,
        Some(NewFile {
            group: "certs".into(),
            members: vec!["ana".into()],
            personal: true,
        })
    );
    assert_eq!(
        recipients(&p, "secrets/certs/ana/client.env"),
        [p.age("ana")]
    );
    let path = p.repo.path().join("secrets/certs/ana/client.env");
    assert!(decrypt(&path, &p.ana).contains("ana-cert"));
    assert!(try_decrypt(&path, &p.ben).is_err());

    // ana can put a file in ben's folder, for ben alone: she can't read it.
    let created = set(&p, 1, "secrets/certs/ben/client.env", "CERT", "ben-cert").unwrap();
    assert_eq!(created.unwrap().members, ["ben"]);
    let path = p.repo.path().join("secrets/certs/ben/client.env");
    assert!(try_decrypt(&path, &p.ana).is_err());
    assert!(decrypt(&path, &p.ben).contains("ben-cert"));
    let err = set(&p, 1, "secrets/certs/ben/client.env", "CERT", "x").unwrap_err();
    assert!(err.to_string().contains("client.env"), "{err}");

    // Nobody's folder.
    let err = set(&p, 1, "secrets/certs/zed/client.env", "CERT", "x").unwrap_err();
    match err {
        Error::NotAnOwner { path, group, name } => {
            assert_eq!(path, "secrets/certs/zed/client.env");
            assert_eq!(group, "certs");
            assert_eq!(name, "zed");
        }
        e => panic!("{e}"),
    }
}

#[test]
fn files_are_up_to_date_for_their_owner_and_need_a_sync_otherwise() {
    let p = certs();
    p.put(
        "secrets/certs/ana/a.yaml",
        "cert: a\n",
        &Rules::sops_default(),
        &["ana"],
    );
    // Copied from ana's folder: still encrypted for ana.
    p.put(
        "secrets/certs/ben/a.yaml",
        "cert: a\n",
        &Rules::sops_default(),
        &["ana"],
    );
    p.commit("certs");
    let ws = klavo::workspace::Workspace::find(p.repo.path()).unwrap();
    let scanned = files::scan(&ws, &p.sops_yaml()).unwrap();
    let state = |path: &str| {
        let f = scanned.iter().find(|f| f.path == path).unwrap();
        (f.owner.clone(), f.state.clone())
    };
    assert_eq!(
        state("secrets/certs/ana/a.yaml"),
        (Some("ana".into()), FileState::UpToDate)
    );
    assert_eq!(
        state("secrets/certs/ben/a.yaml"),
        (
            Some("ben".into()),
            FileState::NeedsSync {
                rules_differ: false
            }
        )
    );
    // ana can read it, so her sync hands it to ben, and she loses it.
    let plan = p.as_(1, |ctx| ops::plan(ctx, true)).unwrap();
    assert_eq!(plan.files.len(), 1, "{:?}", plan.files);
    let f = &plan.files[0];
    assert_eq!(f.path, "secrets/certs/ben/a.yaml");
    let gains: Vec<&str> = f.gains.iter().map(|a| a.who.as_str()).collect();
    let loses: Vec<&str> = f.loses.iter().map(|a| a.who.as_str()).collect();
    assert_eq!((gains, loses), (vec!["ben"], vec!["ana"]));
    p.as_(1, |ctx| ops::apply(ctx, &plan, false, true)).unwrap();
    assert_eq!(recipients(&p, "secrets/certs/ben/a.yaml"), [p.age("ben")]);
}

#[test]
fn run_reads_only_your_own_personal_files() {
    let p = certs();
    set(
        &p,
        1,
        "secrets/certs/ana/client.env",
        "CLIENT_CERT",
        "ana-cert",
    )
    .unwrap();
    set(
        &p,
        1,
        "secrets/certs/ben/client.env",
        "CLIENT_CERT",
        "ben-cert",
    )
    .unwrap();
    set(&p, 1, "secrets/staging/app.env", "API_URL", "https://x").unwrap();
    // A certificate spans lines.
    let pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
    set(&p, 2, "secrets/certs/ben/tls.yaml", "CLIENT_PEM", pem).unwrap();
    p.commit("secrets");
    let var = |seed: u8, name: &str| {
        let env = p.as_(seed, |ctx| ops::run::env_for(ctx, &[])).unwrap();
        env.vars
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.to_string())
    };
    assert_eq!(var(1, "CLIENT_CERT").as_deref(), Some("ana-cert"));
    assert_eq!(var(2, "CLIENT_CERT").as_deref(), Some("ben-cert"));
    assert_eq!(var(2, "API_URL").as_deref(), Some("https://x"));
    assert_eq!(var(2, "CLIENT_PEM").as_deref(), Some(pem));
    assert_eq!(var(1, "CLIENT_PEM"), None);
    // `-g certs` narrows to the group, still your own files only.
    let env = p
        .as_(2, |ctx| ops::run::env_for(ctx, &["certs".into()]))
        .unwrap();
    let mut names: Vec<&str> = env.vars.iter().map(|(n, _)| n.as_str()).collect();
    names.sort();
    assert_eq!(names, ["CLIENT_CERT", "CLIENT_PEM"]);
}

#[test]
fn removing_someone_names_their_personal_files() {
    let p = certs();
    set(&p, 2, "secrets/certs/ben/client.env", "CERT", "b").unwrap();
    set(&p, 1, "secrets/certs/ana/client.env", "CERT", "a").unwrap();
    p.commit("certs");
    let removed = p.as_(1, |ctx| ops::remove(ctx, "ben", true)).unwrap();
    assert_eq!(removed.could_read, ["secrets/certs/ben/client.env"]);
}

#[test]
fn kubernetes_rules_cover_every_members_rule() {
    let p = certs();
    let cfg = p.sops_yaml();
    let k = cfg.klavo().unwrap().clone();
    let text = cfg
        .with_klavo_rules(
            &k,
            &[klavo::config::GroupRules {
                group: "certs".into(),
                selectors: Rules::kubernetes(),
            }],
        )
        .unwrap();
    let cfg = SopsYaml::parse(&text).unwrap();
    for who in ["ana", "ben"] {
        let rule = cfg
            .rule_for(&format!("secrets/certs/{who}/s.yaml"))
            .unwrap()
            .unwrap();
        assert!(rule.rules.is_kubernetes(), "{who}: {:?}", rule.rules);
    }
    let staging = cfg.rule_for("secrets/staging/s.yaml").unwrap().unwrap();
    assert_eq!(staging.rules, Rules::default());
}
