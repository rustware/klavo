//! Personal folders: `personal: [secrets/personal/{name}/**]`, where each
//! person's and machine's files are encrypted for them alone.

mod common;

use common::people::{People, group};
use common::secrets::{decrypt, try_decrypt};
use klavo::Error;
use klavo::config::{Klavo, SopsYaml, check_pattern, generated_rules};
use klavo::files::{self, FileState};
use klavo::ops::{self, NewFile};
use klavo::sops::format::{Format, Metadata, Rules};
use zeroize::Zeroizing;

const PERSONAL: &str = "secrets/personal/{name}/**";

/// ana and ben in `staging`, the machine ci, and personal folders.
fn team() -> People {
    People::with_personal(
        vec![group("staging", &["secrets/staging/**"], &["ana", "ben"])],
        &[PERSONAL],
    )
}

fn recipients(p: &People, path: &str) -> Vec<String> {
    let format = Format::from_path(std::path::Path::new(path));
    let meta = Metadata::read(format, &p.read(path)).unwrap();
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

fn scan(p: &People) -> Vec<files::SecretFile> {
    let ws = klavo::workspace::Workspace::find(p.repo.path()).unwrap();
    files::scan(&ws, &p.sops_yaml()).unwrap()
}

#[test]
fn name_patterns_keep_each_owners_files_apart() {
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
fn personal_patterns_need_name_and_groups_cant_have_it() {
    let mut k = Klavo::new();
    k.add_person(common::people::person("ana", 1).0).unwrap();
    let err = k
        .set_personal(vec!["secrets/personal/**".into()])
        .unwrap_err();
    assert!(err.to_string().contains("needs `{name}`"), "{err}");
    let err = k
        .add_group(group("certs", &["secrets/certs/{name}/**"], &["ana"]))
        .unwrap_err();
    assert!(
        err.to_string().contains("`klavo personal <pattern>`"),
        "{err}"
    );
}

#[test]
fn personal_patterns_overlap_groups_and_each_other_for_any_name() {
    let mut k = Klavo::new();
    k.add_person(common::people::person("ana", 1).0).unwrap();
    k.set_personal(vec![PERSONAL.into()]).unwrap();
    // `shared` isn't anyone's name today, but could be tomorrow.
    let err = k
        .add_group(group("shared", &["secrets/personal/shared/**"], &["ana"]))
        .unwrap_err();
    match &err {
        Error::PersonalOverlap { pattern, with } => {
            assert_eq!(pattern, PERSONAL);
            assert_eq!(with, "the group shared");
        }
        e => panic!("{e}"),
    }
    k.add_group(group("other", &["secrets/other/**"], &["ana"]))
        .unwrap();
    // Two patterns that could give one path two owners.
    let err = k
        .set_personal(vec!["x/{name}/**".into(), "{name}/y/**".into()])
        .unwrap_err();
    assert!(matches!(err, Error::PersonalOverlap { .. }), "{err}");
}

#[test]
fn everyone_gets_a_rule_for_their_own_key() {
    let p = team();
    let k = p.sops_yaml().klavo().unwrap().clone();
    let rules: Vec<_> = generated_rules(&k)
        .into_iter()
        .filter(|r| r.owner.is_some())
        .map(|r| (r.path_regex.unwrap(), r.owner.unwrap(), r.age))
        .collect();
    let re = |n: &str| format!(r"^secrets[/\\]personal[/\\]{n}[/\\].*$");
    assert_eq!(
        rules,
        [
            (re("ana"), "ana".to_string(), vec![p.age("ana")]),
            (re("ben"), "ben".to_string(), vec![p.age("ben")]),
            (re("ci"), "ci".to_string(), vec![p.age("ci")]),
        ]
    );
    let text = p.read(".sops.yaml");
    assert!(text.contains("\n  version: 2\n"), "{text}");
    assert!(
        text.contains("\n  personal:\n    - \"secrets/personal/{name}/**\"\n"),
        "{text}"
    );
    assert!(text.contains("    klavo_personal: ben\n"), "{text}");
    let cfg = p.sops_yaml();
    assert!(cfg.generated_up_to_date());
    assert!(cfg.hand_edited_groups().is_empty());
    let rule = cfg
        .rule_for("secrets/personal/ben/client.env")
        .unwrap()
        .unwrap();
    assert_eq!(rule.age, [p.age("ben")]);
    assert_eq!(rule.owner.as_deref(), Some("ben"));

    let r = k.readers("secrets/personal/ana/client.env").unwrap();
    assert_eq!(
        (r.group, r.owner, r.members),
        (None, Some("ana".into()), vec!["ana".into()])
    );
    let r = k.readers("secrets/staging/app.env").unwrap();
    assert_eq!(r.group.as_deref(), Some("staging"));
    assert_eq!(r.members, ["ana", "ben"]);
    // A folder for a name nobody has belongs to nobody.
    assert!(k.readers("secrets/personal/zed/client.env").is_none());
    assert_eq!(
        k.unowned("secrets/personal/zed/client.env").as_deref(),
        Some("zed")
    );
}

#[test]
fn someone_added_later_gets_a_folder_with_the_same_change() {
    let mut k = Klavo::new();
    k.add_person(common::people::person("ana", 1).0).unwrap();
    k.set_personal(vec![PERSONAL.into()]).unwrap();
    k.add_person(common::people::person("ben", 2).0).unwrap();
    let owners: Vec<String> = generated_rules(&k)
        .into_iter()
        .filter_map(|r| r.owner)
        .collect();
    assert_eq!(owners, ["ana", "ben"]);
}

/// Nothing assumes a folder exists: git keeps no empty folders, so most
/// people's aren't there until they put a file in it.
#[test]
fn folders_need_not_exist() {
    let p = team();
    assert!(!p.repo.path().join("secrets/personal").exists());
    assert!(scan(&p).is_empty());
    let st = p.as_(1, ops::status).unwrap();
    assert!(!st.needs_attention());
    let env = p.as_(1, |ctx| ops::run::env_for(ctx, &[])).unwrap();
    assert!(env.vars.is_empty());
    let created = set(&p, 1, "secrets/personal/ana/a.env", "TOKEN", "t").unwrap();
    assert_eq!(
        created,
        Some(NewFile {
            group: None,
            members: vec!["ana".into()],
        })
    );
    assert!(!p.repo.path().join("secrets/personal/ben").exists());
}

#[test]
fn set_encrypts_a_personal_file_for_its_owner_alone() {
    let p = team();
    set(&p, 1, "secrets/personal/ana/client.env", "CERT", "ana-cert").unwrap();
    assert_eq!(
        recipients(&p, "secrets/personal/ana/client.env"),
        [p.age("ana")]
    );
    let path = p.repo.path().join("secrets/personal/ana/client.env");
    assert!(decrypt(&path, &p.ana).contains("ana-cert"));
    assert!(try_decrypt(&path, &p.ben).is_err());

    // ana can put a file in ben's folder, for ben alone: she can't read it.
    let created = set(&p, 1, "secrets/personal/ben/client.env", "CERT", "ben-cert").unwrap();
    assert_eq!(created.unwrap().members, ["ben"]);
    let path = p.repo.path().join("secrets/personal/ben/client.env");
    assert!(try_decrypt(&path, &p.ana).is_err());
    assert!(decrypt(&path, &p.ben).contains("ben-cert"));
    assert!(set(&p, 1, "secrets/personal/ben/client.env", "CERT", "x").is_err());

    // A machine's folder.
    set(&p, 1, "secrets/personal/ci/deploy.env", "KEY", "k").unwrap();
    assert_eq!(
        recipients(&p, "secrets/personal/ci/deploy.env"),
        [p.age("ci")]
    );

    // Nobody's folder.
    let err = set(&p, 1, "secrets/personal/zed/client.env", "CERT", "x").unwrap_err();
    match err {
        Error::NoSuchOwner { path, name } => {
            assert_eq!(path, "secrets/personal/zed/client.env");
            assert_eq!(name, "zed");
        }
        e => panic!("{e}"),
    }
}

#[test]
fn a_file_in_the_wrong_folder_needs_a_sync_by_whoever_can_read_it() {
    let p = team();
    p.put(
        "secrets/personal/ana/a.yaml",
        "cert: a\n",
        &Rules::sops_default(),
        &["ana"],
    );
    // Copied from ana's folder: still encrypted for ana.
    p.put(
        "secrets/personal/ben/a.yaml",
        "cert: a\n",
        &Rules::sops_default(),
        &["ana"],
    );
    p.commit("certs");
    let scanned = scan(&p);
    let state = |path: &str| {
        let f = scanned.iter().find(|f| f.path == path).unwrap();
        (f.group.clone(), f.owner.clone(), f.state.clone())
    };
    assert_eq!(
        state("secrets/personal/ana/a.yaml"),
        (None, Some("ana".into()), FileState::UpToDate)
    );
    assert_eq!(
        state("secrets/personal/ben/a.yaml"),
        (
            None,
            Some("ben".into()),
            FileState::NeedsSync {
                rules_differ: false
            }
        )
    );
    // Ben can't edit it yet.
    let err = set(&p, 2, "secrets/personal/ben/a.yaml", "x", "y").unwrap_err();
    assert!(matches!(err, Error::NotInSyncPersonal { .. }), "{err}");
    // ana can read it, so her sync hands it to ben, and she loses it.
    let plan = p.as_(1, |ctx| ops::plan(ctx, true)).unwrap();
    assert_eq!(plan.files.len(), 1, "{:?}", plan.files);
    let f = &plan.files[0];
    assert_eq!(f.path, "secrets/personal/ben/a.yaml");
    assert_eq!(f.group, "ben (personal)");
    let gains: Vec<&str> = f.gains.iter().map(|a| a.who.as_str()).collect();
    let loses: Vec<&str> = f.loses.iter().map(|a| a.who.as_str()).collect();
    assert_eq!((gains, loses), (vec!["ben"], vec!["ana"]));
    p.as_(1, |ctx| ops::apply(ctx, &plan, false, true)).unwrap();
    assert_eq!(
        recipients(&p, "secrets/personal/ben/a.yaml"),
        [p.age("ben")]
    );
}

#[test]
fn run_reads_your_own_personal_files_always() {
    let p = team();
    set(
        &p,
        1,
        "secrets/personal/ana/client.env",
        "CLIENT_CERT",
        "ana-cert",
    )
    .unwrap();
    set(
        &p,
        1,
        "secrets/personal/ben/client.env",
        "CLIENT_CERT",
        "ben-cert",
    )
    .unwrap();
    set(
        &p,
        1,
        "secrets/personal/ci/ci.env",
        "CLIENT_CERT",
        "ci-cert",
    )
    .unwrap();
    set(&p, 1, "secrets/staging/app.env", "API_URL", "https://x").unwrap();
    // A certificate spans lines.
    let pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
    set(&p, 2, "secrets/personal/ben/tls.yaml", "CLIENT_PEM", pem).unwrap();
    p.commit("secrets");
    let vars = |seed: u8, groups: &[&str]| {
        let groups: Vec<String> = groups.iter().map(|g| g.to_string()).collect();
        let env = p.as_(seed, |ctx| ops::run::env_for(ctx, &groups)).unwrap();
        let mut out: Vec<(String, String)> = env
            .vars
            .iter()
            .map(|(n, v)| (n.clone(), v.to_string()))
            .collect();
        out.sort();
        out
    };
    let pair = |n: &str, v: &str| (n.to_string(), v.to_string());
    assert_eq!(
        vars(1, &[]),
        [
            pair("API_URL", "https://x"),
            pair("CLIENT_CERT", "ana-cert")
        ]
    );
    assert_eq!(
        vars(2, &[]),
        [
            pair("API_URL", "https://x"),
            pair("CLIENT_CERT", "ben-cert"),
            pair("CLIENT_PEM", pem)
        ]
    );
    // `-g` narrows the groups; your own files still come.
    assert_eq!(
        vars(2, &["staging"]),
        [
            pair("API_URL", "https://x"),
            pair("CLIENT_CERT", "ben-cert"),
            pair("CLIENT_PEM", pem)
        ]
    );
    // The machine gets its own, and is in no group.
    assert_eq!(vars(0, &[]), [pair("CLIENT_CERT", "ci-cert")]);
}

#[test]
fn a_planted_file_in_your_folder_is_skipped_with_a_note() {
    let p = team();
    p.put(
        "secrets/personal/ben/x.env",
        "TOKEN=t\n",
        &Rules::sops_default(),
        &["ana"],
    );
    p.commit("planted");
    let env = p.as_(2, |ctx| ops::run::env_for(ctx, &[])).unwrap();
    assert!(env.vars.is_empty());
    assert!(
        env.notes
            .iter()
            .any(|n| n.contains("isn't encrypted for you yet")),
        "{:?}",
        env.notes
    );
}

#[test]
fn removing_someone_names_their_personal_files() {
    let p = team();
    set(&p, 2, "secrets/personal/ben/client.env", "CERT", "b").unwrap();
    set(&p, 1, "secrets/personal/ana/client.env", "CERT", "a").unwrap();
    p.commit("certs");
    let removed = p.as_(1, |ctx| ops::remove(ctx, "ben", true)).unwrap();
    assert_eq!(removed.could_read, ["secrets/personal/ben/client.env"]);
    let cfg = p.sops_yaml();
    assert!(
        cfg.rule_for("secrets/personal/ben/client.env")
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_personal_command_sets_and_turns_off() {
    let p = People::new(vec![group("staging", &["secrets/staging/**"], &["ana"])]);
    assert!(p.read(".sops.yaml").contains("\n  version: 1\n"));
    let done = p
        .as_(1, |ctx| ops::personal(ctx, Some(&[PERSONAL.into()]), false))
        .unwrap();
    assert_eq!(
        done.published.branch.as_deref(),
        Some("klavo/personal-folders")
    );
    assert!(p.read(".sops.yaml").contains("\n  version: 2\n"));
    // Other changes keep it.
    p.as_(1, |ctx| ops::grant(ctx, "ben", &["staging".into()], true))
        .unwrap();
    assert_eq!(p.sops_yaml().klavo().unwrap().personal, [PERSONAL]);
    assert!(p.read(".sops.yaml").contains("\n  version: 2\n"));

    set(&p, 1, "secrets/personal/ana/a.env", "A", "a").unwrap();
    let err = p.as_(1, |ctx| ops::personal(ctx, None, true)).unwrap_err();
    match err {
        Error::PersonalHasFiles { files } => assert_eq!(files, ["secrets/personal/ana/a.env"]),
        e => panic!("{e}"),
    }
    std::fs::remove_file(p.repo.path().join("secrets/personal/ana/a.env")).unwrap();
    p.as_(1, |ctx| ops::personal(ctx, None, true)).unwrap();
    let text = p.read(".sops.yaml");
    assert!(text.contains("\n  version: 1\n"), "{text}");
    assert!(!text.contains("personal"), "{text}");
    // What Klavo 0.1 says to a version 2 section.
    let said = Error::UnsupportedVersion { found: 2 }.to_string();
    assert!(said.ends_with("so update Klavo"), "{said}");
}

#[test]
fn onboarding_with_a_new_key_re_encrypts_your_personal_files() {
    let p = team();
    set(&p, 1, "secrets/personal/ana/a.env", "A", "a").unwrap();
    p.commit("mine");
    let planned = p
        .as_(1, |ctx| ops::onboard_plan(ctx, &[], None, true, true, true))
        .unwrap();
    let plan = planned.reencrypts().expect("a plan");
    let paths: Vec<&str> = plan.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, ["secrets/personal/ana/a.env"]);
    p.as_(1, |ctx| ops::onboard_apply(ctx, planned)).unwrap();
    let new_age = p
        .sops_yaml()
        .klavo()
        .unwrap()
        .people
        .iter()
        .find(|x| x.name == "ana")
        .unwrap()
        .age
        .clone();
    assert_ne!(new_age, p.age("ana"));
    assert_eq!(recipients(&p, "secrets/personal/ana/a.env"), [new_age]);
}

#[test]
fn kubernetes_rules_leave_personal_rules_alone() {
    let p = team();
    let cfg = p.sops_yaml();
    let k = cfg.klavo().unwrap().clone();
    let text = cfg
        .with_klavo_rules(
            &k,
            &[klavo::config::GroupRules {
                group: "staging".into(),
                selectors: Rules::kubernetes(),
            }],
        )
        .unwrap();
    let cfg = SopsYaml::parse(&text).unwrap();
    let rule = |path: &str| cfg.rule_for(path).unwrap().unwrap().rules.clone();
    assert!(rule("secrets/staging/s.yaml").is_kubernetes());
    assert_eq!(rule("secrets/personal/ana/s.yaml"), Rules::default());
}
