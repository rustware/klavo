mod common;

use common::fake_agent::{Calls, FakeAgent, seeded_key};
use common::repo::TempRepo;
use common::secrets::{encrypt_with_kms, encrypt_yaml};
use klavo::Error;
use klavo::agent::{Agent, AgentKey, AgentKind};
use klavo::config::{Group, Klavo, Person, SopsYaml};
use klavo::key::derive;
use klavo::ops::{self, Ctx};
use klavo::prompt::NoPrompt;
use klavo::unlock::Unlock;
use klavo::workspace::Workspace;
use std::sync::{Arc, Mutex};

type Spy = Arc<Mutex<Calls>>;

fn agent_key(k: &ssh_key::PrivateKey) -> AgentKey {
    AgentKey {
        blob: k.public_key().to_bytes().unwrap(),
        comment: k.comment().into(),
    }
}

fn agent_with(keys: Vec<ssh_key::PrivateKey>) -> (Agent, Spy) {
    let fake = FakeAgent::new(keys);
    let calls = fake.calls.clone();
    (
        Agent::new(AgentKind::EnvSocket, "test".into(), Box::new(fake)),
        calls,
    )
}

fn person(name: &str, seed: u8) -> Person {
    let key = seeded_key(seed);
    let (mut a, _) = agent_with(vec![key.clone()]);
    let derived = derive(&mut a, &agent_key(&key)).unwrap();
    Person {
        name: name.into(),
        ssh: derived.ssh,
        age: derived.recipient,
    }
}

/// ana (key 1) in `default`, `staging` and `prod`; ben in `staging` only.
fn team() -> TempRepo {
    let repo = TempRepo::new();
    let mut k = Klavo::new();
    k.add_person(person("ana", 1)).unwrap();
    k.add_person(person("ben", 2)).unwrap();
    for (name, path, members) in [
        ("staging", "staging/**", vec!["ana", "ben"]),
        ("prod", "prod/**", vec!["ana"]),
    ] {
        k.add_group(Group {
            name: name.into(),
            paths: vec![path.into()],
            members: members.into_iter().map(String::from).collect(),
        })
        .unwrap();
    }
    repo.write(".sops.yaml", &SopsYaml::new_file(&k).unwrap());
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "team"]);
    repo.git(&["push"]);
    repo
}

fn run<T>(
    repo: &TempRepo,
    unlock: &mut Unlock,
    f: impl FnOnce(&mut Ctx) -> Result<T, Error>,
) -> Result<T, Error> {
    let ws = Workspace::find(repo.path()).unwrap();
    let mut prompt = NoPrompt;
    let mut ctx = Ctx {
        ws: &ws,
        unlock,
        prompt: &mut prompt,
        key: None,
        now: time::OffsetDateTime::UNIX_EPOCH,
    };
    f(&mut ctx)
}

fn unlock_with(seeds: &[u8]) -> Unlock {
    let (a, _) = agent_with(seeds.iter().map(|s| seeded_key(*s)).collect());
    Unlock::new(vec![a], vec![], vec![], false)
}

fn klavo_on_disk(repo: &TempRepo) -> Klavo {
    let text = std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap();
    SopsYaml::parse(&text).unwrap().klavo().unwrap().clone()
}

fn current(repo: &TempRepo) -> String {
    repo.git(&["branch", "--show-current"]).trim().into()
}

fn secret(repo: &TempRepo, path: &str) {
    let ana = age::x25519::Identity::generate();
    repo.write(path, &encrypt_yaml("a: b\n", &[&ana]));
}

#[test]
fn remove_lists_readable_files() {
    let repo = team();
    secret(&repo, "staging/b.yaml");
    secret(&repo, "staging/a.yaml");
    secret(&repo, "prod/c.yaml");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "files"]);
    let mut u = unlock_with(&[1]);
    let done = run(&repo, &mut u, |ctx| ops::remove(ctx, "ben", false)).unwrap();
    assert_eq!(done.could_read, vec!["staging/a.yaml", "staging/b.yaml"]);
    assert_eq!(
        done.changed.published.branch.as_deref(),
        Some("klavo/remove-ben")
    );
    assert!(klavo_on_disk(&repo).people.iter().all(|p| p.name != "ben"));
}

#[test]
fn grant_revoke_branches() {
    let repo = team();
    let mut u = unlock_with(&[1]);
    let done = run(&repo, &mut u, |ctx| ops::grant(ctx, "ben", "prod", false)).unwrap();
    assert_eq!(
        done.published.branch.as_deref(),
        Some("klavo/grant-ben-prod")
    );
    assert_eq!(current(&repo), "klavo/grant-ben-prod");
    assert!(
        klavo_on_disk(&repo).groups[1]
            .members
            .contains(&"ben".to_string())
    );

    let repo = team();
    let err = run(&repo, &mut u, |ctx| ops::revoke(ctx, "ana", "prod", false)).unwrap_err();
    assert!(matches!(err, Error::LastMember { .. }), "{err}");
    let done = run(&repo, &mut u, |ctx| {
        ops::revoke(ctx, "ben", "staging", false)
    })
    .unwrap();
    assert_eq!(
        done.published.branch.as_deref(),
        Some("klavo/revoke-ben-staging")
    );
}

#[test]
fn unknown_names_suggest() {
    let repo = team();
    let mut u = unlock_with(&[1]);
    let err = run(&repo, &mut u, |ctx| ops::grant(ctx, "ben", "stagin", false)).unwrap_err();
    match err {
        Error::UnknownGroup { did_you_mean, .. } => {
            assert_eq!(did_you_mean.as_deref(), Some("staging"))
        }
        e => panic!("{e}"),
    }
}

#[test]
fn group_add_defaults_to_me() {
    let repo = team();
    let mut u = unlock_with(&[1]);
    let globs = vec!["pay/**".to_string()];
    let done = run(&repo, &mut u, |ctx| {
        ops::group_add(ctx, "payments", &globs, &[], false)
    })
    .unwrap();
    assert_eq!(
        done.published.branch.as_deref(),
        Some("klavo/group-add-payments")
    );
    let k = klavo_on_disk(&repo);
    let g = k.groups.iter().find(|g| g.name == "payments").unwrap();
    assert_eq!(g.members, vec!["ana"]);
    assert_eq!(g.paths, vec!["pay/**"]);

    // Nobody to be: no keys, no -m.
    let repo = team();
    let mut none = Unlock::new(vec![], vec![], vec![], false);
    let err = run(&repo, &mut none, |ctx| {
        ops::group_add(ctx, "payments", &globs, &[], false)
    })
    .unwrap_err();
    assert!(
        matches!(&err, Error::NeedsFlag { flag } if flag == "--member"),
        "{err}"
    );
    // An explicit member needs no key.
    let members = vec!["ben".to_string()];
    run(&repo, &mut none, |ctx| {
        ops::group_add(ctx, "payments", &globs, &members, false)
    })
    .unwrap();
}

#[test]
fn group_overlap_names_file() {
    let repo = team();
    secret(&repo, "staging/app.yaml");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "file"]);
    let mut u = unlock_with(&[1]);
    let globs = vec!["**".to_string()];
    let err = run(&repo, &mut u, |ctx| {
        ops::group_add(ctx, "all", &globs, &[], false)
    })
    .unwrap_err();
    match err {
        Error::GroupsOverlap { file, .. } => assert_eq!(file.as_deref(), Some("staging/app.yaml")),
        e => panic!("{e}"),
    }
}

#[test]
fn group_refuses_non_age_file() {
    let repo = team();
    let ana = age::x25519::Identity::generate();
    repo.write("deploy/kms.yaml", &encrypt_with_kms("a: b\n", &[&ana]));
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "kms"]);
    let mut u = unlock_with(&[1]);
    let globs = vec!["deploy/**".to_string()];
    let err = run(&repo, &mut u, |ctx| {
        ops::group_add(ctx, "deploy", &globs, &[], false)
    })
    .unwrap_err();
    match err {
        Error::NonAgeInGroup { group, file } => {
            assert_eq!(group, "deploy");
            assert_eq!(file, "deploy/kms.yaml");
        }
        e => panic!("{e}"),
    }
    // Editing an existing group's patterns checks the same way.
    let globs = vec!["staging/**".to_string(), "deploy/**".to_string()];
    let err = run(&repo, &mut u, |ctx| {
        ops::group_edit(ctx, "staging", &globs, false)
    })
    .unwrap_err();
    assert!(matches!(err, Error::NonAgeInGroup { .. }), "{err}");
}

#[test]
fn group_edit_changes_paths() {
    let repo = team();
    let mut u = unlock_with(&[1]);
    let globs = vec!["stg/**".to_string()];
    let done = run(&repo, &mut u, |ctx| {
        ops::group_edit(ctx, "staging", &globs, false)
    })
    .unwrap();
    assert_eq!(
        done.published.branch.as_deref(),
        Some("klavo/group-edit-staging")
    );
    assert_eq!(klavo_on_disk(&repo).groups[0].paths, vec!["stg/**"]);
}

#[test]
fn group_remove_with_files_refused() {
    let repo = team();
    secret(&repo, "prod/x.yaml");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "file"]);
    let mut u = unlock_with(&[1]);
    let err = run(&repo, &mut u, |ctx| ops::group_remove(ctx, "prod", false)).unwrap_err();
    match err {
        Error::GroupHasFiles { group, files } => {
            assert_eq!(group, "prod");
            assert_eq!(files, vec!["prod/x.yaml"]);
        }
        e => panic!("{e}"),
    }
    // A group without files goes.
    let done = run(&repo, &mut u, |ctx| {
        ops::group_remove(ctx, "staging", false)
    })
    .unwrap();
    assert_eq!(
        done.published.branch.as_deref(),
        Some("klavo/group-remove-staging")
    );
    assert!(
        klavo_on_disk(&repo)
            .groups
            .iter()
            .all(|g| g.name != "staging")
    );
}

#[test]
fn machine_generated_key() {
    let repo = team();
    let mut u = unlock_with(&[1]);
    let groups = vec!["prod".to_string()];
    let done = run(&repo, &mut u, |ctx| {
        ops::machine_add(ctx, "ci", &groups, None, false)
    })
    .unwrap();
    assert_eq!(
        done.changed.published.branch.as_deref(),
        Some("klavo/machine-add-ci")
    );
    let secret = done.generated.as_ref().expect("generated");
    assert!(secret.starts_with("AGE-SECRET-KEY-1"));
    let id: age::x25519::Identity = secret.parse().unwrap();
    let k = klavo_on_disk(&repo);
    assert_eq!(k.machines[0].name, "ci");
    assert_eq!(k.machines[0].age, id.to_public().to_string());
    assert!(k.groups[1].members.contains(&"ci".to_string()));
    assert!(!format!("{done:?}").contains(secret.as_str()));
}

#[test]
fn machine_with_age() {
    let repo = team();
    let mut u = unlock_with(&[1]);
    let public = age::x25519::Identity::generate().to_public().to_string();
    let done = run(&repo, &mut u, |ctx| {
        ops::machine_add(ctx, "ci", &[], Some(&public), false)
    })
    .unwrap();
    assert!(done.generated.is_none());
    assert_eq!(klavo_on_disk(&repo).machines[0].age, public);
}
